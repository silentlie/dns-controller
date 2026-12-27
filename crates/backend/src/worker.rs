use crate::{policy, technitium::Client};
use anyhow::{Result, ensure};
use sqlx::PgPool;
use std::{net::Ipv4Addr, time::Duration};

pub fn domains(value: &str) -> Result<Vec<String>> {
    let mut result = Vec::new();
    for raw in value.split(',') {
        let name = raw.trim().to_ascii_lowercase();
        ensure!(
            name.len() <= 253
                && name.contains('.')
                && name.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                }),
            "invalid AD_DOMAINS entry"
        );
        result.push(name);
    }
    Ok(result)
}

pub enum Sources {
    Static {
        ads: Vec<String>,
        tracking: Vec<String>,
    },
    Hagezi(String),
}

pub async fn run(pool: PgPool, client: Client, pilot: Option<Ipv4Addr>, sources: Sources) {
    loop {
        if cycle(&pool, &client, pilot, &sources).await.is_err() {
            eprintln!("DNS reconciliation unavailable, retrying");
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

async fn cycle(
    pool: &PgPool,
    client: &Client,
    pilot: Option<Ipv4Addr>,
    sources: &Sources,
) -> Result<()> {
    let mut tx = pool.begin().await?;
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(425037601)")
        .fetch_one(&mut *tx)
        .await?;
    if !locked {
        return Ok(());
    }
    // PostgreSQL now() is fixed for this transaction. Use that same cutoff
    // when clearing expired pauses after DNS I/O, so saves never wait on a
    // device row lock while Technitium is unavailable.
    let devices = sqlx::query_as::<_, Rule>(
        "SELECT host(ipv4) AS address, block_ads, block_tracking, block_malware, block_adult, block_gambling, allow_domains, block_domains,
                coalesce(bypass_until > now(), false) AS paused, revision
         FROM devices WHERE ($1::text IS NULL OR ipv4=$1::text::inet) ORDER BY ipv4",
    )
    .bind(pilot.map(|ip| ip.to_string()))
    .fetch_all(&mut *tx)
    .await?;
    if devices.is_empty() {
        return Ok(());
    }
    let mut valid = Vec::new();
    let applied = async {
        let before = client.read().await?;
        let mut after = before.clone();
        let mut managed_bytes = 0;
        for rule in &devices {
            let ip = rule.address.parse::<Ipv4Addr>()?;
            let result = policy::reconcile(&mut after, ip, &rule.filters(sources));
            valid.push(result.is_ok());
            // One large inherited list can otherwise be copied for every IP
            // before we reach the final full-document size check.
            managed_bytes += result.unwrap_or_default();
            ensure!(
                managed_bytes <= crate::technitium::MAX_CONFIG,
                "managed groups exceed write limit"
            );
        }
        client.apply(&before, &after).await
    }
    .await
    .is_ok();
    if !applied {
        eprintln!("DNS configuration could not be verified");
    }
    let mut addresses = Vec::with_capacity(devices.len());
    let mut revisions = Vec::with_capacity(devices.len());
    let mut states = Vec::with_capacity(devices.len());
    for (idx, rule) in devices.into_iter().enumerate() {
        let state = if applied && valid.get(idx) == Some(&true) {
            "applied"
        } else {
            "failed"
        };
        addresses.push(rule.address);
        revisions.push(rule.revision);
        states.push(state);
    }
    sqlx::query(
        "UPDATE devices d
         SET apply_status = r.state,
             bypass_until = CASE WHEN d.bypass_until > now() THEN d.bypass_until END,
             revision = d.revision + CASE WHEN d.bypass_until <= now() THEN 1 ELSE 0 END
         FROM unnest($1::text[], $2::bigint[], $3::text[]) AS r(address, revision, state)
         WHERE d.ipv4 = r.address::inet AND d.revision = r.revision
           AND (d.apply_status <> r.state OR d.bypass_until <= now())",
    )
    .bind(addresses)
    .bind(revisions)
    .bind(states)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

#[derive(sqlx::FromRow, Default)]
struct Rule {
    address: String,
    revision: i64,
    block_ads: bool,
    block_tracking: bool,
    block_malware: bool,
    block_adult: bool,
    block_gambling: bool,
    paused: bool,
    block_domains: Vec<String>,
    allow_domains: Vec<String>,
}

impl Rule {
    fn filters(&self, sources: &Sources) -> policy::Filters {
        if self.paused {
            return policy::Filters::default();
        }
        match sources {
            Sources::Static { ads, tracking } => policy::Filters {
                blocked: self.optional(ads, tracking),
                ..Default::default()
            },
            Sources::Hagezi(origin) => {
                let feeds: Vec<_> = [
                    (self.block_ads || self.block_tracking, "pro"),
                    (self.block_malware, "tif"),
                    (self.block_adult, "nsfw"),
                    (self.block_gambling, "gambling"),
                ]
                .into_iter()
                .filter(|(selected, _)| *selected)
                .map(|(_, name)| format!("{origin}/{name}.txt"))
                .collect();
                policy::Filters {
                    blocked: self.optional(&[], &[]),
                    allowed: if feeds.is_empty() {
                        vec![]
                    } else {
                        self.allow_domains.clone()
                    },
                    feeds,
                }
            }
        }
    }

    fn optional(&self, ads: &[String], tracking: &[String]) -> Vec<String> {
        if self.paused {
            return vec![];
        }
        let mut domains = self.block_domains.clone();
        if self.block_ads {
            domains.extend_from_slice(ads);
        }
        if self.block_tracking {
            domains.extend_from_slice(tracking);
        }
        // Never insert personal exceptions into the inherited allowlist.
        domains.retain(|d| {
            !self.allow_domains.iter().any(|a| {
                d == a
                    || d.strip_suffix(a)
                        .is_some_and(|prefix| prefix.ends_with('.'))
            })
        });
        domains.sort();
        domains.dedup();
        domains
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn individual_feeds_preserve_legacy_tracking_and_pause() {
        let source = Sources::Hagezi("http://dns-feeds:8080".into());
        let mut rule = Rule {
            allow_domains: vec!["allowed.test".into()],
            ..Default::default()
        };
        assert_eq!(rule.filters(&source), policy::Filters::default());
        for (i, name) in ["pro", "pro", "tif", "nsfw", "gambling"].iter().enumerate() {
            rule.block_ads = i == 0;
            rule.block_tracking = i == 1;
            rule.block_malware = i == 2;
            rule.block_adult = i == 3;
            rule.block_gambling = i == 4;
            let filters = rule.filters(&source);
            assert_eq!(filters.feeds, [format!("http://dns-feeds:8080/{name}.txt")]);
            assert_eq!(filters.allowed, ["allowed.test"]);
        }
        rule.block_ads = true;
        rule.block_tracking = true;
        assert_eq!(rule.filters(&source).feeds.len(), 2);
        rule.paused = true;
        assert_eq!(rule.filters(&source), policy::Filters::default());
    }

    #[test]
    fn rejects_invalid_labels_and_preserves_dns_length_limits() {
        for invalid in [
            "",
            ".example",
            "a..example",
            "-a.example",
            "a-.example",
            "*.example",
            "a.example,",
            "a.example/path",
            "a.example\nb.example",
        ] {
            assert!(domains(invalid).is_err(), "{invalid:?}");
        }
        let label = "a".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert_eq!(domains(&longest).unwrap(), [longest.as_str()]);
        assert!(domains(&format!("{longest}x")).is_err());
        assert!(domains(&format!("{label}x.example")).is_err());
        assert_eq!(
            domains(" Foo.EXAMPLE,bar.example ").unwrap(),
            ["foo.example", "bar.example"]
        );
    }

    #[test]
    fn exceptions_are_label_scoped_and_pause_preserves_choices() {
        let mut rule = Rule {
            block_ads: true,
            block_tracking: true,
            allow_domains: vec!["ads.test".into()],
            block_domains: vec!["myads.test".into()],
            ..Default::default()
        };
        assert_eq!(
            rule.optional(&["x.ads.test".into()], &["tracker.test".into()]),
            ["myads.test", "tracker.test"]
        );
        rule.paused = true;
        assert!(rule.optional(&[], &["tracker.test".into()]).is_empty());
        assert!(rule.block_tracking);
    }
}
