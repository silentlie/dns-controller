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

pub async fn run(pool: PgPool, client: Client, ads: Vec<String>, tracking: Vec<String>) {
    loop {
        if cycle(&pool, &client, &ads, &tracking).await.is_err() {
            eprintln!("DNS reconciliation unavailable, retrying");
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

async fn cycle(pool: &PgPool, client: &Client, ads: &[String], tracking: &[String]) -> Result<()> {
    let mut tx = pool.begin().await?;
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(425037601)")
        .fetch_one(&mut *tx)
        .await?;
    if !locked {
        return Ok(());
    }
    sqlx::query("UPDATE devices SET bypass_until=NULL, revision=revision+1, apply_status='pending' WHERE bypass_until<=now()").execute(&mut *tx).await?;
    let devices = sqlx::query_as::<_, Rule>(
        "SELECT host(ipv4) AS address,block_ads,block_tracking,allow_domains,block_domains,bypass_until IS NOT NULL AS paused,revision FROM devices ORDER BY ipv4",
    )
    .fetch_all(&mut *tx)
    .await?;
    if devices.is_empty() {
        return Ok(());
    }
    let mut valid = Vec::new();
    let applied = async {
        let before = client.read().await?;
        let mut after = before.clone();
        for rule in &devices {
            let ip = rule.address.parse::<Ipv4Addr>()?;
            let optional = rule.optional(ads, tracking);
            valid.push(policy::reconcile(&mut after, ip, !optional.is_empty(), &optional).is_ok());
        }
        client.apply(&before, &after).await
    }
    .await
    .is_ok();
    if !applied {
        eprintln!("DNS configuration could not be verified");
    }
    for (idx, rule) in devices.into_iter().enumerate() {
        let state = if applied && valid.get(idx) == Some(&true) {
            "applied"
        } else {
            "failed"
        };
        sqlx::query("UPDATE devices SET apply_status=$1 WHERE ipv4=$2::text::inet AND revision=$3 AND apply_status<>$1")
            .bind(state).bind(rule.address).bind(rule.revision).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(())
}

#[derive(sqlx::FromRow, Default)]
struct Rule {
    address: String,
    revision: i64,
    block_ads: bool,
    block_tracking: bool,
    paused: bool,
    block_domains: Vec<String>,
    allow_domains: Vec<String>,
}

impl Rule {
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
