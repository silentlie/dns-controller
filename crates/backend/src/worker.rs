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

pub async fn run(pool: PgPool, client: Client, ads: Vec<String>) {
    loop {
        if cycle(&pool, &client, &ads).await.is_err() {
            eprintln!("DNS reconciliation unavailable, retrying");
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

async fn cycle(pool: &PgPool, client: &Client, ads: &[String]) -> Result<()> {
    let mut tx = pool.begin().await?;
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(425037601)")
        .fetch_one(&mut *tx)
        .await?;
    if !locked {
        return Ok(());
    }
    let devices = sqlx::query_as::<_, (String, bool, i64)>(
        "SELECT host(ipv4),block_ads,revision FROM devices ORDER BY ipv4",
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
        for (address, enabled, _) in &devices {
            let ip = address.parse::<Ipv4Addr>()?;
            valid.push(policy::reconcile(&mut after, ip, *enabled, ads).is_ok());
        }
        client.apply(&before, &after).await
    }
    .await
    .is_ok();
    if !applied {
        eprintln!("DNS configuration could not be verified");
    }
    for (idx, (ip, _, revision)) in devices.into_iter().enumerate() {
        let state = if applied && valid.get(idx) == Some(&true) {
            "applied"
        } else {
            "failed"
        };
        sqlx::query("UPDATE devices SET apply_status=$1 WHERE ipv4=$2::text::inet AND revision=$3 AND apply_status<>$1")
            .bind(state).bind(ip).bind(revision).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(())
}
