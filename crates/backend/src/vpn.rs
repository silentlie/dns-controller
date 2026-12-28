use super::*;
use anyhow::{Result, ensure};
use dns_controller_shared::{VpnChange, VpnState};
use std::{collections::HashSet, time::Duration};

pub async fn state(pool: &PgPool, ip: &str) -> Result<VpnState, Error> {
    let row = sqlx::query_as::<_, (bool, String)>(
        "SELECT enabled, CASE WHEN checked_at < now()-interval '1 minute'
            THEN 'failed' ELSE status END FROM vpn_preferences WHERE ipv4=$1::text::inet",
    )
    .bind(ip)
    .fetch_optional(pool)
    .await
    .map_err(|_| UNAVAILABLE)?;
    Ok(match row {
        None => VpnState {
            enabled: false,
            status: None,
        },
        Some((enabled, status)) => VpnState {
            enabled,
            status: Some(match status.as_str() {
                "applied" => ApplyStatus::Applied,
                "pending" => ApplyStatus::Pending,
                _ => ApplyStatus::Failed,
            }),
        },
    })
}

pub async fn save(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(change): Json<VpnChange>,
) -> Result<Json<Device>, Error> {
    let ip = write_address(&app, peer, &headers, true)?;
    if !app.vpn_available(&ip) {
        return Err(StatusCode::FORBIDDEN);
    }
    sqlx::query(
        "INSERT INTO vpn_preferences(ipv4,enabled) VALUES ($1::text::inet,$2)
         ON CONFLICT(ipv4) DO UPDATE SET enabled=excluded.enabled,
           revision=vpn_preferences.revision+1,status='pending',checked_at=NULL",
    )
    .bind(&ip)
    .bind(change.enabled)
    .execute(&app.pool)
    .await
    .map_err(|_| UNAVAILABLE)?;
    lookup(&app, ip).await
}

pub struct Client {
    http: reqwest::Client,
    url: String,
    alias: String,
    key: String,
    secret: String,
}

#[derive(serde::Deserialize)]
struct Page {
    total: usize,
    rows: Vec<Entry>,
}
#[derive(serde::Deserialize)]
struct Entry {
    ip: String,
}

impl Page {
    fn members(self) -> Result<HashSet<Ipv4Addr>> {
        ensure!(self.total == self.rows.len(), "incomplete alias list");
        self.rows
            .into_iter()
            .map(|r| Ok(r.ip.strip_suffix("/32").unwrap_or(&r.ip).parse()?))
            .collect()
    }
}

impl Client {
    pub fn configured() -> Result<Option<Self>> {
        if [
            "OPNSENSE_URL",
            "OPNSENSE_KEY",
            "OPNSENSE_SECRET",
            "VPN_ALIAS",
        ]
        .iter()
        .all(|k| env::var_os(k).is_none())
        {
            return Ok(None);
        }
        let url = env::var("OPNSENSE_URL")?;
        ensure!(
            url.starts_with("https://")
                && reqwest::Url::parse(&url)?.origin().ascii_serialization() == url,
            "Expected HTTPS OPNsense origin"
        );
        let alias = env::var("VPN_ALIAS")?;
        let key = env::var("OPNSENSE_KEY")?;
        let secret = env::var("OPNSENSE_SECRET")?;
        ensure!(
            !key.trim().is_empty()
                && !secret.trim().is_empty()
                && !alias.is_empty()
                && alias
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_'),
            "Invalid VPN configuration"
        );
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()?;
        Ok(Some(Self {
            http,
            url,
            alias,
            key,
            secret,
        }))
    }
    fn request(&self, method: reqwest::Method, action: &str) -> reqwest::RequestBuilder {
        self.http
            .request(
                method,
                format!(
                    "{}/api/firewall/alias_util/{}/{}",
                    self.url, action, self.alias
                ),
            )
            .basic_auth(&self.key, Some(&self.secret))
    }
    async fn list(&self) -> Result<HashSet<Ipv4Addr>> {
        self.request(reqwest::Method::GET, "list")
            .send()
            .await?
            .error_for_status()?
            .json::<Page>()
            .await?
            .members()
    }
    async fn set(&self, ip: Ipv4Addr, enabled: bool) -> Result<()> {
        let result = self
            .request(
                reqwest::Method::POST,
                if enabled { "add" } else { "delete" },
            )
            .form(&[("address", ip.to_string())])
            .send()
            .await?
            .error_for_status()?
            .json::<serde_json::Value>()
            .await?;
        ensure!(result["status"] == "done", "alias write rejected");
        Ok(())
    }
}

async fn reconcile(pool: &PgPool, client: &Client, pilot: Option<Ipv4Addr>) -> Result<()> {
    let mut tx = pool.begin().await?;
    if !sqlx::query_scalar::<_, bool>("SELECT pg_try_advisory_xact_lock(82510131)")
        .fetch_one(&mut *tx)
        .await?
    {
        return Ok(());
    }
    let rows = sqlx::query_as::<_, (String, bool, i64)>(
        "SELECT host(ipv4),enabled,revision FROM vpn_preferences
         WHERE $1::text IS NULL OR ipv4=$1::text::inet ORDER BY checked_at NULLS FIRST,ipv4",
    )
    .bind(pilot.map(|p| p.to_string()))
    .fetch_all(&mut *tx)
    .await?;
    if rows.is_empty() {
        return Ok(());
    }
    let mut members = client.list().await;
    let mut changed = false;
    if let Ok(current) = &members {
        for (ip, enabled, _) in &rows {
            let address = ip.parse::<Ipv4Addr>()?;
            if current.contains(&address) != *enabled {
                changed = true;
                if client.set(address, *enabled).await.is_err() {
                    eprintln!("VPN alias update failed, checking membership");
                }
            }
        }
    }
    if changed {
        members = client.list().await
    }
    for (ip, enabled, revision) in rows {
        let address = ip.parse::<Ipv4Addr>()?;
        let confirmed = members
            .as_ref()
            .is_ok_and(|set| set.contains(&address) == enabled);
        sqlx::query(
            "UPDATE vpn_preferences SET status=$1,checked_at=clock_timestamp()
             WHERE ipv4=$2::text::inet AND revision=$3",
        )
        .bind(if confirmed { "applied" } else { "failed" })
        .bind(ip)
        .bind(revision)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

pub async fn run(pool: PgPool, client: Client, pilot: Option<Ipv4Addr>) {
    loop {
        if reconcile(&pool, &client, pilot).await.is_err() {
            eprintln!("VPN reconciliation failed")
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_complete_host_lists_are_accepted() {
        let parse = |json: &str| serde_json::from_str::<Page>(json).unwrap().members();
        assert!(parse(r#"{"total":1,"rows":[]}"#).is_err());
        assert!(parse(r#"{"total":1,"rows":[{"ip":"10.0.0.0/24"}]}"#).is_err());
        assert!(
            parse(r#"{"total":1,"rows":[{"ip":"10.0.0.2/32"}]}"#)
                .unwrap()
                .contains(&Ipv4Addr::new(10, 0, 0, 2))
        );
    }

    #[tokio::test]
    async fn vpn_write_requires_the_displayed_device_and_pilot_scope() {
        let mut app = App {
            pool: PgPoolOptions::new()
                .connect_lazy("postgres://localhost/test")
                .unwrap(),
            proxy: Some(Ipv4Addr::LOCALHOST),
            origin: HeaderValue::from_static("https://home.test"),
            pilot: None,
            vpn_pilot: Some(Ipv4Addr::new(10, 0, 0, 1)),
            vpn: true,
            dns: None,
            enforcement: false,
            tracking: false,
            hagezi: false,
        };
        let peer = "127.0.0.1:1234".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(header::ORIGIN, app.origin.clone());
        headers.insert("x-real-ip", HeaderValue::from_static("10.0.0.2"));
        assert_eq!(
            write_address(&app, peer, &headers, true),
            Err(StatusCode::CONFLICT)
        );
        headers.insert("x-expected-address", HeaderValue::from_static("10.0.0.1"));
        assert_eq!(
            write_address(&app, peer, &headers, true),
            Err(StatusCode::CONFLICT)
        );
        headers.insert("x-expected-address", HeaderValue::from_static("10.0.0.2"));
        assert_eq!(
            write_address(&app, peer, &headers, true).unwrap(),
            "10.0.0.2"
        );
        assert_eq!(
            save(
                State(app.clone()),
                ConnectInfo(peer),
                headers.clone(),
                Json(VpnChange { enabled: true })
            )
            .await
            .unwrap_err(),
            StatusCode::FORBIDDEN
        );
        assert!(app.vpn_available("10.0.0.1"));
        assert!(!app.vpn_available("10.0.0.2"));
        app.vpn_pilot = None;
        app.vpn = false;
        assert_eq!(
            save(
                State(app),
                ConnectInfo(peer),
                headers,
                Json(VpnChange { enabled: true })
            )
            .await
            .unwrap_err(),
            StatusCode::FORBIDDEN
        );
        assert!(serde_json::from_str::<VpnChange>(r#"{"enabled":true,"ip":"10.0.0.1"}"#).is_err());
    }

    #[tokio::test]
    async fn alias_api_uses_one_host_per_write() {
        let api = Router::new()
            .route(
                "/api/firewall/alias_util/list/VPN",
                get(|| async { Json(serde_json::json!({"rows":[{"ip":"10.0.0.2"}],"total":1})) }),
            )
            .route(
                "/api/firewall/alias_util/add/VPN",
                axum::routing::post(|body: String| async move {
                    assert_eq!(body, "address=10.0.0.2");
                    Json(serde_json::json!({"status":"done"}))
                }),
            )
            .route(
                "/api/firewall/alias_util/delete/VPN",
                axum::routing::post(|| async { Json(serde_json::json!({"status":"failed"})) }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, api).await.unwrap() });
        let client = Client {
            url,
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            alias: "VPN".into(),
            key: "test".into(),
            secret: "test".into(),
        };
        let ip = Ipv4Addr::new(10, 0, 0, 2);
        client.set(ip, true).await.unwrap();
        assert!(client.list().await.unwrap().contains(&ip));
        assert!(client.set(ip, false).await.is_err());
        server.abort();
    }
}
