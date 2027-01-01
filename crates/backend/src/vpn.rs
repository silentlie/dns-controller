use super::*;
use anyhow::{Result, ensure};
use axum::extract::Query;
use dns_controller_shared::{
    VpnChange, VpnCountry, VpnServer, VpnServerMode, VpnSlotState, VpnState,
};
use std::net::{IpAddr, Ipv6Addr};
use std::{collections::HashSet, time::Duration};

fn parse_server_mode(raw: &str) -> VpnServerMode {
    match raw {
        "pinned" => VpnServerMode::Pinned,
        _ => VpnServerMode::Auto,
    }
}

fn parse_slot_state(raw: &str) -> VpnSlotState {
    match raw {
        "switching" => VpnSlotState::Switching,
        "connected" => VpnSlotState::Connected,
        "failed" => VpnSlotState::Failed,
        _ => VpnSlotState::Idle,
    }
}

pub async fn state(pool: &PgPool, ip: &str) -> Result<VpnState, Error> {
    type Row = (
        bool,
        String,
        String,
        Option<String>,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    let row = sqlx::query_as::<_, Row>(
        "SELECT p.enabled,
                CASE WHEN p.checked_at IS NULL OR p.checked_at < now()-interval '1 minute'
                     THEN 'failed' ELSE p.status END,
                p.provider,
                p.country_code,
                p.server_mode,
                p.pinned_server_id,
                p.assigned_slot_id,
                s.state,
                host(s.exit_ip)
         FROM vpn_preferences p
         LEFT JOIN vpn_slots s ON s.slot_id = p.assigned_slot_id
         WHERE p.ipv4 = $1::text::inet",
    )
    .bind(ip)
    .fetch_optional(pool)
    .await
    .map_err(|_| UNAVAILABLE)?;
    Ok(match row {
        None => VpnState {
            enabled: false,
            status: None,
            provider: Some("vpngate".into()),
            country_code: None,
            server_mode: Some(VpnServerMode::Auto),
            pinned_server_id: None,
            slot_id: None,
            slot_state: None,
            exit_ip: None,
        },
        Some((
            enabled,
            status,
            provider,
            country_code,
            server_mode,
            pinned_server_id,
            slot_id,
            slot_state,
            exit_ip,
        )) => VpnState {
            enabled,
            status: Some(match status.as_str() {
                "applied" => ApplyStatus::Applied,
                "pending" => ApplyStatus::Pending,
                _ => ApplyStatus::Failed,
            }),
            provider: Some(provider),
            country_code,
            server_mode: Some(parse_server_mode(&server_mode)),
            pinned_server_id,
            slot_id,
            slot_state: slot_state.as_deref().map(parse_slot_state),
            exit_ip,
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
    let provider = change
        .provider
        .unwrap_or_else(|| "vpngate".into())
        .trim()
        .to_ascii_lowercase();
    if provider != "vpngate" {
        return Err(StatusCode::BAD_REQUEST);
    }
    let country_code = match change.country_code {
        Some(raw) => {
            let code = raw.trim().to_ascii_uppercase();
            if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_alphabetic()) {
                return Err(StatusCode::BAD_REQUEST);
            }
            Some(code)
        }
        None => None,
    };
    let server_mode = match change.server_mode.unwrap_or(VpnServerMode::Auto) {
        VpnServerMode::Auto => "auto",
        VpnServerMode::Pinned => "pinned",
    };
    let pinned_server_id = if server_mode == "pinned" {
        change.pinned_server_id
    } else {
        None
    };
    sqlx::query(
        "INSERT INTO vpn_preferences(ipv4,enabled,provider,country_code,server_mode,pinned_server_id,checked_at)
         VALUES ($1::text::inet,$2,$3,$4,$5,$6,now())
         ON CONFLICT(ipv4) DO UPDATE SET
           enabled=excluded.enabled,
           provider=excluded.provider,
           country_code=COALESCE(excluded.country_code, vpn_preferences.country_code),
           server_mode=excluded.server_mode,
           pinned_server_id=excluded.pinned_server_id,
           revision=vpn_preferences.revision+1,
           status='pending',
           checked_at=now()",
    )
    .bind(&ip)
    .bind(change.enabled)
    .bind(&provider)
    .bind(&country_code)
    .bind(server_mode)
    .bind(&pinned_server_id)
    .execute(&app.pool)
    .await
    .map_err(|_| UNAVAILABLE)?;
    lookup(&app, ip).await
}

pub async fn list_countries(State(app): State<App>) -> Result<Json<Vec<VpnCountry>>, Error> {
    if !app.vpn {
        return Err(StatusCode::FORBIDDEN);
    }
    let rows = sqlx::query_as::<_, (String, String, i64, Option<String>)>(
        "SELECT s.country_code,
                MIN(s.country_name),
                COUNT(*)::bigint,
                (SELECT sl.slot_id FROM vpn_slots sl
                 WHERE sl.desired_country = s.country_code
                   AND sl.state IN ('connected', 'switching')
                 LIMIT 1)
         FROM vpn_servers s
         WHERE s.healthy = true
         GROUP BY s.country_code
         ORDER BY MIN(s.country_name) ASC",
    )
    .fetch_all(&app.pool)
    .await
    .map_err(|_| UNAVAILABLE)?;
    Ok(Json(
        rows.into_iter()
            .map(|(code, name, server_count, active_slot_id)| VpnCountry {
                code,
                name,
                server_count,
                active_slot_id,
            })
            .collect(),
    ))
}

#[derive(serde::Deserialize)]
pub struct ServerQuery {
    pub country: String,
}

pub async fn list_servers(
    State(app): State<App>,
    Query(query): Query<ServerQuery>,
) -> Result<Json<Vec<VpnServer>>, Error> {
    if !app.vpn {
        return Err(StatusCode::FORBIDDEN);
    }
    let code = query.country.trim().to_ascii_uppercase();
    if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(StatusCode::BAD_REQUEST);
    }
    type Row = (
        String,
        String,
        String,
        String,
        String,
        String,
        i32,
        String,
        i64,
        Option<i32>,
        i64,
        i32,
        bool,
    );
    let rows = sqlx::query_as::<_, Row>(
        "SELECT id, provider, country_code, country_name, hostname, host(ip), port, proto,
                score, ping_ms, speed_bps, sessions, healthy
         FROM vpn_servers
         WHERE country_code = $1
         ORDER BY healthy DESC, score DESC, ping_ms ASC NULLS LAST, speed_bps DESC
         LIMIT 50",
    )
    .bind(&code)
    .fetch_all(&app.pool)
    .await
    .map_err(|_| UNAVAILABLE)?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(
                    id,
                    provider,
                    country_code,
                    country_name,
                    hostname,
                    ip,
                    port,
                    proto,
                    score,
                    ping_ms,
                    speed_bps,
                    sessions,
                    healthy,
                )| VpnServer {
                    id,
                    provider,
                    country_code,
                    country_name,
                    hostname,
                    ip,
                    port: port.clamp(0, u16::MAX as i32) as u16,
                    proto,
                    score,
                    ping_ms,
                    speed_bps,
                    sessions,
                    healthy,
                },
            )
            .collect(),
    ))
}

pub async fn refresh_servers(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<StatusCode, Error> {
    let ip = write_address(&app, peer, &headers, true)?;
    if !app.vpn_available(&ip) {
        return Err(StatusCode::FORBIDDEN);
    }
    let Some(base_url) = app.vpn_feeds_url.as_deref() else {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    };
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|_| UNAVAILABLE)?;
    sync_catalog(&app.pool, &http, base_url)
        .await
        .map_err(|_| UNAVAILABLE)?;
    Ok(StatusCode::NO_CONTENT)
}

pub const DEFAULT_VPNGATE_URL: &str = "https://www.vpngate.net/api/iphone/";
pub const DEFAULT_MIRROR_URL: &str =
    "https://cdn.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@latest/data/vpngate.csv";
const MAX_CATALOG_BYTES: usize = 8 * 1024 * 1024;

pub async fn sync_catalog(pool: &PgPool, http: &reqwest::Client, url: &str) -> Result<usize> {
    let fetch_url = if url.ends_with(".csv") || url.contains("/api/iphone") {
        url.to_string()
    } else {
        format!("{url}/vpngate.csv")
    };
    let body = if fetch_url.starts_with("https://") {
        // Use system OpenSSL-backed curl because www.vpngate.net only negotiates
        // TLS 1.2 CBC (ECDHE-RSA-AES256-SHA384), which rustls intentionally omits.
        let output = tokio::process::Command::new("curl")
            .args([
                "-fsS",
                "--max-time",
                "20",
                "--max-filesize",
                "8388608",
                "--user-agent",
                "internet-controller/1.0",
                &fetch_url,
            ])
            .output()
            .await?;
        ensure!(
            output.status.success(),
            "curl failed with status {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
        output.stdout
    } else {
        let response = http.get(&fetch_url).send().await?.error_for_status()?;
        if let Some(len) = response.content_length() {
            ensure!(len <= MAX_CATALOG_BYTES as u64, "VPN catalog too large");
        }
        response.bytes().await?.to_vec()
    };
    ensure!(body.len() <= MAX_CATALOG_BYTES, "VPN catalog too large");
    let csv = std::str::from_utf8(&body)?;
    let records = crate::providers::vpngate::parse_catalog(csv)?;
    let count = records.len();
    for r in records {
        sqlx::query(
            "INSERT INTO vpn_servers (
                id, provider, country_code, country_name, hostname, ip, port, proto,
                cipher, auth, score, ping_ms, speed_bps, sessions, uptime_ms, healthy, fetched_at
             ) VALUES ($1,$2,$3,$4,$5,$6::text::inet,$7,$8,$9,$10,$11,$12,$13,$14,$15,true,now())
             ON CONFLICT (id) DO UPDATE SET
                country_name=excluded.country_name,
                hostname=excluded.hostname,
                cipher=excluded.cipher,
                auth=excluded.auth,
                score=excluded.score,
                ping_ms=excluded.ping_ms,
                speed_bps=excluded.speed_bps,
                sessions=excluded.sessions,
                uptime_ms=excluded.uptime_ms,
                healthy=true,
                fetched_at=now()",
        )
        .bind(&r.id)
        .bind(&r.provider)
        .bind(&r.country_code)
        .bind(&r.country_name)
        .bind(&r.hostname)
        .bind(r.ip.to_string())
        .bind(r.port as i32)
        .bind(&r.proto)
        .bind(&r.cipher)
        .bind(&r.auth)
        .bind(r.score)
        .bind(r.ping_ms)
        .bind(r.speed_bps)
        .bind(r.sessions)
        .bind(r.uptime_ms)
        .execute(pool)
        .await?;
    }
    Ok(count)
}

pub async fn seed_slots(pool: &PgPool, slots: &[crate::vpn_slots::SlotConfig]) -> Result<()> {
    for slot in slots {
        sqlx::query(
            "INSERT INTO vpn_slots (slot_id, instance_uuid, alias_name)
             VALUES ($1, $2::uuid, $3)
             ON CONFLICT (slot_id) DO UPDATE SET
               instance_uuid = excluded.instance_uuid,
               alias_name = excluded.alias_name,
               updated_at = now()",
        )
        .bind(&slot.slot_id)
        .bind(&slot.instance_uuid)
        .bind(&slot.alias_name)
        .execute(pool)
        .await?;
    }
    Ok(())
}

pub struct Client {
    http: reqwest::Client,
    url: String,
    alias: String,
    key: String,
    secret: String,
    pilot_v6: Option<Ipv6Addr>,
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
    fn members(self) -> Result<HashSet<IpAddr>> {
        ensure!(self.total == self.rows.len(), "incomplete alias list");
        self.rows
            .into_iter()
            .map(|r| {
                let (host, mask) =
                    r.ip.split_once('/')
                        .map_or((r.ip.as_str(), None), |(h, m)| (h, Some(m)));
                let ip = host.parse::<IpAddr>()?;
                ensure!(
                    mask.is_none_or(|m| m == if ip.is_ipv4() { "32" } else { "128" }),
                    "Not a host"
                );
                Ok(ip)
            })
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
        let mut http_builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5));
        if let Ok(ca_path) = env::var("HOME_CA_FILE") {
            let pem = std::fs::read(&ca_path)?;
            let cert = reqwest::Certificate::from_pem(&pem)?;
            http_builder = http_builder.add_root_certificate(cert);
        }
        let http = http_builder.build()?;
        let pilot_v6 = env::var_os("VPN_PILOT_IPV6")
            .map(|ip| ip.to_string_lossy().parse::<Ipv6Addr>())
            .transpose()?;
        if let Some(ip) = pilot_v6 {
            ensure!(
                env::var_os("VPN_PILOT_IPV4").is_some() && ip.segments()[0] >> 13 == 1,
                "Expected paired pilot IPv4 and global IPv6"
            );
        }
        Ok(Some(Self {
            pilot_v6,
            http,
            url,
            alias,
            key,
            secret,
        }))
    }
    fn request_alias(
        &self,
        method: reqwest::Method,
        action: &str,
        alias: &str,
    ) -> reqwest::RequestBuilder {
        self.http
            .request(
                method,
                format!("{}/api/firewall/alias_util/{}/{}", self.url, action, alias),
            )
            .basic_auth(&self.key, Some(&self.secret))
    }
    async fn list_alias(&self, alias: &str) -> Result<HashSet<IpAddr>> {
        self.request_alias(reqwest::Method::GET, "list", alias)
            .send()
            .await?
            .error_for_status()?
            .json::<Page>()
            .await?
            .members()
    }
    async fn list(&self) -> Result<HashSet<IpAddr>> {
        self.list_alias(&self.alias).await
    }
    async fn set_alias(&self, alias: &str, ip: IpAddr, enabled: bool) -> Result<()> {
        let result = self
            .request_alias(
                reqwest::Method::POST,
                if enabled { "add" } else { "delete" },
                alias,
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
    async fn sync_pair(
        &self,
        ip: Ipv4Addr,
        v6: Ipv6Addr,
        enabled: bool,
    ) -> Result<HashSet<IpAddr>> {
        let mut members = self.list().await?;
        for address in targets(ip, Some(v6), enabled) {
            if members.contains(&address) != enabled {
                self.set(address, enabled).await?;
                // Confirm the first change before routing IPv4 or releasing IPv6.
                members = self.list().await?;
                ensure!(
                    members.contains(&address) == enabled,
                    "Alias change not visible"
                );
            }
        }
        Ok(members)
    }

    async fn set(&self, ip: IpAddr, enabled: bool) -> Result<()> {
        self.set_alias(&self.alias, ip, enabled).await
    }

    #[allow(dead_code)]
    pub async fn set_instance_remote(
        &self,
        instance_uuid: &str,
        ip: Ipv4Addr,
        port: u16,
        proto: &str,
    ) -> Result<()> {
        let payload = crate::vpn_slots::build_instance_update(ip, port, proto)?;
        let result = self
            .http
            .post(format!(
                "{}/api/openvpn/instances/set/{}",
                self.url, instance_uuid
            ))
            .basic_auth(&self.key, Some(&self.secret))
            .json(&payload)
            .send()
            .await?
            .error_for_status()?
            .json::<serde_json::Value>()
            .await?;
        ensure!(
            result["result"] == "saved",
            "OpenVPN instance update rejected"
        );
        Ok(())
    }

    #[allow(dead_code)]
    pub async fn reconfigure_openvpn(&self) -> Result<()> {
        self.http
            .post(format!("{}/api/openvpn/service/reconfigure", self.url))
            .basic_auth(&self.key, Some(&self.secret))
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    #[allow(dead_code)]
    pub async fn restart_instance(&self, instance_uuid: &str) -> Result<()> {
        self.http
            .post(format!(
                "{}/api/openvpn/service/restart_service/{}",
                self.url, instance_uuid
            ))
            .basic_auth(&self.key, Some(&self.secret))
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    pub async fn search_sessions(
        &self,
    ) -> Result<std::collections::HashMap<String, (String, Option<String>)>> {
        let body = self
            .http
            .get(format!("{}/api/openvpn/service/searchSessions", self.url))
            .basic_auth(&self.key, Some(&self.secret))
            .send()
            .await?
            .error_for_status()?
            .json::<serde_json::Value>()
            .await?;
        let mut sessions = std::collections::HashMap::new();
        if let Some(rows) = body["rows"].as_array() {
            for row in rows {
                let Some(id) = row["id"].as_str() else {
                    continue;
                };
                let status = row["status"].as_str().unwrap_or("unknown").to_string();
                let real_ip = row["real_address"]
                    .as_str()
                    .and_then(|s| s.split(':').next())
                    .filter(|s| s.parse::<Ipv4Addr>().is_ok())
                    .map(String::from);
                sessions.insert(id.to_string(), (status, real_ip));
            }
        }
        Ok(sessions)
    }
}

fn targets(ip: Ipv4Addr, v6: Option<Ipv6Addr>, enabled: bool) -> Vec<IpAddr> {
    let mut addresses = vec![IpAddr::V4(ip)];
    if let Some(v) = v6 {
        addresses.push(IpAddr::V6(v));
    }
    if enabled {
        addresses.reverse();
    }
    addresses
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
         WHERE $1::text IS NULL OR ipv4=$1::text::inet
         ORDER BY (status='pending') DESC,checked_at NULLS FIRST,ipv4",
    )
    .bind(pilot.map(|p| p.to_string()))
    .fetch_all(&mut *tx)
    .await?;
    if rows.is_empty() {
        return Ok(());
    }
    let members = if let Some(v6) = client.pilot_v6 {
        let [(ip, enabled, _)] = rows.as_slice() else {
            anyhow::bail!("Expected one paired VPN pilot");
        };
        client.sync_pair(ip.parse()?, v6, *enabled).await
    } else {
        let mut members = client.list().await;
        let mut changed = false;
        if let Ok(current) = &members {
            for (ip, enabled, _) in &rows {
                let address = IpAddr::V4(ip.parse()?);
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
        members
    };
    for (ip, enabled, revision) in rows {
        let address = ip.parse::<Ipv4Addr>()?;
        let confirmed = members.as_ref().is_ok_and(|set| {
            targets(address, client.pilot_v6, enabled)
                .iter()
                .all(|ip| set.contains(ip) == enabled)
        });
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

pub async fn run_catalog(pool: PgPool, url: String) {
    let Ok(http) = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .user_agent("internet-controller/1.0")
        .build()
    else {
        eprintln!("Failed to build VPN catalog HTTP client");
        return;
    };
    loop {
        match sync_catalog(&pool, &http, &url).await {
            Ok(n) => eprintln!("VPN catalog refreshed (primary): {n} compatible servers"),
            Err(err) => eprintln!("VPN catalog refresh failed (primary): {err}"),
        }
        if url == DEFAULT_VPNGATE_URL {
            match sync_catalog(&pool, &http, DEFAULT_MIRROR_URL).await {
                Ok(n) => eprintln!("VPN catalog refreshed (mirror): {n} compatible servers"),
                Err(err) => eprintln!("VPN catalog refresh failed (mirror): {err}"),
            }
        }
        tokio::time::sleep(Duration::from_secs(15 * 60)).await;
    }
}

/// Continuously probe TCP VPN relays for port reachability (matching OVPNSpider's Alive check).
/// UDP relays are left untouched because TCP connect cannot probe them.
pub async fn run_health_probe(pool: PgPool) {
    tokio::time::sleep(Duration::from_secs(15)).await;
    loop {
        let rows = sqlx::query_as::<_, (String, String, i32)>(
            "SELECT id, host(ip), port FROM vpn_servers
             WHERE proto = 'tcp'
             ORDER BY fetched_at DESC
             LIMIT 200",
        )
        .fetch_all(&pool)
        .await;
        if let Ok(servers) = rows {
            let mut alive = 0usize;
            let mut total = 0usize;
            for (id, ip_str, port) in servers {
                let Ok(ip) = ip_str.parse::<Ipv4Addr>() else {
                    continue;
                };
                total += 1;
                let reachable = tokio::time::timeout(
                    Duration::from_secs(3),
                    tokio::net::TcpStream::connect((ip, port as u16)),
                )
                .await
                .is_ok_and(|res| res.is_ok());
                if reachable {
                    alive += 1;
                }
                let _ = sqlx::query("UPDATE vpn_servers SET healthy = $1 WHERE id = $2")
                    .bind(reachable)
                    .bind(&id)
                    .execute(&pool)
                    .await;
            }
            if total > 0 {
                eprintln!("VPN TCP probe complete: {alive}/{total} alive");
            }
        }
        tokio::time::sleep(Duration::from_secs(5 * 60)).await;
    }
}

async fn reconcile_slots(pool: &PgPool, client: &Client, pilot: Option<Ipv4Addr>) -> Result<bool> {
    use crate::vpn_slots::{Allocation, SlotRunState, SlotSnapshot, allocate_slot};
    let mut tx = pool.begin().await?;
    if !sqlx::query_scalar::<_, bool>("SELECT pg_try_advisory_xact_lock(82510132)")
        .fetch_one(&mut *tx)
        .await?
    {
        return Ok(true);
    }
    type SlotRow = (
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        String,
    );
    let slot_rows = sqlx::query_as::<_, SlotRow>(
        "SELECT slot_id, instance_uuid::text, alias_name, desired_country, active_server_id, state
         FROM vpn_slots ORDER BY slot_id",
    )
    .fetch_all(&mut *tx)
    .await?;
    if slot_rows.is_empty() {
        tx.commit().await?;
        return Ok(false);
    }
    let mut snapshots: Vec<SlotSnapshot> = slot_rows
        .iter()
        .map(|(slot_id, _, _, cc, _, st)| SlotSnapshot {
            slot_id: slot_id.clone(),
            country_code: cc.clone(),
            state: match st.as_str() {
                "switching" => SlotRunState::Switching,
                "connected" => SlotRunState::Connected,
                "failed" => SlotRunState::Failed,
                _ => SlotRunState::Idle,
            },
        })
        .collect();
    let alias_by_slot: std::collections::HashMap<String, String> = slot_rows
        .iter()
        .map(|(id, _, alias, _, _, _)| (id.clone(), alias.clone()))
        .collect();
    let uuid_by_slot: std::collections::HashMap<String, String> = slot_rows
        .iter()
        .map(|(id, uuid, _, _, _, _)| (id.clone(), uuid.clone()))
        .collect();

    type PrefRow = (
        String,
        bool,
        i64,
        Option<String>,
        String,
        Option<String>,
        Option<String>,
    );
    let prefs = sqlx::query_as::<_, PrefRow>(
        "SELECT host(ipv4), enabled, revision, country_code, server_mode, pinned_server_id, assigned_slot_id
         FROM vpn_preferences
         WHERE $1::text IS NULL OR ipv4 = $1::text::inet
         ORDER BY (status='pending') DESC, checked_at NULLS FIRST, ipv4",
    )
    .bind(pilot.map(|p| p.to_string()))
    .fetch_all(&mut *tx)
    .await?;

    let sessions = client.search_sessions().await.ok();
    let mut active_slots = HashSet::<String>::new();

    for (ip_str, enabled, revision, country_code, server_mode, pinned_server_id, current_slot) in
        prefs
    {
        let ip_addr = IpAddr::V4(ip_str.parse()?);
        if !enabled {
            // Confirm device is absent from EVERY slot alias before marking applied.
            let mut all_removed = true;
            for alias in alias_by_slot.values() {
                match client.list_alias(alias).await {
                    Ok(members) if members.contains(&ip_addr) => {
                        if client.set_alias(alias, ip_addr, false).await.is_err() {
                            all_removed = false;
                            continue;
                        }
                        match client.list_alias(alias).await {
                            Ok(after) if !after.contains(&ip_addr) => {}
                            _ => all_removed = false,
                        }
                    }
                    Ok(_) => {}
                    Err(_) => all_removed = false,
                }
            }
            if all_removed {
                sqlx::query(
                    "UPDATE vpn_preferences SET assigned_slot_id = NULL, status = 'applied', checked_at = clock_timestamp()
                     WHERE ipv4 = $1::text::inet AND revision = $2",
                )
                .bind(&ip_str)
                .bind(revision)
                .execute(&mut *tx)
                .await?;
            } else {
                // Keep assigned_slot_id intact so the next pass retries removal.
                sqlx::query(
                    "UPDATE vpn_preferences SET status = 'failed', checked_at = clock_timestamp()
                     WHERE ipv4 = $1::text::inet AND revision = $2",
                )
                .bind(&ip_str)
                .bind(revision)
                .execute(&mut *tx)
                .await?;
            }
            continue;
        }
        let Some(cc) = country_code else {
            // Require an explicit country in slot mode so no device leaks untracked into VPN_CLIENTS.
            sqlx::query(
                "UPDATE vpn_preferences SET status = 'failed', checked_at = clock_timestamp()
                 WHERE ipv4 = $1::text::inet AND revision = $2",
            )
            .bind(&ip_str)
            .bind(revision)
            .execute(&mut *tx)
            .await?;
            continue;
        };

        let target_slot = match allocate_slot(&snapshots, &cc) {
            Allocation::Reuse(id) | Allocation::ClaimIdle(id) => id,
            Allocation::AllBusy { .. } => {
                sqlx::query(
                    "UPDATE vpn_preferences SET status = 'failed', checked_at = clock_timestamp()
                     WHERE ipv4 = $1::text::inet AND revision = $2",
                )
                .bind(&ip_str)
                .bind(revision)
                .execute(&mut *tx)
                .await?;
                continue;
            }
        };

        let slot_needs_server = snapshots
            .iter()
            .find(|s| s.slot_id == target_slot)
            .is_some_and(|s| {
                s.state == SlotRunState::Idle || s.country_code.as_deref() != Some(&cc)
            });

        if slot_needs_server {
            let server_row = if server_mode == "pinned" {
                sqlx::query_as::<_, (String, String, i32, String)>(
                    "SELECT id, host(ip), port, proto FROM vpn_servers
                     WHERE id = $1 AND country_code = $2 LIMIT 1",
                )
                .bind(&pinned_server_id)
                .bind(&cc)
                .fetch_optional(&mut *tx)
                .await?
            } else {
                sqlx::query_as::<_, (String, String, i32, String)>(
                    "SELECT id, host(ip), port, proto FROM vpn_servers
                     WHERE country_code = $1 AND healthy = true
                     ORDER BY score DESC, ping_ms ASC NULLS LAST, speed_bps DESC LIMIT 1",
                )
                .bind(&cc)
                .fetch_optional(&mut *tx)
                .await?
            };
            let Some((srv_id, srv_ip_str, srv_port, srv_proto)) = server_row else {
                sqlx::query(
                    "UPDATE vpn_preferences SET status = 'failed', checked_at = clock_timestamp()
                     WHERE ipv4 = $1::text::inet AND revision = $2",
                )
                .bind(&ip_str)
                .bind(revision)
                .execute(&mut *tx)
                .await?;
                continue;
            };
            let srv_ip: Ipv4Addr = srv_ip_str.parse()?;
            if let Some(uuid) = uuid_by_slot.get(&target_slot) {
                client
                    .set_instance_remote(uuid, srv_ip, srv_port as u16, &srv_proto)
                    .await?;
                client.reconfigure_openvpn().await?;
            }
            // Mark switching until OPNsense searchSessions actually confirms 'connected'.
            sqlx::query(
                "UPDATE vpn_slots SET desired_country=$1, desired_server_id=$2, active_server_id=NULL,
                 exit_ip=NULL, state='switching', last_error=NULL, updated_at=clock_timestamp()
                 WHERE slot_id=$3",
            )
            .bind(&cc)
            .bind(&srv_id)
            .bind(&target_slot)
            .execute(&mut *tx)
            .await?;
            if let Some(snap) = snapshots.iter_mut().find(|s| s.slot_id == target_slot) {
                snap.country_code = Some(cc.clone());
                snap.state = SlotRunState::Switching;
            }
        }

        // Verify real OpenVPN session state from OPNsense before reporting connected.
        let slot_connected = uuid_by_slot.get(&target_slot).is_some_and(|uuid| {
            sessions
                .as_ref()
                .and_then(|map| map.get(uuid))
                .is_some_and(|(st, _)| st == "connected")
        });
        let real_exit_ip = uuid_by_slot.get(&target_slot).and_then(|uuid| {
            sessions
                .as_ref()
                .and_then(|map| map.get(uuid))
                .and_then(|(_, ip)| ip.clone())
        });

        active_slots.insert(target_slot.clone());
        if slot_connected && !slot_needs_server {
            sqlx::query(
                "UPDATE vpn_slots SET state='connected', active_server_id=desired_server_id,
                 exit_ip=$1::text::inet, last_error=NULL, updated_at=clock_timestamp()
                 WHERE slot_id=$2",
            )
            .bind(&real_exit_ip)
            .bind(&target_slot)
            .execute(&mut *tx)
            .await?;
            // Enforce single-slot exclusivity: remove from old alias before adding to new alias.
            if let Some(old_slot) = current_slot.as_deref()
                && old_slot != target_slot
                && let Some(old_alias) = alias_by_slot.get(old_slot)
            {
                client.set_alias(old_alias, ip_addr, false).await?;
                let remaining = client.list_alias(old_alias).await?;
                ensure!(
                    !remaining.contains(&ip_addr),
                    "Device still present in previous slot alias"
                );
            }
            let target_alias = &alias_by_slot[&target_slot];
            let members = client.list_alias(target_alias).await?;
            if !members.contains(&ip_addr) {
                client.set_alias(target_alias, ip_addr, true).await?;
            }
            let after = client.list_alias(target_alias).await?;
            let confirmed = after.contains(&ip_addr);
            sqlx::query(
                "UPDATE vpn_preferences SET assigned_slot_id=$1, status=$2, checked_at=clock_timestamp()
                 WHERE ipv4=$3::text::inet AND revision=$4",
            )
            .bind(&target_slot)
            .bind(if confirmed { "applied" } else { "failed" })
            .bind(&ip_str)
            .bind(revision)
            .execute(&mut *tx)
            .await?;
        } else {
            // Do not falsely report applied or reroute into an unconfirmed tunnel.
            sqlx::query(
                "UPDATE vpn_preferences SET assigned_slot_id=$1, status='pending', checked_at=clock_timestamp()
                 WHERE ipv4=$2::text::inet AND revision=$3",
            )
            .bind(&target_slot)
            .bind(&ip_str)
            .bind(revision)
            .execute(&mut *tx)
            .await?;
        }
    }

    for (slot_id, _, _, _, _, state) in slot_rows {
        if state != "idle" && !active_slots.contains(&slot_id) {
            sqlx::query(
                "UPDATE vpn_slots SET desired_country=NULL, desired_server_id=NULL, active_server_id=NULL,
                 exit_ip=NULL, state='idle', updated_at=clock_timestamp() WHERE slot_id=$1",
            )
            .bind(&slot_id)
            .execute(&mut *tx)
            .await?;
        }
    }
    tx.commit().await?;
    Ok(true)
}

pub async fn run(pool: PgPool, client: Client, pilot: Option<Ipv4Addr>) {
    loop {
        match reconcile_slots(&pool, &client, pilot).await {
            Ok(true) => {}
            Ok(false) => {
                if reconcile(&pool, &client, pilot).await.is_err() {
                    eprintln!("VPN reconciliation failed");
                }
            }
            Err(err) => eprintln!("VPN slot reconciliation failed: {err}"),
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pilot_blocks_v6_first_and_releases_it_last() {
        let v4 = Ipv4Addr::new(10, 0, 0, 2);
        let v6 = "2001:db8::1".parse().unwrap();
        assert_eq!(
            targets(v4, Some(v6), true),
            [IpAddr::V6(v6), IpAddr::V4(v4)]
        );
        assert_eq!(
            targets(v4, Some(v6), false),
            [IpAddr::V4(v4), IpAddr::V6(v6)]
        );
    }
    #[test]
    fn only_complete_host_lists_are_accepted() {
        let parse = |json: &str| serde_json::from_str::<Page>(json).unwrap().members();
        assert!(parse(r#"{"total":1,"rows":[]}"#).is_err());
        assert!(parse(r#"{"total":1,"rows":[{"ip":"10.0.0.0/24"}]}"#).is_err());
        assert!(
            parse(r#"{"total":1,"rows":[{"ip":"10.0.0.2/32"}]}"#)
                .unwrap()
                .contains(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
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
            vpn_feeds_url: None,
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
                Json(VpnChange {
                    enabled: true,
                    provider: None,
                    country_code: None,
                    server_mode: None,
                    pinned_server_id: None,
                })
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
                Json(VpnChange {
                    enabled: true,
                    provider: None,
                    country_code: None,
                    server_mode: None,
                    pinned_server_id: None,
                })
            )
            .await
            .unwrap_err(),
            StatusCode::FORBIDDEN
        );
        assert!(serde_json::from_str::<VpnChange>(r#"{"enabled":true,"ip":"10.0.0.1"}"#).is_err());
    }

    #[tokio::test]
    async fn ineffective_first_write_stops_pair_transition() {
        use std::sync::{Arc, Mutex};
        let v4 = Ipv4Addr::new(10, 0, 0, 2);
        let v6 = "2001:db8::1".parse().unwrap();
        for enabled in [true, false] {
            let writes = Arc::new(Mutex::new(Vec::new()));
            let log = writes.clone();
            let api = Router::new()
                .route(
                    "/api/firewall/alias_util/list/VPN",
                    get(move || async move {
                        let rows = if enabled {
                            vec![]
                        } else {
                            vec![serde_json::json!({"ip":v4}), serde_json::json!({"ip":v6})]
                        };
                        Json(serde_json::json!({"total":rows.len(),"rows":rows}))
                    }),
                )
                .route(
                    "/api/firewall/alias_util/{action}/VPN",
                    axum::routing::post(move |body: String| async move {
                        log.lock().unwrap().push(body);
                        Json(serde_json::json!({"status":"done"}))
                    }),
                );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move { axum::serve(listener, api).await.unwrap() });
            let client = Client {
                pilot_v6: Some(v6),
                url,
                http: reqwest::Client::builder().no_proxy().build().unwrap(),
                alias: "VPN".into(),
                key: "test".into(),
                secret: "test".into(),
            };
            assert!(client.sync_pair(v4, v6, enabled).await.is_err());
            let expected = if enabled {
                "address=2001%3Adb8%3A%3A1"
            } else {
                "address=10.0.0.2"
            };
            assert_eq!(*writes.lock().unwrap(), [expected]);
            server.abort();
        }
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
            pilot_v6: None,
            url,
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            alias: "VPN".into(),
            key: "test".into(),
            secret: "test".into(),
        };
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        client.set(ip, true).await.unwrap();
        assert!(client.list().await.unwrap().contains(&ip));
        assert!(client.set(ip, false).await.is_err());
        server.abort();
    }
}
