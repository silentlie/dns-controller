mod policy;
mod providers;
mod technitium;
mod vpn;
mod vpn_slots;
mod worker;

use axum::{
    Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    routing::get,
};
use dns_controller_shared::{ApplyStatus, Device, Preferences};
use sqlx::{PgPool, postgres::PgPoolOptions};
use std::{
    env,
    net::{Ipv4Addr, SocketAddr},
};
use tower_http::{services::ServeDir, set_header::SetResponseHeaderLayer};

#[derive(Clone)]
struct App {
    pool: PgPool,
    vpn: bool,
    vpn_pilot: Option<Ipv4Addr>,
    vpn_feeds_url: Option<String>,
    tracking: bool,
    hagezi: bool,
    enforcement: bool,
    pilot: Option<Ipv4Addr>,
    proxy: Option<Ipv4Addr>,
    origin: HeaderValue,
    dns: Option<technitium::Client>,
}

impl App {
    fn vpn_available(&self, address: &str) -> bool {
        self.vpn && self.vpn_pilot.is_none_or(|ip| ip.to_string() == address)
    }
}

type Error = StatusCode;
const UNAVAILABLE: Error = StatusCode::SERVICE_UNAVAILABLE;

fn address(
    peer: SocketAddr,
    headers: &HeaderMap,
    proxy: Option<Ipv4Addr>,
) -> Result<String, Error> {
    let ip = match proxy {
        Some(trusted) if peer.ip() == trusted => {
            let mut values = headers.get_all("x-real-ip").iter();
            let ip = values
                .next()
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<Ipv4Addr>().ok())
                .ok_or(StatusCode::FORBIDDEN)?;
            if values.next().is_some() {
                return Err(StatusCode::FORBIDDEN);
            }
            ip
        }
        Some(_) => return Err(StatusCode::FORBIDDEN),
        None => peer
            .ip()
            .to_string()
            .parse::<Ipv4Addr>()
            .map_err(|_| StatusCode::FORBIDDEN)?,
    };
    if !(ip.is_private() || ip.is_loopback()) {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(ip.to_string())
}

async fn read(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<Device>, Error> {
    let address = address(peer, &headers, app.proxy)?;
    lookup(&app, address).await
}

async fn lookup(app: &App, address: String) -> Result<Json<Device>, Error> {
    type Row = (
        bool,
        bool,
        bool,
        bool,
        bool,
        Vec<String>,
        Vec<String>,
        i64,
        String,
    );
    let row = sqlx::query_as::<_, Row>(
        "SELECT block_ads,block_tracking,block_malware,block_adult,block_gambling,allow_domains,block_domains,
        greatest(0,ceil(extract(epoch from bypass_until-now())))::bigint,
        CASE WHEN bypass_until<=now() THEN 'pending' ELSE apply_status END
        FROM devices WHERE ipv4=$1::text::inet",
    )
    .bind(&address)
    .fetch_optional(&app.pool)
    .await
    .map_err(|_| UNAVAILABLE)?;
    let in_scope = app.pilot.is_none_or(|ip| ip.to_string() == address);
    let mut device = Device {
        vpn: if app.vpn_available(&address) {
            Some(vpn::state(&app.pool, &address).await?)
        } else {
            None
        },
        address,
        preferences: None,
        status: None,
        bypass_seconds: 0,
        tracking_available: app.tracking,
        hagezi_available: app.hagezi,
        enforcement: app.enforcement && in_scope,
    };
    if let Some((
        block_ads,
        block_tracking,
        block_malware,
        block_adult,
        block_gambling,
        allow,
        block,
        seconds,
        state,
    )) = row
    {
        device.preferences = Some(Preferences {
            block_ads: block_ads || (app.hagezi && block_tracking),
            block_tracking: block_tracking && !app.hagezi,
            block_malware,
            block_adult,
            block_gambling,
            allow,
            block,
            bypass_minutes: None,
        });
        device.bypass_seconds = seconds;
        device.status = Some(match state.as_str() {
            "applied" => ApplyStatus::Applied,
            "failed" => ApplyStatus::Failed,
            _ => ApplyStatus::Pending,
        });
    }
    Ok(Json(device))
}

fn normalize(list: &[String]) -> Result<Vec<String>, Error> {
    if list.len() > 100 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut result = Vec::new();
    for value in list {
        if value.contains(',') || value.trim().parse::<Ipv4Addr>().is_ok() {
            return Err(StatusCode::BAD_REQUEST);
        }
        result.extend(worker::domains(value).map_err(|_| StatusCode::BAD_REQUEST)?);
    }
    result.sort();
    result.dedup();
    Ok(result)
}

fn portal_origin(raw: &str) -> anyhow::Result<HeaderValue> {
    let url = reqwest::Url::parse(raw)?;
    anyhow::ensure!(
        matches!(url.scheme(), "http" | "https") && url.origin().ascii_serialization() == raw,
        "PORTAL_ORIGIN must be an exact HTTP(S) origin"
    );
    Ok(raw.parse()?)
}

fn write_address(
    app: &App,
    peer: SocketAddr,
    headers: &HeaderMap,
    require_address: bool,
) -> Result<String, Error> {
    if !headers.get_all(header::ORIGIN).iter().eq([&app.origin]) {
        return Err(StatusCode::FORBIDDEN);
    }
    let address = address(peer, headers, app.proxy)?;
    if require_address && !headers.contains_key("x-expected-address") {
        return Err(StatusCode::CONFLICT);
    }
    let mut expected = headers.get_all("x-expected-address").iter();
    if expected
        .next()
        .is_some_and(|v| v.as_bytes() != address.as_bytes())
        || expected.next().is_some()
    {
        return Err(StatusCode::CONFLICT);
    }
    Ok(address)
}

async fn save(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(prefs): Json<Preferences>,
) -> Result<Json<Device>, Error> {
    let address = write_address(&app, peer, &headers, false)?;
    if !matches!(prefs.bypass_minutes, None | Some(0 | 15 | 60))
        || (prefs.block_tracking && !app.tracking)
        || (!app.hagezi && (prefs.block_malware || prefs.block_adult || prefs.block_gambling))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let allow = normalize(&prefs.allow)?;
    let block = normalize(&prefs.block)?;
    if allow.iter().any(|d| block.contains(d)) {
        return Err(StatusCode::BAD_REQUEST);
    }
    sqlx::query("INSERT INTO devices (ipv4,block_ads,block_tracking,block_malware,block_adult,block_gambling,allow_domains,block_domains,bypass_until)
        VALUES ($1::text::inet,$2,$3,$7,$8,$9,$4,$5,CASE WHEN $6::int>0 THEN now()+make_interval(mins=>$6::int) END)
        ON CONFLICT (ipv4) DO UPDATE SET revision=devices.revision+1, block_ads=EXCLUDED.block_ads,
        block_malware=EXCLUDED.block_malware,block_adult=EXCLUDED.block_adult,block_gambling=EXCLUDED.block_gambling,
        block_tracking=EXCLUDED.block_tracking,allow_domains=EXCLUDED.allow_domains,block_domains=EXCLUDED.block_domains,
        bypass_until=CASE WHEN $6::int IS NULL THEN devices.bypass_until ELSE EXCLUDED.bypass_until END,
        apply_status='pending', updated_at=now()")
        .bind(&address).bind(prefs.block_ads).bind(prefs.block_tracking).bind(allow).bind(block).bind(prefs.bypass_minutes)
        .bind(prefs.block_malware).bind(prefs.block_adult).bind(prefs.block_gambling)
        .execute(&app.pool).await.map_err(|_|UNAVAILABLE)?;
    lookup(&app, address).await
}

async fn ready(State(app): State<App>) -> StatusCode {
    if sqlx::query("SELECT 1").execute(&app.pool).await.is_err() {
        return UNAVAILABLE;
    }
    if let Some(client) = app.dns
        && client.check().await.is_err()
    {
        return UNAVAILABLE;
    }
    StatusCode::NO_CONTENT
}

fn parse_pilot(raw: &str) -> anyhow::Result<Ipv4Addr> {
    let ip: Ipv4Addr = raw.parse()?;
    anyhow::ensure!(
        ip.is_private(),
        "PILOT_IPV4 requires one private IPv4 address"
    );
    Ok(ip)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .acquire_timeout(std::time::Duration::from_secs(5))
        .after_connect(|conn, _| {
            Box::pin(async move {
                sqlx::query("SET statement_timeout = '10s'")
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .connect(&env::var("DATABASE_URL")?)
        .await?;
    sqlx::migrate!().run(&pool).await?;
    let hagezi = env::var_os("HAGEZI_BASE_URL")
        .map(|v| -> anyhow::Result<_> {
            let origin = v
                .into_string()
                .map_err(|_| anyhow::anyhow!("Invalid HAGEZI_BASE_URL"))?;
            portal_origin(&origin)
                .map_err(|_| anyhow::anyhow!("HAGEZI_BASE_URL must be an exact HTTP(S) origin"))?;
            Ok(origin)
        })
        .transpose()?;
    let tracking = env::var("TRACKING_DOMAINS")
        .ok()
        .map(|v| worker::domains(&v))
        .transpose()?
        .unwrap_or_default();
    let pilot = env::var_os("PILOT_IPV4")
        .map(|raw| parse_pilot(&raw.to_string_lossy()))
        .transpose()?;
    let dns = technitium::Client::configured()?;
    let vpn = vpn::Client::configured()?;
    let vpn_pilot = env::var_os("VPN_PILOT_IPV4")
        .map(|raw| parse_pilot(&raw.to_string_lossy()))
        .transpose()?
        .or(pilot);
    anyhow::ensure!(
        pilot.is_none() || pilot == vpn_pilot,
        "VPN_PILOT_IPV4 conflicts with PILOT_IPV4"
    );
    let vpn_feeds_url = env::var_os("VPN_FEEDS_URL")
        .map(|v| -> anyhow::Result<_> {
            let raw = v
                .into_string()
                .map_err(|_| anyhow::anyhow!("Invalid VPN_FEEDS_URL"))?;
            let parsed = reqwest::Url::parse(&raw)?;
            anyhow::ensure!(
                matches!(parsed.scheme(), "http" | "https"),
                "VPN_FEEDS_URL must be HTTP(S)"
            );
            Ok(raw)
        })
        .transpose()?
        .or_else(|| vpn.is_some().then(|| vpn::DEFAULT_VPNGATE_URL.into()));
    if let Ok(raw_slots) = env::var("VPN_SLOTS_JSON") {
        let slots = vpn_slots::parse_slots_json(&raw_slots)?;
        vpn::seed_slots(&pool, &slots).await?;
    }
    let app = App {
        vpn: vpn.is_some(),
        vpn_pilot,
        vpn_feeds_url,
        pilot,
        tracking: hagezi.is_none() && !tracking.is_empty(),
        hagezi: hagezi.is_some(),
        enforcement: env::var("AD_DOMAINS").is_ok() || (hagezi.is_some() && dns.is_some()),
        pool,
        proxy: env::var("TRUSTED_PROXY")
            .ok()
            .map(|v| v.parse())
            .transpose()?,
        origin: portal_origin(&env::var("PORTAL_ORIGIN")?)?,
        dns,
    };
    if app.enforcement {
        let client = app
            .dns
            .clone()
            .ok_or_else(|| anyhow::anyhow!("AD_DOMAINS requires Technitium credentials"))?;
        tokio::spawn(worker::run(
            app.pool.clone(),
            client,
            pilot,
            match hagezi {
                Some(origin) => worker::Sources::Hagezi(origin),
                None => worker::Sources::Static {
                    ads: worker::domains(&env::var("AD_DOMAINS")?)?,
                    tracking,
                },
            },
        ));
    }
    if let Some(client) = vpn {
        if let Some(catalog_url) = app.vpn_feeds_url.clone() {
            tokio::spawn(vpn::run_catalog(app.pool.clone(), catalog_url));
        }
        tokio::spawn(vpn::run_health_probe(app.pool.clone()));
        tokio::spawn(vpn::run(app.pool.clone(), client, vpn_pilot));
    }
    let routes = Router::new()
        .route("/health/live", get(|| async { StatusCode::NO_CONTENT }))
        .route("/health/ready", get(ready))
        .route("/api/vpn/countries", get(vpn::list_countries))
        .route("/api/vpn/servers", get(vpn::list_servers))
        .route(
            "/api/vpn/servers/refresh",
            axum::routing::post(vpn::refresh_servers),
        )
        .route("/api/device/vpn", axum::routing::put(vpn::save))
        .route("/api/device", get(read).put(save))
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .fallback_service(ServeDir::new(
            env::var("STATIC_DIR").unwrap_or_else(|_| "dist".into()),
        ))
        .layer(DefaultBodyLimit::max(128 * 1024))
        .layer(SetResponseHeaderLayer::overriding(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")))
        .layer(SetResponseHeaderLayer::overriding(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer")))
        .layer(SetResponseHeaderLayer::overriding(header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'self'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")))
        .with_state(app);
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await?;
    axum::serve(
        listener,
        routes.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown())
    .await?;
    Ok(())
}

async fn shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = term.recv() => (),
            _ = tokio::signal::ctrl_c() => (),
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pilot_never_silently_widens_invalid_input() {
        assert_eq!(
            parse_pilot("192.168.1.110").unwrap(),
            Ipv4Addr::new(192, 168, 1, 110)
        );
        for invalid in [
            "",
            "*",
            "10.0.0.0/8",
            "127.0.0.1",
            "1.1.1.1",
            "::1",
            "10.0.0.1,10.0.0.2",
        ] {
            assert!(parse_pilot(invalid).is_err());
        }
    }

    #[test]
    fn origin_must_be_canonical() {
        assert!(portal_origin("https://portal.lab").is_ok());
        for bad in [
            "null",
            "*",
            "file:///tmp",
            "https://user@portal.lab",
            "https://portal.lab/",
            "https://portal.lab?q",
        ] {
            assert!(portal_origin(bad).is_err());
        }
    }

    #[test]
    fn only_trusted_peer_can_supply_one_ipv4() {
        let mut headers = HeaderMap::new();
        headers.insert("x-real-ip", HeaderValue::from_static("10.0.0.5"));
        let peer = "10.0.0.2:80".parse().unwrap();
        let proxy = Some(Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(address(peer, &headers, None).unwrap(), "10.0.0.2");
        assert!(address(peer, &headers, Some(Ipv4Addr::LOCALHOST)).is_err());
        assert_eq!(address(peer, &headers, proxy).unwrap(), "10.0.0.5");
        headers.append("x-real-ip", HeaderValue::from_static("10.0.0.6"));
        assert!(address(peer, &headers, proxy).is_err());
    }
}
