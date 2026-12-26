mod policy;
mod technitium;
mod worker;

use axum::{
    Json, Router,
    extract::{ConnectInfo, State},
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
    tracking: bool,
    enforcement: bool,
    proxy: Option<Ipv4Addr>,
    origin: HeaderValue,
    dns: Option<technitium::Client>,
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
    type Row = (bool, bool, Vec<String>, Vec<String>, i64, String);
    let row = sqlx::query_as::<_, Row>(
        "SELECT block_ads,block_tracking,allow_domains,block_domains,
        greatest(0,ceil(extract(epoch from bypass_until-now())))::bigint,
        CASE WHEN bypass_until<=now() THEN 'pending' ELSE apply_status END
        FROM devices WHERE ipv4=$1::text::inet",
    )
    .bind(&address)
    .fetch_optional(&app.pool)
    .await
    .map_err(|_| UNAVAILABLE)?;
    let mut device = Device {
        address,
        preferences: None,
        status: None,
        bypass_seconds: 0,
        tracking_available: app.tracking,
        enforcement: app.enforcement,
    };
    if let Some((block_ads, block_tracking, allow, block, seconds, state)) = row {
        device.preferences = Some(Preferences {
            block_ads,
            block_tracking,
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

async fn save(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(prefs): Json<Preferences>,
) -> Result<Json<Device>, Error> {
    if headers.get(header::ORIGIN) != Some(&app.origin) {
        return Err(StatusCode::FORBIDDEN);
    }
    let address = address(peer, &headers, app.proxy)?;
    if !matches!(prefs.bypass_minutes, None | Some(0 | 15 | 60))
        || (prefs.block_tracking && !app.tracking)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let allow = normalize(&prefs.allow)?;
    let block = normalize(&prefs.block)?;
    if allow.iter().any(|d| block.contains(d)) {
        return Err(StatusCode::BAD_REQUEST);
    }
    sqlx::query("INSERT INTO devices (ipv4,block_ads,block_tracking,allow_domains,block_domains,bypass_until)
        VALUES ($1::text::inet,$2,$3,$4,$5,CASE WHEN $6::int>0 THEN now()+make_interval(mins=>$6::int) END)
        ON CONFLICT (ipv4) DO UPDATE SET revision=devices.revision+1, block_ads=EXCLUDED.block_ads,
        block_tracking=EXCLUDED.block_tracking,allow_domains=EXCLUDED.allow_domains,block_domains=EXCLUDED.block_domains,
        bypass_until=CASE WHEN $6::int IS NULL THEN devices.bypass_until ELSE EXCLUDED.bypass_until END,
        apply_status='pending', updated_at=now()")
        .bind(&address).bind(prefs.block_ads).bind(prefs.block_tracking).bind(allow).bind(block).bind(prefs.bypass_minutes)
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

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&env::var("DATABASE_URL")?)
        .await?;
    sqlx::migrate!().run(&pool).await?;
    let tracking = env::var("TRACKING_DOMAINS")
        .ok()
        .map(|v| worker::domains(&v))
        .transpose()?
        .unwrap_or_default();
    let app = App {
        tracking: !tracking.is_empty(),
        enforcement: env::var("AD_DOMAINS").is_ok(),
        pool,
        proxy: env::var("TRUSTED_PROXY")
            .ok()
            .map(|v| v.parse())
            .transpose()?,
        origin: env::var("PORTAL_ORIGIN")?.parse()?,
        dns: technitium::Client::configured()?,
    };
    if let Ok(domains) = env::var("AD_DOMAINS") {
        let client = app
            .dns
            .clone()
            .ok_or_else(|| anyhow::anyhow!("AD_DOMAINS requires Technitium credentials"))?;
        tokio::spawn(worker::run(
            app.pool.clone(),
            client,
            worker::domains(&domains)?,
            tracking,
        ));
    }
    let routes = Router::new()
        .route("/health/ready", get(ready))
        .route("/api/device", get(read).put(save))
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .fallback_service(ServeDir::new(
            env::var("STATIC_DIR").unwrap_or_else(|_| "dist".into()),
        ))
        .with_state(app);
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await?;
    axum::serve(
        listener,
        routes.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
