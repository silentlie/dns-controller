//! VPN Gate `/api/iphone/` CSV parser.

use super::{ServerRecord, is_slot_compatible, parse_ovpn_endpoint};
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};

pub const PROVIDER_ID: &str = "vpngate";

/// Parse all compatible IPv4 servers from a VPN Gate CSV payload, ranked best-first.
pub fn parse_catalog(csv: &str) -> Result<Vec<ServerRecord>> {
    ensure!(
        csv.starts_with("*vpn_servers")
            && csv
                .lines()
                .nth(1)
                .is_some_and(|l| l.ends_with("OpenVPN_ConfigData_Base64")),
        "Unexpected VPN Gate directory format"
    );
    let mut records = Vec::new();
    for row in csv.lines().skip(2) {
        if row.is_empty() || row.starts_with('*') {
            continue;
        }
        let cols = row.splitn(15, ',').collect::<Vec<_>>();
        if cols.len() != 15 {
            continue;
        }
        let country_code = cols[6].trim().to_ascii_uppercase();
        if country_code.len() != 2 || !country_code.bytes().all(|b| b.is_ascii_alphabetic()) {
            continue;
        }
        let Ok(decoded) = STANDARD.decode(cols[14].trim()) else {
            continue;
        };
        let Ok(profile) = std::str::from_utf8(&decoded) else {
            continue;
        };
        let Ok(endpoint) = parse_ovpn_endpoint(profile) else {
            continue;
        };
        if endpoint.ip.to_string() != cols[1].trim() || !is_slot_compatible(&endpoint) {
            continue;
        }
        let hostname = cols[0].trim();
        if hostname.is_empty() {
            continue;
        }
        let id = format!(
            "{PROVIDER_ID}:{}:{}:{}",
            endpoint.proto, endpoint.ip, endpoint.port
        );
        records.push(ServerRecord {
            id,
            provider: PROVIDER_ID.into(),
            country_code,
            country_name: cols[5].trim().into(),
            hostname: hostname.into(),
            ip: endpoint.ip,
            port: endpoint.port,
            proto: endpoint.proto,
            cipher: endpoint.cipher,
            auth: endpoint.auth,
            score: cols[2].trim().parse().unwrap_or(0),
            ping_ms: cols[3].trim().parse().ok(),
            speed_bps: cols[4].trim().parse().unwrap_or(0),
            sessions: cols[7].trim().parse().unwrap_or(0),
            uptime_ms: cols[8].trim().parse().unwrap_or(0),
        });
    }
    records.sort_by_key(ServerRecord::rank_key);
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_ranks_vpngate_rows() {
        let ovpn_a = STANDARD
            .encode("proto tcp-client\nremote 203.0.113.1 443\ncipher AES-256-CBC\nauth SHA1\n");
        let ovpn_b = STANDARD
            .encode("proto tcp-client\nremote 203.0.113.2 995\ncipher AES-256-GCM\nauth SHA1\n");
        let csv = format!(
            "*vpn_servers\n#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n\
             low,203.0.113.1,100,40,1000,Viet Nam,VN,5,1000,1,1,2weeks,op,,{ovpn_a}\n\
             high,203.0.113.2,500,20,5000,Viet Nam,VN,2,2000,1,1,2weeks,op,,{ovpn_b}\n\
             mismatch,203.0.113.9,999,1,9999,Japan,JP,1,1000,1,1,2weeks,op,,{ovpn_a}\n\
             *"
        );
        let parsed = parse_catalog(&csv).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].hostname, "high");
        assert_eq!(parsed[1].hostname, "low");
    }
}
