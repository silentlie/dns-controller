//! Normalized VPN provider discovery and safe `.ovpn` metadata validation.
//! Never execute a downloaded profile or emit embedded key material.

pub mod vpngate;

use anyhow::{Result, bail, ensure};
use std::net::Ipv4Addr;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub ip: Ipv4Addr,
    pub port: u16,
    pub proto: String,
    pub cipher: Option<String>,
    pub auth: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerRecord {
    pub id: String,
    pub provider: String,
    pub country_code: String,
    pub country_name: String,
    pub hostname: String,
    pub ip: Ipv4Addr,
    pub port: u16,
    pub proto: String,
    pub cipher: Option<String>,
    pub auth: Option<String>,
    pub score: i64,
    pub ping_ms: Option<i32>,
    pub speed_bps: i64,
    pub sessions: i32,
    pub uptime_ms: i64,
}

impl ServerRecord {
    pub fn rank_key(&self) -> (std::cmp::Reverse<i64>, i32, std::cmp::Reverse<i64>) {
        (
            std::cmp::Reverse(self.score),
            self.ping_ms.unwrap_or(i32::MAX),
            std::cmp::Reverse(self.speed_bps),
        )
    }
}

/// Extract safe connection metadata from an OpenVPN profile without executing directives.
pub fn parse_ovpn_endpoint(profile: &str) -> Result<Endpoint> {
    let mut remote = None;
    let mut proto = "udp";
    let mut cipher = None;
    let mut auth = None;
    let mut block = None;
    for line in profile.lines().map(str::trim) {
        if let Some(tag) = block {
            if line == format!("</{tag}>") {
                block = None;
            }
            continue;
        }
        if let Some(tag) = line.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
            ensure!(
                matches!(tag, "ca" | "cert" | "key" | "tls-auth" | "tls-crypt"),
                "Unsupported inline block"
            );
            block = Some(tag);
            continue;
        }
        let parts = line.split_whitespace().collect::<Vec<_>>();
        match parts.as_slice() {
            ["remote", host, port, rest @ ..] => {
                ensure!(
                    remote.is_none() && rest.len() <= 1,
                    "Expected a single remote"
                );
                let ip = host
                    .parse::<Ipv4Addr>()
                    .map_err(|_| anyhow::anyhow!("Expected an IPv4 endpoint"))?;
                let port = port.parse::<u16>()?;
                ensure!(port != 0, "Invalid port");
                remote = Some((ip, port, rest.first().copied()));
            }
            ["proto", value] => proto = value,
            ["cipher", value] => cipher = Some((*value).to_ascii_uppercase()),
            ["auth", value] => auth = Some((*value).to_ascii_uppercase()),
            _ => {}
        }
    }
    ensure!(block.is_none(), "Unclosed inline block");
    let Some((ip, port, override_proto)) = remote else {
        bail!("No remote");
    };
    let transport = match override_proto.unwrap_or(proto) {
        "udp" | "udp4" => "udp",
        "tcp" | "tcp-client" | "tcp4-client" | "tcp4" => "tcp",
        _ => bail!("Unsupported protocol"),
    };
    Ok(Endpoint {
        ip,
        port,
        proto: transport.into(),
        cipher,
        auth,
    })
}

/// Filter compatibility against the pre-configured OPNsense 25.7 OpenVPN slot instances.
/// Live VPN Gate profiles advertise `AES-128-CBC` even though SoftEther negotiates `AES-256-CBC`.
pub fn is_slot_compatible(endpoint: &Endpoint) -> bool {
    let cipher_ok = endpoint.cipher.as_deref().is_none_or(|c| {
        matches!(
            c,
            "AES-128-CBC" | "AES-256-CBC" | "AES-128-GCM" | "AES-256-GCM" | "CHACHA20-POLY1305"
        )
    });
    let auth_ok = endpoint.auth.as_deref().is_none_or(|a| a == "SHA1");
    cipher_ok && auth_ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_metadata_and_ignores_inline_blocks() {
        let text = "proto tcp-client\nremote 203.0.113.4 443\ncipher AES-256-CBC\nauth SHA1\n<key>\nremote 192.0.2.1 53\n</key>\nup ignored";
        let ep = parse_ovpn_endpoint(text).unwrap();
        assert_eq!(ep.ip, Ipv4Addr::new(203, 0, 113, 4));
        assert_eq!(ep.port, 443);
        assert_eq!(ep.proto, "tcp");
        assert_eq!(ep.cipher.as_deref(), Some("AES-256-CBC"));
        assert_eq!(ep.auth.as_deref(), Some("SHA1"));
        assert!(is_slot_compatible(&ep));
        assert!(parse_ovpn_endpoint(&format!("{text}\nremote 203.0.113.5 443")).is_err());
    }
}
