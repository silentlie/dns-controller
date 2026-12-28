//! Operator-only discovery. Never execute a downloaded profile or print its key material.
use anyhow::{Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{env, fs, io::Read, net::Ipv4Addr};

fn endpoint(profile: &str) -> Result<(Ipv4Addr, u16, String)> {
    let mut remote = None;
    let mut proto = "udp";
    let mut block = None;
    for line in profile.lines().map(str::trim) {
        if let Some(tag) = block {
            if line == format!("</{tag}>") {
                block = None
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
            _ => {}
        }
    }
    ensure!(block.is_none(), "Unclosed inline block");
    let Some((ip, port, override_proto)) = remote else {
        bail!("No remote")
    };
    let transport = match override_proto.unwrap_or(proto) {
        "udp" | "udp4" => "udp",
        "tcp" | "tcp-client" | "tcp4-client" | "tcp4" => "tcp",
        _ => bail!("Unsupported protocol"),
    };
    Ok((ip, port, transport.into()))
}

fn directory(csv: &str, country: &str) -> Result<Vec<String>> {
    ensure!(
        country.len() == 2 && country.bytes().all(|c| c.is_ascii_alphabetic()),
        "Use a two-letter country code"
    );
    ensure!(
        csv.starts_with("*vpn_servers")
            && csv
                .lines()
                .nth(1)
                .is_some_and(|l| l.ends_with("OpenVPN_ConfigData_Base64")),
        "Unexpected directory format"
    );
    let mut results = vec![];
    for row in csv.lines().skip(2) {
        let columns = row.splitn(8, ',').collect::<Vec<_>>();
        if columns.len() != 8 || !columns[6].eq_ignore_ascii_case(country) {
            continue;
        }
        let Some((_, encoded)) = row.rsplit_once(',') else {
            continue;
        };
        let Ok(data) = STANDARD.decode(encoded.trim()) else {
            continue;
        };
        let Ok(profile) = std::str::from_utf8(&data) else {
            continue;
        };
        if let Ok((ip, port, proto)) = endpoint(profile)
            && ip.to_string() == columns[1]
        {
            results.push(format!(
                "{} {proto} {ip}:{port}",
                country.to_ascii_uppercase()
            ));
        }
    }
    results.sort();
    results.dedup();
    Ok(results)
}

fn main() -> Result<()> {
    let args = env::args().skip(1).collect::<Vec<_>>();
    match args.as_slice() {
        [mode, path] if mode == "file" => {
            let mut text = String::new();
            fs::File::open(path)?
                .take(1_048_577)
                .read_to_string(&mut text)?;
            ensure!(text.len() <= 1_048_576, "Profile too large");
            let (ip, port, proto) = endpoint(&text)?;
            println!("OpenVPN {proto} {ip}:{port}");
        }
        [mode, country] if mode == "vpngate" => {
            let mut data = Vec::new();
            std::io::stdin().take(8_388_609).read_to_end(&mut data)?;
            ensure!(data.len() <= 8_388_608, "Directory too large");
            let results = directory(std::str::from_utf8(&data)?, country)?;
            ensure!(!results.is_empty(), "No matching IPv4 profiles");
            for item in results {
                println!("{item}")
            }
        }
        _ => bail!("Use file <path.ovpn> or vpngate <country code>"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn file_metadata_only() {
        let text = "proto tcp-client\nremote 203.0.113.4 443\n<key>\nremote 192.0.2.1 53\n</key>\nup ignored";
        assert_eq!(endpoint(text).unwrap().2, "tcp");
        assert!(endpoint(&format!("{text}\nremote 203.0.113.5 443")).is_err());
    }
    #[test]
    fn require_country_and_matching_remote() {
        let data = STANDARD.encode("remote 203.0.113.1 1194 udp");
        let csv = format!(
            "*vpn_servers\n#OpenVPN_ConfigData_Base64\na,203.0.113.1,1,2,3,Japan,JP,x,{data}\nb,203.0.113.2,1,2,3,Japan,JP,x,{data}"
        );
        assert_eq!(directory(&csv, "jp").unwrap(), ["JP udp 203.0.113.1:1194"]);
        assert!(directory(&csv, "sg").unwrap().is_empty());
    }
}
