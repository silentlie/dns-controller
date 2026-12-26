use anyhow::{Result, ensure};
use serde_json::Value;
use std::{net::Ipv4Addr, str::FromStr};

// Only the exact mapping and group named for this address belong to us.
pub fn reconcile(doc: &mut Value, ip: Ipv4Addr, enabled: bool, ads: &[String]) -> Result<()> {
    let key = ip.to_string();
    let name = format!("dns-controller-{ip}");
    let map = doc["networkGroupMap"]
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("missing map"))?;
    let groups = doc["groups"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("missing groups"))?;
    ensure!(
        doc["localEndPointGroupMap"]
            .as_object()
            .is_some_and(|m| m.is_empty()),
        "endpoint overrides"
    );
    ensure!(doc["enableBlocking"] == true, "blocking disabled");
    let mut best = None;
    for (network, group) in map {
        if network == &key && group == name.as_str() {
            continue;
        }
        ensure!(group != name.as_str(), "shared managed group");
        if network.contains(':') {
            continue;
        }
        let (addr, bits) = network.split_once('/').unwrap_or((network, "32"));
        let bits = bits.parse::<u32>()?;
        ensure!(bits <= 32, "invalid prefix");
        let base = Ipv4Addr::from_str(addr)?;
        if (u32::from(base) ^ u32::from(ip)).leading_zeros() >= bits {
            ensure!(bits != 32, "administrator host mapping");
            if best.is_none_or(|(prefix, _)| bits > prefix) {
                best = Some((bits, group));
            }
        }
    }
    let (_, inherited) = best.ok_or_else(|| anyhow::anyhow!("no covering network"))?;
    let mut base = groups
        .iter()
        .find(|g| g["name"] == *inherited)
        .ok_or_else(|| anyhow::anyhow!("missing inherited group"))?
        .clone();
    ensure!(base["enableBlocking"] == true, "group disabled");
    if enabled {
        base["name"] = Value::String(name.clone());
        let blocked = base["blocked"]
            .as_array_mut()
            .ok_or_else(|| anyhow::anyhow!("missing blocked list"))?;
        for domain in ads {
            if !blocked.iter().any(|v| v == domain.as_str()) {
                blocked.push(Value::String(domain.clone()));
            }
        }
    }
    let groups = doc["groups"].as_array_mut().unwrap();
    if enabled {
        if let Some(existing) = groups.iter_mut().find(|g| g["name"] == name) {
            *existing = base;
        } else {
            groups.push(base);
        }
        doc["networkGroupMap"][key] = Value::String(name);
    } else {
        groups.retain(|g| g["name"] != name);
        doc["networkGroupMap"].as_object_mut().unwrap().remove(&key);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn inherits_longest_prefix_and_restores_without_losing_admin_fields() {
        let original = json!({"enableBlocking":true,"networkGroupMap":{"0.0.0.0/0":"world","10.0.0.0/8":"lan"},
            "localEndPointGroupMap":{}, "groups":[{"name":"lan","enableBlocking":true,"blocked":["mandatory.test"],"extra":7}]});
        let mut doc = original.clone();
        let ip = "10.0.0.9".parse().unwrap();
        let ads = ["ads.test".to_owned()];
        reconcile(&mut doc, ip, true, &ads).unwrap();
        let once = doc.clone();
        reconcile(&mut doc, ip, true, &ads).unwrap();
        assert_eq!(once, doc);
        assert_eq!(
            doc["groups"][1]["blocked"],
            json!(["mandatory.test", "ads.test"])
        );
        assert_eq!(doc["groups"][1]["extra"], 7);
        reconcile(&mut doc, ip, false, &ads).unwrap();
        assert_eq!(original, doc);
        doc["networkGroupMap"]["10.0.0.9/32"] = json!("admin");
        let protected = doc.clone();
        assert!(reconcile(&mut doc, ip, true, &ads).is_err());
        assert_eq!(protected, doc);
    }
}
