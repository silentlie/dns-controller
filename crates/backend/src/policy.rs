use anyhow::{Result, ensure};
use serde_json::Value;
use std::{collections::HashSet, net::Ipv4Addr, str::FromStr};

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Filters {
    pub blocked: Vec<String>,
    pub feeds: Vec<String>,
    pub allowed: Vec<String>,
}

fn append(group: &mut Value, key: &str, values: &[String]) -> Result<()> {
    if values.is_empty() {
        return Ok(());
    }
    let entries = group[key]
        .as_array_mut()
        .ok_or_else(|| anyhow::anyhow!("missing {key}"))?;
    for value in values {
        if !entries.iter().any(|entry| entry == value) {
            entries.push(Value::String(value.clone()));
        }
    }
    Ok(())
}

// Only the exact mapping and group named for this address belong to us.
// Return the size of each generated group to bound a batch before it is complete.
pub fn reconcile(doc: &mut Value, ip: Ipv4Addr, filters: &Filters) -> Result<usize> {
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
    let mut prefixes = HashSet::new();
    for (network, group) in map {
        let group = group
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("invalid group name"))?;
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
            ensure!(prefixes.insert(bits), "ambiguous network mapping");
            if best.is_none_or(|(prefix, _)| bits > prefix) {
                best = Some((bits, group));
            }
        }
    }
    let (_, inherited) = best.ok_or_else(|| anyhow::anyhow!("no covering network"))?;
    ensure!(
        !inherited.starts_with("dns-controller-"),
        "managed group used as subnet"
    );
    let mut names = HashSet::new();
    for group in groups {
        let group_name = group["name"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("invalid group"))?;
        ensure!(names.insert(group_name), "duplicate group");
    }
    let base = groups
        .iter()
        .find(|g| g["name"] == inherited)
        .ok_or_else(|| anyhow::anyhow!("missing inherited group"))?;
    ensure!(base["enableBlocking"] == true, "group disabled");
    if !filters.blocked.is_empty() || !filters.feeds.is_empty() {
        let mut base = base.clone();
        base["name"] = Value::String(name.clone());
        // Technitium exceptions cover every source in a group. Never
        // let a device exception weaken inherited administrator rules.
        if !filters.allowed.is_empty() {
            for key in [
                "blocked",
                "blockedRegex",
                "blockListUrls",
                "regexBlockListUrls",
                "adblockListUrls",
            ] {
                ensure!(
                    base[key].as_array().is_some_and(Vec::is_empty),
                    "exception conflicts with inherited rules"
                );
            }
            append(&mut base, "allowed", &filters.allowed)?;
        }
        append(&mut base, "blockListUrls", &filters.feeds)?;
        let blocked = base["blocked"]
            .as_array_mut()
            .ok_or_else(|| anyhow::anyhow!("missing blocked list"))?;
        let mut seen: HashSet<_> = blocked
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_ascii_lowercase)
            .collect();
        blocked.extend(
            filters
                .blocked
                .iter()
                .filter(|domain| seen.insert(domain.to_ascii_lowercase()))
                .cloned()
                .map(Value::String),
        );
        let size = base.to_string().len();
        let groups = doc["groups"].as_array_mut().unwrap();
        if let Some(existing) = groups.iter_mut().find(|g| g["name"] == name) {
            *existing = base;
        } else {
            groups.push(base);
        }
        doc["networkGroupMap"][key] = Value::String(name);
        Ok(size)
    } else {
        doc["groups"]
            .as_array_mut()
            .unwrap()
            .retain(|g| g["name"] != name);
        doc["networkGroupMap"].as_object_mut().unwrap().remove(&key);
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn refuses_ambiguous_or_shared_ownership_without_mutating_the_snapshot() {
        let original = json!({"enableBlocking":true,"networkGroupMap":{"10.0.0.0/8":"lan"},
            "localEndPointGroupMap":{}, "groups":[{"name":"lan","enableBlocking":true,"blocked":[]} ]});
        let ip = Ipv4Addr::new(10, 0, 0, 9);
        for (path, value) in [
            (
                "/networkGroupMap",
                json!({"10.0.0.0/8":"lan","10.1.0.0/8":"other"}),
            ),
            (
                "/networkGroupMap",
                json!({"10.0.0.0/8":"lan","10.1.0.1":"dns-controller-10.0.0.9"}),
            ),
            ("/localEndPointGroupMap", json!({"127.0.0.1":"lan"})),
            ("/groups/0/enableBlocking", json!(false)),
            (
                "/groups",
                json!([original["groups"][0], original["groups"][0]]),
            ),
        ] {
            let mut doc = original.clone();
            *doc.pointer_mut(path).unwrap() = value;
            let snapshot = doc.clone();
            for filters in [
                Filters::default(),
                Filters {
                    blocked: vec!["example.org".into()],
                    ..Default::default()
                },
            ] {
                assert!(reconcile(&mut doc, ip, &filters).is_err());
                assert_eq!(doc, snapshot);
            }
        }
    }

    #[test]
    fn feed_exceptions_are_private_and_never_override_admin_rules() {
        let original = json!({"enableBlocking":true,"networkGroupMap":{"10.0.0.0/8":"lan"},
            "localEndPointGroupMap":{}, "groups":[{"name":"lan","enableBlocking":true,"blocked":[],
            "allowed":["admin.test"],"blockedRegex":[],"blockListUrls":[],"regexBlockListUrls":[],"adblockListUrls":[]} ]});
        let ip = "10.0.0.9".parse().unwrap();
        let filters = Filters {
            feeds: vec!["http://feeds/pro.txt".into()],
            allowed: vec!["allowed.test".into()],
            ..Default::default()
        };
        let mut doc = original.clone();
        reconcile(&mut doc, ip, &filters).unwrap();
        assert_eq!(
            doc["groups"][1]["allowed"],
            json!(["admin.test", "allowed.test"])
        );
        assert_eq!(doc["groups"][1]["blockListUrls"], json!(filters.feeds));
        assert_eq!(doc["groups"][0], original["groups"][0]);
        reconcile(&mut doc, ip, &Filters::default()).unwrap();
        assert_eq!(doc, original);
        for field in [
            "blocked",
            "blockedRegex",
            "blockListUrls",
            "regexBlockListUrls",
            "adblockListUrls",
        ] {
            let mut doc = original.clone();
            doc["groups"][0][field] = json!(["mandatory.test"]);
            let snapshot = doc.clone();
            assert!(reconcile(&mut doc, ip, &filters).is_err());
            assert_eq!(doc, snapshot);
        }
    }

    #[test]
    fn inherits_longest_prefix_and_restores_without_losing_admin_fields() {
        let original = json!({"enableBlocking":true,"networkGroupMap":{"0.0.0.0/0":"world","10.0.0.0/8":"lan"},
            "localEndPointGroupMap":{}, "groups":[{"name":"lan","enableBlocking":true,"blocked":["mandatory.test"],"extra":7}]});
        let mut doc = original.clone();
        let ip = "10.0.0.9".parse().unwrap();
        let ads = Filters {
            blocked: vec!["ads.test".to_owned()],
            ..Default::default()
        };
        reconcile(&mut doc, ip, &ads).unwrap();
        let once = doc.clone();
        reconcile(&mut doc, ip, &ads).unwrap();
        assert_eq!(once, doc);
        assert_eq!(
            doc["groups"][1]["blocked"],
            json!(["mandatory.test", "ads.test"])
        );
        assert_eq!(doc["groups"][1]["extra"], 7);
        reconcile(&mut doc, ip, &Filters::default()).unwrap();
        assert_eq!(original, doc);
        doc["networkGroupMap"]["10.0.0.9/32"] = json!("admin");
        let protected = doc.clone();
        assert!(reconcile(&mut doc, ip, &ads).is_err());
        assert_eq!(protected, doc);
    }
}
