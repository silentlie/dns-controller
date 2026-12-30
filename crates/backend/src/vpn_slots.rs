//! Fixed-pool OPNsense OpenVPN slot management and allocation.

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotConfig {
    pub slot_id: String,
    pub instance_uuid: String,
    pub alias_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub struct SlotSnapshot {
    pub slot_id: String,
    pub country_code: Option<String>,
    pub state: SlotRunState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub enum SlotRunState {
    Idle,
    Switching,
    Connected,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub enum Allocation {
    Reuse(String),
    ClaimIdle(String),
    AllBusy { active_countries: Vec<String> },
}

/// Validate `VPN_SLOTS_JSON` into a deterministic pool of pre-configured OPNsense slots.
pub fn parse_slots_json(raw: &str) -> Result<Vec<SlotConfig>> {
    let slots: Vec<SlotConfig> = serde_json::from_str(raw)?;
    ensure!(!slots.is_empty(), "VPN_SLOTS_JSON must not be empty");
    let mut ids = std::collections::HashSet::new();
    let mut uuids = std::collections::HashSet::new();
    let mut aliases = std::collections::HashSet::new();
    for slot in &slots {
        ensure!(
            !slot.slot_id.is_empty()
                && slot
                    .slot_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
            "Invalid slot_id"
        );
        ensure!(
            !slot.instance_uuid.is_empty()
                && slot
                    .instance_uuid
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() || b == b'-'),
            "Invalid instance_uuid"
        );
        ensure!(
            !slot.alias_name.is_empty()
                && slot
                    .alias_name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_'),
            "Invalid alias_name"
        );
        ensure!(ids.insert(&slot.slot_id), "Duplicate slot_id");
        ensure!(uuids.insert(&slot.instance_uuid), "Duplicate instance_uuid");
        ensure!(aliases.insert(&slot.alias_name), "Duplicate alias_name");
    }
    Ok(slots)
}

/// Reuse an active slot already serving `country`, else claim an idle slot.
/// Never silently routes a device to a different country when all slots are busy.
#[allow(dead_code)]
pub fn allocate_slot(slots: &[SlotSnapshot], country: &str) -> Allocation {
    if let Some(existing) = slots.iter().find(|s| {
        s.country_code.as_deref() == Some(country)
            && matches!(s.state, SlotRunState::Connected | SlotRunState::Switching)
    }) {
        return Allocation::Reuse(existing.slot_id.clone());
    }
    if let Some(idle) = slots.iter().find(|s| s.state == SlotRunState::Idle) {
        return Allocation::ClaimIdle(idle.slot_id.clone());
    }
    let mut active_countries: Vec<String> = slots
        .iter()
        .filter_map(|s| s.country_code.clone())
        .collect();
    active_countries.sort();
    active_countries.dedup();
    Allocation::AllBusy { active_countries }
}

/// Build the minimal OPNsense OpenVPN `instances/set/{uuid}` payload to switch remote server.
pub fn build_instance_update(ip: Ipv4Addr, port: u16, proto: &str) -> Result<serde_json::Value> {
    let opnsense_proto = match proto {
        "tcp" => "tcp4",
        "udp" => "udp4",
        _ => anyhow::bail!("Unsupported OpenVPN protocol"),
    };
    ensure!(port != 0, "Invalid port");
    Ok(serde_json::json!({
        "instance": {
            "enabled": "1",
            "protocol": opnsense_proto,
            "remote": format!("{ip}:{port}")
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reuses_matching_country_then_claims_idle_then_rejects() {
        let mut slots = vec![
            SlotSnapshot {
                slot_id: "slot1".into(),
                country_code: Some("VN".into()),
                state: SlotRunState::Connected,
            },
            SlotSnapshot {
                slot_id: "slot2".into(),
                country_code: None,
                state: SlotRunState::Idle,
            },
            SlotSnapshot {
                slot_id: "slot3".into(),
                country_code: None,
                state: SlotRunState::Idle,
            },
        ];
        assert_eq!(
            allocate_slot(&slots, "VN"),
            Allocation::Reuse("slot1".into())
        );
        assert_eq!(
            allocate_slot(&slots, "JP"),
            Allocation::ClaimIdle("slot2".into())
        );
        slots[1].country_code = Some("JP".into());
        slots[1].state = SlotRunState::Connected;
        slots[2].country_code = Some("SG".into());
        slots[2].state = SlotRunState::Switching;
        assert_eq!(
            allocate_slot(&slots, "US"),
            Allocation::AllBusy {
                active_countries: vec!["JP".into(), "SG".into(), "VN".into()]
            }
        );
    }

    #[test]
    fn validates_slot_json_and_update_payload() {
        let raw = r#"[
            {"slot_id":"slot1","instance_uuid":"eab8c531-4a36-4b4a-870a-91f5144359ec","alias_name":"VPN_CLIENTS"}
        ]"#;
        let parsed = parse_slots_json(raw).unwrap();
        assert_eq!(parsed.len(), 1);
        let payload = build_instance_update(Ipv4Addr::new(115, 75, 13, 5), 1296, "tcp").unwrap();
        assert_eq!(payload["instance"]["protocol"], "tcp4");
        assert_eq!(payload["instance"]["remote"], "115.75.13.5:1296");
    }
}
