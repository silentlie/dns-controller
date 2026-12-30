//! Policy state shared by the portal and controller.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplyStatus {
    Pending,
    Applied,
    Failed,
}

/// A temporary bypass only affects optional filtering.
pub fn filtering_enabled(enforced: bool, selected: bool, bypass_active: bool) -> bool {
    enforced || (selected && !bypass_active)
}

#[derive(Clone, Default, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preferences {
    pub block_ads: bool,
    #[serde(default)]
    pub block_tracking: bool,
    #[serde(default)]
    pub block_malware: bool,
    #[serde(default)]
    pub block_adult: bool,
    #[serde(default)]
    pub block_gambling: bool,
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub block: Vec<String>,
    pub bypass_minutes: Option<i32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Device {
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn: Option<VpnState>,
    pub bypass_seconds: i64,
    pub tracking_available: bool,
    #[serde(default)]
    pub hagezi_available: bool,
    pub enforcement: bool,
    pub preferences: Option<Preferences>,
    pub status: Option<ApplyStatus>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VpnServerMode {
    #[default]
    Auto,
    Pinned,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VpnSlotState {
    #[default]
    Idle,
    Switching,
    Connected,
    Failed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VpnChange {
    pub enabled: bool,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub country_code: Option<String>,
    #[serde(default)]
    pub server_mode: Option<VpnServerMode>,
    #[serde(default)]
    pub pinned_server_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VpnState {
    pub enabled: bool,
    pub status: Option<ApplyStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_mode: Option<VpnServerMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_server_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_state: Option<VpnSlotState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_ip: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VpnCountry {
    pub code: String,
    pub name: String,
    pub server_count: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_slot_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VpnServer {
    pub id: String,
    pub provider: String,
    pub country_code: String,
    pub country_name: String,
    pub hostname: String,
    pub ip: String,
    pub port: u16,
    pub proto: String,
    pub score: i64,
    pub ping_ms: Option<i32>,
    pub speed_bps: i64,
    pub sessions: i32,
    pub healthy: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VpnSlotSummary {
    pub slot_id: String,
    pub state: VpnSlotState,
    pub country_code: Option<String>,
    pub exit_ip: Option<String>,
    pub last_error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforced_protection_survives_bypass() {
        assert!(filtering_enabled(true, false, true));
        assert!(filtering_enabled(true, true, true));
    }

    #[test]
    fn optional_filtering_follows_preferences_and_bypass() {
        assert!(filtering_enabled(false, true, false));
        assert!(!filtering_enabled(false, true, true));
        assert!(!filtering_enabled(false, false, false));
    }
}
