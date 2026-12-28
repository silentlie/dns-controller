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

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VpnChange {
    pub enabled: bool,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct VpnState {
    pub enabled: bool,
    pub status: Option<ApplyStatus>,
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
