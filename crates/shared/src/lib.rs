//! Policy state shared by the portal and controller.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplyStatus {
    Pending,
    Applied,
    Failed,
}

/// A temporary bypass only affects optional filtering.
pub fn filtering_enabled(enforced: bool, selected: bool, bypass_active: bool) -> bool {
    enforced || (selected && !bypass_active)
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
