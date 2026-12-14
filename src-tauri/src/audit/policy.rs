use crate::settings::SafetyMode;
use crate::storage::{AuditLevel, AuditStatus};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditTransition {
    StartScan,
    DeviceDone,
    ScopeChanged,
    LinkLost,
    Complete,
    Fail,
    Retest,
}

pub fn advance_status(current: AuditStatus, transition: AuditTransition) -> AuditStatus {
    use AuditStatus::{AbortedLinkLost, AbortedScope, Completed, Failed, Review, Running};
    match (current, transition) {
        (Review, AuditTransition::StartScan) => Running,
        (Review, AuditTransition::ScopeChanged) | (Running, AuditTransition::ScopeChanged) => {
            AbortedScope
        }
        (Review, AuditTransition::LinkLost) | (Running, AuditTransition::LinkLost) => {
            AbortedLinkLost
        }
        (Running, AuditTransition::Complete) => Completed,
        (Running, AuditTransition::Fail) => Failed,
        (status, _) => status,
    }
}

pub fn variant_permitted(
    variant: SafetyMode,
    audit_level: AuditLevel,
    global_mode: SafetyMode,
    device_intrusive: bool,
    device_spare: bool,
) -> bool {
    match variant {
        SafetyMode::Safe => true,
        SafetyMode::Intrusive => {
            audit_level.rank() >= AuditLevel::Intrusive.rank()
                && global_mode.rank() >= SafetyMode::Intrusive.rank()
                && device_intrusive
        }
        SafetyMode::Destructive => {
            audit_level == AuditLevel::Destructive
                && global_mode == SafetyMode::Destructive
                && device_spare
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_states_never_resume() {
        for status in [
            AuditStatus::Completed,
            AuditStatus::AbortedLinkLost,
            AuditStatus::AbortedScope,
            AuditStatus::Failed,
        ] {
            for transition in [
                AuditTransition::StartScan,
                AuditTransition::DeviceDone,
                AuditTransition::ScopeChanged,
                AuditTransition::LinkLost,
                AuditTransition::Complete,
                AuditTransition::Fail,
                AuditTransition::Retest,
            ] {
                assert_eq!(advance_status(status, transition), status);
            }
        }
    }

    #[test]
    fn variant_gate_matches_level_mode_and_device_opt_in() {
        assert!(variant_permitted(
            SafetyMode::Safe,
            AuditLevel::Safe,
            SafetyMode::Safe,
            false,
            false
        ));
        assert!(!variant_permitted(
            SafetyMode::Intrusive,
            AuditLevel::Intrusive,
            SafetyMode::Intrusive,
            false,
            false
        ));
        assert!(variant_permitted(
            SafetyMode::Intrusive,
            AuditLevel::Intrusive,
            SafetyMode::Intrusive,
            true,
            false
        ));
        assert!(!variant_permitted(
            SafetyMode::Intrusive,
            AuditLevel::Safe,
            SafetyMode::Intrusive,
            true,
            false
        ));
        assert!(!variant_permitted(
            SafetyMode::Destructive,
            AuditLevel::Destructive,
            SafetyMode::Destructive,
            true,
            false
        ));
        assert!(variant_permitted(
            SafetyMode::Destructive,
            AuditLevel::Destructive,
            SafetyMode::Destructive,
            true,
            true
        ));
    }
}
