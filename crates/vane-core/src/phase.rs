//! The audit phase ladder (the "light → deep" tier system).
//!
//! Phases are first-class: each variant owns its gating predicate against the
//! scan config. Check code never branches on tiers itself — it declares a
//! phase, and the runner decides activation. This mirrors the two-axis design
//! (selection vs execution) and keeps tier semantics auditable in one place.

use crate::config::ScanConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Phase {
    // Passive phases: no outbound audit traffic, analyze what exists.
    P1,
    P2,
    S1,
    // Active phases, escalating intrusiveness A1 → A5.
    A1,
    A2,
    A3,
    A4,
    A5,
    S2,
    S3,
}

impl Phase {
    pub const ALL: [Phase; 10] = [
        Phase::P1,
        Phase::P2,
        Phase::S1,
        Phase::A1,
        Phase::A2,
        Phase::A3,
        Phase::A4,
        Phase::A5,
        Phase::S2,
        Phase::S3,
    ];

    pub fn is_passive(&self) -> bool {
        matches!(self, Phase::P1 | Phase::P2 | Phase::S1)
    }

    /// Human/wire label (`P1`, `A2`, `S2`, ...).
    pub fn label(&self) -> &'static str {
        match self {
            Phase::P1 => "P1",
            Phase::P2 => "P2",
            Phase::S1 => "S1",
            Phase::A1 => "A1",
            Phase::A2 => "A2",
            Phase::A3 => "A3",
            Phase::A4 => "A4",
            Phase::A5 => "A5",
            Phase::S2 => "S2",
            Phase::S3 => "S3",
        }
    }

    /// Wire id (stable for persistence/serialization).
    pub fn code(&self) -> u8 {
        match self {
            Phase::P1 => 1,
            Phase::P2 => 2,
            Phase::S1 => 3,
            Phase::A1 => 11,
            Phase::A2 => 12,
            Phase::A3 => 13,
            Phase::A4 => 14,
            Phase::A5 => 15,
            Phase::S2 => 21,
            Phase::S3 => 22,
        }
    }

    /// Selection gate: does this phase run under `cfg`?
    /// This is the entire "light → medium → intrusive" mechanism.
    pub fn enabled(&self, cfg: &ScanConfig) -> bool {
        let sel = &cfg.selection;
        match self {
            // Passive phases run whenever anything is selected.
            Phase::P1 | Phase::P2 => {
                sel.passive || sel.light_active || sel.medium_active || sel.intrusive_active
            }
            // S1 (special passive: JS/static analysis) follows the passive flag
            // plus its own switch.
            Phase::S1 => sel.passive && cfg.execution.javascript_analysis,
            Phase::A1 | Phase::A2 => sel.light_active || sel.medium_active || sel.intrusive_active,
            Phase::A3 | Phase::A4 => sel.medium_active || sel.intrusive_active,
            Phase::A5 => sel.intrusive_active,
            // S2/S3 (special active: extension checks, second-order) ride the
            // active tiers.
            Phase::S2 | Phase::S3 => sel.medium_active || sel.intrusive_active,
        }
    }

    /// Phases activated by `cfg`, in pipeline order.
    pub fn enabled_phases(cfg: &ScanConfig) -> Vec<Phase> {
        Self::ALL.into_iter().filter(|p| p.enabled(cfg)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ScanConfig;

    fn cfg(passive: bool, light: bool, medium: bool, intrusive: bool) -> ScanConfig {
        let mut c = ScanConfig::default();
        c.selection.passive = passive;
        c.selection.light_active = light;
        c.selection.medium_active = medium;
        c.selection.intrusive_active = intrusive;
        c
    }

    #[test]
    fn passive_only_enables_p_phases() {
        let phases = Phase::enabled_phases(&cfg(true, false, false, false));
        assert!(phases.iter().all(|p| p.is_passive()));
        assert!(phases.contains(&Phase::P1));
    }

    #[test]
    fn light_adds_a1_a2() {
        let phases = Phase::enabled_phases(&cfg(true, true, false, false));
        assert!(phases.contains(&Phase::A1) && phases.contains(&Phase::A2));
        assert!(!phases.contains(&Phase::A3));
    }

    #[test]
    fn medium_adds_a3_a4() {
        let phases = Phase::enabled_phases(&cfg(true, true, true, false));
        assert!(phases.contains(&Phase::A3) && phases.contains(&Phase::A4));
        assert!(!phases.contains(&Phase::A5));
    }

    #[test]
    fn intrusive_enables_everything_active() {
        let phases = Phase::enabled_phases(&cfg(true, true, true, true));
        assert!(phases.contains(&Phase::A5));
        assert!(phases.len() >= 8);
    }

    #[test]
    fn codes_are_stable_and_unique() {
        let codes: Vec<u8> = Phase::ALL.iter().map(|p| p.code()).collect();
        let mut sorted = codes.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(codes.len(), sorted.len());
    }
}
