//! Fair scheduling policy helpers (virtual-runtime fair scheduler).
//!
//! The policy is a virtual-runtime fair scheduler without EEVDF deadlines yet.
//! Every task carries a neutral scheduler weight, and each tick it runs it
//! accumulates virtual runtime proportional to `DEFAULT_WEIGHT / weight`.
//! Selection picks the `Runnable` task with the smallest `(vruntime, index)`
//! pair; ties therefore stay stable and the caller decides whether choosing
//! the current task again is worth a switch.
//!
//! Priorities are expressed as neutral KNA-1 levels in
//! `0..PRIORITY_LEVELS` (`PRIORITY_LEVELS = 40`, levels `0..=39`) where level
//! 0 is the heaviest (largest CPU share) and the default level is
//! `DEFAULT_PRIORITY_LEVEL = 20`. The default neutral weight is
//! `DEFAULT_WEIGHT = 1024`; the default mapping adds 64 per level below the
//! default and subtracts 32 per level above it, clamping levels `>= 40` to
//! 39 (weights `2304` at level 0, `1024` at level 20 and `416` at level 39).
//! This is the KNA-1 neutral scheduler policy; an ABI personality may install
//! a different mapping through [`set_priority_weight_hook`] without leaking
//! its wire priority scale (for example the Linux CFS table owned by
//! `abi-linux`) into the service layer.
//!
//! The runqueue itself lives in `process`; this module is pure so the formulas
//! and the selection order are unit-tested on the host.

use kernel_core::sync::SpinLock;
use kernel_core::task::TaskState;

/// Default scheduler weight in the scheduler's internal fixed-point scale.
///
/// This is a neutral scheduling-policy constant, not an ABI value.
pub const DEFAULT_WEIGHT: u32 = 1024;

/// Number of neutral scheduler priority levels.
pub const PRIORITY_LEVELS: u8 = 40;

/// Neutral priority level with the default scheduler weight.
pub const DEFAULT_PRIORITY_LEVEL: u8 = 20;

/// Hook mapping a neutral priority level to a scheduler weight.
///
/// Levels above `PRIORITY_LEVELS - 1` may be clamped by the hook or by the
/// default policy; lower levels must yield larger weights.
pub type PriorityWeightHook = fn(u8) -> u32;

static PRIORITY_WEIGHT_HOOK: SpinLock<Option<PriorityWeightHook>> = SpinLock::new(None);

/// Install the scheduler weight mapping for neutral priority levels.
pub fn set_priority_weight_hook(hook: PriorityWeightHook) {
    *PRIORITY_WEIGHT_HOOK.lock() = Some(hook);
}

/// Remove the installed scheduler weight mapping and restore the default one.
pub fn clear_priority_weight_hook() {
    *PRIORITY_WEIGHT_HOOK.lock() = None;
}

/// Default neutral weight mapping for `priority`.
///
/// The policy is local to this scheduler: each level below the default adds a
/// fixed quantum and each level above subtracts one, so weights decrease
/// monotonically with the priority level and stay positive across the scale.
pub const fn default_weight_for_priority(priority: u8) -> u32 {
    let level = if priority >= PRIORITY_LEVELS {
        PRIORITY_LEVELS - 1
    } else {
        priority
    };
    if level <= DEFAULT_PRIORITY_LEVEL {
        DEFAULT_WEIGHT + (DEFAULT_PRIORITY_LEVEL - level) as u32 * 64
    } else {
        DEFAULT_WEIGHT - (level - DEFAULT_PRIORITY_LEVEL) as u32 * 32
    }
}

/// Scheduling weight of neutral priority `priority`.
///
/// Uses the installed ABI hook when present, otherwise the neutral default
/// mapping.
pub fn weight_for_priority(priority: u8) -> u32 {
    match *PRIORITY_WEIGHT_HOOK.lock() {
        Some(hook) => hook(priority),
        None => default_weight_for_priority(priority),
    }
}

/// Virtual runtime charged for `ticks` at `weight`.
///
/// The result saturates at `u64::MAX` and is at least one when `ticks > 0` and
/// `weight > 0`, so a heavy task still ages. A zero weight is treated as one
/// for the division to stay defined; it produces the unweighted delta.
pub fn vruntime_delta(ticks: u64, weight: u32) -> u64 {
    if ticks == 0 {
        return 0;
    }
    let numerator = ticks as u128 * DEFAULT_WEIGHT as u128;
    let delta = numerator / weight.max(1) as u128;
    let delta = delta.min(u64::MAX as u128) as u64;
    if weight > 0 { delta.max(1) } else { delta }
}

/// Add the virtual runtime of `ticks` at `weight` to `vruntime`.
pub fn advance(vruntime: u64, ticks: u64, weight: u32) -> u64 {
    vruntime.saturating_add(vruntime_delta(ticks, weight))
}

/// Pick the `Runnable` entry with the smallest `(vruntime, index)`.
///
/// Only `Runnable` states are eligible, so a caller that wants the current
/// task to compete must mark it `Runnable` first; `Running`, `Blocked`,
/// `Sleeping`, `Zombie` and `Dead` entries are skipped. The current task is
/// included when it is `Runnable`, but `current` does not influence the
/// ordering: ties go to the lowest index and the caller decides whether a win
/// by the current slot should skip the context switch. `vruntimes` is parallel
/// to `states`; entries without a vruntime are ignored, and an empty or
/// all-ineligible input returns `None`.
pub fn pick_next(states: &[TaskState], vruntimes: &[u64], current: usize) -> Option<usize> {
    let _ = current;
    let mut best: Option<(u64, usize)> = None;
    for (index, state) in states.iter().enumerate() {
        if *state != TaskState::Runnable {
            continue;
        }
        let Some(&vruntime) = vruntimes.get(index) else {
            continue;
        };
        let candidate = (vruntime, index);
        if best.is_none_or(|best| candidate < best) {
            best = Some(candidate);
        }
    }
    best.map(|(_, index)| index)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernel_core::task::TaskState::*;

    static WEIGHT_HOOK_TEST_LOCK: SpinLock<()> = SpinLock::new(());

    fn test_weight(priority: u8) -> u32 {
        10_000u32.saturating_sub(u32::from(priority) * 100)
    }

    #[test]
    fn kna1_neutral_scheduler_defaults_are_explicit_contract() {
        assert_eq!(DEFAULT_WEIGHT, 1024);
        assert_eq!(PRIORITY_LEVELS, 40);
        assert_eq!(DEFAULT_PRIORITY_LEVEL, 20);
        assert_eq!(
            default_weight_for_priority(DEFAULT_PRIORITY_LEVEL),
            DEFAULT_WEIGHT
        );
        assert_eq!(default_weight_for_priority(0), 2304);
        assert_eq!(default_weight_for_priority(PRIORITY_LEVELS - 1), 416);
        assert_eq!(
            default_weight_for_priority(PRIORITY_LEVELS),
            default_weight_for_priority(PRIORITY_LEVELS - 1)
        );
        assert_eq!(
            default_weight_for_priority(u8::MAX),
            default_weight_for_priority(PRIORITY_LEVELS - 1)
        );
        assert_eq!(vruntime_delta(1, DEFAULT_WEIGHT), 1);
        assert_eq!(vruntime_delta(10, 0), 10 * DEFAULT_WEIGHT as u64);
    }

    #[test]
    fn default_weight_mapping_is_documented_and_monotonic() {
        assert_eq!(weight_for_priority(DEFAULT_PRIORITY_LEVEL), DEFAULT_WEIGHT);
        assert_eq!(weight_for_priority(0), 2304);
        assert_eq!(weight_for_priority(10), 1664);
        assert_eq!(weight_for_priority(19), 1088);
        assert_eq!(weight_for_priority(21), 992);
        assert_eq!(weight_for_priority(30), 704);
        assert_eq!(weight_for_priority(39), 416);
    }

    #[test]
    fn default_weight_decreases_with_priority_and_clamps() {
        for level in 0..PRIORITY_LEVELS - 1 {
            assert!(
                default_weight_for_priority(level) > default_weight_for_priority(level + 1),
                "weight must decrease at level {level}"
            );
        }
        assert_eq!(
            default_weight_for_priority(PRIORITY_LEVELS),
            default_weight_for_priority(PRIORITY_LEVELS - 1)
        );
        assert_eq!(
            default_weight_for_priority(u8::MAX),
            default_weight_for_priority(PRIORITY_LEVELS - 1)
        );
        assert_eq!(
            weight_for_priority(PRIORITY_LEVELS),
            weight_for_priority(39)
        );
        assert_eq!(weight_for_priority(u8::MAX), weight_for_priority(39));
    }

    #[test]
    fn priority_weight_hook_overrides_and_clears() {
        let _guard = WEIGHT_HOOK_TEST_LOCK.lock();
        clear_priority_weight_hook();
        set_priority_weight_hook(test_weight);
        assert_eq!(weight_for_priority(0), 10_000);
        assert_eq!(weight_for_priority(5), 9_500);
        clear_priority_weight_hook();
        assert_eq!(weight_for_priority(5), default_weight_for_priority(5));
    }

    #[test]
    fn delta_scales_inversely_with_weight() {
        assert_eq!(vruntime_delta(10, DEFAULT_WEIGHT), 10);
        assert_eq!(vruntime_delta(10, 2 * DEFAULT_WEIGHT), 5);
        assert_eq!(vruntime_delta(10, DEFAULT_WEIGHT / 2), 20);
        assert_eq!(vruntime_delta(100, default_weight_for_priority(0)), 44);
        assert_eq!(vruntime_delta(100, default_weight_for_priority(39)), 246);
    }

    #[test]
    fn delta_has_a_floor_and_handles_edge_weights() {
        // A one-tick quantum on an extremely heavy task still ages by one.
        assert_eq!(vruntime_delta(1, u32::MAX), 1);
        assert_eq!(vruntime_delta(0, DEFAULT_WEIGHT), 0);
        assert_eq!(vruntime_delta(0, 0), 0);
        // Weight zero must not divide by zero; it behaves as weight one.
        assert_eq!(vruntime_delta(3, 0), 3 * DEFAULT_WEIGHT as u64);
    }

    #[test]
    fn delta_saturates_instead_of_overflowing() {
        assert_eq!(vruntime_delta(u64::MAX, 1), u64::MAX);
        assert_eq!(vruntime_delta(u64::MAX, DEFAULT_WEIGHT), u64::MAX);
        assert_eq!(
            vruntime_delta(u64::MAX / DEFAULT_WEIGHT as u64, DEFAULT_WEIGHT),
            u64::MAX / DEFAULT_WEIGHT as u64
        );
    }

    #[test]
    fn advance_adds_and_saturates() {
        assert_eq!(advance(0, 1, DEFAULT_WEIGHT), 1);
        assert_eq!(advance(7, 3, DEFAULT_WEIGHT), 10);
        assert_eq!(advance(u64::MAX - 1, 10, DEFAULT_WEIGHT), u64::MAX);
        assert_eq!(advance(u64::MAX, 0, DEFAULT_WEIGHT), u64::MAX);
    }

    #[test]
    fn pick_next_returns_none_without_candidates() {
        assert_eq!(pick_next(&[], &[], 0), None);
        assert_eq!(
            pick_next(&[Blocked, Sleeping, Zombie, Dead], &[0, 0, 0, 0], 0),
            None
        );
        // A parallel array that is too short leaves the state ineligible.
        assert_eq!(pick_next(&[Runnable], &[], 0), None);
    }

    #[test]
    fn pick_next_prefers_the_smallest_vruntime() {
        let states = [Runnable, Runnable, Runnable];
        assert_eq!(pick_next(&states, &[9, 3, 7], 0), Some(1));
        assert_eq!(pick_next(&states, &[9, 3, 1], 2), Some(2));
        // The current task competes only when it is Runnable.
        assert_eq!(pick_next(&[Running, Runnable], &[0, 5], 0), Some(1));
        assert_eq!(
            pick_next(&[Runnable, Blocked, Runnable], &[4, 0, 2], 1),
            Some(2)
        );
    }

    #[test]
    fn pick_next_ties_are_stable_by_index() {
        let states = [Runnable, Runnable, Runnable];
        assert_eq!(pick_next(&states, &[5, 5, 9], 2), Some(0));
        assert_eq!(pick_next(&states, &[9, 5, 5], 2), Some(1));
        assert_eq!(pick_next(&states, &[5, 5, 5], 1), Some(0));
    }

    #[test]
    fn equal_weights_alternate_after_charging_a_tick() {
        let states = [Runnable, Runnable];
        let mut vruntimes = [0, 0];
        let first = pick_next(&states, &vruntimes, 0).unwrap();
        assert_eq!(first, 0);
        vruntimes[first] = advance(vruntimes[first], 1, DEFAULT_WEIGHT);
        assert_eq!(pick_next(&states, &vruntimes, first), Some(1));
        vruntimes[1] = advance(vruntimes[1], 1, DEFAULT_WEIGHT);
        assert_eq!(pick_next(&states, &vruntimes, 1), Some(0));
    }

    #[test]
    fn different_weights_age_at_different_rates() {
        let light = vruntime_delta(10, weight_for_priority(30));
        let heavy = vruntime_delta(10, weight_for_priority(10));
        assert!(heavy < light);
        assert_eq!(advance(0, 10, weight_for_priority(10)), heavy);
    }
}
