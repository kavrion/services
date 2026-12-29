//! Bootstrap heap statistics provider shared with view formatters.

use kernel_core::sync::SpinLock;

type HeapStatsHook = fn() -> (u64, u64);
static HEAP_STATS_HOOK: SpinLock<Option<HeapStatsHook>> = SpinLock::new(None);

/// Register the bootstrap allocator's heap statistics provider.
pub fn set_heap_stats_hook(hook: fn() -> (u64, u64)) {
    *HEAP_STATS_HOOK.lock() = Some(hook);
}

/// Current `(free_bytes, largest_block_bytes)` heap statistics snapshot.
pub fn heap_stats() -> (u64, u64) {
    let hook = *HEAP_STATS_HOOK.lock();
    hook.map_or((0, 0), |provider| provider())
}
