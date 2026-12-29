//! Kernel log ring buffer captured from the console.
//!
//! The service stores complete kernel console lines in a fixed ring of records
//! with a sequence number, a monotonic boot timestamp and an opaque priority
//! tag. It defines no userspace device node, device numbers, plain-text prefix
//! or wire layout: the active ABI personality formats records and exposes its
//! own device and filesystem views on top of this ring.
//!
//! Every line written to the kernel console with a `kernel:` prefix is
//! captured into the ring (no allocation in the console write path). The
//! userland console mirror shares the same `KernelConsole`, so lines that do
//! not start with `kernel:` are discarded until the next newline instead of
//! polluting the kernel log with getty and login prompts.

use alloc::vec::Vec;

use kernel_core::arch::monotonic_nanos;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

/// Record ring capacity. Boot emits roughly 100 lines; 256 keeps headroom for
/// runtime messages while staying small in BSS.
const MAX_RECORDS: usize = 256;
/// Maximum stored message bytes per record.
pub const MAX_MESSAGE: usize = 256;
/// Prefix accepted as a kernel log line on the console.
const KERNEL_PREFIX: &[u8] = b"kernel:";
/// Default priority tag stored with captured kernel console lines.
pub const DEFAULT_PRIORITY: u16 = 6;

/// Immutable snapshot of one stored log record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogRecord {
    /// Monotonic record sequence number.
    pub seq: u64,
    /// Monotonic boot timestamp in nanoseconds.
    pub timestamp_ns: u64,
    /// Opaque caller priority tag mapped by the active ABI personality.
    pub priority: u16,
    len: u16,
    text: [u8; MAX_MESSAGE],
}

impl LogRecord {
    /// Stored message bytes without any prefix or trailing newline.
    pub fn text(&self) -> &[u8] {
        &self.text[..usize::from(self.len)]
    }

    /// Number of valid message bytes.
    pub const fn text_len(&self) -> u16 {
        self.len
    }
}

const EMPTY_RECORD: LogRecord = LogRecord {
    seq: 0,
    timestamp_ns: 0,
    priority: DEFAULT_PRIORITY,
    len: 0,
    text: [0; MAX_MESSAGE],
};

struct LogState {
    records: [LogRecord; MAX_RECORDS],
    head: usize,
    count: usize,
    next_seq: u64,
    partial: [u8; MAX_MESSAGE],
    partial_len: usize,
    discard: bool,
}

impl LogState {
    const fn new() -> Self {
        Self {
            records: [EMPTY_RECORD; MAX_RECORDS],
            head: 0,
            count: 0,
            next_seq: 0,
            partial: [0; MAX_MESSAGE],
            partial_len: 0,
            discard: false,
        }
    }
}

static KLOG: SpinLock<LogState> = SpinLock::new(LogState::new());

/// Append one complete record to `state`, overwriting the oldest when full.
fn push_locked(state: &mut LogState, priority: u16, text: &[u8], now_ns: u64) -> u64 {
    let len = text.len().min(MAX_MESSAGE);
    let mut record = EMPTY_RECORD;
    record.seq = state.next_seq;
    record.timestamp_ns = now_ns;
    record.priority = priority;
    record.len = len as u16;
    record.text[..len].copy_from_slice(&text[..len]);
    let seq = record.seq;
    state.next_seq = state.next_seq.wrapping_add(1);
    if state.count < MAX_RECORDS {
        let index = (state.head + state.count) % MAX_RECORDS;
        state.records[index] = record;
        state.count += 1;
    } else {
        state.records[state.head] = record;
        state.head = (state.head + 1) % MAX_RECORDS;
    }
    seq
}

/// Whether `state` has a record with sequence `cursor` or newer.
fn has_unread_locked(state: &LogState, cursor: u64) -> bool {
    if state.count == 0 {
        return false;
    }
    let oldest_index = state.head;
    let newest_index = (state.head + state.count - 1) % MAX_RECORDS;
    let oldest = state.records[oldest_index].seq;
    let newest = state.records[newest_index].seq;
    let effective = cursor.max(oldest);
    effective <= newest
}

/// Oldest sequence number still present in the ring.
pub fn oldest_seq() -> u64 {
    let state = KLOG.lock();
    if state.count == 0 {
        state.next_seq
    } else {
        state.records[state.head].seq
    }
}

/// Whether a reader at `cursor` has unread records.
pub fn has_unread(cursor: u64) -> bool {
    let state = KLOG.lock();
    has_unread_locked(&state, cursor)
}

/// Capture console bytes into the kernel log ring.
///
/// Only complete lines beginning with `kernel:` are stored. The userland
/// console mirror shares `KernelConsole`, so lines from getty or systemd are
/// discarded until the next newline.
pub fn capture(bytes: &[u8]) {
    let Some(mut state) = KLOG.try_lock() else {
        return;
    };
    let now_ns = monotonic_nanos();
    let mut pushed = false;
    for &byte in bytes {
        if state.discard {
            if byte == b'\n' {
                state.discard = false;
                state.partial_len = 0;
            }
            continue;
        }
        if state.partial_len == 0 {
            if byte == b'\n' || byte == b'\r' {
                continue;
            }
            if byte == KERNEL_PREFIX[0] {
                state.partial[0] = byte;
                state.partial_len = 1;
            } else {
                state.discard = true;
            }
            continue;
        }
        if byte == b'\n' {
            if state.partial_len >= KERNEL_PREFIX.len()
                && &state.partial[..KERNEL_PREFIX.len()] == KERNEL_PREFIX
            {
                let start = if state.partial_len > KERNEL_PREFIX.len()
                    && state.partial[KERNEL_PREFIX.len()] == b' '
                {
                    KERNEL_PREFIX.len() + 1
                } else {
                    KERNEL_PREFIX.len()
                };
                let len = state.partial_len;
                if start < len {
                    let mut line = [0u8; MAX_MESSAGE];
                    line[..len - start].copy_from_slice(&state.partial[start..len]);
                    push_locked(&mut state, DEFAULT_PRIORITY, &line[..len - start], now_ns);
                    pushed = true;
                }
            }
            state.partial_len = 0;
            continue;
        }
        if byte == b'\r' {
            continue;
        }
        if state.partial_len < KERNEL_PREFIX.len() && byte != KERNEL_PREFIX[state.partial_len] {
            state.partial_len = 0;
            state.discard = true;
            continue;
        }
        if state.partial_len < MAX_MESSAGE {
            let index = state.partial_len;
            state.partial[index] = byte;
            state.partial_len = index + 1;
        } else {
            state.partial_len = 0;
            state.discard = true;
        }
    }
    drop(state);
    if pushed {
        crate::process::wake_poll_waiters();
    }
}

/// Append one already-decoded record and wake log pollers.
///
/// `priority` is an opaque tag; ABI personalities parse and validate their own
/// wire priority syntax before calling this function. Returns the new sequence
/// number.
pub fn push(priority: u16, text: &[u8]) -> u64 {
    let now_ns = monotonic_nanos();
    let seq = {
        let mut state = KLOG.lock();
        push_locked(&mut state, priority, text, now_ns)
    };
    crate::process::wake_poll_waiters();
    seq
}

/// Peek the record at `cursor`, returning it and the next cursor.
///
/// A cursor older than the oldest retained record advances to the oldest
/// record; a cursor past the newest record reports [`KernelError::WouldBlock`].
/// An empty ring also reports [`KernelError::WouldBlock`].
pub fn record_at(cursor: u64) -> KernelResult<(LogRecord, u64)> {
    let state = KLOG.lock();
    if state.count == 0 {
        return Err(KernelError::WouldBlock);
    }
    let oldest = state.records[state.head].seq;
    let newest = state.records[(state.head + state.count - 1) % MAX_RECORDS].seq;
    let cursor = cursor.max(oldest);
    if cursor > newest {
        return Err(KernelError::WouldBlock);
    }
    let offset = usize::try_from(cursor - oldest).unwrap_or(0);
    let index = (state.head + offset) % MAX_RECORDS;
    let record = state.records[index];
    Ok((record, record.seq.wrapping_add(1)))
}

/// Snapshot every retained record in chronological order.
pub fn snapshot() -> Vec<LogRecord> {
    let state = KLOG.lock();
    let mut records = Vec::with_capacity(state.count);
    for offset in 0..state.count {
        let index = (state.head + offset) % MAX_RECORDS;
        records.push(state.records[index]);
    }
    records
}

/// Logical size of the kernel log buffer in bytes.
pub fn buffer_size() -> u64 {
    (MAX_RECORDS * (MAX_MESSAGE + 1)) as u64
}

/// Drop every stored record; the sequence counter keeps increasing.
pub fn clear() {
    let mut state = KLOG.lock();
    state.records = [EMPTY_RECORD; MAX_RECORDS];
    state.head = 0;
    state.count = 0;
    state.partial_len = 0;
    state.discard = false;
}

/// Clear the ring and sequence counter for host tests.
#[cfg(any(test, feature = "test-support"))]
pub fn reset_for_tests() {
    let mut state = KLOG.lock();
    state.records = [EMPTY_RECORD; MAX_RECORDS];
    state.head = 0;
    state.count = 0;
    state.next_seq = 0;
    state.partial = [0; MAX_MESSAGE];
    state.partial_len = 0;
    state.discard = false;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lock() -> kernel_core::sync::SpinLockGuard<'static, ()> {
        static LOCK: SpinLock<()> = SpinLock::new(());
        LOCK.lock()
    }

    #[test]
    fn capture_stores_only_complete_kernel_lines() {
        let _guard = lock();
        reset_for_tests();
        capture(b"kernel: hello");
        assert!(snapshot().is_empty());
        capture(b" world\n");
        let records = snapshot();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].text(), b"hello world");
        assert_eq!(records[0].priority, DEFAULT_PRIORITY);
        capture(b"getty prompt");
        capture(b"\nkernel: second\n");
        let records = snapshot();
        assert_eq!(records.len(), 2);
        assert_eq!(records[1].text(), b"second");
        assert_eq!(records[0].seq + 1, records[1].seq);
        reset_for_tests();
    }

    #[test]
    fn record_cursor_clamps_and_reports_would_block() {
        let _guard = lock();
        reset_for_tests();
        assert_eq!(record_at(0), Err(KernelError::WouldBlock));
        let first = push(6, b"first");
        let second = push(6, b"second");
        assert_eq!(first, 0);
        assert_eq!(second, 1);
        assert!(has_unread(0));
        assert!(has_unread(second));
        let (record, next) = record_at(0).expect("first record");
        assert_eq!(record.seq, first);
        assert_eq!(record.text(), b"first");
        assert_eq!(next, second);
        let (record, next) = record_at(next).expect("second record");
        assert_eq!(record.seq, second);
        assert_eq!(record.text(), b"second");
        assert_eq!(record_at(next), Err(KernelError::WouldBlock));
        assert!(!has_unread(next));
        // Advancing past the newest record is idle, not an error.
        assert_eq!(record_at(next + 10), Err(KernelError::WouldBlock));
        reset_for_tests();
    }

    #[test]
    fn ring_overwrites_oldest_and_clamps_stale_cursors() {
        let _guard = lock();
        reset_for_tests();
        for index in 0..(MAX_RECORDS + 2) {
            let line = [b'a' + (index % 26) as u8];
            push(6, &line);
        }
        let records = snapshot();
        assert_eq!(records.len(), MAX_RECORDS);
        assert_eq!(records[0].seq, 2);
        assert_eq!(records[MAX_RECORDS - 1].seq, MAX_RECORDS as u64 + 1);
        assert_eq!(oldest_seq(), 2);
        let (record, next) = record_at(0).expect("clamped cursor");
        assert_eq!(record.seq, 2);
        assert_eq!(next, 3);
        // A cursor before the retained window is clamped, not an error.
        let (record, _) = record_at(1).expect("clamped cursor inside history");
        assert_eq!(record.seq, 2);
        reset_for_tests();
    }

    #[test]
    fn clear_keeps_the_sequence_counter() {
        let _guard = lock();
        reset_for_tests();
        let first = push(6, b"line");
        assert_eq!(oldest_seq(), first);
        clear();
        assert!(snapshot().is_empty());
        assert!(!has_unread(0));
        assert_eq!(oldest_seq(), first + 1);
        let second = push(6, b"next");
        assert_eq!(second, first + 1);
        assert_eq!(record_at(second).expect("next record").0.text(), b"next");
        reset_for_tests();
    }

    #[test]
    fn timestamp_and_priority_are_preserved() {
        let _guard = lock();
        reset_for_tests();
        let before = monotonic_nanos();
        let seq = push(14, b"user: hi");
        let after = monotonic_nanos();
        let records = snapshot();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].seq, seq);
        assert_eq!(records[0].priority, 14);
        assert_eq!(records[0].text_len(), 8);
        assert!(records[0].timestamp_ns >= before);
        assert!(records[0].timestamp_ns <= after);
        reset_for_tests();
    }
}
