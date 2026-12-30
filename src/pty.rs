//! Minimal pseudo-terminal pairs for master and slave device paths.
//!
//! A [`PtyPair`] owns two 4 KiB queues: `master -> slave` line-discipline
//! input and `slave -> master` terminal output. The pair also carries its own
//! neutral [`TerminalConfig`], [`WindowSize`], foreground process group and
//! session, so terminals are independent instead of sharing the serial console
//! state.
//!
//! The line discipline implements the subset an interactive shell needs:
//!
//! - Canonical mode buffers bytes until a newline, end-of-file or a flush.
//! - Echo (and echo-erase) copies input back to the master output queue.
//! - Signal mode consumes the configured interrupt, quit and suspend bytes and
//!   queues the matching signal to the pair's process group, falling back to
//!   the caller.
//! - Non-canonical mode delivers bytes immediately.
//! - Output post-processing with newline-to-CRLF turns output newlines into
//!   CRLF for the master side.
//!
//! Pairs are numbered from a small static table. The configured master path
//! allocates the next free number and starts locked; the configured slave
//! prefix opens a slave only while the pair exists and is unlocked. ABI PTY
//! ioctls live in the ABI personality; this module exposes the state they
//! need.
//!
//! Empty and full queues report [`KernelError::WouldBlock`]; the syscall layer
//! maps that to a blocking `Pending::PtyRead`/`PtyWrite` operation or `EAGAIN`
//! for non-blocking descriptors. The controlling terminal is stored per
//! session in `process::tty`, so the configured controlling-terminal path
//! resolves to this slave while the pair is attached. The slave enforces
//! background read/write stop rules and a window-size change raises the
//! window-change event for the foreground group. Writes to a closed peer use
//! `EIO` (POSIX PTY semantics); `EPIPE` is reserved for anonymous pipes.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering};

use kavrion_abi::flags::OpenFlags;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use crate::console::{
    DEFAULT_WINDOW_SIZE, FlushQueue, TerminalConfig, WindowSize, isig_signal as terminal_isig,
};

/// Capacity of each PTY queue and of the canonical edit buffer.
pub const PTY_CAPACITY: usize = 4096;
/// Maximum number of live PTY pairs.
pub const PTY_MAX: usize = 256;

/// Paths intercepted by the descriptor layer before the VFS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PtyPath {
    /// Master device path: allocate a new pair and open its master.
    Master,
    /// Slave device path: open the slave of pair `N`.
    Slave(u32),
}

/// Hook parsing a logical path into a descriptor alias number.
pub type FdAliasHook = fn(&str, u64) -> Option<u64>;

/// Device path aliases recognized by the descriptor layer.
///
/// ABI personalities install their own policy; the neutral default recognizes
/// no aliases so native configurations keep ordinary VFS semantics.
#[derive(Clone, Copy, Debug)]
pub struct DevPathPolicy {
    /// Exact paths that allocate a PTY master.
    pub pty_masters: &'static [&'static str],
    /// Prefix for numbered PTY slave paths (`<prefix><number>`).
    pub pty_slaves: Option<&'static str>,
    /// Exact path selecting the process controlling terminal.
    pub controlling_tty: Option<&'static str>,
    /// Exact descriptor aliases and their descriptor numbers.
    pub stdio_aliases: &'static [(&'static str, u64)],
    /// Prefix for numeric descriptor aliases (`<prefix><number>`).
    pub fd_alias_prefix: Option<&'static str>,
    /// ABI-specific descriptor alias parser for paths outside the prefixes.
    pub extra_fd_alias: Option<FdAliasHook>,
}

/// Neutral device path policy with no aliases.
pub const DEFAULT_DEV_PATH_POLICY: DevPathPolicy = DevPathPolicy {
    pty_masters: &[],
    pty_slaves: None,
    controlling_tty: None,
    stdio_aliases: &[],
    fd_alias_prefix: None,
    extra_fd_alias: None,
};

static DEV_PATH_POLICY: SpinLock<DevPathPolicy> = SpinLock::new(DEFAULT_DEV_PATH_POLICY);

/// Install the device path alias policy used by descriptor opens.
pub fn set_dev_path_policy(policy: DevPathPolicy) {
    *DEV_PATH_POLICY.lock() = policy;
}

/// Restore the neutral default with no device path aliases.
pub fn clear_dev_path_policy() {
    *DEV_PATH_POLICY.lock() = DEFAULT_DEV_PATH_POLICY;
}

/// Snapshot of the active device path policy.
pub fn dev_path_policy() -> DevPathPolicy {
    *DEV_PATH_POLICY.lock()
}

/// Classify an absolute path as a PTY node using the installed policy.
///
/// The check is purely syntactic; existence and the lock flag are checked by
/// [`open_slave`].
pub fn classify_path(path: &str) -> Option<PtyPath> {
    let policy = dev_path_policy();
    if policy.pty_masters.contains(&path) {
        return Some(PtyPath::Master);
    }
    let number = path.strip_prefix(policy.pty_slaves?)?;
    if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    number.parse::<u32>().ok().map(PtyPath::Slave)
}

/// True when `path` is the installed controlling-terminal alias.
pub fn is_controlling_tty(path: &str) -> bool {
    dev_path_policy().controlling_tty == Some(path)
}

/// Resolve a logical descriptor alias using the installed policy.
pub fn parse_fd_alias(logical: &str, current_pid: u64) -> Option<u64> {
    let policy = dev_path_policy();
    if let Some((_, fd)) = policy
        .stdio_aliases
        .iter()
        .find(|(path, _)| *path == logical)
    {
        return Some(*fd);
    }
    if let Some(prefix) = policy.fd_alias_prefix
        && let Some(rest) = logical.strip_prefix(prefix)
        && !rest.is_empty()
        && rest.bytes().all(|byte| byte.is_ascii_digit())
    {
        return rest.parse::<u64>().ok();
    }
    (policy.extra_fd_alias?)(logical, current_pid)
}

/// Express a canonical global path relative to the process's logical root.
///
/// Processes with a logical root prefix keep their descriptor-layer paths as
/// canonical global names such as `<root>/...`. The logical root `/` keeps
/// paths unchanged; paths outside the root return `None`.
pub fn dev_path_in_root<'a>(root: &str, path: &'a str) -> Option<&'a str> {
    if root == "/" {
        return Some(path);
    }
    let rest = path.strip_prefix(root)?;
    rest.starts_with('/').then_some(rest)
}

/// Classify a canonical global path as a PTY node for a process rooted at
/// `root`.
pub fn classify_path_in_root(root: &str, path: &str) -> Option<PtyPath> {
    classify_path(dev_path_in_root(root, path)?)
}

/// Endpoint of a PTY pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PtySide {
    Master,
    Slave,
}

/// Readiness of one endpoint reported by the descriptor readiness layer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PtyReady {
    pub readable: bool,
    pub writable: bool,
    pub hangup: bool,
    pub error: bool,
}

struct PtyState {
    to_slave: VecDeque<u8>,
    to_master: VecDeque<u8>,
    pending: VecDeque<u8>,
    eof_pending: bool,
    config: TerminalConfig,
    window_size: WindowSize,
    pgrp: i32,
    sid: i32,
    locked: bool,
}

impl PtyState {
    fn new() -> Self {
        Self {
            to_slave: VecDeque::with_capacity(PTY_CAPACITY),
            to_master: VecDeque::with_capacity(PTY_CAPACITY),
            pending: VecDeque::with_capacity(PTY_CAPACITY),
            eof_pending: false,
            config: TerminalConfig::pty_default(),
            window_size: DEFAULT_WINDOW_SIZE,
            pgrp: 0,
            sid: 0,
            locked: true,
        }
    }
}

/// Shared state of one pseudo-terminal.
pub struct PtyPair {
    number: usize,
    state: SpinLock<PtyState>,
    master_ends: AtomicUsize,
    slave_ends: AtomicUsize,
    last_signal: AtomicU64,
    last_signal_pgrp: AtomicI32,
}

impl core::fmt::Debug for PtyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PtyPair")
            .field("number", &self.number)
            .finish_non_exhaustive()
    }
}

impl PtyPair {
    pub fn new(number: usize) -> Self {
        Self {
            number,
            state: SpinLock::new(PtyState::new()),
            master_ends: AtomicUsize::new(0),
            slave_ends: AtomicUsize::new(0),
            last_signal: AtomicU64::new(0),
            last_signal_pgrp: AtomicI32::new(0),
        }
    }

    /// Pair number `N`; the descriptor layer reports `ino = N + 1`.
    pub fn number(&self) -> usize {
        self.number
    }

    pub fn config(&self) -> TerminalConfig {
        self.state.lock().config
    }

    /// Replace the terminal configuration.
    ///
    /// Leaving canonical mode makes any partially edited line readable instead
    /// of discarding it; a flush-on-set request additionally calls
    /// [`Self::flush_input`].
    pub fn set_config(&self, config: TerminalConfig) {
        let mut state = self.state.lock();
        let was_canonical = state.config.local.canonical;
        state.config = config;
        if was_canonical && !config.local.canonical {
            while let Some(byte) = state.pending.pop_front() {
                if state.to_slave.len() >= PTY_CAPACITY {
                    state.pending.push_front(byte);
                    break;
                }
                state.to_slave.push_back(byte);
            }
        }
    }

    /// Drop buffered input, the edit buffer and any pending EOF marker.
    pub fn flush_input(&self) {
        let mut state = self.state.lock();
        state.to_slave.clear();
        state.pending.clear();
        state.eof_pending = false;
    }

    /// Drop buffered output waiting for the master to read it.
    pub fn flush_output(&self) {
        self.state.lock().to_master.clear();
    }

    /// Flush the requested queue or both queues.
    pub fn flush(&self, queue: FlushQueue) {
        match queue {
            FlushQueue::Input => self.flush_input(),
            FlushQueue::Output => self.flush_output(),
            FlushQueue::Both => {
                self.flush_input();
                self.flush_output();
            }
        }
    }

    pub fn window_size(&self) -> WindowSize {
        self.state.lock().window_size
    }

    /// Update the window size and report whether it changed.
    pub fn set_window_size(&self, window_size: WindowSize) -> bool {
        let mut state = self.state.lock();
        let changed = !state.window_size.same_dimensions(&window_size);
        state.window_size = window_size;
        changed
    }

    pub fn pgrp(&self) -> i32 {
        self.state.lock().pgrp
    }

    pub fn set_pgrp(&self, pgrp: i32) {
        self.state.lock().pgrp = pgrp;
    }

    pub fn sid(&self) -> i32 {
        self.state.lock().sid
    }

    /// Record this pair as the caller's controlling terminal.
    ///
    /// The kernel has no per-process controlling-terminal pointer yet, so the
    /// pair only stores the foreground group and session. Repeating the call is
    /// a successful update, matching the reduced contract.
    pub fn set_controlling_terminal(&self, pgrp: i32, sid: i32) {
        let mut state = self.state.lock();
        state.pgrp = pgrp;
        state.sid = sid;
    }

    /// Forget the stored controlling terminal.
    pub fn clear_controlling_terminal(&self) {
        let mut state = self.state.lock();
        state.pgrp = 0;
        state.sid = 0;
    }

    pub fn locked(&self) -> bool {
        self.state.lock().locked
    }

    pub fn set_locked(&self, locked: bool) {
        self.state.lock().locked = locked;
    }

    /// Most recent signal generated by the line discipline; `None` before the first one.
    pub fn last_signal(&self) -> Option<u64> {
        let signal = self.last_signal.load(Ordering::Relaxed);
        (signal != 0).then_some(signal)
    }

    /// Process group targeted by the most recent line-discipline signal.
    pub fn last_signal_pgrp(&self) -> i32 {
        self.last_signal_pgrp.load(Ordering::Relaxed)
    }

    /// Read up to `buffer.len()` bytes from the master output queue.
    ///
    /// Returns `Ok(0)` at EOF after every slave end is closed and `WouldBlock`
    /// while a slave is still open and no output is buffered.
    pub fn read_master(&self, buffer: &mut [u8]) -> KernelResult<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let mut state = self.state.lock();
        if state.to_master.is_empty() {
            if self.slave_ends.load(Ordering::Acquire) == 0 {
                return Ok(0);
            }
            return Err(KernelError::WouldBlock);
        }
        let count = buffer.len().min(state.to_master.len());
        for (destination, byte) in buffer[..count]
            .iter_mut()
            .zip(state.to_master.drain(..count))
        {
            *destination = byte;
        }
        Ok(count)
    }

    /// Write `data` to the master side of the line discipline.
    ///
    /// The returned count is a short write when the input queue is full. A
    /// closed slave end reports `EIO`, as Linux does for a detached terminal.
    pub fn write_master(&self, data: &[u8]) -> KernelResult<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        if self.slave_ends.load(Ordering::Acquire) == 0 {
            return Err(KernelError::Io);
        }
        let mut written = 0;
        while written < data.len() {
            let (consumed, signal) = {
                let mut state = self.state.lock();
                process_input(&mut state, &data[written..])
            };
            written += consumed;
            if let Some(signal) = signal {
                self.raise_signal(signal);
            }
            if consumed == 0 {
                return if written == 0 {
                    Err(KernelError::WouldBlock)
                } else {
                    Ok(written)
                };
            }
        }
        Ok(written)
    }

    /// Read up to `buffer.len()` bytes from the slave input queue.
    ///
    /// Canonical mode stops at the first newline (or at the buffer end); the
    /// `VEOF` marker yields a zero-length read. A drained queue with every
    /// master end closed reports `EIO`.
    pub fn read_slave(&self, buffer: &mut [u8]) -> KernelResult<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let mut state = self.state.lock();
        if state.to_slave.is_empty() {
            if state.eof_pending {
                state.eof_pending = false;
                return Ok(0);
            }
            if self.master_ends.load(Ordering::Acquire) == 0 {
                return Err(KernelError::Io);
            }
            return Err(KernelError::WouldBlock);
        }
        let canonical = state.config.local.canonical;
        let count = if canonical {
            match state.to_slave.iter().position(|byte| *byte == b'\n') {
                Some(position) => (position + 1).min(buffer.len()),
                None => buffer.len().min(state.to_slave.len()),
            }
        } else {
            buffer.len().min(state.to_slave.len())
        };
        for (destination, byte) in buffer[..count]
            .iter_mut()
            .zip(state.to_slave.drain(..count))
        {
            *destination = byte;
        }
        Ok(count)
    }

    /// Write `data` to the slave output queue.
    ///
    /// Output post-processing maps `\n` to `\r\n` when newline-to-CRLF is enabled. A
    /// full queue returns a short write; a closed master reports `EIO`.
    pub fn write_slave(&self, data: &[u8]) -> KernelResult<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        if self.master_ends.load(Ordering::Acquire) == 0 {
            return Err(KernelError::Io);
        }
        let mut state = self.state.lock();
        let mut written = 0;
        for byte in data {
            if !queue_output(&mut state, *byte) {
                break;
            }
            written += 1;
        }
        if written == 0 {
            Err(KernelError::WouldBlock)
        } else {
            Ok(written)
        }
    }

    pub fn master_ready(&self) -> PtyReady {
        let state = self.state.lock();
        let slave_open = self.slave_ends.load(Ordering::Acquire) > 0;
        let canonical = state.config.local.canonical;
        let input_full = state.to_slave.len() >= PTY_CAPACITY
            || (canonical && state.pending.len() >= PTY_CAPACITY);
        PtyReady {
            readable: !state.to_master.is_empty() || !slave_open,
            writable: slave_open && !input_full,
            hangup: !slave_open,
            error: !slave_open,
        }
    }

    pub fn slave_ready(&self) -> PtyReady {
        let state = self.state.lock();
        let master_open = self.master_ends.load(Ordering::Acquire) > 0;
        PtyReady {
            readable: !state.to_slave.is_empty() || state.eof_pending || !master_open,
            writable: master_open && state.to_master.len() < PTY_CAPACITY,
            hangup: !master_open,
            error: !master_open,
        }
    }

    fn acquire_end(&self, side: PtySide) {
        match side {
            PtySide::Master => self.master_ends.fetch_add(1, Ordering::AcqRel),
            PtySide::Slave => self.slave_ends.fetch_add(1, Ordering::AcqRel),
        };
    }

    /// Release one end and report whether both sides reached zero.
    fn release_end(&self, side: PtySide) -> bool {
        match side {
            PtySide::Master => self.master_ends.fetch_sub(1, Ordering::AcqRel),
            PtySide::Slave => self.slave_ends.fetch_sub(1, Ordering::AcqRel),
        };
        self.master_ends.load(Ordering::Acquire) == 0
            && self.slave_ends.load(Ordering::Acquire) == 0
    }

    fn raise_signal(&self, signal: u64) {
        let pgrp = self.pgrp();
        self.last_signal.store(signal, Ordering::Relaxed);
        self.last_signal_pgrp.store(pgrp, Ordering::Relaxed);
        if pgrp > 0 && crate::process::send_signal(-i64::from(pgrp), signal).is_ok() {
            return;
        }
        let pid = i64::try_from(crate::process::current_pid()).unwrap_or(1);
        let _ = crate::process::send_signal(pid, signal);
    }
}

/// One open end of a [`PtyPair`].
///
/// The pair keeps per-end access mode and `O_NONBLOCK`; duplicates share the
/// same [`PtyEnd`] because the descriptor object is shared, matching pipes.
pub struct PtyEnd {
    pair: Arc<PtyPair>,
    side: PtySide,
    readable: bool,
    writable: bool,
    nonblock: AtomicBool,
}

impl PtyEnd {
    pub fn master(pair: Arc<PtyPair>, flags: OpenFlags) -> Self {
        Self::new(pair, PtySide::Master, flags)
    }

    pub fn slave(pair: Arc<PtyPair>, flags: OpenFlags) -> Self {
        Self::new(pair, PtySide::Slave, flags)
    }

    fn new(pair: Arc<PtyPair>, side: PtySide, flags: OpenFlags) -> Self {
        pair.acquire_end(side);
        let access = flags.bits() & 0o3;
        Self {
            pair,
            side,
            readable: access != OpenFlags::WRONLY.bits(),
            writable: access != OpenFlags::RDONLY.bits(),
            nonblock: AtomicBool::new(flags.contains(OpenFlags::NONBLOCK)),
        }
    }

    pub fn pair(&self) -> &Arc<PtyPair> {
        &self.pair
    }

    pub fn side(&self) -> PtySide {
        self.side
    }

    pub fn is_master(&self) -> bool {
        self.side == PtySide::Master
    }

    pub fn readable(&self) -> bool {
        self.readable
    }

    pub fn writable(&self) -> bool {
        self.writable
    }

    pub fn nonblock(&self) -> bool {
        self.nonblock.load(Ordering::Relaxed)
    }

    pub fn set_nonblock(&self, nonblock: bool) {
        self.nonblock.store(nonblock, Ordering::Relaxed);
    }

    pub fn read(&self, buffer: &mut [u8]) -> KernelResult<usize> {
        if !self.readable {
            return Err(KernelError::BadHandle);
        }
        self.job_control(false)?;
        match self.side {
            PtySide::Master => self.pair.read_master(buffer),
            PtySide::Slave => self.pair.read_slave(buffer),
        }
    }

    pub fn write(&self, data: &[u8]) -> KernelResult<usize> {
        if !self.writable {
            return Err(KernelError::BadHandle);
        }
        self.job_control(true)?;
        match self.side {
            PtySide::Master => self.pair.write_master(data),
            PtySide::Slave => self.pair.write_slave(data),
        }
    }

    /// Enforce background-process read/write rules on the slave side.
    ///
    /// The background-read stop event is queued for a background reader; the
    /// background-write stop event only when background-write signaling is
    /// enabled. A blocked or
    /// ignored event turns a read into `EIO` and lets a write proceed.
    fn job_control(&self, write: bool) -> KernelResult<()> {
        if self.side != PtySide::Slave {
            return Ok(());
        }
        let (pgrp, sid, tostop) = {
            let state = self.pair.state.lock();
            (
                state.pgrp,
                state.sid,
                state.config.local.background_write_signal,
            )
        };
        if pgrp <= 0 || sid <= 0 {
            return Ok(());
        }
        let current_pgid = i32::try_from(crate::process::current_pgid()).unwrap_or(-1);
        let current_sid = i32::try_from(crate::process::current_sid()).unwrap_or(-1);
        if current_sid != sid || current_pgid == pgrp {
            return Ok(());
        }
        if write && !tostop {
            return Ok(());
        }
        let signal = if write {
            crate::signals::TTOU
        } else {
            crate::signals::TTIN
        };
        if crate::process::signal_blocked_or_ignored(signal) {
            return if write { Ok(()) } else { Err(KernelError::Io) };
        }
        let _ = crate::process::send_signal(-i64::from(pgrp), signal);
        Err(KernelError::Interrupted)
    }

    pub fn ready(&self) -> PtyReady {
        match self.side {
            PtySide::Master => self.pair.master_ready(),
            PtySide::Slave => self.pair.slave_ready(),
        }
    }
}

impl Drop for PtyEnd {
    fn drop(&mut self) {
        let both_closed = self.pair.release_end(self.side);
        // Closing an end changes the peer's readiness (EOF/HUP) and can
        // satisfy a poll/epoll watching either side.
        crate::process::wake_pty_waiters(&self.pair);
        if both_closed {
            release_pair(&self.pair);
        }
    }
}

/// Static pair table; numbers are reused once both ends close.
static PTYS: SpinLock<[Option<Arc<PtyPair>>; PTY_MAX]> = SpinLock::new([const { None }; PTY_MAX]);

/// Allocate and lock a new pair for a configured PTY master path.
pub fn open_master() -> KernelResult<Arc<PtyPair>> {
    let mut table = PTYS.lock();
    let Some(number) = table.iter().position(Option::is_none) else {
        return Err(KernelError::NoMemory);
    };
    let pair = Arc::new(PtyPair::new(number));
    table[number] = Some(Arc::clone(&pair));
    Ok(pair)
}

/// Look up the slave of pair `number` if it exists and is unlocked.
pub fn open_slave(number: u32) -> KernelResult<Arc<PtyPair>> {
    let pair = {
        let index = usize::try_from(number).map_err(|_| KernelError::NotFound)?;
        PTYS.lock()
            .get(index)
            .and_then(Option::as_ref)
            .cloned()
            .ok_or(KernelError::NotFound)?
    };
    if pair.locked() {
        return Err(KernelError::PermissionDenied);
    }
    Ok(pair)
}

fn release_pair(pair: &Arc<PtyPair>) {
    let number = pair.number();
    let removed = {
        let mut table = PTYS.lock();
        let matches = table
            .get(number)
            .and_then(Option::as_ref)
            .is_some_and(|entry| Arc::ptr_eq(entry, pair));
        if matches { table[number].take() } else { None }
    };
    if removed.is_some()
        && let Ok(slave) = u32::try_from(number)
    {
        kernel_fs::devpts::reset_slave_metadata(slave);
    }
    drop(removed);
}

/// Queue one processed output byte, applying output post-processing.
fn queue_output(state: &mut PtyState, byte: u8) -> bool {
    let expand =
        byte == b'\n' && state.config.output.postprocess && state.config.output.nl_to_cr_nl;
    let needed = if expand { 2 } else { 1 };
    if state.to_master.len() + needed > PTY_CAPACITY {
        return false;
    }
    if expand {
        state.to_master.push_back(b'\r');
    }
    state.to_master.push_back(byte);
    true
}

fn echo_byte(state: &mut PtyState, byte: u8) {
    if !state.config.local.echo {
        return;
    }
    let _ = queue_output(state, byte);
}

fn echo_erase(state: &mut PtyState) {
    if !state.config.local.echo {
        return;
    }
    if state.config.local.echo_erase {
        let _ = queue_output(state, 0x08);
        let _ = queue_output(state, b' ');
        let _ = queue_output(state, 0x08);
    } else {
        let _ = queue_output(state, 0x08);
    }
}

fn echo_kill(state: &mut PtyState) {
    if state.config.local.echo && state.config.local.echo_kill {
        let _ = queue_output(state, b'\n');
    }
}

/// Move the canonical edit buffer to the slave queue, optionally adding `\n`.
fn flush_line(state: &mut PtyState, newline: bool) -> bool {
    let extra = usize::from(newline);
    if state.to_slave.len() + state.pending.len() + extra > PTY_CAPACITY {
        return false;
    }
    while let Some(byte) = state.pending.pop_front() {
        state.to_slave.push_back(byte);
    }
    if newline {
        state.to_slave.push_back(b'\n');
    }
    true
}

/// Process `data` bytes with the current line discipline.
///
/// Returns the bytes consumed and at most one signal to queue after the state
/// lock is released. A zero count means the input queue is full.
fn process_input(state: &mut PtyState, data: &[u8]) -> (usize, Option<u64>) {
    let canonical = state.config.local.canonical;
    for (index, raw) in data.iter().enumerate() {
        let byte = if state.config.input.cr_to_nl && *raw == b'\r' {
            b'\n'
        } else {
            *raw
        };
        if let Some(signal) = terminal_isig(&state.config, byte) {
            if canonical {
                state.pending.clear();
            }
            return (index + 1, Some(signal));
        }
        if !canonical {
            if state.to_slave.len() >= PTY_CAPACITY {
                return (index, None);
            }
            state.to_slave.push_back(byte);
            echo_byte(state, byte);
            continue;
        }
        let eof = state.config.control.eof;
        if eof != 0 && byte == eof {
            if state.pending.is_empty() {
                state.eof_pending = true;
            } else if !flush_line(state, false) {
                return (index, None);
            }
        } else if byte == b'\n' {
            if !flush_line(state, true) {
                return (index, None);
            }
            echo_byte(state, byte);
        } else if state.config.control.erase != 0 && byte == state.config.control.erase {
            if state.pending.pop_back().is_some() {
                echo_erase(state);
            }
        } else if state.config.control.kill != 0 && byte == state.config.control.kill {
            state.pending.clear();
            echo_kill(state);
        } else {
            if state.pending.len() >= PTY_CAPACITY {
                return (index, None);
            }
            state.pending.push_back(byte);
            echo_byte(state, byte);
        }
    }
    (data.len(), None)
}

/// Clear the global pair table between host tests.
#[cfg(any(test, feature = "test-support"))]
pub fn reset_for_test() {
    let removed: alloc::vec::Vec<Arc<PtyPair>> = {
        let mut table = PTYS.lock();
        table.iter_mut().filter_map(Option::take).collect()
    };
    drop(removed);
}
