//! Early kernel console and the shared terminal state.
//!
//! The serial line is the only terminal: every console descriptor and the
//! devtmpfs `console`/`tty` nodes report the same neutral [`TerminalConfig`]
//! and [`WindowSize`]. The Linux `termios`/`winsize` encoding and numeric
//! ioctl values live in the `abi-linux` personality.

pub mod keymap;
pub mod klog;
#[cfg(test)]
mod pty_tests;
pub mod terminal;

pub use terminal::{
    ControlChar, ControlChars, FlushQueue, InputFlags, LocalFlags, OutputFlags, TerminalConfig,
    WindowSize,
};

use kernel_core::console::Console;
use kernel_core::sync::SpinLock;

/// Map one terminal input byte to the internal event it generates.
///
/// `local.signals` enables the translation. `Ctrl-Z` yields the terminal stop
/// event, which parks the foreground group until a continue event.
pub fn isig_signal(config: &TerminalConfig, byte: u8) -> Option<u64> {
    if !config.local.signals || byte == 0 {
        return None;
    }
    if byte == config.control.interrupt {
        Some(crate::signals::INTERRUPT)
    } else if byte == config.control.quit {
        Some(crate::signals::QUIT)
    } else if byte == config.control.suspend {
        Some(crate::signals::TSTP)
    } else {
        None
    }
}

/// Default terminal configuration of the serial console.
pub const fn default_terminal_config() -> TerminalConfig {
    TerminalConfig::console_default()
}

/// Default window size reported by the console.
pub const DEFAULT_WINDOW_SIZE: WindowSize = WindowSize::DEFAULT;

/// Foreground process group of PID 1's session at boot.
pub const INITIAL_CONSOLE_PGRP: i32 = 1;
/// Session ID of PID 1's session at boot.
pub const INITIAL_CONSOLE_SID: i32 = 1;

struct ConsoleState {
    config: TerminalConfig,
    window_size: WindowSize,
    pgrp: i32,
    sid: i32,
    vt_active: u16,
    vt_graphics: bool,
    vt_kbmode: u32,
    vt_mode: [u8; 8],
}

impl ConsoleState {
    const fn new() -> Self {
        Self {
            config: default_terminal_config(),
            window_size: DEFAULT_WINDOW_SIZE,
            pgrp: INITIAL_CONSOLE_PGRP,
            sid: INITIAL_CONSOLE_SID,
            vt_active: 1,
            vt_graphics: false,
            vt_kbmode: 0,
            vt_mode: [0; 8],
        }
    }
}

static CONSOLE_STATE: SpinLock<ConsoleState> = SpinLock::new(ConsoleState::new());

/// Maximum queued bytes from local (evdev) keyboard input.
pub const KEYBOARD_INPUT_CAPACITY: usize = 256;

struct KeyboardInput {
    bytes: [u8; KEYBOARD_INPUT_CAPACITY],
    head: usize,
    len: usize,
}

impl KeyboardInput {
    const fn new() -> Self {
        Self {
            bytes: [0u8; KEYBOARD_INPUT_CAPACITY],
            head: 0,
            len: 0,
        }
    }
}

static KEYBOARD_INPUT: SpinLock<KeyboardInput> = SpinLock::new(KeyboardInput::new());

/// Callback invoked after the active virtual terminal changes.
pub type VtSwitchHook = fn(u16);

static VT_SWITCH_HOOK: SpinLock<Option<VtSwitchHook>> = SpinLock::new(None);

/// Install a hook called with the new active VT number on every switch.
pub fn set_vt_switch_hook(hook: VtSwitchHook) {
    *VT_SWITCH_HOOK.lock() = Some(hook);
}

/// Remove the VT switch hook (used by host tests).
pub fn clear_vt_switch_hook() {
    *VT_SWITCH_HOOK.lock() = None;
}

/// Queue one translated keyboard byte for the foreground console/VT reader.
///
/// Returns `false` when the ring is full; the byte is dropped like a slow
/// serial FIFO overrun and the caller may synthesize `SYN_DROPPED`.
pub fn push_keyboard_input(byte: u8) -> bool {
    push_keyboard_bytes(&[byte])
}

/// Queue translated keyboard bytes atomically for the foreground console/VT
/// reader.
///
/// Returns `false` without queueing anything when the ring cannot hold the
/// whole sequence, so multi-byte escape sequences are never split.
pub fn push_keyboard_bytes(bytes: &[u8]) -> bool {
    let mut queue = KEYBOARD_INPUT.lock();
    if bytes.len() > KEYBOARD_INPUT_CAPACITY - queue.len {
        return false;
    }
    for &byte in bytes {
        let tail = (queue.head + queue.len) % KEYBOARD_INPUT_CAPACITY;
        queue.bytes[tail] = byte;
        queue.len += 1;
    }
    true
}

/// Pop the oldest queued local keyboard byte.
pub fn pop_keyboard_input() -> Option<u8> {
    let mut queue = KEYBOARD_INPUT.lock();
    if queue.len == 0 {
        return None;
    }
    let byte = queue.bytes[queue.head];
    queue.head = (queue.head + 1) % KEYBOARD_INPUT_CAPACITY;
    queue.len -= 1;
    Some(byte)
}

/// Whether local keyboard input has at least one pending byte.
pub fn keyboard_has_input() -> bool {
    KEYBOARD_INPUT.lock().len != 0
}

/// Discard every queued keyboard byte (for example on a VT switch).
pub fn clear_keyboard_input() {
    let mut queue = KEYBOARD_INPUT.lock();
    queue.head = 0;
    queue.len = 0;
}

/// Current terminal configuration of the console.
pub fn console_config() -> TerminalConfig {
    CONSOLE_STATE.lock().config
}

/// Replace the terminal configuration of the console.
pub fn set_console_config(config: TerminalConfig) {
    CONSOLE_STATE.lock().config = config;
}

/// Current window size of the console.
pub fn console_window_size() -> WindowSize {
    CONSOLE_STATE.lock().window_size
}

/// Replace the window size of the console.
pub fn set_console_window_size(window_size: WindowSize) {
    CONSOLE_STATE.lock().window_size = window_size;
}

/// Publish the framebuffer text grid as the console window size.
///
/// Terminals such as the installer TUI query the console geometry to lay out
/// their screen; without this they would keep assuming the 24x80 serial
/// default.
pub fn set_console_framebuffer_size(columns: u32, rows: u32, width: u32, height: u32) {
    let clamp = |value: u32| u16::try_from(value).unwrap_or(u16::MAX);
    CONSOLE_STATE.lock().window_size = WindowSize {
        rows: clamp(rows),
        cols: clamp(columns),
        width_pixels: clamp(width),
        height_pixels: clamp(height),
    };
}

/// Foreground process group of the console.
pub fn console_pgrp() -> i32 {
    CONSOLE_STATE.lock().pgrp
}

/// Replace the foreground process group of the console.
pub fn set_console_pgrp(pgrp: i32) {
    CONSOLE_STATE.lock().pgrp = pgrp;
}

/// Session ID currently associated with the console.
pub fn console_sid() -> i32 {
    CONSOLE_STATE.lock().sid
}

/// Associate the console with a session and foreground process group.
///
/// Unlike a PTY pair the serial console is a singleton shared by the boot
/// aliases (`/dev/console`, `/dev/ttyS0`, `/dev/tty` fallback), so the latest
/// The controlling-terminal update replaces both values directly.
pub fn set_console_controlling_terminal(pgrp: i32, sid: i32) {
    let mut state = CONSOLE_STATE.lock();
    state.pgrp = pgrp;
    state.sid = sid;
}

/// Detach the console from its session and foreground process group.
pub fn clear_console_controlling_terminal() {
    let mut state = CONSOLE_STATE.lock();
    state.pgrp = 0;
    state.sid = 0;
}

pub fn console_vt_active() -> u16 {
    CONSOLE_STATE.lock().vt_active
}

pub fn set_console_vt_active(active: u16) {
    let previous = {
        let mut state = CONSOLE_STATE.lock();
        let previous = state.vt_active;
        state.vt_active = active;
        previous
    };
    if previous != active {
        // Bytes typed for the old VT must not leak into the new session.
        clear_keyboard_input();
        let hook = *VT_SWITCH_HOOK.lock();
        if let Some(hook) = hook {
            hook(active);
        }
    }
}

pub fn console_vt_graphics() -> bool {
    CONSOLE_STATE.lock().vt_graphics
}

pub fn set_console_vt_graphics(graphics: bool) {
    CONSOLE_STATE.lock().vt_graphics = graphics;
}

pub fn console_kbmode() -> u32 {
    CONSOLE_STATE.lock().vt_kbmode
}

pub fn set_console_kbmode(mode: u32) {
    CONSOLE_STATE.lock().vt_kbmode = mode;
}

pub fn console_vt_mode() -> [u8; 8] {
    CONSOLE_STATE.lock().vt_mode
}

pub fn set_console_vt_mode(mode: [u8; 8]) {
    CONSOLE_STATE.lock().vt_mode = mode;
}

/// Restore the boot terminal state. Used by host tests.
#[cfg(any(test, feature = "test-support"))]
pub fn reset_console_state() {
    *CONSOLE_STATE.lock() = ConsoleState::new();
    clear_keyboard_input();
    clear_vt_switch_hook();
}

/// Serial console (COM1) on x86_64 bare metal; no-op on the host.
pub struct SerialConsole;

#[cfg(all(target_arch = "x86_64", not(any(test, feature = "test-support"))))]
static SERIAL_LOCK: SpinLock<()> = SpinLock::new(());

impl Console for SerialConsole {
    fn write(&self, bytes: &[u8]) {
        #[cfg(all(target_arch = "x86_64", not(any(test, feature = "test-support"))))]
        {
            let _guard = SERIAL_LOCK.try_lock();
            for &byte in bytes {
                let mut ready = false;
                for _ in 0..100_000 {
                    let status: u8;
                    // SAFETY: COM1 line status register is reserved for the
                    // kernel console.
                    unsafe {
                        core::arch::asm!(
                            "in al, dx",
                            out("al") status,
                            in("dx") 0x3fdu16,
                            options(nomem, nostack, preserves_flags)
                        );
                    }
                    if status & 0x20 != 0 {
                        ready = true;
                        break;
                    }
                }
                if !ready {
                    continue;
                }
                // SAFETY: COM1 is reserved for the kernel console. The port is
                // only written before/while the serial device is initialized.
                unsafe {
                    core::arch::asm!(
                        "out dx, al",
                        in("dx") 0x3f8u16,
                        in("al") byte,
                        options(nomem, nostack, preserves_flags)
                    );
                }
            }
        }
        #[cfg(not(all(target_arch = "x86_64", not(any(test, feature = "test-support")))))]
        {
            let _ = bytes;
        }
    }
}

/// Global console: serial first, then a best-effort framebuffer mirror.
///
/// The serial sink is written synchronously and always completes before the
/// framebuffer path runs, so boot logs, panic output and syscall payloads keep
/// their byte order on COM1 even when the mirror is busy or disabled. The
/// mirror uses a non-blocking lock and never feeds back into this console.
pub struct KernelConsole;

impl Console for KernelConsole {
    fn write(&self, bytes: &[u8]) {
        SerialConsole.write(bytes);
        crate::gfx::fbcon::write(bytes);
        klog::capture(bytes);
    }
}

impl KernelConsole {
    pub fn write_u64(&self, value: u64) {
        write_u64(value);
    }

    pub fn write_hex(&self, value: u64) {
        write_hex(value);
    }
}

/// Global early console.
pub static EARLY_CONSOLE: KernelConsole = KernelConsole;

/// Write an unsigned decimal integer to `console`.
fn write_u64_to(console: &impl Console, mut value: u64) {
    if value == 0 {
        console.write(b"0");
        return;
    }
    let mut buffer = [0u8; 20];
    let mut index = buffer.len();
    while value > 0 {
        index -= 1;
        buffer[index] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    console.write(&buffer[index..]);
}

/// Write a 64-bit value as `0x` followed by 16 hex digits to `console`.
fn write_hex_to(console: &impl Console, value: u64) {
    console.write(b"0x");
    let mut buffer = [0u8; 16];
    for (index, slot) in buffer.iter_mut().enumerate() {
        let nibble = ((value >> ((15 - index) * 4)) & 0xf) as u8;
        *slot = match nibble {
            0..=9 => b'0' + nibble,
            _ => b'a' + (nibble - 10),
        };
    }
    console.write(&buffer);
}

/// Write an unsigned decimal integer to the global console.
pub fn write_u64(value: u64) {
    write_u64_to(&EARLY_CONSOLE, value);
}

/// Write a 64-bit value as `0x` followed by 16 hex digits to the global console.
pub fn write_hex(value: u64) {
    write_hex_to(&EARLY_CONSOLE, value);
}

impl SerialConsole {
    /// Write a decimal integer to this serial sink only.
    pub fn write_u64(&self, value: u64) {
        write_u64_to(self, value);
    }

    /// Write a hex value to this serial sink only.
    pub fn write_hex(&self, value: u64) {
        write_hex_to(self, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn console_state_starts_like_a_canonical_tty() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        reset_console_state();

        let config = console_config();
        assert!(config.input.cr_to_nl);
        assert!(config.output.postprocess);
        assert!(!config.output.nl_to_cr_nl);
        assert!(config.local.signals);
        assert!(config.local.canonical);
        assert!(config.local.echo);
        assert!(config.local.echo_erase);
        assert!(config.local.echo_kill);
        assert!(config.local.extended);
        assert_eq!(config.control.min, 1);
        assert_eq!(config.control.time, 0);
        assert_eq!(console_window_size(), DEFAULT_WINDOW_SIZE);
        assert_eq!(console_pgrp(), INITIAL_CONSOLE_PGRP);
        assert_eq!(console_sid(), INITIAL_CONSOLE_SID);
    }

    #[test]
    fn isig_maps_control_bytes_only_when_enabled() {
        let mut config = default_terminal_config();
        assert_eq!(
            isig_signal(&config, config.control.interrupt),
            Some(crate::signals::INTERRUPT)
        );
        assert_eq!(
            isig_signal(&config, config.control.quit),
            Some(crate::signals::QUIT)
        );
        assert_eq!(
            isig_signal(&config, config.control.suspend),
            Some(crate::signals::TSTP)
        );
        assert_eq!(isig_signal(&config, b'a'), None);
        assert_eq!(isig_signal(&config, 0), None);

        config.local.signals = false;
        assert_eq!(isig_signal(&config, config.control.interrupt), None);
    }

    #[test]
    fn keyboard_queue_and_vt_switch_hook_are_coherent() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        reset_console_state();
        fn record(active: u16) {
            VT_LAST_ACTIVE.store(active, core::sync::atomic::Ordering::Relaxed);
        }
        static VT_LAST_ACTIVE: core::sync::atomic::AtomicU16 =
            core::sync::atomic::AtomicU16::new(0);
        set_vt_switch_hook(record);
        assert!(push_keyboard_input(b'a'));
        assert!(keyboard_has_input());
        assert_eq!(pop_keyboard_input(), Some(b'a'));
        assert!(!keyboard_has_input());
        set_console_vt_active(2);
        assert_eq!(
            VT_LAST_ACTIVE.load(core::sync::atomic::Ordering::Relaxed),
            2
        );
        assert_eq!(console_vt_active(), 2);
        // Switching clears pending bytes for the old VT.
        assert!(push_keyboard_input(b'x'));
        set_console_vt_active(1);
        assert!(!keyboard_has_input());
        reset_console_state();
        assert_eq!(console_vt_active(), 1);
        assert_eq!(
            VT_LAST_ACTIVE.load(core::sync::atomic::Ordering::Relaxed),
            1
        );
    }

    #[test]
    fn keyboard_sequences_are_queued_atomically() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        reset_console_state();
        assert!(push_keyboard_bytes(b"\x1b[A"));
        assert_eq!(pop_keyboard_input(), Some(0x1b));
        assert_eq!(pop_keyboard_input(), Some(b'['));
        assert_eq!(pop_keyboard_input(), Some(b'A'));
        assert_eq!(pop_keyboard_input(), None);

        while push_keyboard_input(b'x') {}
        assert!(!push_keyboard_bytes(b"\x1b[A"));
        for _ in 0..KEYBOARD_INPUT_CAPACITY {
            assert_eq!(pop_keyboard_input(), Some(b'x'));
        }
        assert_eq!(pop_keyboard_input(), None);
        reset_console_state();
    }

    #[test]
    fn terminal_state_roundtrips() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        reset_console_state();

        let mut config = console_config();
        config.local.echo = false;
        set_console_config(config);
        assert!(!console_config().local.echo);

        let window_size = WindowSize {
            rows: 50,
            cols: 132,
            width_pixels: 0,
            height_pixels: 0,
        };
        set_console_window_size(window_size);
        assert_eq!(console_window_size(), window_size);

        set_console_pgrp(7);
        assert_eq!(console_pgrp(), 7);

        set_console_controlling_terminal(11, 12);
        assert_eq!(console_pgrp(), 11);
        assert_eq!(console_sid(), 12);
        clear_console_controlling_terminal();
        assert_eq!(console_pgrp(), 0);
        assert_eq!(console_sid(), 0);

        reset_console_state();
        assert_eq!(console_config(), default_terminal_config());
        assert_eq!(console_pgrp(), INITIAL_CONSOLE_PGRP);
        assert_eq!(console_sid(), INITIAL_CONSOLE_SID);
    }
}
