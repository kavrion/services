//! Console line discipline and non-blocking serial/keyboard input.
//!
//! Used by the descriptor layer, VFS devtmpfs console callbacks and pending
//! completion. Host builds have no UART and return an immediate zero read.

#[cfg(all(target_arch = "x86_64", not(any(test, feature = "test-support"))))]
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

/// Result of one non-blocking console read.
#[cfg_attr(
    not(all(target_arch = "x86_64", not(any(test, feature = "test-support")))),
    allow(dead_code)
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsoleReadOutcome {
    /// Bytes copied from the UART.
    Read(usize),
    /// No byte was available; a blocking reader should sleep.
    WouldBlock,
    /// A line-discipline signal byte was consumed.
    Signal(u64),
}

/// Read the serial console for the devtmpfs `console`/`tty` nodes.
///
/// The bare-metal path reads what is immediately available and returns
/// [`KernelError::WouldBlock`] when no byte is ready so `sys_read` can block
/// the task in [`crate::process::Pending::ConsoleRead`] instead of spinning
/// with interrupts disabled. `ISIG` bytes are consumed by the terminal and
/// raise the interrupt (`0x03`), quit (`0x1c`) or terminal-stop (`0x1a`)
/// event for the console foreground process group; the call then fails with
/// [`KernelError::Interrupted`] so the syscall returns `EINTR` and the exit
/// hook delivers the signal. Host builds have no UART and return 0.
pub fn console_read(buffer: &mut [u8]) -> KernelResult<usize> {
    if buffer.is_empty() {
        return Ok(0);
    }
    match console_try_read(buffer) {
        ConsoleReadOutcome::Read(read) => Ok(read),
        ConsoleReadOutcome::WouldBlock => Err(KernelError::WouldBlock),
        ConsoleReadOutcome::Signal(signal) => {
            let _ = crate::process::send_console_signal(signal);
            Err(KernelError::Interrupted)
        }
    }
}

/// Try to read available console bytes without blocking or raising signals.
pub fn console_try_read(buffer: &mut [u8]) -> ConsoleReadOutcome {
    if buffer.is_empty() {
        return ConsoleReadOutcome::Read(0);
    }
    #[cfg(all(target_arch = "x86_64", not(any(test, feature = "test-support"))))]
    {
        use crate::console::{ECHO, ECHOE, ECHOK, ICANON, ICRNL};
        let termios = crate::console::console_termios();
        let mut state = CONSOLE_LINE.lock();
        if termios.c_lflag & ICANON != 0 {
            let mut read = 0usize;
            while read < buffer.len() && state.line_pos < state.line_len {
                buffer[read] = state.line[state.line_pos];
                read += 1;
                state.line_pos += 1;
            }
            if state.line_pos == state.line_len && state.line_len != 0 {
                state.line_len = 0;
                state.line_pos = 0;
            }
            if read != 0 {
                return ConsoleReadOutcome::Read(read);
            }
            while let Some(byte) = console_try_byte() {
                let byte = if termios.c_iflag & ICRNL != 0 && byte == b'\r' {
                    b'\n'
                } else {
                    byte
                };
                if let Some(signal) = crate::console::isig_signal(&termios, byte) {
                    state.edit_len = 0;
                    return ConsoleReadOutcome::Signal(signal);
                }
                match byte {
                    b'\x7f' | b'\x08' => {
                        if state.edit_len != 0 {
                            state.edit_len -= 1;
                            if termios.c_lflag & ECHO != 0 {
                                console_echo(if termios.c_lflag & ECHOE != 0 {
                                    b"\x08 \x08"
                                } else {
                                    b"\x08"
                                });
                            }
                        }
                    }
                    b'\x15' => {
                        state.edit_len = 0;
                        if termios.c_lflag & ECHO != 0 && termios.c_lflag & ECHOK != 0 {
                            console_echo(b"\r\n");
                        }
                    }
                    b'\n' => {
                        if state.edit_len < CONSOLE_LINE_MAX {
                            let index = state.edit_len;
                            state.edit[index] = b'\n';
                            state.edit_len += 1;
                        }
                        let line_len = state.edit_len;
                        let ConsoleLineState { edit, line, .. } = &mut *state;
                        line[..line_len].copy_from_slice(&edit[..line_len]);
                        state.line_len = state.edit_len;
                        state.line_pos = 0;
                        state.edit_len = 0;
                        if termios.c_lflag & ECHO != 0 {
                            console_echo(b"\r\n");
                        }
                        let mut read = 0usize;
                        while read < buffer.len() && state.line_pos < state.line_len {
                            buffer[read] = state.line[state.line_pos];
                            read += 1;
                            state.line_pos += 1;
                        }
                        if state.line_pos == state.line_len {
                            state.line_len = 0;
                            state.line_pos = 0;
                        }
                        return ConsoleReadOutcome::Read(read);
                    }
                    _ => {
                        if state.edit_len < CONSOLE_LINE_MAX {
                            let index = state.edit_len;
                            state.edit[index] = byte;
                            state.edit_len += 1;
                            if termios.c_lflag & ECHO != 0 {
                                console_echo(&[byte]);
                            }
                        }
                    }
                }
            }
            return ConsoleReadOutcome::WouldBlock;
        }
        let mut read = 0;
        while read < buffer.len() {
            let Some(byte) = console_try_byte() else {
                break;
            };
            if let Some(signal) = crate::console::isig_signal(&termios, byte) {
                return ConsoleReadOutcome::Signal(signal);
            }
            if termios.c_lflag & ECHO != 0 {
                console_echo(&[byte]);
            }
            buffer[read] = byte;
            read += 1;
        }
        if read == 0 {
            ConsoleReadOutcome::WouldBlock
        } else {
            ConsoleReadOutcome::Read(read)
        }
    }
    #[cfg(not(all(target_arch = "x86_64", not(any(test, feature = "test-support")))))]
    {
        // Host builds have no UART; tests never reach this path.
        let _ = buffer;
        ConsoleReadOutcome::Read(0)
    }
}

#[cfg(all(target_arch = "x86_64", not(any(test, feature = "test-support"))))]
const CONSOLE_LINE_MAX: usize = 1024;

#[cfg(all(target_arch = "x86_64", not(any(test, feature = "test-support"))))]
struct ConsoleLineState {
    edit: [u8; CONSOLE_LINE_MAX],
    edit_len: usize,
    line: [u8; CONSOLE_LINE_MAX + 1],
    line_len: usize,
    line_pos: usize,
}

#[cfg(all(target_arch = "x86_64", not(any(test, feature = "test-support"))))]
impl ConsoleLineState {
    const fn new() -> Self {
        Self {
            edit: [0; CONSOLE_LINE_MAX],
            edit_len: 0,
            line: [0; CONSOLE_LINE_MAX + 1],
            line_len: 0,
            line_pos: 0,
        }
    }
}

#[cfg(all(target_arch = "x86_64", not(any(test, feature = "test-support"))))]
static CONSOLE_LINE: SpinLock<ConsoleLineState> = SpinLock::new(ConsoleLineState::new());

#[cfg(all(target_arch = "x86_64", not(any(test, feature = "test-support"))))]
fn console_echo(bytes: &[u8]) {
    use kernel_core::console::Console;
    crate::console::EARLY_CONSOLE.write(bytes);
}

/// Read one pending byte from the UART or the local keyboard queue.
#[cfg(all(target_arch = "x86_64", not(any(test, feature = "test-support"))))]
fn console_try_byte() -> Option<u8> {
    uart_try_read().or_else(crate::console::pop_keyboard_input)
}

/// Whether the COM1 receive register or keyboard queue has pending input.
pub fn console_has_input() -> bool {
    #[cfg(all(target_arch = "x86_64", not(any(test, feature = "test-support"))))]
    {
        let status: u8;
        // SAFETY: COM1 LSR is a read-only UART register.
        unsafe {
            core::arch::asm!(
                "in al, dx",
                in("dx") 0x3fdu16,
                out("al") status,
                options(nomem, nostack, preserves_flags)
            );
        }
        status & 1 != 0 || crate::console::keyboard_has_input()
    }
    #[cfg(not(all(target_arch = "x86_64", not(any(test, feature = "test-support")))))]
    {
        false
    }
}

/// Non-blocking read of the COM1 receive register.
#[cfg(all(target_arch = "x86_64", not(any(test, feature = "test-support"))))]
fn uart_try_read() -> Option<u8> {
    let status: u8;
    // SAFETY: COM1 LSR is a read-only UART register.
    unsafe {
        core::arch::asm!(
            "in al, dx",
            in("dx") 0x3fdu16,
            out("al") status,
            options(nomem, nostack, preserves_flags)
        );
    }
    if status & 1 == 0 {
        return None;
    }
    let byte: u8;
    // SAFETY: the data-ready bit is set, so reading RBR has no side effects
    // beyond consuming the received byte.
    unsafe {
        core::arch::asm!(
            "in al, dx",
            in("dx") 0x3f8u16,
            out("al") byte,
            options(nomem, nostack, preserves_flags)
        );
    }
    Some(byte)
}
