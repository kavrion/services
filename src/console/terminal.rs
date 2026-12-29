//! Neutral terminal model shared by the serial console and PTY line discipline.
//!
//! The service stores semantic flags, named control characters and a window
//! size in cells/pixels. The Linux `termios`/`winsize` binary layouts, flag
//! bits and `c_cc` indices live in the `abi-linux` personality.

/// Semantic input-processing flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InputFlags {
    /// Translate carriage return to newline on input.
    pub cr_to_nl: bool,
}

/// Semantic output-processing flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OutputFlags {
    /// Enable output post-processing.
    pub postprocess: bool,
    /// Translate newline to carriage-return + newline.
    pub nl_to_cr_nl: bool,
}

/// Semantic local (line-discipline) flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LocalFlags {
    /// Enable terminal-generated signals.
    pub signals: bool,
    /// Canonical (line-oriented) input mode.
    pub canonical: bool,
    /// Echo input characters.
    pub echo: bool,
    /// Echo erase as backspace-space-backspace.
    pub echo_erase: bool,
    /// Echo a newline after kill.
    pub echo_kill: bool,
    /// Notify the foreground group when a background process writes.
    pub background_write_signal: bool,
    /// Enable extended input processing.
    pub extended: bool,
}

/// Semantic role of a terminal control character.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlChar {
    /// Interrupt the foreground process group.
    Interrupt,
    /// Quit the foreground process group with a core dump request.
    Quit,
    /// Suspend the foreground process group.
    Suspend,
    /// Erase the previous character of the edit line.
    Erase,
    /// Discard the current edit line.
    Kill,
    /// End-of-file marker in canonical mode.
    EndOfFile,
    /// Minimum bytes for a non-canonical read.
    Min,
    /// Read timeout for a non-canonical read.
    Time,
}

/// Semantic control-character table of a terminal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControlChars {
    pub interrupt: u8,
    pub quit: u8,
    pub suspend: u8,
    pub erase: u8,
    pub kill: u8,
    pub eof: u8,
    pub min: u8,
    pub time: u8,
}

impl ControlChars {
    /// Traditional serial/PTY control bytes.
    pub const fn traditional() -> Self {
        Self {
            interrupt: 0x03,
            quit: 0x1c,
            suspend: 0x1a,
            erase: 0x7f,
            kill: 0x15,
            eof: 0x04,
            min: 1,
            time: 0,
        }
    }

    /// Read the byte assigned to one semantic role.
    pub const fn get(&self, role: ControlChar) -> u8 {
        match role {
            ControlChar::Interrupt => self.interrupt,
            ControlChar::Quit => self.quit,
            ControlChar::Suspend => self.suspend,
            ControlChar::Erase => self.erase,
            ControlChar::Kill => self.kill,
            ControlChar::EndOfFile => self.eof,
            ControlChar::Min => self.min,
            ControlChar::Time => self.time,
        }
    }

    /// Assign a byte to one semantic role.
    pub fn set(&mut self, role: ControlChar, value: u8) {
        match role {
            ControlChar::Interrupt => self.interrupt = value,
            ControlChar::Quit => self.quit = value,
            ControlChar::Suspend => self.suspend = value,
            ControlChar::Erase => self.erase = value,
            ControlChar::Kill => self.kill = value,
            ControlChar::EndOfFile => self.eof = value,
            ControlChar::Min => self.min = value,
            ControlChar::Time => self.time = value,
        }
    }
}

/// Neutral terminal configuration (line discipline attributes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TerminalConfig {
    pub input: InputFlags,
    pub output: OutputFlags,
    pub local: LocalFlags,
    pub control: ControlChars,
}

impl TerminalConfig {
    /// Default attributes of the serial console.
    pub const fn console_default() -> Self {
        Self {
            input: InputFlags { cr_to_nl: true },
            output: OutputFlags {
                postprocess: true,
                nl_to_cr_nl: false,
            },
            local: LocalFlags {
                signals: true,
                canonical: true,
                echo: true,
                echo_erase: true,
                echo_kill: true,
                background_write_signal: false,
                extended: true,
            },
            control: ControlChars::traditional(),
        }
    }

    /// Default attributes of a pseudo-terminal.
    ///
    /// Matches the console defaults plus newline-to-CRLF output processing.
    pub const fn pty_default() -> Self {
        let mut config = Self::console_default();
        config.output.nl_to_cr_nl = true;
        config
    }

    /// Read one semantic control character.
    pub const fn control(&self, role: ControlChar) -> u8 {
        self.control.get(role)
    }

    /// Replace one semantic control character.
    pub fn set_control(&mut self, role: ControlChar, value: u8) {
        self.control.set(role, value);
    }
}

impl Default for TerminalConfig {
    fn default() -> Self {
        Self::console_default()
    }
}

/// Neutral terminal window size.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WindowSize {
    pub rows: u16,
    pub cols: u16,
    pub width_pixels: u16,
    pub height_pixels: u16,
}

impl WindowSize {
    /// Default 24x80 character window.
    pub const DEFAULT: Self = Self {
        rows: 24,
        cols: 80,
        width_pixels: 0,
        height_pixels: 0,
    };

    /// Whether both sizes describe the same geometry.
    pub const fn same_dimensions(&self, other: &Self) -> bool {
        self.rows == other.rows
            && self.cols == other.cols
            && self.width_pixels == other.width_pixels
            && self.height_pixels == other.height_pixels
    }
}

/// Terminal queue selector for an explicit flush request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlushQueue {
    /// Discard pending input.
    Input,
    /// Discard pending output.
    Output,
    /// Discard both queues.
    Both,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn console_and_pty_defaults_are_canonical_and_echoing() {
        let console = TerminalConfig::console_default();
        assert!(console.input.cr_to_nl);
        assert!(console.output.postprocess);
        assert!(!console.output.nl_to_cr_nl);
        assert!(console.local.signals);
        assert!(console.local.canonical);
        assert!(console.local.echo);
        assert!(console.local.echo_erase);
        assert!(console.local.echo_kill);
        assert!(!console.local.background_write_signal);
        assert!(console.local.extended);
        assert_eq!(console.control.min, 1);
        assert_eq!(console.control.time, 0);

        let pty = TerminalConfig::pty_default();
        assert!(pty.output.nl_to_cr_nl);
        assert_eq!(pty.control, console.control);
        assert_eq!(WindowSize::DEFAULT.rows, 24);
        assert_eq!(WindowSize::DEFAULT.cols, 80);
    }

    #[test]
    fn control_char_roles_roundtrip() {
        let mut chars = ControlChars::traditional();
        for (role, value) in [
            (ControlChar::Interrupt, 0x03),
            (ControlChar::Quit, 0x1c),
            (ControlChar::Suspend, 0x1a),
            (ControlChar::Erase, 0x7f),
            (ControlChar::Kill, 0x15),
            (ControlChar::EndOfFile, 0x04),
            (ControlChar::Min, 1),
            (ControlChar::Time, 0),
        ] {
            assert_eq!(chars.get(role), value);
            chars.set(role, value ^ 0x55);
            assert_eq!(chars.get(role), value ^ 0x55);
        }
    }
}
