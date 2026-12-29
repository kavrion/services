//! Neutral console keymap: hardware key codes to ASCII, terminal escape
//! sequences and shell editing actions.
//!
//! Key and modifier codes come from the neutral `kernel_gfx::input` hardware
//! code space. The mapping itself is a console policy (US layout, xterm-style
//! cursor/function sequences and control bytes); ABI personalities translate
//! user-visible keymaps or wire formats at their own boundary.

use kernel_gfx::input::{Modifiers, key};

/// Map a hardware key code to a US-layout ASCII byte.
///
/// Returns `None` for non-printable keys such as arrows and function keys.
/// Control keys are returned as bytes (CR, DEL, TAB, ESC) so a terminal line
/// discipline can apply `ICRNL` in canonical mode while raw readers receive CR
/// directly. CTRL/ALT are left to the caller.
pub const fn ascii(code: u16, modifiers: Modifiers) -> Option<u8> {
    let shifted = modifiers.contains(Modifiers::SHIFT) ^ modifiers.contains(Modifiers::CAPS);
    let shift = modifiers.contains(Modifiers::SHIFT);
    match code {
        16..=25 => Some(letter(QWERTY[(code - 16) as usize], shifted)),
        30..=38 => Some(letter(HOME[(code - 30) as usize], shifted)),
        44..=50 => Some(letter(BOTTOM[(code - 44) as usize], shifted)),
        2..=11 => Some(if shift {
            shifted_digit(code)
        } else if code == key::DIGIT_0 {
            b'0'
        } else {
            b'1' + (code - key::DIGIT_1) as u8
        }),
        key::LEFT_BRACKET => Some(if shift { b'{' } else { b'[' }),
        key::RIGHT_BRACKET => Some(if shift { b'}' } else { b']' }),
        key::SEMICOLON => Some(if shift { b':' } else { b';' }),
        key::APOSTROPHE => Some(if shift { b'"' } else { b'\'' }),
        key::GRAVE => Some(if shift { b'~' } else { b'`' }),
        key::MINUS => Some(if shift { b'_' } else { b'-' }),
        key::EQUAL => Some(if shift { b'+' } else { b'=' }),
        key::BACKSLASH => Some(if shift { b'|' } else { b'\\' }),
        key::COMMA => Some(if shift { b'<' } else { b',' }),
        key::DOT => Some(if shift { b'>' } else { b'.' }),
        key::SLASH => Some(if shift { b'?' } else { b'/' }),
        key::KP_MULTIPLY => Some(b'*'),
        key::KP_MINUS => Some(b'-'),
        key::KP_PLUS => Some(b'+'),
        key::KP_SLASH => Some(b'/'),
        key::KP_0 => Some(b'0'),
        key::KP_1 => Some(b'1'),
        key::KP_2 => Some(b'2'),
        key::KP_3 => Some(b'3'),
        key::KP_4 => Some(b'4'),
        key::KP_5 => Some(b'5'),
        key::KP_6 => Some(b'6'),
        key::KP_7 => Some(b'7'),
        key::KP_8 => Some(b'8'),
        key::KP_9 => Some(b'9'),
        key::KP_DOT => Some(b'.'),
        key::KP_ENTER => Some(b'\r'),
        key::SPACE => Some(b' '),
        key::ENTER => Some(b'\r'),
        key::BACKSPACE => Some(0x7f),
        key::TAB => Some(b'\t'),
        key::ESC => Some(0x1b),
        _ => None,
    }
}

/// Maximum bytes emitted for one key press on the console input queue.
pub const KEY_SEQUENCE_MAX: usize = 8;

/// Bytes queued for the foreground terminal reader by one key event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeySequence {
    bytes: [u8; KEY_SEQUENCE_MAX],
    len: usize,
}

impl KeySequence {
    /// Build a one-byte sequence.
    pub const fn single(byte: u8) -> Self {
        let mut bytes = [0; KEY_SEQUENCE_MAX];
        bytes[0] = byte;
        Self { bytes, len: 1 }
    }

    /// Copy a short byte slice into a sequence.
    pub const fn from_bytes(source: &[u8]) -> Self {
        let mut bytes = [0; KEY_SEQUENCE_MAX];
        let mut index = 0;
        while index < source.len() && index < KEY_SEQUENCE_MAX {
            bytes[index] = source[index];
            index += 1;
        }
        Self { bytes, len: index }
    }

    /// Borrow the translated bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

fn control_byte(code: u16, modifiers: Modifiers) -> Option<u8> {
    let base = ascii(code, Modifiers(modifiers.0 & !Modifiers::CTRL.0))?;
    match base {
        b'a'..=b'z'
        | b'A'..=b'Z'
        | b'@'
        | b'['
        | b'\\'
        | b']'
        | b'^'
        | b'_'
        | b'{'
        | b'|'
        | b'}'
        | b'~'
        | b' ' => Some(base & 0x1f),
        _ => None,
    }
}

/// Map a hardware key code to the bytes a console terminal reader expects.
///
/// Enter and keypad Enter produce CR so canonical mode can apply `ICRNL`
/// while raw readers receive CR directly. Cursor, navigation and function keys
/// produce xterm-style escape sequences. Returns `None` for unmapped keys.
pub fn terminal_key(code: u16, modifiers: Modifiers) -> Option<KeySequence> {
    if modifiers.contains(Modifiers::CTRL)
        && let Some(byte) = control_byte(code, modifiers)
    {
        return Some(KeySequence::single(byte));
    }
    let shifted = modifiers.contains(Modifiers::SHIFT);
    match code {
        key::LEFT => Some(KeySequence::from_bytes(b"\x1b[D")),
        key::RIGHT => Some(KeySequence::from_bytes(b"\x1b[C")),
        key::UP => Some(KeySequence::from_bytes(b"\x1b[A")),
        key::DOWN => Some(KeySequence::from_bytes(b"\x1b[B")),
        key::HOME => Some(KeySequence::from_bytes(b"\x1b[H")),
        key::END => Some(KeySequence::from_bytes(b"\x1b[F")),
        key::PAGE_UP => Some(KeySequence::from_bytes(b"\x1b[5~")),
        key::PAGE_DOWN => Some(KeySequence::from_bytes(b"\x1b[6~")),
        key::INSERT => Some(KeySequence::from_bytes(b"\x1b[2~")),
        key::DELETE => Some(KeySequence::from_bytes(b"\x1b[3~")),
        key::TAB if shifted => Some(KeySequence::from_bytes(b"\x1b[Z")),
        key::F1 => Some(KeySequence::from_bytes(b"\x1bOP")),
        key::F2 => Some(KeySequence::from_bytes(b"\x1bOQ")),
        key::F3 => Some(KeySequence::from_bytes(b"\x1bOR")),
        key::F4 => Some(KeySequence::from_bytes(b"\x1bOS")),
        key::F5 => Some(KeySequence::from_bytes(b"\x1b[15~")),
        key::F6 => Some(KeySequence::from_bytes(b"\x1b[17~")),
        key::F7 => Some(KeySequence::from_bytes(b"\x1b[18~")),
        key::F8 => Some(KeySequence::from_bytes(b"\x1b[19~")),
        key::F9 => Some(KeySequence::from_bytes(b"\x1b[20~")),
        key::F10 => Some(KeySequence::from_bytes(b"\x1b[21~")),
        key::F11 => Some(KeySequence::from_bytes(b"\x1b[23~")),
        key::F12 => Some(KeySequence::from_bytes(b"\x1b[24~")),
        _ => ascii(code, modifiers).map(KeySequence::single),
    }
}

const QWERTY: [u8; 10] = *b"qwertyuiop";
const HOME: [u8; 9] = *b"asdfghjkl";
const BOTTOM: [u8; 7] = *b"zxcvbnm";

const fn letter(base: u8, shifted: bool) -> u8 {
    if shifted { base - 32 } else { base }
}

const fn shifted_digit(code: u16) -> u8 {
    match code {
        2 => b'!',
        3 => b'@',
        4 => b'#',
        5 => b'$',
        6 => b'%',
        7 => b'^',
        8 => b'&',
        9 => b'*',
        10 => b'(',
        11 => b')',
        _ => 0,
    }
}

/// Non-text key actions needed by the console shell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyAction {
    Ascii(u8),
    Left,
    Right,
    Up,
    Down,
    Home,
    End,
    PageUp,
    PageDown,
    Insert,
    Delete,
}

/// Map a key code to text or a cursor/editing action.
pub const fn key_action(code: u16, modifiers: Modifiers) -> Option<KeyAction> {
    match code {
        key::LEFT => Some(KeyAction::Left),
        key::RIGHT => Some(KeyAction::Right),
        key::UP => Some(KeyAction::Up),
        key::DOWN => Some(KeyAction::Down),
        key::HOME => Some(KeyAction::Home),
        key::END => Some(KeyAction::End),
        key::PAGE_UP => Some(KeyAction::PageUp),
        key::PAGE_DOWN => Some(KeyAction::PageDown),
        key::INSERT => Some(KeyAction::Insert),
        key::DELETE => Some(KeyAction::Delete),
        _ => match ascii(code, modifiers) {
            Some(byte) => Some(KeyAction::Ascii(byte)),
            None => None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn ascii_keymap_covers_text_and_controls() {
        assert_eq!(ascii(key::A, Modifiers::NONE), Some(b'a'));
        assert_eq!(ascii(key::A, Modifiers::SHIFT), Some(b'A'));
        assert_eq!(ascii(key::A, Modifiers::CAPS), Some(b'A'));
        assert_eq!(
            ascii(key::A, Modifiers::SHIFT | Modifiers::CAPS),
            Some(b'a')
        );
        assert_eq!(ascii(key::Z, Modifiers::NONE), Some(b'z'));
        assert_eq!(ascii(key::M, Modifiers::SHIFT), Some(b'M'));

        assert_eq!(ascii(key::DIGIT_1, Modifiers::NONE), Some(b'1'));
        assert_eq!(ascii(key::DIGIT_0, Modifiers::NONE), Some(b'0'));
        assert_eq!(ascii(key::DIGIT_9, Modifiers::NONE), Some(b'9'));
        assert_eq!(ascii(key::DIGIT_1, Modifiers::SHIFT), Some(b'!'));
        assert_eq!(ascii(8, Modifiers::SHIFT), Some(b'&'));

        assert_eq!(ascii(key::ENTER, Modifiers::NONE), Some(b'\r'));
        assert_eq!(ascii(key::KP_ENTER, Modifiers::NONE), Some(b'\r'));
        assert_eq!(ascii(key::BACKSPACE, Modifiers::NONE), Some(0x7f));
        assert_eq!(ascii(key::LEFT_BRACKET, Modifiers::NONE), Some(b'['));
        assert_eq!(ascii(key::LEFT_BRACKET, Modifiers::SHIFT), Some(b'{'));
        assert_eq!(ascii(key::SEMICOLON, Modifiers::SHIFT), Some(b':'));
        assert_eq!(ascii(key::APOSTROPHE, Modifiers::SHIFT), Some(b'"'));
        assert_eq!(ascii(key::GRAVE, Modifiers::SHIFT), Some(b'~'));
        assert_eq!(ascii(key::KP_7, Modifiers::NONE), Some(b'7'));
        assert_eq!(ascii(key::KP_PLUS, Modifiers::NONE), Some(b'+'));
        assert_eq!(ascii(key::SPACE, Modifiers::NONE), Some(b' '));
        assert_eq!(ascii(key::TAB, Modifiers::NONE), Some(b'\t'));
        assert_eq!(ascii(key::ESC, Modifiers::NONE), Some(0x1b));
        assert_eq!(ascii(key::MINUS, Modifiers::SHIFT), Some(b'_'));
        assert_eq!(ascii(key::UP, Modifiers::NONE), None);
        assert_eq!(ascii(key::F1, Modifiers::NONE), None);
    }

    #[test]
    fn terminal_key_emits_sequences_and_control_bytes() {
        let bytes =
            |code, modifiers| terminal_key(code, modifiers).map(|seq| seq.as_bytes().to_vec());
        assert_eq!(bytes(key::A, Modifiers::NONE), Some(vec![b'a']));
        assert_eq!(bytes(key::ENTER, Modifiers::NONE), Some(vec![b'\r']));
        assert_eq!(bytes(key::KP_ENTER, Modifiers::NONE), Some(vec![b'\r']));
        assert_eq!(bytes(key::BACKSPACE, Modifiers::NONE), Some(vec![0x7f]));
        assert_eq!(bytes(key::UP, Modifiers::NONE), Some(b"\x1b[A".to_vec()));
        assert_eq!(bytes(key::DOWN, Modifiers::NONE), Some(b"\x1b[B".to_vec()));
        assert_eq!(bytes(key::RIGHT, Modifiers::NONE), Some(b"\x1b[C".to_vec()));
        assert_eq!(bytes(key::LEFT, Modifiers::NONE), Some(b"\x1b[D".to_vec()));
        assert_eq!(bytes(key::HOME, Modifiers::NONE), Some(b"\x1b[H".to_vec()));
        assert_eq!(bytes(key::END, Modifiers::NONE), Some(b"\x1b[F".to_vec()));
        assert_eq!(
            bytes(key::PAGE_UP, Modifiers::NONE),
            Some(b"\x1b[5~".to_vec())
        );
        assert_eq!(
            bytes(key::PAGE_DOWN, Modifiers::NONE),
            Some(b"\x1b[6~".to_vec())
        );
        assert_eq!(
            bytes(key::INSERT, Modifiers::NONE),
            Some(b"\x1b[2~".to_vec())
        );
        assert_eq!(
            bytes(key::DELETE, Modifiers::NONE),
            Some(b"\x1b[3~".to_vec())
        );
        assert_eq!(bytes(key::TAB, Modifiers::SHIFT), Some(b"\x1b[Z".to_vec()));
        assert_eq!(bytes(key::F1, Modifiers::NONE), Some(b"\x1bOP".to_vec()));
        assert_eq!(bytes(key::F5, Modifiers::NONE), Some(b"\x1b[15~".to_vec()));
        assert_eq!(bytes(key::C, Modifiers::CTRL), Some(vec![0x03]));
        assert_eq!(bytes(key::Z, Modifiers::CTRL), Some(vec![0x1a]));
        assert_eq!(bytes(key::SPACE, Modifiers::CTRL), Some(vec![0x00]));
        assert_eq!(bytes(key::LEFT_BRACKET, Modifiers::CTRL), Some(vec![0x1b]));
        assert_eq!(
            bytes(key::A, Modifiers::CTRL | Modifiers::SHIFT),
            Some(vec![0x01])
        );
    }

    #[test]
    fn key_action_maps_arrows_and_editing() {
        assert_eq!(
            key_action(key::LEFT, Modifiers::NONE),
            Some(KeyAction::Left)
        );
        assert_eq!(
            key_action(key::RIGHT, Modifiers::NONE),
            Some(KeyAction::Right)
        );
        assert_eq!(key_action(key::UP, Modifiers::NONE), Some(KeyAction::Up));
        assert_eq!(
            key_action(key::DOWN, Modifiers::NONE),
            Some(KeyAction::Down)
        );
        assert_eq!(
            key_action(key::HOME, Modifiers::NONE),
            Some(KeyAction::Home)
        );
        assert_eq!(
            key_action(key::DELETE, Modifiers::NONE),
            Some(KeyAction::Delete)
        );
        assert_eq!(
            key_action(key::A, Modifiers::SHIFT),
            Some(KeyAction::Ascii(b'A'))
        );
        assert_eq!(key_action(key::F2, Modifiers::NONE), None);
    }
}
