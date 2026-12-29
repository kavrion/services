//! Neutral input device metadata, bitmaps and per-device state.
//!
//! The bitmaps are word-rounded capability sets over the internal input code
//! space (8 bytes for most types and 96 bytes for the key/button set up to
//! `KEY_MAX = 0x2ff`). Personality-specific layouts and ioctl requests live
//! in their ABI crate; this module owns only the neutral model and device
//! state.

use kernel_drivers::virtio_input::VirtioInputDevIds;
use kernel_gfx::input::{
    BUTTON_CODE_BASE, EventType, InputEvent, abs as abs_code, button, key, modifier_for_key, rel,
};

use crate::console::keymap::{KeySequence, terminal_key};

/// Maximum key/button code tracked in [`InputInfo::key_bits`].
pub const KEY_MAX: u16 = 0x2ff;
/// Maximum absolute axis code tracked in [`InputInfo::abs_info`].
pub const ABS_MAX: u16 = abs_code::MAX;
/// Number of absolute axes tracked in [`InputInfo`].
pub const ABS_CNT: usize = ABS_MAX as usize + 1;
/// Maximum LED code.
pub const LED_MAX: u16 = 0x0f;
/// Maximum switch code.
pub const SW_MAX: u16 = 0x11;
/// Maximum sound code.
pub const SND_MAX: u16 = 0x07;
/// Number of FF capability code bits (`FF_MAX = 0x7f`, word-rounded).
pub const FF_BITS_BYTES: usize = 16;
/// Maximum force-feedback effect slots kept per device.
pub const FF_MAX_EFFECTS: usize = 4;
/// Multitouch slot count.
pub const MT_SLOTS: usize = 10;
/// First and last `ABS_MT_*` codes tracked per slot.
pub const MT_FIRST: u16 = abs_code::MT_FIRST;
pub const MT_LAST: u16 = abs_code::MT_LAST;
/// Number of `ABS_MT_*` codes (`ABS_MT_SLOT` plus axis values).
pub const MT_CODES: usize = (MT_LAST - MT_FIRST + 1) as usize;
/// `ABS_MT_SLOT` code.
pub const ABS_MT_SLOT: u16 = abs_code::MT_SLOT;

/// Event-type capability bitmap bytes (word-rounded).
pub const EVENT_BITS_BYTES: usize = 8;
/// Key/button bitmap bytes (`BITS_TO_LONGS(0x2ff) * 8`).
pub const KEY_BITS_BYTES: usize = 96;
/// Relative-axis bitmap bytes.
pub const REL_BITS_BYTES: usize = 8;
/// Absolute-axis bitmap bytes.
pub const ABS_BITS_BYTES: usize = 8;
/// Misc bitmap bytes.
pub const MSC_BITS_BYTES: usize = 8;
/// Switch bitmap bytes.
pub const SW_BITS_BYTES: usize = 8;
/// LED bitmap bytes.
pub const LED_BITS_BYTES: usize = 8;
/// Sound bitmap bytes.
pub const SND_BITS_BYTES: usize = 8;
/// Input property bitmap bytes.
pub const PROP_BITS_BYTES: usize = 8;
/// Maximum string payload accepted from configuration.
pub const MAX_NAME_BYTES: usize = 128;
/// Maximum physical-location string bytes.
pub const MAX_PHYS_BYTES: usize = 64;
/// Maximum unique-id string bytes.
pub const MAX_UNIQ_BYTES: usize = 64;
/// Last standard keyboard key considered for classification.
const KEY_LAST: u16 = 0x7f;

/// Coarse input class used to pick the primary keyboard and pointer nodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputClass {
    Keyboard,
    Pointer,
    Other,
}

/// Neutral absolute axis information.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AbsInfo {
    pub value: i32,
    pub minimum: i32,
    pub maximum: i32,
    pub fuzz: i32,
    pub flat: i32,
    pub resolution: i32,
}

impl AbsInfo {
    pub const ZERO: Self = Self {
        value: 0,
        minimum: 0,
        maximum: 0,
        fuzz: 0,
        flat: 0,
        resolution: 0,
    };
}

/// Validated device metadata read from the backend.
#[derive(Clone)]
pub struct InputInfo {
    pub name: [u8; MAX_NAME_BYTES],
    pub name_len: usize,
    pub phys: [u8; MAX_PHYS_BYTES],
    pub phys_len: usize,
    pub uniq: [u8; MAX_UNIQ_BYTES],
    pub uniq_len: usize,
    pub ev_bits: [u8; EVENT_BITS_BYTES],
    pub ev_bits_len: usize,
    pub prop_bits: [u8; PROP_BITS_BYTES],
    pub prop_bits_len: usize,
    pub key_bits: [u8; KEY_BITS_BYTES],
    pub key_bits_len: usize,
    pub rel_bits: [u8; REL_BITS_BYTES],
    pub rel_bits_len: usize,
    pub abs_bits: [u8; ABS_BITS_BYTES],
    pub abs_bits_len: usize,
    pub msc_bits: [u8; MSC_BITS_BYTES],
    pub msc_bits_len: usize,
    pub sw_bits: [u8; SW_BITS_BYTES],
    pub sw_bits_len: usize,
    pub led_bits: [u8; LED_BITS_BYTES],
    pub led_bits_len: usize,
    pub snd_bits: [u8; SND_BITS_BYTES],
    pub snd_bits_len: usize,
    pub ff_bits: [u8; FF_BITS_BYTES],
    pub ff_bits_len: usize,
    pub abs_info: [AbsInfo; ABS_CNT],
    pub ids: VirtioInputDevIds,
}

impl Default for InputInfo {
    fn default() -> Self {
        Self::new()
    }
}

impl InputInfo {
    pub fn new() -> Self {
        Self {
            name: [0; MAX_NAME_BYTES],
            name_len: 0,
            phys: [0; MAX_PHYS_BYTES],
            phys_len: 0,
            uniq: [0; MAX_UNIQ_BYTES],
            uniq_len: 0,
            ev_bits: [0; EVENT_BITS_BYTES],
            ev_bits_len: 0,
            prop_bits: [0; PROP_BITS_BYTES],
            prop_bits_len: 0,
            key_bits: [0; KEY_BITS_BYTES],
            key_bits_len: 0,
            rel_bits: [0; REL_BITS_BYTES],
            rel_bits_len: 0,
            abs_bits: [0; ABS_BITS_BYTES],
            abs_bits_len: 0,
            msc_bits: [0; MSC_BITS_BYTES],
            msc_bits_len: 0,
            sw_bits: [0; SW_BITS_BYTES],
            sw_bits_len: 0,
            led_bits: [0; LED_BITS_BYTES],
            led_bits_len: 0,
            snd_bits: [0; SND_BITS_BYTES],
            snd_bits_len: 0,
            ff_bits: [0; FF_BITS_BYTES],
            ff_bits_len: 0,
            abs_info: [AbsInfo::ZERO; ABS_CNT],
            ids: VirtioInputDevIds::default(),
        }
    }

    pub fn set_name(&mut self, source: &[u8]) {
        let copy = source.len().min(MAX_NAME_BYTES - 1);
        self.name[..copy].copy_from_slice(&source[..copy]);
        self.name_len = copy;
    }

    pub fn set_phys(&mut self, source: &[u8]) {
        let copy = source.len().min(MAX_PHYS_BYTES - 1);
        self.phys[..copy].copy_from_slice(&source[..copy]);
        self.phys_len = copy;
    }

    pub fn set_uniq(&mut self, source: &[u8]) {
        let copy = source.len().min(MAX_UNIQ_BYTES - 1);
        self.uniq[..copy].copy_from_slice(&source[..copy]);
        self.uniq_len = copy;
    }

    /// Whether absolute axis `axis` is advertised in `ABS_BITS`.
    pub fn supports_abs(&self, axis: usize) -> bool {
        if axis >= ABS_CNT {
            return false;
        }
        self.abs_bits
            .get(axis / 8)
            .is_some_and(|byte| byte & (1 << (axis % 8)) != 0)
    }

    /// Whether neutral event kind `kind` is advertised in the type bitmap.
    pub fn supports_kind(&self, kind: EventType) -> bool {
        let code = kind.as_u16();
        let index = usize::from(code / 8);
        self.ev_bits
            .get(index)
            .is_some_and(|byte| byte & (1 << (code % 8)) != 0)
    }

    /// Whether key/button code `code` is advertised in `KEY_BITS`.
    pub fn supports_key(&self, code: u16) -> bool {
        let index = usize::from(code / 8);
        self.key_bits
            .get(index)
            .is_some_and(|byte| byte & (1 << (code % 8)) != 0)
    }

    /// Whether relative axis `code` is advertised in `REL_BITS`.
    pub fn supports_rel(&self, code: u16) -> bool {
        let index = usize::from(code / 8);
        self.rel_bits
            .get(index)
            .is_some_and(|byte| byte & (1 << (code % 8)) != 0)
    }

    /// Whether this device exposes standard keyboard keys.
    pub fn has_keyboard_keys(&self) -> bool {
        self.supports_kind(EventType::Key)
            && (key::ESC..=KEY_LAST).any(|code| self.supports_key(code))
    }

    /// Whether this device exposes pointer axes or buttons.
    pub fn is_pointer(&self) -> bool {
        let buttons = self.supports_kind(EventType::Key)
            && (self.supports_key(button::LEFT) || self.supports_key(button::TOUCH));
        let axes = (self.supports_kind(EventType::Rel)
            && (self.supports_rel(rel::X) || self.supports_rel(rel::Y)))
            || (self.supports_kind(EventType::Abs)
                && (self.supports_abs(usize::from(abs_code::X))
                    || self.supports_abs(usize::from(abs_code::Y))));
        buttons || axes
    }

    /// Classify the device from its capability bitmaps.
    pub fn classify(&self) -> InputClass {
        if self.has_keyboard_keys() {
            InputClass::Keyboard
        } else if self.is_pointer() {
            InputClass::Pointer
        } else {
            InputClass::Other
        }
    }

    /// Capability bitmap for a neutral event kind, with its advertised length.
    pub fn bitmap_for_kind(&self, kind: EventType) -> Option<(&[u8], usize)> {
        match kind {
            EventType::Syn => Some((&self.ev_bits, EVENT_BITS_BYTES)),
            EventType::Key | EventType::Button => {
                Some((&self.key_bits, KEY_BITS_BYTES.min(self.key_bits.len())))
            }
            EventType::Rel => Some((&self.rel_bits, REL_BITS_BYTES)),
            EventType::Abs => Some((&self.abs_bits, ABS_BITS_BYTES)),
            EventType::Msc => Some((&self.msc_bits, MSC_BITS_BYTES)),
            EventType::Sw => Some((&self.sw_bits, SW_BITS_BYTES)),
            EventType::Led => Some((&self.led_bits, LED_BITS_BYTES)),
            EventType::Snd => Some((&self.snd_bits, SND_BITS_BYTES)),
            EventType::Ff => Some((&self.ff_bits, FF_BITS_BYTES.min(self.ff_bits.len()))),
            _ => None,
        }
    }

    /// Rebuild the event-type bitmap from the per-type bitmaps.
    pub fn rebuild_ev_bits(&mut self) {
        self.ev_bits = [0; EVENT_BITS_BYTES];
        set_bit(&mut self.ev_bits, EventType::Syn.as_u16());
        if self.key_bits.iter().any(|byte| *byte != 0) {
            set_bit(&mut self.ev_bits, EventType::Key.as_u16());
        }
        if self.rel_bits.iter().any(|byte| *byte != 0) {
            set_bit(&mut self.ev_bits, EventType::Rel.as_u16());
        }
        if self.abs_bits.iter().any(|byte| *byte != 0) {
            set_bit(&mut self.ev_bits, EventType::Abs.as_u16());
        }
        if self.msc_bits.iter().any(|byte| *byte != 0) {
            set_bit(&mut self.ev_bits, EventType::Msc.as_u16());
        }
        if self.sw_bits.iter().any(|byte| *byte != 0) {
            set_bit(&mut self.ev_bits, EventType::Sw.as_u16());
        }
        if self.led_bits.iter().any(|byte| *byte != 0) {
            set_bit(&mut self.ev_bits, EventType::Led.as_u16());
        }
        if self.snd_bits.iter().any(|byte| *byte != 0) {
            set_bit(&mut self.ev_bits, EventType::Snd.as_u16());
        }
        if self.ff_bits.iter().any(|byte| *byte != 0) {
            set_bit(&mut self.ev_bits, EventType::Ff.as_u16());
        }
        // Software key repeat is implemented by the input core itself, so every
        // device with key codes advertises the repeat type.
        if self.key_bits.iter().any(|byte| *byte != 0) {
            set_bit(&mut self.ev_bits, EventType::Rep.as_u16());
        }
        self.ev_bits_len = EVENT_BITS_BYTES;
    }
}

/// Set bit `bit` in a little-endian bitmap.
pub fn set_bit(bitmap: &mut [u8], bit: u16) {
    let index = usize::from(bit / 8);
    if let Some(byte) = bitmap.get_mut(index) {
        *byte |= 1 << (bit % 8);
    }
}

/// Live input state bitmaps and per-device protocol state.
pub struct EvdevState {
    pub key: [u8; KEY_BITS_BYTES],
    pub led: [u8; LED_BITS_BYTES],
    pub sw: [u8; SW_BITS_BYTES],
    pub snd: [u8; SND_BITS_BYTES],
    pub dropped: u64,
    /// Per-slot multitouch values for codes `MT_FIRST..=MT_LAST`.
    pub mt_slots: [[i32; MT_CODES]; MT_SLOTS],
    pub mt_current: u8,
    /// Software key-repeat settings and active key.
    pub repeat_delay_ms: u32,
    pub repeat_period_ms: u32,
    pub repeat_key: Option<u16>,
    pub repeat_next_ns: u64,
    /// Console routing modifiers (`Modifiers` bits).
    pub console_modifiers: u8,
    /// Uploaded force-feedback effects (opaque payloads owned by the ABI
    /// personality or a test backend).
    pub ff_effects: [alloc::vec::Vec<u8>; FF_MAX_EFFECTS],
    pub ff_used: [bool; FF_MAX_EFFECTS],
}

impl EvdevState {
    pub fn new() -> Self {
        Self {
            key: [0; KEY_BITS_BYTES],
            led: [0; LED_BITS_BYTES],
            sw: [0; SW_BITS_BYTES],
            snd: [0; SND_BITS_BYTES],
            dropped: 0,
            mt_slots: [[0; MT_CODES]; MT_SLOTS],
            mt_current: 0,
            repeat_delay_ms: 250,
            repeat_period_ms: 33,
            repeat_key: None,
            repeat_next_ns: 0,
            console_modifiers: 0,
            ff_effects: [const { alloc::vec::Vec::new() }; FF_MAX_EFFECTS],
            ff_used: [false; FF_MAX_EFFECTS],
        }
    }

    /// Next due auto-repeat key code, advancing the repeat deadline.
    pub fn next_repeat(&mut self, now_ns: u64) -> Option<u16> {
        let code = self.repeat_key?;
        if now_ns < self.repeat_next_ns {
            return None;
        }
        let period_ns = u64::from(self.repeat_period_ms.max(1)).saturating_mul(1_000_000);
        self.repeat_next_ns = now_ns.saturating_add(period_ns);
        Some(code)
    }
}

/// Whether `code` is a multitouch axis code tracked per slot.
pub fn is_mt_code(code: u16) -> bool {
    (MT_FIRST..=MT_LAST).contains(&code)
}

/// Value of `code` for multitouch `slot`.
pub fn mt_slot_value(state: &EvdevState, code: u16, slot: usize) -> i32 {
    if slot >= MT_SLOTS || !is_mt_code(code) {
        return 0;
    }
    if code == ABS_MT_SLOT {
        return i32::try_from(slot).unwrap_or(0);
    }
    let index = usize::from(code - MT_FIRST);
    state.mt_slots[slot].get(index).copied().unwrap_or(0)
}

fn set_state_bit(bitmap: &mut [u8], code: u16, pressed: bool) {
    let index = usize::from(code / 8);
    if let Some(byte) = bitmap.get_mut(index) {
        let mask = 1 << (code % 8);
        if pressed {
            *byte |= mask;
        } else {
            *byte &= !mask;
        }
    }
}

/// Fold one neutral device event into the reported key/LED/switch/ABS state.
#[cfg(test)]
pub fn observe_event(
    event: &InputEvent,
    state: &mut EvdevState,
    abs_info: &mut [AbsInfo; ABS_CNT],
) {
    observe_event_at(event, state, abs_info, 0);
}

/// Fold one neutral device event into the state with a monotonic timestamp
/// used to arm the software key-repeat timer.
pub fn observe_event_at(
    event: &InputEvent,
    state: &mut EvdevState,
    abs_info: &mut [AbsInfo; ABS_CNT],
    now_ns: u64,
) {
    observe_kind(event.kind, event.code, event.value, state, abs_info, now_ns);
}

fn observe_kind(
    kind: EventType,
    code: u16,
    value: i32,
    state: &mut EvdevState,
    abs_info: &mut [AbsInfo; ABS_CNT],
    now_ns: u64,
) {
    match kind {
        EventType::Key | EventType::Button => {
            if code <= KEY_MAX {
                set_state_bit(&mut state.key, code, value != 0);
            }
            if kind == EventType::Key {
                match value {
                    1 if code < BUTTON_CODE_BASE && modifier_for_key(code).is_none() => {
                        state.repeat_key = Some(code);
                        let delay = u64::from(state.repeat_delay_ms).saturating_mul(1_000_000);
                        state.repeat_next_ns = now_ns.saturating_add(delay);
                    }
                    1 | 0 if state.repeat_key == Some(code) => {
                        state.repeat_key = None;
                    }
                    _ => {}
                }
            }
        }
        EventType::Led => {
            if code <= LED_MAX {
                set_state_bit(&mut state.led, code, value != 0);
            }
        }
        EventType::Sw => {
            if code <= SW_MAX {
                set_state_bit(&mut state.sw, code, value != 0);
            }
        }
        EventType::Snd => {
            if code <= SND_MAX {
                set_state_bit(&mut state.snd, code, value != 0);
            }
        }
        EventType::Abs => {
            if code <= ABS_MAX
                && let Some(info) = abs_info.get_mut(usize::from(code))
            {
                info.value = value;
            }
            if code == ABS_MT_SLOT {
                if value >= 0 {
                    state.mt_current = u8::try_from(value).unwrap_or(0).min((MT_SLOTS - 1) as u8);
                }
            } else if is_mt_code(code) {
                let slot = usize::from(state.mt_current).min(MT_SLOTS - 1);
                let index = usize::from(code - MT_FIRST);
                if let Some(slot_values) = state.mt_slots.get_mut(slot)
                    && let Some(entry) = slot_values.get_mut(index)
                {
                    *entry = value;
                }
            }
        }
        _ => {}
    }
}

/// Update live LED/SND state from an output event written by userland.
pub fn handle_output_event(event: &InputEvent, state: &mut EvdevState) -> bool {
    match event.kind {
        EventType::Led => {
            if event.code <= LED_MAX {
                set_state_bit(&mut state.led, event.code, event.value != 0);
            }
            true
        }
        EventType::Snd => {
            if event.code <= SND_MAX {
                set_state_bit(&mut state.snd, event.code, event.value != 0);
            }
            true
        }
        EventType::Syn | EventType::Ff => true,
        _ => false,
    }
}

/// Translate a key event into terminal bytes for the foreground console/VT
/// reader.
///
/// Modifier presses update the per-device modifier state; non-modifier key
/// presses and repeats map through the neutral console keymap and terminal
/// escape tables. Returns `None` when the event does not produce console
/// input.
pub fn route_console_event(event: &InputEvent, state: &mut EvdevState) -> Option<KeySequence> {
    if event.kind != EventType::Key {
        return None;
    }
    if let Some(modifier) = modifier_for_key(event.code) {
        if modifier == kernel_gfx::input::Modifiers::CAPS {
            if event.value == 1 {
                state.console_modifiers ^= modifier.0;
            }
        } else if event.value == 1 {
            state.console_modifiers |= modifier.0;
        } else if event.value == 0 {
            state.console_modifiers &= !modifier.0;
        }
        return None;
    }
    if event.value != 1 && event.value != 2 {
        return None;
    }
    let modifiers = kernel_gfx::input::Modifiers(state.console_modifiers);
    terminal_key(event.code, modifiers)
}

/// Update state from an already-queued neutral `InputEvent`.
#[cfg(test)]
pub fn observe_input_event(
    event: &InputEvent,
    state: &mut EvdevState,
    abs_info: &mut [AbsInfo; ABS_CNT],
) {
    observe_kind(event.kind, event.code, event.value, state, abs_info, 0);
}

/// Split monotonic nanoseconds into seconds and microseconds.
pub fn split_monotonic_nanos(nanos: u64) -> (i64, i64) {
    let seconds = i64::try_from(nanos / 1_000_000_000).unwrap_or(i64::MAX);
    let micros = (nanos % 1_000_000_000) / 1_000;
    let micros = i64::try_from(micros).unwrap_or(0);
    (seconds, micros)
}
