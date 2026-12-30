//! Neutral input device model, capability bitmaps and per-device state.
//!
//! Capability and state bitmaps are dynamically sized little-endian bit sets
//! over the neutral hardware input code space declared by `kernel_gfx::input`.
//! No personality-specific bitmap layout, string cap or code limit lives here:
//! the Linux uAPI translation layer owns its own packing and bounds.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use kernel_drivers::virtio_input::VirtioInputDevIds;
use kernel_gfx::input::{
    BUTTON_CODE_BASE, EventType, InputEvent, abs as abs_code, button, key, modifier_for_key, rel,
};

use crate::console::keymap::{KeySequence, terminal_key};

/// Neutral device model capacity for uploaded force-feedback effects.
pub const FORCE_FEEDBACK_SLOTS: usize = 4;

/// Dynamically sized little-endian capability bitmap.
///
/// The stored byte vector is the bitmap's length; bits beyond the stored
/// bytes are implicitly zero. Setting a high bit grows the bitmap as needed so
/// no personality-specific bitmap size is assumed by the model.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CapabilityBitmap {
    bytes: Vec<u8>,
}

impl CapabilityBitmap {
    pub const fn new() -> Self {
        Self { bytes: Vec::new() }
    }

    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Whether any stored bit is set.
    pub fn any(&self) -> bool {
        self.bytes.iter().any(|byte| *byte != 0)
    }

    /// Whether `bit` is set; out-of-range bits are clear.
    pub fn contains(&self, bit: u16) -> bool {
        let index = usize::from(bit / 8);
        self.bytes
            .get(index)
            .is_some_and(|byte| byte & (1 << (bit % 8)) != 0)
    }

    /// Set `bit`, growing the bitmap to cover it.
    pub fn set(&mut self, bit: u16) {
        let index = usize::from(bit / 8);
        if index >= self.bytes.len() {
            self.bytes.resize(index + 1, 0);
        }
        if let Some(byte) = self.bytes.get_mut(index) {
            *byte |= 1 << (bit % 8);
        }
    }

    /// Clear `bit` if it is inside the stored bitmap.
    pub fn clear_bit(&mut self, bit: u16) {
        let index = usize::from(bit / 8);
        if let Some(byte) = self.bytes.get_mut(index) {
            *byte &= !(1 << (bit % 8));
        }
    }
}

/// Number of absolute axes in the neutral hardware code space.
pub fn absolute_axis_count() -> usize {
    usize::from(abs_code::MAX) + 1
}

/// Coarse input class used to pick the primary keyboard and pointer nodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputClass {
    Keyboard,
    Pointer,
    Other,
}

/// Neutral absolute-axis metadata.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AxisInfo {
    pub value: i32,
    pub minimum: i32,
    pub maximum: i32,
    pub fuzz: i32,
    pub flat: i32,
    pub resolution: i32,
}

impl AxisInfo {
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputDeviceInfo {
    pub name: String,
    pub phys: String,
    pub uniq: String,
    pub ev_bits: CapabilityBitmap,
    pub prop_bits: CapabilityBitmap,
    pub key_bits: CapabilityBitmap,
    pub rel_bits: CapabilityBitmap,
    pub abs_bits: CapabilityBitmap,
    pub msc_bits: CapabilityBitmap,
    pub sw_bits: CapabilityBitmap,
    pub led_bits: CapabilityBitmap,
    pub snd_bits: CapabilityBitmap,
    pub ff_bits: CapabilityBitmap,
    pub abs_info: Vec<AxisInfo>,
    pub ids: VirtioInputDevIds,
}

impl Default for InputDeviceInfo {
    fn default() -> Self {
        Self::new()
    }
}

impl InputDeviceInfo {
    pub fn new() -> Self {
        Self {
            name: String::new(),
            phys: String::new(),
            uniq: String::new(),
            ev_bits: CapabilityBitmap::new(),
            prop_bits: CapabilityBitmap::new(),
            key_bits: CapabilityBitmap::new(),
            rel_bits: CapabilityBitmap::new(),
            abs_bits: CapabilityBitmap::new(),
            msc_bits: CapabilityBitmap::new(),
            sw_bits: CapabilityBitmap::new(),
            led_bits: CapabilityBitmap::new(),
            snd_bits: CapabilityBitmap::new(),
            ff_bits: CapabilityBitmap::new(),
            abs_info: vec![AxisInfo::ZERO; absolute_axis_count()],
            ids: VirtioInputDevIds::default(),
        }
    }

    pub fn set_name(&mut self, source: &[u8]) {
        self.name = text_from_bytes(source);
    }

    pub fn set_phys(&mut self, source: &[u8]) {
        self.phys = text_from_bytes(source);
    }

    pub fn set_uniq(&mut self, source: &[u8]) {
        self.uniq = text_from_bytes(source);
    }

    /// Whether absolute axis `axis` is advertised in the absolute-axis
    /// capability bitmap.
    pub fn supports_abs(&self, axis: usize) -> bool {
        let Ok(bit) = u16::try_from(axis) else {
            return false;
        };
        bit <= abs_code::MAX && self.abs_bits.contains(bit)
    }

    /// Whether neutral event kind `kind` is advertised in the type bitmap.
    pub fn supports_kind(&self, kind: EventType) -> bool {
        self.ev_bits.contains(kind.as_u16())
    }

    /// Whether key/button code `code` is advertised in the key capability
    /// bitmap.
    pub fn supports_key(&self, code: u16) -> bool {
        self.key_bits.contains(code)
    }

    /// Whether relative axis `code` is advertised in the relative-axis
    /// capability bitmap.
    pub fn supports_rel(&self, code: u16) -> bool {
        self.rel_bits.contains(code)
    }

    /// Whether this device exposes standard keyboard keys.
    pub fn has_keyboard_keys(&self) -> bool {
        self.supports_kind(EventType::Key)
            && (key::ESC..=key::KEYBOARD_LAST).any(|code| self.supports_key(code))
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

    /// Capability bitmap bytes for a neutral event kind.
    pub fn bitmap_for_kind(&self, kind: EventType) -> Option<&[u8]> {
        let bitmap = match kind {
            EventType::Syn => &self.ev_bits,
            EventType::Key | EventType::Button => &self.key_bits,
            EventType::Rel => &self.rel_bits,
            EventType::Abs => &self.abs_bits,
            EventType::Msc => &self.msc_bits,
            EventType::Sw => &self.sw_bits,
            EventType::Led => &self.led_bits,
            EventType::Snd => &self.snd_bits,
            EventType::Ff => &self.ff_bits,
            _ => return None,
        };
        Some(bitmap.as_bytes())
    }

    /// Rebuild the event-type bitmap from the per-type bitmaps.
    pub fn rebuild_ev_bits(&mut self) {
        let mut bits = CapabilityBitmap::new();
        bits.set(EventType::Syn.as_u16());
        if self.key_bits.any() {
            bits.set(EventType::Key.as_u16());
        }
        if self.rel_bits.any() {
            bits.set(EventType::Rel.as_u16());
        }
        if self.abs_bits.any() {
            bits.set(EventType::Abs.as_u16());
        }
        if self.msc_bits.any() {
            bits.set(EventType::Msc.as_u16());
        }
        if self.sw_bits.any() {
            bits.set(EventType::Sw.as_u16());
        }
        if self.led_bits.any() {
            bits.set(EventType::Led.as_u16());
        }
        if self.snd_bits.any() {
            bits.set(EventType::Snd.as_u16());
        }
        if self.ff_bits.any() {
            bits.set(EventType::Ff.as_u16());
        }
        // Software key repeat is implemented by the input core itself, so every
        // device with key codes advertises the repeat type.
        if self.key_bits.any() {
            bits.set(EventType::Rep.as_u16());
        }
        self.ev_bits = bits;
    }
}

fn text_from_bytes(source: &[u8]) -> String {
    String::from_utf8_lossy(source).into_owned()
}

/// One sparse multitouch slot with values for codes `MT_FIRST..=MT_LAST`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MtSlot {
    slot: u16,
    values: Vec<i32>,
}

/// Live input state bitmaps and per-device protocol state.
pub struct DeviceState {
    pub key: CapabilityBitmap,
    pub led: CapabilityBitmap,
    pub sw: CapabilityBitmap,
    pub snd: CapabilityBitmap,
    pub dropped: u64,
    /// Sparse per-slot multitouch values for codes `MT_FIRST..=MT_LAST`.
    pub mt_slots: Vec<MtSlot>,
    pub mt_current: u16,
    /// Software key-repeat settings and active key.
    pub repeat_delay_ms: u32,
    pub repeat_period_ms: u32,
    pub repeat_key: Option<u16>,
    pub repeat_next_ns: u64,
    /// Console routing modifiers (`Modifiers` bits).
    pub console_modifiers: u8,
    /// Uploaded force-feedback effects (opaque payloads owned by the ABI
    /// personality or a test backend).
    pub ff_effects: Vec<Vec<u8>>,
    pub ff_used: Vec<bool>,
}

impl Default for DeviceState {
    fn default() -> Self {
        Self::new()
    }
}

impl DeviceState {
    pub fn new() -> Self {
        Self {
            key: CapabilityBitmap::new(),
            led: CapabilityBitmap::new(),
            sw: CapabilityBitmap::new(),
            snd: CapabilityBitmap::new(),
            dropped: 0,
            mt_slots: Vec::new(),
            mt_current: 0,
            repeat_delay_ms: 250,
            repeat_period_ms: 33,
            repeat_key: None,
            repeat_next_ns: 0,
            console_modifiers: 0,
            ff_effects: vec![Vec::new(); FORCE_FEEDBACK_SLOTS],
            ff_used: vec![false; FORCE_FEEDBACK_SLOTS],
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
    (abs_code::MT_FIRST..=abs_code::MT_LAST).contains(&code)
}

fn mt_code_count() -> usize {
    usize::from(abs_code::MT_LAST - abs_code::MT_FIRST + 1)
}

/// Value of `code` for multitouch `slot`.
pub fn mt_slot_value(state: &DeviceState, code: u16, slot: usize) -> i32 {
    if !is_mt_code(code) {
        return 0;
    }
    if code == abs_code::MT_SLOT {
        return i32::try_from(slot).unwrap_or(0);
    }
    let Ok(slot_code) = u16::try_from(slot) else {
        return 0;
    };
    let index = usize::from(code - abs_code::MT_FIRST);
    state
        .mt_slots
        .iter()
        .find(|entry| entry.slot == slot_code)
        .and_then(|entry| entry.values.get(index).copied())
        .unwrap_or(0)
}

fn set_state_bit(bitmap: &mut CapabilityBitmap, code: u16, pressed: bool) {
    if pressed {
        bitmap.set(code);
    } else {
        bitmap.clear_bit(code);
    }
}

fn set_mt_value(state: &mut DeviceState, slot: u16, code: u16, value: i32) {
    let index = usize::from(code - abs_code::MT_FIRST);
    if let Some(entry) = state.mt_slots.iter_mut().find(|entry| entry.slot == slot) {
        if let Some(target) = entry.values.get_mut(index) {
            *target = value;
        }
        return;
    }
    let mut values = vec![0; mt_code_count()];
    if let Some(target) = values.get_mut(index) {
        *target = value;
    }
    state.mt_slots.push(MtSlot { slot, values });
}

/// Fold one neutral device event into the reported key/LED/switch/ABS state.
#[cfg(test)]
pub fn observe_event(event: &InputEvent, state: &mut DeviceState, abs_info: &mut [AxisInfo]) {
    observe_event_at(event, state, abs_info, 0);
}

/// Fold one neutral device event into the state with a monotonic timestamp
/// used to arm the software key-repeat timer.
pub fn observe_event_at(
    event: &InputEvent,
    state: &mut DeviceState,
    abs_info: &mut [AxisInfo],
    now_ns: u64,
) {
    observe_kind(event.kind, event.code, event.value, state, abs_info, now_ns);
}

fn observe_kind(
    kind: EventType,
    code: u16,
    value: i32,
    state: &mut DeviceState,
    abs_info: &mut [AxisInfo],
    now_ns: u64,
) {
    match kind {
        EventType::Key | EventType::Button => {
            set_state_bit(&mut state.key, code, value != 0);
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
        EventType::Led => set_state_bit(&mut state.led, code, value != 0),
        EventType::Sw => set_state_bit(&mut state.sw, code, value != 0),
        EventType::Snd => set_state_bit(&mut state.snd, code, value != 0),
        EventType::Abs => {
            if let Some(info) = abs_info.get_mut(usize::from(code)) {
                info.value = value;
            }
            if code == abs_code::MT_SLOT {
                if value >= 0 {
                    state.mt_current = u16::try_from(value).unwrap_or(u16::MAX);
                }
            } else if is_mt_code(code) {
                let slot = state.mt_current;
                set_mt_value(state, slot, code, value);
            }
        }
        _ => {}
    }
}

/// Update live LED/SND state from an output event written by userland.
pub fn handle_output_event(event: &InputEvent, state: &mut DeviceState) -> bool {
    match event.kind {
        EventType::Led => {
            set_state_bit(&mut state.led, event.code, event.value != 0);
            true
        }
        EventType::Snd => {
            set_state_bit(&mut state.snd, event.code, event.value != 0);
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
pub fn route_console_event(event: &InputEvent, state: &mut DeviceState) -> Option<KeySequence> {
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

/// Update state from an already-queued neutral event.
#[cfg(test)]
pub fn observe_queued_event(
    event: &InputEvent,
    state: &mut DeviceState,
    abs_info: &mut [AxisInfo],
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
