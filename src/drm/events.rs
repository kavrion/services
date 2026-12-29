//! Per-open DRM event queue (flip completion, vblank and CRTC sequence).
//!
//! Events are stored in the neutral [`DrmEvent`] model. The `abi-linux`
//! personality installs an [`DrmEventCodec`] that renders each event into the
//! Linux 32-byte event record; without a codec `read()` is not supported.

use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_gfx::drm::DrmEvent;

/// Maximum queued events per open DRM file.
pub const EVENT_QUEUE_CAPACITY: usize = 32;

/// Wire codec installed by the ABI personality for DRM `read()`.
#[derive(Clone, Copy)]
pub struct DrmEventCodec {
    pub event_size: usize,
    pub encode: fn(&DrmEvent, &mut [u8]) -> bool,
}

static EVENT_CODEC: SpinLock<Option<DrmEventCodec>> = SpinLock::new(None);

/// Install the ABI DRM event codec.
pub fn set_event_codec(codec: DrmEventCodec) {
    *EVENT_CODEC.lock() = Some(codec);
}

/// Clear the installed DRM event codec (host tests).
pub fn clear_event_codec() {
    *EVENT_CODEC.lock() = None;
}

/// Whether a DRM event codec is installed.
pub fn event_codec_installed() -> bool {
    EVENT_CODEC.lock().is_some()
}

pub(crate) fn event_codec() -> Option<DrmEventCodec> {
    *EVENT_CODEC.lock()
}

/// Bounded flip/vblank event ring.
pub struct EventQueue {
    slots: [DrmEvent; EVENT_QUEUE_CAPACITY],
    head: usize,
    len: usize,
    dropped: u64,
}

impl Default for EventQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl EventQueue {
    pub const fn new() -> Self {
        Self {
            slots: [DrmEvent::Vblank {
                user_data: 0,
                tv_sec: 0,
                tv_usec: 0,
                sequence: 0,
                crtc_id: 0,
            }; EVENT_QUEUE_CAPACITY],
            head: 0,
            len: 0,
            dropped: 0,
        }
    }

    #[cfg(test)]
    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[cfg(test)]
    pub const fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Queue one event; drops the newest event when the ring is full.
    pub fn push(&mut self, event: DrmEvent) -> bool {
        if self.len >= EVENT_QUEUE_CAPACITY {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        let index = (self.head + self.len) % EVENT_QUEUE_CAPACITY;
        self.slots[index] = event;
        self.len += 1;
        true
    }

    /// Pop one event for encoding into a user buffer.
    pub fn pop(&mut self) -> Option<DrmEvent> {
        if self.len == 0 {
            return None;
        }
        let event = self.slots[self.head];
        self.head = (self.head + 1) % EVENT_QUEUE_CAPACITY;
        self.len -= 1;
        Some(event)
    }
}

/// Build a vblank event.
pub const fn vblank_event(
    user_data: u64,
    tv_sec: u32,
    tv_usec: u32,
    sequence: u32,
    crtc_id: u32,
) -> DrmEvent {
    DrmEvent::Vblank {
        user_data,
        tv_sec,
        tv_usec,
        sequence,
        crtc_id,
    }
}

/// Build a flip-complete event.
pub const fn flip_complete_event(
    user_data: u64,
    tv_sec: u32,
    tv_usec: u32,
    sequence: u32,
    crtc_id: u32,
) -> DrmEvent {
    DrmEvent::FlipComplete {
        user_data,
        tv_sec,
        tv_usec,
        sequence,
        crtc_id,
    }
}

/// Build a CRTC sequence event.
pub const fn crtc_sequence_event(user_data: u64, time_ns: i64, sequence: u64) -> DrmEvent {
    DrmEvent::CrtcSequence {
        user_data,
        time_ns,
        sequence,
    }
}

/// Convert monotonic nanoseconds into event timestamp fields.
pub fn monotonic_timestamp_u32(nanos: u64) -> (u32, u32) {
    let seconds = nanos / 1_000_000_000;
    let micros = (nanos % 1_000_000_000) / 1_000;
    (
        u32::try_from(seconds).unwrap_or(u32::MAX),
        u32::try_from(micros).unwrap_or(0),
    )
}

/// Copy as many complete encoded events as fit in `buffer`; returns bytes
/// written (0 when no codec is installed, no event is queued or the buffer is
/// too small).
pub fn read_events(queue: &mut EventQueue, buffer: &mut [u8]) -> usize {
    let Some(codec) = event_codec() else {
        return 0;
    };
    if codec.event_size == 0 {
        return 0;
    }
    let mut offset = 0usize;
    while buffer.len().saturating_sub(offset) >= codec.event_size {
        let Some(event) = queue.pop() else {
            break;
        };
        if !(codec.encode)(&event, &mut buffer[offset..offset + codec.event_size]) {
            break;
        }
        offset += codec.event_size;
    }
    offset
}

pub(crate) fn event_size_or_error() -> KernelResult<usize> {
    let codec = event_codec().ok_or(KernelError::NotSupported)?;
    if codec.event_size == 0 {
        return Err(KernelError::InvalidArgument);
    }
    Ok(codec.event_size)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_test(event: &DrmEvent, out: &mut [u8]) -> bool {
        if out.len() < 4 {
            return false;
        }
        let tag: u32 = match event {
            DrmEvent::Vblank { .. } => 1,
            DrmEvent::FlipComplete { .. } => 2,
            DrmEvent::CrtcSequence { .. } => 3,
        };
        out[..4].copy_from_slice(&tag.to_le_bytes());
        true
    }

    #[test]
    fn queue_is_fifo_and_bounded() {
        let mut queue = EventQueue::new();
        assert!(queue.is_empty());
        for index in 0..EVENT_QUEUE_CAPACITY {
            assert!(queue.push(flip_complete_event(index as u64, 1, 2, index as u32, 1)));
        }
        assert_eq!(queue.len(), EVENT_QUEUE_CAPACITY);
        assert!(!queue.push(vblank_event(99, 0, 0, 0, 1)));
        assert_eq!(queue.dropped(), 1);
        let first = queue.pop().unwrap();
        assert_eq!(
            first,
            DrmEvent::FlipComplete {
                user_data: 0,
                tv_sec: 1,
                tv_usec: 2,
                sequence: 0,
                crtc_id: 1,
            }
        );
        assert_eq!(queue.len(), EVENT_QUEUE_CAPACITY - 1);
    }

    #[test]
    fn read_events_uses_the_installed_codec() {
        clear_event_codec();
        let mut queue = EventQueue::new();
        queue.push(vblank_event(1, 0, 0, 1, 1));
        let mut buffer = [0u8; 16];
        assert_eq!(read_events(&mut queue, &mut buffer), 0);
        set_event_codec(DrmEventCodec {
            event_size: 4,
            encode: encode_test,
        });
        assert_eq!(read_events(&mut queue, &mut buffer), 4);
        assert_eq!(u32::from_le_bytes(buffer[0..4].try_into().unwrap()), 1);
        queue.push(flip_complete_event(2, 0, 0, 2, 1));
        queue.push(vblank_event(3, 0, 0, 3, 1));
        assert_eq!(read_events(&mut queue, &mut buffer), 8);
        assert_eq!(u32::from_le_bytes(buffer[0..4].try_into().unwrap()), 2);
        assert_eq!(u32::from_le_bytes(buffer[4..8].try_into().unwrap()), 1);
        let mut small = [0u8; 2];
        queue.push(vblank_event(3, 0, 0, 3, 1));
        assert_eq!(read_events(&mut queue, &mut small), 0);
        clear_event_codec();
    }

    #[test]
    fn monotonic_timestamp_conversion_is_exact() {
        assert_eq!(monotonic_timestamp_u32(0), (0, 0));
        assert_eq!(monotonic_timestamp_u32(1_500_999), (0, 1500));
        assert_eq!(monotonic_timestamp_u32(3_000_000_000), (3, 0));
    }
}
