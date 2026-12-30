//! Host tests for neutral input device state, queues, routing and files.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use kavrion_abi::flags::OpenFlags;
use kavrion_abi::types::Mode;
use kernel_core::KernelError;
use kernel_drivers::virtio_input::VirtioInputDevIds;
use kernel_fs::char::Readiness;
use kernel_gfx::input::{EventType, InputEvent, PushOutcome};

use super::model::{observe_event, observe_queued_event, route_console_event};
use super::*;

use crate::fd::{
    fd_close, fd_close_all, fd_init, fd_open, fd_read, fd_set_status_flags, fd_status_flags,
};

const TEST_RECORD: usize = 8;
const TEST_EVENT_MAJOR: u32 = 200;
const TEST_EVENT_MINOR_BASE: u32 = 30;

fn test_encode(event: &InputEvent, _clock: TimestampClock, out: &mut [u8]) -> bool {
    if out.len() < TEST_RECORD {
        return false;
    }
    let kind = event.kind.as_u16();
    out[0..2].copy_from_slice(&kind.to_le_bytes());
    out[2..4].copy_from_slice(&event.code.to_le_bytes());
    out[4..8].copy_from_slice(&event.value.to_le_bytes());
    true
}

fn test_decode(data: &[u8]) -> Option<InputEvent> {
    if data.len() < TEST_RECORD {
        return None;
    }
    let type_ = u16::from_le_bytes([data[0], data[1]]);
    let code = u16::from_le_bytes([data[2], data[3]]);
    let value = i32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    Some(InputEvent::raw(type_, code, value))
}

fn install_codec() {
    set_event_codec(InputEventCodec {
        record_size: TEST_RECORD,
        encode: test_encode,
        decode: test_decode,
    });
}

fn info() -> InputDeviceInfo {
    let mut info = InputDeviceInfo::new();
    info.set_name(b"Kbd");
    info.key_bits.set(30); // KEY_A in the internal hardware code space
    info.abs_bits.set(0);
    info.abs_bits.set(1);
    info.rebuild_ev_bits();
    info.ids = VirtioInputDevIds {
        bustype: 3,
        vendor: 0x0627,
        product: 0x0001,
        version: 0x0001,
    };
    info
}

fn install() {
    let info = info();
    let mut guard = INPUTS.lock();
    guard.clear();
    guard.push(Input {
        backend: None,
        queue: EventQueue::with_who(INPUT_WHO),
        clients: Vec::new(),
        info,
        state: DeviceState::new(),
        grab: None,
    });
}

fn clear() {
    INPUTS.lock().clear();
    clear_node_numbers();
}

fn push(event: InputEvent, sec: i64, usec: i64) {
    let mut guard = INPUTS.lock();
    let input = guard.first_mut().expect("input installed");
    assert_eq!(input.queue.push_at(sec, usec, event), PushOutcome::Queued);
}

fn broadcast_to_clients(input: &mut Input, event: InputEvent, sec: i64, usec: i64) {
    let Input {
        queue,
        clients,
        grab,
        ..
    } = input;
    let mut broadcast = EventBroadcast {
        legacy: queue,
        clients,
        grab: *grab,
        sec,
        usec,
    };
    assert_eq!(broadcast.push(event), PushOutcome::Queued);
}

#[test]
fn neutral_events_keep_timestamps_and_fields() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    clear();
    install_codec();
    install();
    push(InputEvent::raw(1, 30, 1), 7, 123);
    push(InputEvent::raw(1, 30, 0), 7, 124);

    let mut guard = INPUTS.lock();
    let input = guard.first_mut().unwrap();
    assert_eq!(input.queue.len(), 2);
    let first = input.queue.pop().unwrap();
    assert_eq!(first.event.kind, EventType::Key);
    assert_eq!(first.event.code, 30);
    assert_eq!(first.event.value, 1);
    assert_eq!((first.event.sec, first.event.usec), (7, 123));
    let second = input.queue.pop().unwrap();
    assert_eq!(second.event.kind, EventType::Key);
    assert_eq!(second.event.value, 0);
    assert_eq!((second.event.sec, second.event.usec), (7, 124));
    drop(guard);
    clear();
    clear_event_codec();
}

#[test]
fn empty_queue_is_would_block_and_short_buffers_are_einval() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    install_codec();
    install();
    let mut buffer = [0u8; TEST_RECORD];
    assert_eq!(
        read_events_for(0, None, TimestampClock::Monotonic, &mut buffer),
        Err(KernelError::WouldBlock)
    );
    assert_eq!(
        read_events_for(
            0,
            None,
            TimestampClock::Monotonic,
            &mut [0u8; TEST_RECORD - 1]
        ),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        poll_ready_for(0, None, Readiness::READABLE),
        Readiness::NONE
    );
    clear();
    clear_event_codec();
}

#[test]
fn read_requires_an_installed_codec() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    install();
    push(InputEvent::raw(1, 30, 1), 0, 0);
    clear_event_codec();
    assert_eq!(
        read_events_for(0, None, TimestampClock::Monotonic, &mut [0u8; TEST_RECORD]),
        Err(KernelError::NotSupported)
    );
    clear();
}

#[test]
fn poll_ready_reports_queued_events_and_respects_the_mask() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    install_codec();
    install();
    push(InputEvent::raw(0, 0, 0), 0, 0);
    assert_eq!(
        poll_ready_for(0, None, Readiness::READABLE),
        Readiness::READABLE
    );
    assert_eq!(poll_ready_for(0, None, Readiness::NONE), Readiness::NONE);
    let mut buffer = [0u8; TEST_RECORD];
    assert_eq!(
        read_events_for(0, None, TimestampClock::Monotonic, &mut buffer).unwrap(),
        TEST_RECORD
    );
    assert_eq!(
        poll_ready_for(0, None, Readiness::READABLE),
        Readiness::NONE
    );
    clear();
    clear_event_codec();
}

#[test]
fn split_monotonic_nanos_matches_timeval() {
    assert_eq!(split_monotonic_nanos(0), (0, 0));
    assert_eq!(split_monotonic_nanos(1_000), (0, 1));
    assert_eq!(split_monotonic_nanos(1_500_000_000), (1, 500_000));
    assert_eq!(split_monotonic_nanos(u64::MAX), (18_446_744_073, 709_551));
}

#[test]
fn metadata_rebuilds_type_bitmap_and_abs_capabilities() {
    let mut info = InputDeviceInfo::new();
    info.set_name(b"Tablet");
    info.set_phys(b"virtio-input");
    info.set_uniq(b"serial-1");
    info.key_bits.set(30);
    info.abs_bits.set(0); // ABS_X
    info.abs_bits.set(1); // ABS_Y
    info.rel_bits.set(0); // REL_X
    info.rel_bits.set(1); // REL_Y
    info.led_bits.set(0);
    info.rebuild_ev_bits();
    assert!(info.supports_kind(EventType::Syn));
    assert!(info.supports_kind(EventType::Key));
    assert!(info.supports_kind(EventType::Rel));
    assert!(info.supports_kind(EventType::Abs));
    assert!(!info.supports_kind(EventType::Msc));
    assert!(info.supports_kind(EventType::Led));
    assert!(info.ev_bits.contains(EventType::Led.as_u16()));
    assert!(info.supports_abs(0));
    assert!(info.supports_abs(1));
    assert!(!info.supports_abs(2));
    assert!(!info.supports_abs(absolute_axis_count()));
    assert!(info.supports_kind(EventType::Key));
    assert!(info.supports_kind(EventType::Rel));
    let state = DeviceState::new();
    assert!(state.key.is_empty());
    assert!(!state.key.contains(30));
}

#[test]
fn observe_event_updates_key_led_switch_snd_and_abs_state() {
    let mut state = DeviceState::new();
    let mut abs = vec![AxisInfo::ZERO; absolute_axis_count()];
    let press = InputEvent::new(EventType::Key, 30, 1);
    observe_event(&press, &mut state, &mut abs);
    assert!(state.key.contains(30));
    let release = InputEvent::new(EventType::Key, 30, 0);
    observe_event(&release, &mut state, &mut abs);
    assert!(!state.key.contains(30));
    observe_event(
        &InputEvent::new(EventType::Abs, 0, 1234),
        &mut state,
        &mut abs,
    );
    assert_eq!(abs[0].value, 1234);
    observe_event(&InputEvent::new(EventType::Sw, 0, 1), &mut state, &mut abs);
    assert!(state.sw.contains(0));
    let event = InputEvent::new(EventType::Led, 0, 1);
    observe_queued_event(&event, &mut state, &mut abs);
    assert!(state.led.contains(0));
    let sound = InputEvent::new(EventType::Snd, 1, 1);
    assert!(super::model::handle_output_event(&sound, &mut state));
    assert!(state.snd.contains(1));
    // A button event maps to the Button kind but updates the shared key bitmap.
    let button = InputEvent::new(EventType::Button, kernel_gfx::input::button::LEFT, 1);
    observe_event(&button, &mut state, &mut abs);
    let bit = kernel_gfx::input::button::LEFT;
    assert!(state.key.contains(bit));
}

#[test]
fn read_without_a_device_is_enodev() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    clear();
    install_codec();
    assert_eq!(
        read_events_for(0, None, TimestampClock::Monotonic, &mut [0u8; TEST_RECORD]),
        Err(KernelError::DeviceNotFound)
    );
    assert_eq!(
        poll_ready_for(0, None, Readiness::READABLE),
        Readiness::NONE
    );
    clear_event_codec();
}

#[test]
fn nonblocking_character_descriptors_surface_would_block_and_flags() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    clear();
    crate::vfs::init().unwrap();
    fd_init(0).unwrap();
    kernel_fs::devfs::reset_char_devices();
    kernel_fs::devfs::register_char_device("test/input0", 13, 64, Arc::new(WouldBlockChar))
        .unwrap();

    let blocking = fd_open(0, "/dev/test/input0", OpenFlags::RDONLY, Mode::new(0o600)).unwrap();
    assert_eq!(blocking, 3);
    assert_eq!(fd_status_flags(0, blocking).unwrap(), 0);

    let nonblock = fd_open(
        0,
        "/dev/test/input0",
        OpenFlags::RDONLY | OpenFlags::NONBLOCK,
        Mode::new(0o600),
    )
    .unwrap();
    assert_eq!(
        fd_status_flags(0, nonblock).unwrap(),
        OpenFlags::NONBLOCK.bits()
    );
    assert_eq!(
        fd_read(0, nonblock, &mut [0u8; 4]),
        Err(KernelError::WouldBlock)
    );
    fd_set_status_flags(0, nonblock, 0).unwrap();
    assert_eq!(fd_status_flags(0, nonblock).unwrap(), 0);
    fd_set_status_flags(0, nonblock, OpenFlags::NONBLOCK.bits()).unwrap();
    assert_ne!(fd_status_flags(0, nonblock).unwrap(), 0);

    fd_close(0, blocking).unwrap();
    fd_close(0, nonblock).unwrap();
    kernel_fs::devfs::unregister_char_device("test/input0").unwrap();
    kernel_fs::devfs::reset_char_devices();
    fd_close_all(0);
    fd_init(0).unwrap();
}

/// Dynamic node whose read always reports an empty queue.
struct WouldBlockChar;

impl kernel_fs::char::CharDevice for WouldBlockChar {
    fn read(&self, _offset: u64, _buffer: &mut [u8]) -> KernelResult<usize> {
        Err(KernelError::WouldBlock)
    }

    fn poll(&self, _request: Readiness) -> Readiness {
        Readiness::NONE
    }
}

fn keyboard_info() -> InputDeviceInfo {
    let mut info = InputDeviceInfo::new();
    info.set_name(b"Keyboard");
    info.key_bits.set(30);
    info.rebuild_ev_bits();
    info
}

fn pointer_info() -> InputDeviceInfo {
    let mut info = InputDeviceInfo::new();
    info.set_name(b"Pointer");
    info.key_bits.set(kernel_gfx::input::button::LEFT);
    info.rel_bits.set(kernel_gfx::input::rel::X);
    info.rel_bits.set(kernel_gfx::input::rel::Y);
    info.rebuild_ev_bits();
    info
}

#[test]
fn capabilities_classify_keyboard_pointer_and_other() {
    assert_eq!(keyboard_info().classify(), InputClass::Keyboard);
    assert_eq!(pointer_info().classify(), InputClass::Pointer);
    let mut plain = InputDeviceInfo::new();
    plain.rebuild_ev_bits();
    assert_eq!(plain.classify(), InputClass::Other);
    let mut combined = keyboard_info();
    combined.rel_bits.set(0);
    combined.rebuild_ev_bits();
    assert_eq!(combined.classify(), InputClass::Keyboard);
}

#[test]
fn device_selection_prefers_keyboard_then_pointer_and_keeps_single_event0() {
    let selected = select_devices(vec![(10u32, pointer_info()), (20u32, keyboard_info())]);
    assert_eq!(selected.len(), 2);
    assert_eq!(selected[0].0, 20);
    assert_eq!(selected[1].0, 10);

    let single = select_devices(vec![(7u32, pointer_info())]);
    assert_eq!(single.len(), 1);
    assert_eq!(single[0].0, 7);

    let remaining = select_devices(vec![
        (1u32, pointer_info()),
        (2u32, keyboard_info()),
        (3u32, keyboard_info()),
    ]);
    assert_eq!(
        remaining.iter().map(|item| item.0).collect::<Vec<_>>(),
        vec![2, 1, 3]
    );
}

#[test]
fn independent_devices_keep_separate_queues_and_grabs() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    {
        let mut guard = INPUTS.lock();
        guard.clear();
        guard.push(Input {
            backend: None,
            queue: EventQueue::with_who(INPUT_WHO),
            clients: Vec::new(),
            info: keyboard_info(),
            state: DeviceState::new(),
            grab: None,
        });
        guard.push(Input {
            backend: None,
            queue: EventQueue::with_who(INPUT_WHO),
            clients: Vec::new(),
            info: pointer_info(),
            state: DeviceState::new(),
            grab: None,
        });
    }
    let keyboard_file = test_support::open_file(0).unwrap();
    let pointer_file = test_support::open_file(1).unwrap();
    assert_eq!(keyboard_file.grab(), Ok(()));
    assert_eq!(pointer_file.grab(), Ok(()));
    assert_eq!(
        test_support::push_to_file(0, keyboard_file.id(), InputEvent::raw(1, 30, 1), 1, 1),
        Ok(PushOutcome::Queued)
    );
    assert_eq!(
        test_support::push_to_file(1, pointer_file.id(), InputEvent::raw(2, 0, 5), 1, 2),
        Ok(PushOutcome::Queued)
    );
    let blocking = test_support::open_file(0).unwrap();
    let mut neutral = [InputEvent::EMPTY; 4];
    assert_eq!(
        test_support::read_neutral(0, Some(blocking.id()), &mut neutral),
        Err(KernelError::WouldBlock)
    );
    assert_eq!(
        test_support::poll_ready(0, Some(blocking.id()), Readiness::READABLE),
        Readiness::NONE
    );
    let mut keyboard = [InputEvent::EMPTY; 1];
    let mut pointer = [InputEvent::EMPTY; 1];
    assert_eq!(
        test_support::read_neutral(0, Some(keyboard_file.id()), &mut keyboard),
        Ok(1)
    );
    assert_eq!(
        test_support::read_neutral(1, Some(pointer_file.id()), &mut pointer),
        Ok(1)
    );
    assert_eq!(keyboard[0].kind, EventType::Key);
    assert_eq!(keyboard[0].code, 30);
    assert_eq!(pointer[0].kind, EventType::Rel);
    assert_eq!(pointer[0].value, 5);
    assert_eq!(keyboard_file.ungrab(), Ok(()));
    assert_eq!(pointer_file.ungrab(), Ok(()));
    drop(blocking);
    drop(keyboard_file);
    drop(pointer_file);
    clear();
}

#[test]
fn repeat_settings_and_multitouch_state_are_exposed_by_ops() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    install_codec();
    let info = info();
    {
        let mut guard = INPUTS.lock();
        guard.clear();
        let mut state = DeviceState::new();
        // Populate two multitouch slots through the event path.
        let mut abs = vec![AxisInfo::ZERO; absolute_axis_count()];
        let events = [
            (EventType::Abs, 0x2f, 0),
            (EventType::Abs, 0x35, 120),
            (EventType::Abs, 0x36, 340),
            (EventType::Abs, 0x2f, 1),
            (EventType::Abs, 0x35, 500),
        ];
        for (kind, code, value) in events {
            observe_event(&InputEvent::new(kind, code, value), &mut state, &mut abs);
        }
        guard.push(Input {
            backend: None,
            queue: EventQueue::with_who(INPUT_WHO),
            clients: Vec::new(),
            info,
            state,
            grab: None,
        });
    }
    let file = test_support::open_file(0).unwrap();
    assert_eq!(file.repeat(), Ok((250, 33)));
    assert_eq!(file.set_repeat(400, 50), Ok(()));
    assert_eq!(file.repeat(), Ok((400, 50)));
    assert_eq!(file.set_repeat(400, 0), Err(KernelError::InvalidArgument));
    assert_eq!(file.multitouch_value(0x35, 0), Ok(120));
    assert_eq!(file.multitouch_value(0x35, 1), Ok(500));
    assert_eq!(
        file.multitouch_value(0x00, 0),
        Err(KernelError::InvalidArgument)
    );
    clear();
    clear_event_codec();
}

#[test]
fn registered_event0_and_event1_nodes_bind_files_to_their_devices() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    clear();
    install_codec();
    {
        let mut guard = INPUTS.lock();
        for info in [keyboard_info(), pointer_info()] {
            guard.push(Input {
                backend: None,
                queue: EventQueue::with_who(INPUT_WHO),
                clients: Vec::new(),
                info,
                state: DeviceState::new(),
                grab: None,
            });
        }
    }
    set_node_numbers(TEST_EVENT_MAJOR, TEST_EVENT_MINOR_BASE);
    assert_eq!(
        node_numbers_for(0),
        (TEST_EVENT_MAJOR, TEST_EVENT_MINOR_BASE)
    );
    assert_eq!(
        node_numbers_for(1),
        (TEST_EVENT_MAJOR, TEST_EVENT_MINOR_BASE + 1)
    );
    kernel_fs::devfs::reset_char_devices();
    let (major0, minor0) = node_numbers_for(0);
    kernel_fs::devfs::register_char_device(
        "input/event0",
        major0,
        minor0,
        Arc::new(InputNode { device: 0 }),
    )
    .unwrap();
    let (major1, minor1) = node_numbers_for(1);
    kernel_fs::devfs::register_char_device(
        "input/event1",
        major1,
        minor1,
        Arc::new(InputNode { device: 1 }),
    )
    .unwrap();
    let numbers = kernel_fs::devfs::char_device_numbers();
    assert!(
        numbers
            .iter()
            .any(|(name, major, minor)| name == "input/event0"
                && *major == TEST_EVENT_MAJOR
                && *minor == TEST_EVENT_MINOR_BASE)
    );
    assert!(
        numbers
            .iter()
            .any(|(name, major, minor)| name == "input/event1"
                && *major == TEST_EVENT_MAJOR
                && *minor == TEST_EVENT_MINOR_BASE + 1)
    );
    let node0 = kernel_fs::devfs::char_device("input/event0").unwrap();
    let node1 = kernel_fs::devfs::char_device("input/event1").unwrap();
    assert!(node0.open().unwrap().is_some());
    assert!(node1.open().unwrap().is_some());
    {
        let mut guard = INPUTS.lock();
        broadcast_to_clients(&mut guard[0], InputEvent::raw(1, 30, 1), 1, 1);
        broadcast_to_clients(&mut guard[1], InputEvent::raw(2, 0, 7), 1, 2);
    }
    let mut neutral = [InputEvent::EMPTY; 2];
    assert_eq!(test_support::read_neutral(0, None, &mut neutral), Ok(1));
    assert_eq!(neutral[0].kind, EventType::Key);
    assert_eq!(neutral[0].code, 30);
    let mut neutral = [InputEvent::EMPTY; 2];
    assert_eq!(test_support::read_neutral(1, None, &mut neutral), Ok(1));
    assert_eq!(neutral[0].kind, EventType::Rel);
    assert_eq!(neutral[0].value, 7);
    kernel_fs::devfs::unregister_char_device("input/event0").unwrap();
    kernel_fs::devfs::unregister_char_device("input/event1").unwrap();
    assert_eq!(
        kernel_fs::devfs::char_device("input/event0").err(),
        Some(KernelError::NotFound)
    );
    kernel_fs::devfs::reset_char_devices();
    clear();
    clear_event_codec();
}

#[test]
fn multiple_open_files_receive_independent_event_copies() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    clear();
    install_codec();
    {
        let mut guard = INPUTS.lock();
        guard.push(Input {
            backend: None,
            queue: EventQueue::with_who(INPUT_WHO),
            clients: Vec::new(),
            info: keyboard_info(),
            state: DeviceState::new(),
            grab: None,
        });
    }
    set_node_numbers(TEST_EVENT_MAJOR, TEST_EVENT_MINOR_BASE);
    kernel_fs::devfs::reset_char_devices();
    let (major, minor) = node_numbers_for(0);
    kernel_fs::devfs::register_char_device(
        "input/event0",
        major,
        minor,
        Arc::new(InputNode { device: 0 }),
    )
    .unwrap();
    let node = kernel_fs::devfs::char_device("input/event0").unwrap();
    let _ = node.open().unwrap().unwrap();
    // Register two clients explicitly through the public file path.
    let a = test_support::open_file(0).unwrap();
    let b = test_support::open_file(0).unwrap();
    broadcast_to_clients(&mut INPUTS.lock()[0], InputEvent::raw(1, 30, 1), 4, 5);

    let mut one = [InputEvent::EMPTY; 1];
    let mut two = [InputEvent::EMPTY; 1];
    assert_eq!(test_support::read_neutral(0, Some(a.id()), &mut one), Ok(1));
    assert_eq!(a.id(), a.id());
    assert_eq!(
        test_support::poll_ready(0, Some(b.id()), Readiness::READABLE),
        Readiness::READABLE
    );
    assert_eq!(test_support::read_neutral(0, Some(b.id()), &mut two), Ok(1));
    assert_eq!(one[0], two[0]);
    assert_eq!(one[0].kind, EventType::Key);
    assert_eq!(one[0].code, 30);
    assert_eq!(one[0].value, 1);

    // Closing one client keeps the other registered and receiving events.
    drop(a);
    broadcast_to_clients(&mut INPUTS.lock()[0], InputEvent::raw(1, 31, 0), 4, 6);
    assert_eq!(test_support::read_neutral(0, Some(b.id()), &mut two), Ok(1));
    assert_eq!(two[0].code, 31);

    drop(b);
    kernel_fs::devfs::unregister_char_device("input/event0").unwrap();
    kernel_fs::devfs::reset_char_devices();
    clear();
    clear_event_codec();
}

#[test]
fn node_numbers_default_neutral_and_are_configurable() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    clear();
    assert_eq!(node_numbers(), InputNodeNumbers::NEUTRAL);
    set_node_numbers(TEST_EVENT_MAJOR, TEST_EVENT_MINOR_BASE);
    assert_eq!(
        node_numbers(),
        InputNodeNumbers {
            major: TEST_EVENT_MAJOR,
            minor_base: TEST_EVENT_MINOR_BASE,
        }
    );
    assert_eq!(
        node_numbers_for(4),
        (TEST_EVENT_MAJOR, TEST_EVENT_MINOR_BASE + 4)
    );
    clear();
    assert_eq!(node_numbers(), InputNodeNumbers::NEUTRAL);
}

#[test]
fn console_routing_uses_neutral_keymap_and_modifier_state() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    let mut state = DeviceState::new();
    let a = InputEvent::new(EventType::Key, kernel_gfx::input::key::A, 1);
    assert_eq!(
        route_console_event(&a, &mut state).map(|seq| seq.as_bytes().to_vec()),
        Some(vec![b'a'])
    );
    let shift_press = InputEvent::new(EventType::Key, kernel_gfx::input::key::SHIFT_LEFT, 1);
    assert_eq!(route_console_event(&shift_press, &mut state), None);
    assert_eq!(
        route_console_event(&a, &mut state).map(|seq| seq.as_bytes().to_vec()),
        Some(vec![b'A'])
    );
    let shift_release = InputEvent::new(EventType::Key, kernel_gfx::input::key::SHIFT_LEFT, 0);
    assert_eq!(route_console_event(&shift_release, &mut state), None);
    let up = InputEvent::new(EventType::Key, kernel_gfx::input::key::UP, 1);
    assert_eq!(
        route_console_event(&up, &mut state).map(|seq| seq.as_bytes().to_vec()),
        Some(b"\x1b[A".to_vec())
    );
}

#[test]
fn force_feedback_capacity_upload_and_erase_work_through_ops() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    clear();
    install_codec();
    let mut device_info = info();
    device_info.ff_bits.set(0);
    device_info.rebuild_ev_bits();
    {
        let mut guard = INPUTS.lock();
        guard.push(Input {
            backend: None,
            queue: EventQueue::with_who(INPUT_WHO),
            clients: Vec::new(),
            info: device_info,
            state: DeviceState::new(),
            grab: None,
        });
    }
    let file = test_support::open_file(0).unwrap();
    assert_eq!(
        file.force_feedback_capacity(),
        Ok(super::model::FORCE_FEEDBACK_SLOTS)
    );
    let mut ids = Vec::new();
    for _ in 0..super::model::FORCE_FEEDBACK_SLOTS {
        ids.push(file.force_feedback_upload(None, &[1, 2, 3]).unwrap());
    }
    assert_eq!(ids, vec![0, 1, 2, 3]);
    assert_eq!(
        file.force_feedback_upload(None, &[]),
        Err(KernelError::NoSpaceLeft)
    );
    assert_eq!(file.force_feedback_erase(1), Ok(()));
    assert_eq!(file.force_feedback_upload(None, &[4]), Ok(1));
    let mut disabled = info();
    disabled.ff_bits = CapabilityBitmap::new();
    disabled.rebuild_ev_bits();
    {
        let mut guard = INPUTS.lock();
        guard.clear();
        guard.push(Input {
            backend: None,
            queue: EventQueue::with_who(INPUT_WHO),
            clients: Vec::new(),
            info: disabled,
            state: DeviceState::new(),
            grab: None,
        });
    }
    let file = test_support::open_file(0).unwrap();
    assert_eq!(file.force_feedback_capacity(), Ok(0));
    assert_eq!(
        file.force_feedback_upload(None, &[1]),
        Err(KernelError::InvalidArgument)
    );
    clear();
    clear_event_codec();
}

#[test]
fn production_sources_keep_linux_input_uapi_out_of_neutral_crates() {
    const SOURCES: &[(&str, &str)] = &[
        ("services/input.rs", include_str!("../input.rs")),
        ("services/input/model.rs", include_str!("model.rs")),
        ("services/input/ops.rs", include_str!("ops.rs")),
        ("services/input/probe.rs", include_str!("probe.rs")),
        ("services/input/ps2.rs", include_str!("ps2.rs")),
        ("services/input/xhci.rs", include_str!("xhci.rs")),
        ("services/input/clients.rs", include_str!("clients.rs")),
        ("services/input/queue.rs", include_str!("queue.rs")),
        (
            "drivers/input.rs",
            include_str!("../../../drivers/src/input.rs"),
        ),
        (
            "drivers/xhci.rs",
            include_str!("../../../drivers/src/xhci.rs"),
        ),
        (
            "drivers/xhci/hid.rs",
            include_str!("../../../drivers/src/xhci/hid.rs"),
        ),
        (
            "drivers/xhci/controller.rs",
            include_str!("../../../drivers/src/xhci/controller.rs"),
        ),
        (
            "drivers/lib.rs",
            include_str!("../../../drivers/src/lib.rs"),
        ),
        (
            "fs/sysfs/input.rs",
            include_str!("../../../fs/src/sysfs/input.rs"),
        ),
    ];
    const FORBIDDEN: &[&str] = &[
        "evdev",
        "EvdevState",
        "InputInfo",
        "KEY_BITS_BYTES",
        "KEY_BITMAP_BYTES",
        "MAX_KEY_CODE",
        "EVENT_BITS_BYTES",
        "MAX_NAME_BYTES",
        "MAX_PHYS_BYTES",
        "MAX_UNIQ_BYTES",
        "FF_BITS_BYTES",
        "MT_SLOTS",
        "EVIOC",
        "EV_KEY",
        "EV_ABS",
        "EV_REL",
        "EV_SYN",
        "EV_MAX",
        "EV_VERSION",
        "InputEventUapi",
        "InputAbsInfoUapi",
        "input_absinfo",
        "KEY_MAX",
        "ABS_CNT",
        "KEY_LAST",
        "LED_MAX",
        "SW_MAX",
        "SND_MAX",
        "0x2ff",
    ];
    for (name, source) in SOURCES {
        for forbidden in FORBIDDEN {
            assert!(
                !source.contains(forbidden),
                "{name} still contains Linux input uAPI token {forbidden:?}"
            );
        }
    }
}

#[test]
fn sysfs_input_snapshot_preserves_wide_bitmaps_and_axis_metadata() {
    let mut info = InputDeviceInfo::new();
    info.set_name(b"Wide");
    info.ev_bits = CapabilityBitmap::from_bytes(vec![0x13, 0x00]);
    let mut key_bytes = vec![0u8; 96];
    key_bytes[0] = 0x01;
    key_bytes[95] = 0x80;
    info.key_bits = CapabilityBitmap::from_bytes(key_bytes.clone());
    let mut ff_bytes = vec![0u8; 16];
    ff_bytes[0] = 0x03;
    ff_bytes[15] = 0x80;
    info.ff_bits = CapabilityBitmap::from_bytes(ff_bytes.clone());
    let mut prop_bytes = vec![0u8; 9];
    prop_bytes[0] = 0x01;
    prop_bytes[4] = 0x01;
    prop_bytes[8] = 0x01;
    info.prop_bits = CapabilityBitmap::from_bytes(prop_bytes);
    info.abs_info = vec![
        AxisInfo {
            minimum: -100,
            maximum: 100,
            fuzz: 1,
            flat: 2,
            resolution: 3,
            ..AxisInfo::ZERO
        };
        65
    ];
    info.abs_info[64].maximum = 4096;

    let snapshot = to_sysfs_info(&info);
    assert_eq!(snapshot.key_bits.as_words().len(), 12);
    assert_eq!(snapshot.key_bits.word(0), 1);
    assert_eq!(snapshot.key_bits.word(11), 0x8000_0000_0000_0000);
    assert_eq!(snapshot.ff_bits.as_words().len(), 2);
    assert_eq!(snapshot.ff_bits.word(0), 3);
    assert_eq!(snapshot.ff_bits.word(1), 0x8000_0000_0000_0000);
    assert_eq!(snapshot.prop_bits.word(0), 0x0000_0001_0000_0001);
    assert_eq!(snapshot.prop_bits.word(1), 1);
    assert_eq!(snapshot.abs_info.len(), 65);
    assert_eq!(snapshot.abs_info[0].minimum, -100);
    assert_eq!(snapshot.abs_info[0].maximum, 100);
    assert_eq!(snapshot.abs_info[64].maximum, 4096);
}

#[test]
fn grab_releases_on_file_drop_and_rejects_second_owner() {
    let _guard = crate::vfs::TEST_LOCK.lock();
    install_codec();
    install();
    let owner = test_support::open_file(0).unwrap();
    let other = test_support::open_file(0).unwrap();
    assert_eq!(owner.grab(), Ok(()));
    assert_eq!(other.grab(), Err(KernelError::Busy));
    assert_eq!(test_support::grab_owner(0), Some(owner.id()));
    assert_eq!(other.ungrab(), Err(KernelError::InvalidArgument));
    let owner_id = owner.id();
    drop(owner);
    assert_eq!(test_support::grab_owner(0), None);
    let _ = owner_id;
    assert_eq!(other.grab(), Ok(()));
    drop(other);
    clear();
    clear_event_codec();
}
