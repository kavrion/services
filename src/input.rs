//! Virtio-input / xHCI keyboard, pointer and the `/dev/input/eventN` input nodes.
//!
//! [`init`] probes every modern virtio-pci input function `1af4:1052`,
//! programs each event split queue over a contiguous DMA window, negotiates
//! `VIRTIO_F_VERSION_1`, and reads the device name, serial/unique id,
//! properties, event-type bitmaps, absolute-axis metadata and device ids
//! from the device configuration capability. When no virtio-input device is found (or every
//! probe fails), the xHCI boot-keyboard fallback in [`xhci`] enumerates
//! `qemu-xhci`/`usb-kbd` or a real xHCI controller and publishes a single
//! keyboard node. Probed devices are classified from their input capability
//! bitmaps: the first keyboard is published as `/dev/input/event0` and the
//! first pointer as `/dev/input/event1` (remaining devices follow up to
//! [`MAX_INPUT_DEVICES`]); a single device keeps `/dev/input/event0` as before.
//! Each node uses the configured [`InputNodeNumbers`] with mode `0600`; a
//! missing or broken device leaves its node absent and the boot path intact.
//!
//! The driver is polled, not interrupt driven. [`poll`] drains completed event
//! buffers from every installed device into its own
//! [`kernel_gfx::input::EventQueue`] and is called from the timer hook, the
//! syscall-exit hook, `read` and `poll`. Each event is timestamped from the
//! calibrated monotonic clock (readable with `IF=0`) and tagged with source id
//! zero before it is queued; each open file selects the monotonic or realtime
//! clock used by the ABI event codec.
//!
//! Each open descriptor gets its own [`InputFile`] bound to one input device,
//! with a unique id for exclusive grab/ungrab and timestamp clock selection,
//! while the device, event queue and metadata remain shared per node. An ABI
//! ioctl hook installed by the personality supports version/ids/name/phys/
//! uniq/properties, per-type bitmaps, ABS info, key/LED/switch state,
//! grab/ungrab and clock selection.
//!
//! Limits: at most [`MAX_INPUT_DEVICES`] virtio-input nodes, polling only, no
//! repeat timer, no LED output queue, no force feedback, no multi-touch slots
//! and no MSI-X/IRQ. The xHCI fallback adds its own limits: one boot-protocol
//! keyboard on a root port, no hubs, no streams/isochronous transfers and no
//! hot-unplug recovery.

#![cfg_attr(
    not(all(target_arch = "x86_64", not(any(test, feature = "test-support")))),
    allow(dead_code)
)]

#[cfg(all(target_arch = "x86_64", not(any(test, feature = "test-support"))))]
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use core::sync::atomic::AtomicUsize;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_drivers::virtio_input::VirtioInput;
use kernel_fs::char::{CharDevice, Readiness};
#[cfg(all(target_arch = "x86_64", not(any(test, feature = "test-support"))))]
use kernel_fs::devfs;
use kernel_gfx::input::{EventQueue, EventType, InputEvent, PushOutcome, key_state};

mod clients;
mod evdev;
mod ops;
mod probe;
mod ps2;
mod queue;
mod xhci;

use clients::{ClientQueue, EventBroadcast, QueueSink, XhciQueueSink};
pub use evdev::{
    ABS_CNT, AbsInfo, EVENT_BITS_BYTES, FF_MAX_EFFECTS, InputClass, InputInfo, KEY_BITS_BYTES,
    LED_BITS_BYTES, MAX_NAME_BYTES, MT_SLOTS, SND_BITS_BYTES, SW_BITS_BYTES,
};
use evdev::{EvdevState, split_monotonic_nanos};
pub use ops::{
    InputDeviceOps, InputEventCodec, InputIoctlHook, TimestampClock, clear_event_codec,
    clear_ioctl_hook, event_codec_installed, ioctl_hook_installed, set_event_codec, set_ioctl_hook,
};
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
use ops::{event_codec, ioctl_hook};
use queue::ModernInputQueue;

/// Device numbers assigned to the published input nodes.
///
/// The neutral default is `0:0`, leaving numbering to a personality or devfs
/// policy installed before [`init`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InputNodeNumbers {
    pub major: u32,
    pub minor_base: u32,
}

impl InputNodeNumbers {
    pub const NEUTRAL: Self = Self {
        major: 0,
        minor_base: 0,
    };
}

static NODE_NUMBERS: SpinLock<InputNodeNumbers> = SpinLock::new(InputNodeNumbers::NEUTRAL);

/// Install the device numbers used for `event0`, `event1`, ... .
pub fn set_node_numbers(major: u32, minor_base: u32) {
    *NODE_NUMBERS.lock() = InputNodeNumbers { major, minor_base };
}

/// Restore the neutral `0:0` node numbering (host tests).
pub fn clear_node_numbers() {
    *NODE_NUMBERS.lock() = InputNodeNumbers::NEUTRAL;
}

/// Current input node numbering policy.
pub fn node_numbers() -> InputNodeNumbers {
    *NODE_NUMBERS.lock()
}

/// `(major, minor)` for the input node at `index`.
pub fn node_numbers_for(index: usize) -> (u32, u32) {
    let numbers = node_numbers();
    (
        numbers.major,
        numbers.minor_base.saturating_add(index as u32),
    )
}

/// Maximum number of input nodes published (`event0`..`event31`).
pub const MAX_INPUT_DEVICES: usize = 32;
/// Source id stored in every queued [`kernel_gfx::input::EventRecord`].
const INPUT_WHO: u32 = 0;

/// Installed devices, ordered as `/dev/input/event0`, `event1`, ... .
static INPUTS: SpinLock<Vec<Input>> = SpinLock::new(Vec::new());
/// Fast path for the timer/syscall hooks when no device was found.
static PRESENT: AtomicBool = AtomicBool::new(false);
/// Unique per-open file id used for grab ownership.
static NEXT_FILE_ID: AtomicU64 = AtomicU64::new(1);

fn allocate_file_id() -> u64 {
    let id = NEXT_FILE_ID.fetch_add(1, Ordering::Relaxed);
    if id == 0 { 1 } else { id }
}

/// One probed virtio-input device plus its event ring.
struct InputDevice {
    virtio: VirtioInput,
    ring: ModernInputQueue,
}

/// Installed input backend. virtio-input always wins when present; xHCI is the
/// fallback used when no virtio keyboard is published.
enum Backend {
    Virtio(InputDevice),
    Xhci(xhci::XhciInput),
    Ps2(ps2::Ps2Input),
}

/// Global input state: optional backend, per-open client queues, metadata and
/// input state.
struct Input {
    backend: Option<Backend>,
    queue: EventQueue,
    clients: Vec<Arc<ClientQueue>>,
    info: InputInfo,
    state: EvdevState,
    grab: Option<u64>,
}

impl Input {
    fn new(backend: Backend, info: InputInfo) -> Self {
        Self {
            backend: Some(backend),
            queue: EventQueue::with_who(INPUT_WHO),
            clients: Vec::new(),
            info,
            state: EvdevState::new(),
            grab: None,
        }
    }

    /// Drain every completed device buffer and broadcast it to all open
    /// per-file client queues.
    ///
    /// Returns `true` when at least one input event was decoded. Transport
    /// errors are swallowed after flushing the recycled descriptors: the next
    /// timer tick retries, and a permanently broken device simply stops
    /// producing events instead of spamming the console.
    fn drain(&mut self) -> bool {
        let Input {
            backend,
            queue,
            clients,
            info,
            state,
            grab,
        } = self;
        let Some(backend) = backend.as_mut() else {
            return false;
        };
        let now_ns = kernel_core::arch::monotonic_nanos();
        let (sec, usec) = split_monotonic_nanos(now_ns);
        let route_console = info.classify() == InputClass::Keyboard && grab.is_none();
        let queued = {
            let mut broadcast = EventBroadcast {
                legacy: queue,
                clients,
                grab: *grab,
                sec,
                usec,
            };
            match backend {
                Backend::Virtio(device) => {
                    let mut sink = QueueSink {
                        broadcast: &mut broadcast,
                        state,
                        abs_info: &mut info.abs_info,
                        now_ns,
                        route_console,
                    };
                    let InputDevice { virtio, ring } = device;
                    let queued = match virtio.poll_events(ring, &mut sink) {
                        Ok(report) => report.events != 0,
                        Err(_) => false,
                    };
                    let _ = ring.flush();
                    queued
                }
                Backend::Xhci(device) => {
                    let mut sink = XhciQueueSink {
                        broadcast: &mut broadcast,
                        state,
                        abs_info: &mut info.abs_info,
                        now_ns,
                        route_console,
                    };
                    match device.poll(&mut sink) {
                        Ok(report) => report.events != 0,
                        Err(_) => false,
                    }
                }
                Backend::Ps2(device) => {
                    let events = device.poll();
                    let mut any = false;
                    for event in events {
                        evdev::observe_event_at(&event, state, &mut info.abs_info, now_ns);
                        if route_console
                            && let Some(sequence) = evdev::route_console_event(&event, state)
                        {
                            let _ = crate::console::push_keyboard_bytes(sequence.as_bytes());
                        }
                        match broadcast.push(event) {
                            PushOutcome::Queued => any = true,
                            PushOutcome::Dropped => {
                                state.dropped = state.dropped.saturating_add(1);
                            }
                        }
                    }
                    any
                }
            }
        };
        let mut queued = queued;
        while let Some(code) = state.next_repeat(now_ns) {
            let event = InputEvent::new(EventType::Key, code, key_state::REPEAT);
            if route_console && let Some(sequence) = evdev::route_console_event(&event, state) {
                let _ = crate::console::push_keyboard_bytes(sequence.as_bytes());
            }
            let mut broadcast = EventBroadcast {
                legacy: queue,
                clients,
                grab: *grab,
                sec,
                usec,
            };
            let _ = broadcast.push(event);
            queued = true;
        }
        queued
    }
}

/// Convert one driver snapshot into the public `kernel-fs` sysfs model.
fn to_sysfs_info(info: &InputInfo) -> kernel_fs::sysfs::InputDeviceInfo {
    let mut sysfs = kernel_fs::sysfs::InputDeviceInfo::new(&info_string(&info.name, info.name_len));
    sysfs.phys = info_string(&info.phys, info.phys_len);
    sysfs.uniq = info_string(&info.uniq, info.uniq_len);
    sysfs.bustype = info.ids.bustype;
    sysfs.vendor = info.ids.vendor;
    sysfs.product = info.ids.product;
    sysfs.version = info.ids.version;
    sysfs.ev_bits = u64::from_le_bytes(info.ev_bits);
    sysfs.key_bits = key_words(&info.key_bits);
    sysfs.rel_bits = u64::from_le_bytes(info.rel_bits);
    sysfs.abs_bits = u64::from_le_bytes(info.abs_bits);
    sysfs.msc_bits = u64::from_le_bytes(info.msc_bits);
    sysfs.sw_bits = u64::from_le_bytes(info.sw_bits);
    sysfs.led_bits = u64::from_le_bytes(info.led_bits);
    sysfs.snd_bits = u64::from_le_bytes(info.snd_bits);
    let mut ff_bits = [0u8; 8];
    ff_bits.copy_from_slice(&info.ff_bits[..8]);
    sysfs.ff_bits = u64::from_le_bytes(ff_bits);
    sysfs.prop_bits = u64::from_le_bytes(info.prop_bits);
    for (index, axis) in info.abs_info.iter().enumerate() {
        if let Some(target) = sysfs.abs_info.get_mut(index) {
            target.minimum = axis.minimum;
            target.maximum = axis.maximum;
            target.fuzz = axis.fuzz;
            target.flat = axis.flat;
            target.resolution = axis.resolution;
        }
    }
    sysfs
}

fn info_string(bytes: &[u8], len: usize) -> String {
    let end = len.min(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn key_words(bytes: &[u8; evdev::KEY_BITS_BYTES]) -> [u64; evdev::KEY_BITS_BYTES / 8] {
    let (chunks, _) = bytes.as_chunks::<8>();
    let mut words = [0u64; evdev::KEY_BITS_BYTES / 8];
    for (index, chunk) in chunks.iter().enumerate() {
        if let Some(slot) = words.get_mut(index) {
            *slot = u64::from_le_bytes(*chunk);
        }
    }
    words
}

/// Live input inventory served to `/sys/class/input/eventN`.
fn sysfs_input_devices() -> Vec<kernel_fs::sysfs::InputDeviceInfo> {
    let guard = INPUTS.lock();
    guard
        .iter()
        .map(|input| to_sysfs_info(&input.info))
        .collect()
}

/// Probe and publish `/dev/input/event0` (and `/dev/input/event1`, ...) when
/// devices are present.
///
/// virtio-input is probed first and keeps its nodes when present; otherwise the
/// xHCI boot-keyboard fallback is probed. Each virtio device logs
/// `kernel: virtio-input name=<name>`; no device logs
/// `kernel: virtio-input none|error`, followed by
/// `kernel: xhci ...`/`kernel: xhci none|error` only when the fallback runs. A
/// missing device is `NotFound` and never stops the boot path.
pub fn init() -> KernelResult<()> {
    #[cfg(all(target_arch = "x86_64", not(any(test, feature = "test-support"))))]
    {
        use kernel_core::console::Console;

        kernel_fs::sysfs::set_input_devices_hook(sysfs_input_devices);
        if PRESENT.load(Ordering::Acquire) {
            return Err(KernelError::AlreadyExists);
        }
        match probe::probe_all() {
            Ok(probed) => {
                let selected = select_devices(probed);
                let devices: Vec<(Backend, InputInfo)> = selected
                    .into_iter()
                    .map(|(device, info)| (Backend::Virtio(device), info))
                    .collect();
                install_all(devices)
            }
            Err(virtio_error) => {
                if virtio_error == KernelError::NotFound {
                    crate::console::EARLY_CONSOLE.write_str("kernel: virtio-input none\n");
                } else {
                    crate::console::EARLY_CONSOLE.write_str("kernel: virtio-input error\n");
                }
                match init_xhci() {
                    Ok(()) => Ok(()),
                    Err(_) => init_ps2(),
                }
            }
        }
    }
    #[cfg(not(all(target_arch = "x86_64", not(any(test, feature = "test-support")))))]
    {
        Err(KernelError::NotSupported)
    }
}

/// Publish the xHCI backend after the virtio-input probe did not publish one.
#[cfg(all(target_arch = "x86_64", not(any(test, feature = "test-support"))))]
fn init_xhci() -> KernelResult<()> {
    use kernel_core::console::Console;

    let probe = match xhci::probe() {
        Ok(probe) => probe,
        Err(KernelError::NotFound) => {
            crate::console::EARLY_CONSOLE.write_str("kernel: xhci none\n");
            return Err(KernelError::NotFound);
        }
        Err(error) => {
            crate::console::EARLY_CONSOLE.write_str("kernel: xhci error\n");
            return Err(error);
        }
    };
    xhci::log_probe(&probe);
    let info = probe.info;
    let device = xhci::XhciInput::new(probe.controller);
    install_all(Vec::from([(Backend::Xhci(device), info)]))?;
    crate::console::EARLY_CONSOLE.write_str("kernel: xhci ready\n");
    Ok(())
}

/// Publish the PS/2 fallback when neither virtio-input nor xHCI provided a
/// keyboard or pointer.
#[cfg(all(target_arch = "x86_64", not(any(test, feature = "test-support"))))]
fn init_ps2() -> KernelResult<()> {
    use kernel_core::console::Console;

    let devices = match ps2::probe() {
        Ok(devices) => devices,
        Err(KernelError::NotFound) => {
            crate::console::EARLY_CONSOLE.write_str("kernel: ps2 none\n");
            return Err(KernelError::NotFound);
        }
        Err(error) => {
            crate::console::EARLY_CONSOLE.write_str("kernel: ps2 error\n");
            return Err(error);
        }
    };
    let count = devices.len();
    let devices: Vec<(Backend, InputInfo)> = devices
        .into_iter()
        .map(|(device, info)| (Backend::Ps2(device), info))
        .collect();
    install_all(devices)?;
    crate::console::EARLY_CONSOLE.write_str("kernel: ps2 ready devices=");
    crate::console::EARLY_CONSOLE.write_u64(count as u64);
    crate::console::EARLY_CONSOLE.write_str("\n");
    Ok(())
}

/// Order probed devices so the first keyboard becomes `event0`, the first
/// pointer `event1`, and any remaining devices follow in probe order.
fn select_devices<T>(probed: Vec<(T, InputInfo)>) -> Vec<(T, InputInfo)> {
    let mut items: Vec<Option<(T, InputInfo)>> = probed.into_iter().map(Some).collect();
    let mut kinds = Vec::with_capacity(items.len());
    for (_, info) in items.iter().flatten() {
        kinds.push(info.classify());
    }
    let mut order: Vec<usize> = Vec::new();
    if let Some(index) = kinds.iter().position(|kind| *kind == InputClass::Keyboard) {
        order.push(index);
    }
    for (index, kind) in kinds.iter().enumerate() {
        if *kind == InputClass::Pointer && !order.contains(&index) {
            order.push(index);
            break;
        }
    }
    for index in 0..items.len() {
        if order.len() >= MAX_INPUT_DEVICES {
            break;
        }
        if !order.contains(&index) {
            order.push(index);
        }
    }
    let mut selected = Vec::with_capacity(order.len().min(MAX_INPUT_DEVICES));
    for index in order.into_iter().take(MAX_INPUT_DEVICES) {
        if let Some(item) = items.get_mut(index).and_then(Option::take) {
            selected.push(item);
        }
    }
    selected
}

/// Install every backend and register `/dev/input/event0`, `event1`, ... .
///
/// A failed registration rolls back every node published by this call and
/// leaves the device table empty.
#[cfg(all(target_arch = "x86_64", not(any(test, feature = "test-support"))))]
fn install_all(devices: Vec<(Backend, InputInfo)>) -> KernelResult<()> {
    use kernel_core::console::Console;

    if devices.is_empty() {
        return Err(KernelError::NotFound);
    }
    let mut table = INPUTS.lock();
    if !table.is_empty() {
        return Err(KernelError::AlreadyExists);
    }
    table.reserve(devices.len());
    for (index, (backend, info)) in devices.into_iter().enumerate() {
        if let Backend::Virtio(_) = backend {
            let console = &crate::console::EARLY_CONSOLE;
            console.write_str("kernel: virtio-input name=");
            let name = core::str::from_utf8(&info.name[..info.name_len]).unwrap_or("?");
            console.write_str(name);
            console.write_str("\n");
        }
        let (major, minor) = node_numbers_for(index);
        let name = format!("input/event{index}");
        let node: Arc<dyn CharDevice> = Arc::new(InputNode { device: index });
        if let Err(error) = devfs::register_char_device(&name, major, minor, node) {
            for rollback in 0..table.len() {
                let _ = devfs::unregister_char_device(&format!("input/event{rollback}"));
            }
            table.clear();
            return Err(error);
        }
        table.push(Input::new(backend, info));
    }
    PRESENT.store(true, Ordering::Release);
    Ok(())
}

/// Drain the device and wake `poll`/`epoll` waiters when events arrived.
///
/// Called from the timer hook and the syscall-exit hook. The fast atomic check
/// keeps the no-device path to a single load.
pub fn poll() -> bool {
    if !PRESENT.load(Ordering::Acquire) {
        return false;
    }
    let drained = {
        let mut guard = INPUTS.lock();
        let mut any = false;
        for input in guard.iter_mut() {
            any |= input.drain();
        }
        any
    };
    if drained {
        crate::process::wake_poll_waiters();
    }
    drained
}

/// Read queued events into an ABI codec buffer.
///
/// The record size and wire layout belong to the installed
/// [`InputEventCodec`]; without one the operation is not supported.
fn pop_queue_into(
    queue: &mut EventQueue,
    clock: TimestampClock,
    buffer: &mut [u8],
) -> KernelResult<usize> {
    let codec = event_codec().ok_or(KernelError::NotSupported)?;
    if codec.record_size == 0 {
        return Err(KernelError::InvalidArgument);
    }
    let mut count = 0;
    let mut offset = 0;
    while offset + codec.record_size <= buffer.len() {
        let Some(record) = queue.pop() else {
            break;
        };
        if !(codec.encode)(
            &record.event,
            clock,
            &mut buffer[offset..offset + codec.record_size],
        ) {
            break;
        }
        offset += codec.record_size;
        count += 1;
    }
    if count == 0 {
        Err(KernelError::WouldBlock)
    } else {
        Ok(count * codec.record_size)
    }
}

fn read_events_for(
    device: usize,
    file_id: Option<u64>,
    clock: TimestampClock,
    buffer: &mut [u8],
) -> KernelResult<usize> {
    let record_size = event_codec().ok_or(KernelError::NotSupported)?.record_size;
    if record_size == 0 || buffer.len() < record_size {
        return Err(KernelError::InvalidArgument);
    }
    let mut guard = INPUTS.lock();
    let input = guard.get_mut(device).ok_or(KernelError::DeviceNotFound)?;
    input.drain();
    if let (Some(id), Some(owner)) = (file_id, input.grab)
        && owner != id
    {
        return Err(KernelError::WouldBlock);
    }
    let client =
        file_id.and_then(|id| input.clients.iter().find(|client| client.id == id).cloned());
    if let Some(client) = client {
        drop(guard);
        let mut queue = client.queue.lock();
        return pop_queue_into(&mut queue, clock, buffer);
    }
    pop_queue_into(&mut input.queue, clock, buffer)
}

fn poll_ready_for(device: usize, file_id: Option<u64>, request: Readiness) -> Readiness {
    let mut guard = INPUTS.lock();
    let Some(input) = guard.get_mut(device) else {
        return Readiness::NONE;
    };
    input.drain();
    if let (Some(id), Some(owner)) = (file_id, input.grab)
        && owner != id
    {
        return Readiness::NONE;
    }
    if !request.contains(Readiness::READABLE) {
        return Readiness::NONE;
    }
    if let Some(client) =
        file_id.and_then(|id| input.clients.iter().find(|client| client.id == id).cloned())
    {
        let ready = !client.queue.lock().is_empty();
        return if ready {
            Readiness::READABLE
        } else {
            Readiness::NONE
        };
    }
    if !input.queue.is_empty() {
        Readiness::READABLE
    } else {
        Readiness::NONE
    }
}

/// Pop neutral events from a queue without an ABI codec (host tests).
#[cfg(any(test, feature = "test-support"))]
pub fn pop_neutral_events(
    queue: &mut EventQueue,
    out: &mut [kernel_gfx::input::InputEvent],
) -> usize {
    let mut count = 0;
    while count < out.len() {
        let Some(record) = queue.pop() else {
            break;
        };
        out[count] = record.event;
        count += 1;
    }
    count
}

/// Release `file_id`'s exclusive grab on `device` when its descriptor closes.
fn release_grab(device: usize, file_id: u64) {
    let mut guard = INPUTS.lock();
    if let Some(input) = guard.get_mut(device)
        && input.grab == Some(file_id)
    {
        input.grab = None;
    }
}

/// Remove a closed file's client queue from `device`.
fn unregister_client(device: usize, file_id: u64) {
    let mut guard = INPUTS.lock();
    if let Some(input) = guard.get_mut(device)
        && let Some(index) = input.clients.iter().position(|client| client.id == file_id)
    {
        input.clients.swap_remove(index);
    }
}

/// Number of open `/dev/input/eventN` client descriptors.
///
/// Polling PS/2/xHCI is pointless when no input client and no console waiter
/// needs key events; the scheduler uses this to skip port-I/O polling while a
/// long non-interactive job runs.
static OPEN_INPUT_FILES: AtomicUsize = AtomicUsize::new(0);

/// Whether any input client descriptor is currently open.
pub fn open_files() -> usize {
    OPEN_INPUT_FILES.load(core::sync::atomic::Ordering::Relaxed)
}

/// Per-open input file state: device index, unique id, timestamp clock.
pub struct InputFile {
    device: usize,
    id: u64,
    clock: core::sync::atomic::AtomicU8,
}

fn clock_from_byte(value: u8) -> TimestampClock {
    if value == 1 {
        TimestampClock::Realtime
    } else {
        TimestampClock::Monotonic
    }
}

fn clock_to_byte(clock: TimestampClock) -> u8 {
    match clock {
        TimestampClock::Monotonic => 0,
        TimestampClock::Realtime => 1,
    }
}

impl InputFile {
    fn new(device: usize) -> Self {
        let id = allocate_file_id();
        let client = Arc::new(ClientQueue {
            id,
            queue: SpinLock::new(EventQueue::with_who(INPUT_WHO)),
        });
        {
            let mut guard = INPUTS.lock();
            if let Some(input) = guard.get_mut(device) {
                input.clients.push(client);
            }
        }
        OPEN_INPUT_FILES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        Self {
            device,
            id,
            clock: core::sync::atomic::AtomicU8::new(clock_to_byte(TimestampClock::Monotonic)),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn id(&self) -> u64 {
        self.id
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn device_index(&self) -> usize {
        self.device
    }

    pub fn clock(&self) -> TimestampClock {
        clock_from_byte(self.clock.load(Ordering::Relaxed))
    }

    pub fn set_clock_value(&self, clock: TimestampClock) {
        self.clock.store(clock_to_byte(clock), Ordering::Relaxed);
    }
}

/// Find the shared device state for `device`, returning `DeviceNotFound`.
fn with_device<R>(device: usize, f: impl FnOnce(&Input) -> R) -> KernelResult<R> {
    let guard = INPUTS.lock();
    let input = guard.get(device).ok_or(KernelError::DeviceNotFound)?;
    Ok(f(input))
}

fn with_device_mut<R>(device: usize, f: impl FnOnce(&mut Input) -> R) -> KernelResult<R> {
    let mut guard = INPUTS.lock();
    let input = guard.get_mut(device).ok_or(KernelError::DeviceNotFound)?;
    Ok(f(input))
}

impl InputDeviceOps for InputFile {
    fn info(&self) -> KernelResult<InputInfo> {
        with_device(self.device, |input| input.info.clone())
    }

    fn clock(&self) -> TimestampClock {
        InputFile::clock(self)
    }

    fn set_clock(&self, clock: TimestampClock) -> KernelResult<()> {
        self.set_clock_value(clock);
        Ok(())
    }

    fn key_state(&self) -> KernelResult<[u8; KEY_BITS_BYTES]> {
        with_device(self.device, |input| input.state.key)
    }

    fn led_state(&self) -> KernelResult<[u8; LED_BITS_BYTES]> {
        with_device(self.device, |input| input.state.led)
    }

    fn snd_state(&self) -> KernelResult<[u8; SND_BITS_BYTES]> {
        with_device(self.device, |input| input.state.snd)
    }

    fn sw_state(&self) -> KernelResult<[u8; SW_BITS_BYTES]> {
        with_device(self.device, |input| input.state.sw)
    }

    fn abs_info(&self, axis: usize) -> KernelResult<AbsInfo> {
        with_device(self.device, |input| {
            if input.info.supports_abs(axis) {
                Ok(input.info.abs_info[axis])
            } else {
                Err(KernelError::InvalidArgument)
            }
        })?
    }

    fn set_abs_info(&self, axis: usize, info: AbsInfo) -> KernelResult<()> {
        if axis >= ABS_CNT {
            return Err(KernelError::InvalidArgument);
        }
        with_device_mut(self.device, |input| {
            if !input.info.supports_abs(axis) {
                return Err(KernelError::InvalidArgument);
            }
            let mut incoming = info;
            incoming.value = input.info.abs_info[axis].value;
            input.info.abs_info[axis] = incoming;
            Ok(())
        })?
    }

    fn repeat(&self) -> KernelResult<(u32, u32)> {
        with_device(self.device, |input| {
            (input.state.repeat_delay_ms, input.state.repeat_period_ms)
        })
    }

    fn set_repeat(&self, delay_ms: u32, period_ms: u32) -> KernelResult<()> {
        if period_ms == 0 {
            return Err(KernelError::InvalidArgument);
        }
        with_device_mut(self.device, |input| {
            input.state.repeat_delay_ms = delay_ms;
            input.state.repeat_period_ms = period_ms;
        })
    }

    fn multitouch_value(&self, code: u16, slot: usize) -> KernelResult<i32> {
        if !evdev::is_mt_code(code) {
            return Err(KernelError::InvalidArgument);
        }
        with_device(self.device, |input| {
            evdev::mt_slot_value(&input.state, code, slot)
        })
    }

    fn grab(&self) -> KernelResult<()> {
        with_device_mut(self.device, |input| {
            if input.grab.is_some() {
                return Err(KernelError::Busy);
            }
            input.grab = Some(self.id);
            Ok(())
        })?
    }

    fn ungrab(&self) -> KernelResult<()> {
        with_device_mut(self.device, |input| match input.grab {
            Some(owner) if owner == self.id => {
                input.grab = None;
                Ok(())
            }
            _ => Err(KernelError::InvalidArgument),
        })?
    }

    fn force_feedback_capacity(&self) -> KernelResult<usize> {
        with_device(self.device, |input| {
            if input.info.supports_kind(EventType::Ff) {
                FF_MAX_EFFECTS
            } else {
                0
            }
        })
    }

    fn force_feedback_upload(&self, id: Option<u32>, payload: &[u8]) -> KernelResult<u32> {
        with_device_mut(self.device, |input| {
            if !input.info.supports_kind(EventType::Ff) {
                return Err(KernelError::InvalidArgument);
            }
            let slot = match id {
                Some(id) => {
                    let slot = usize::try_from(id).map_err(|_| KernelError::InvalidArgument)?;
                    if slot >= FF_MAX_EFFECTS {
                        return Err(KernelError::InvalidArgument);
                    }
                    slot
                }
                None => input
                    .state
                    .ff_used
                    .iter()
                    .position(|used| !*used)
                    .ok_or(KernelError::NoSpaceLeft)?,
            };
            input.state.ff_effects[slot].clear();
            input.state.ff_effects[slot].extend_from_slice(payload);
            input.state.ff_used[slot] = true;
            u32::try_from(slot).map_err(|_| KernelError::InvalidArgument)
        })?
    }

    fn force_feedback_erase(&self, id: u32) -> KernelResult<()> {
        with_device_mut(self.device, |input| {
            if let Ok(slot) = usize::try_from(id)
                && slot < FF_MAX_EFFECTS
            {
                input.state.ff_used[slot] = false;
            }
            Ok(())
        })?
    }
}

/// Handle an ABI output write (LED/SND/FF events) from userland.
fn write_events_for(device: usize, data: &[u8]) -> KernelResult<usize> {
    if data.is_empty() {
        return Ok(0);
    }
    let codec = event_codec().ok_or(KernelError::NotSupported)?;
    if codec.record_size == 0 || !data.len().is_multiple_of(codec.record_size) {
        return Err(KernelError::InvalidArgument);
    }
    let mut guard = INPUTS.lock();
    let input = guard.get_mut(device).ok_or(KernelError::DeviceNotFound)?;
    let mut offset = 0;
    while offset + codec.record_size <= data.len() {
        let record = &data[offset..offset + codec.record_size];
        let event = (codec.decode)(record).ok_or(KernelError::InvalidArgument)?;
        if !evdev::handle_output_event(&event, &mut input.state) {
            return Err(KernelError::InvalidArgument);
        }
        offset += codec.record_size;
    }
    Ok(offset)
}

impl CharDevice for InputFile {
    fn read(&self, _offset: u64, buffer: &mut [u8]) -> KernelResult<usize> {
        read_events_for(self.device, Some(self.id), self.clock(), buffer)
    }

    fn write(&self, _offset: u64, data: &[u8]) -> KernelResult<usize> {
        write_events_for(self.device, data)
    }

    fn poll(&self, request: Readiness) -> Readiness {
        poll_ready_for(self.device, Some(self.id), request)
    }

    fn ioctl(&self, request: u32, arg: u64) -> KernelResult<i64> {
        let hook = ioctl_hook().ok_or(KernelError::NotATerminal)?;
        hook(self, request, arg)
    }
}

impl Drop for InputFile {
    fn drop(&mut self) {
        release_grab(self.device, self.id);
        unregister_client(self.device, self.id);
        OPEN_INPUT_FILES.fetch_sub(1, core::sync::atomic::Ordering::Relaxed);
    }
}

/// Registered devtmpfs node. Opens create per-file state bound to this device;
/// the device queue and metadata stay shared.
struct InputNode {
    device: usize,
}

impl CharDevice for InputNode {
    fn open(&self) -> KernelResult<Option<Arc<dyn CharDevice>>> {
        Ok(Some(Arc::new(InputFile::new(self.device))))
    }

    fn read(&self, _offset: u64, buffer: &mut [u8]) -> KernelResult<usize> {
        read_events_for(self.device, None, TimestampClock::Monotonic, buffer)
    }

    fn write(&self, _offset: u64, data: &[u8]) -> KernelResult<usize> {
        write_events_for(self.device, data)
    }

    fn poll(&self, request: Readiness) -> Readiness {
        poll_ready_for(self.device, None, request)
    }

    fn ioctl(&self, _request: u32, _arg: u64) -> KernelResult<i64> {
        Err(KernelError::NotATerminal)
    }
}

#[cfg(test)]
#[path = "input/tests.rs"]
mod tests;
