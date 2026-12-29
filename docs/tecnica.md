# Diseño técnico de kernel-services

## Propósito y límites

`kernel-services` implementa los servicios del kernel sin conocer ninguna
personalidad ABI. Todos los errores públicos usan `KernelError`/`KernelResult`
(re-export de `KvError`/`KvResult` desde `kavrion-abi`). El crate no referencia
`abi_linux`, `abi_native` ni `kernel`; los adaptadores ABI lo consumen. La
deuda residual honesta (wrapper `plan_main`, comentarios, fallbacks de
`repos/fs`, inventario neutral de `repos/net`, servicios KNA nativos completos)
se detalla al final de este documento; la mayor parte de la semántica Linux ya
se extrajo a `abi-linux` en la oleada del 2026-12-29.

Los tipos compartidos neutrales están en `kavrion-abi`: `Mode`, `Ino`, `Off`,
`Pid`, `Uid`, `Gid`, `Dev`, `Size`, `ClockId`, `Timespec`, `PeerCredentials`,
`FileKind`/`FileMetadata`/`FsDirEntry`, flags `OpenFlags`/`AccessMode`/xattr,
bits de caps sin prefijo `CAP_` y bits de mount (`RDONLY/NOSUID/NODEV/NOEXEC/
NOSYMFOLLOW/...`). Todos los structs Linux/ABI (`Timeval`, `Rlimit`, `Itimerval`,
`Itimerspec`, `Termios`, `WinSize`, `UtsName`, `SockaddrIn`, `SigEvent`,
`SignalfdSiginfo`) viven en `repos/abi-linux/src/structs.rs`, no en el contrato
neutral. El terminal usa el modelo neutral
`console::terminal::{TerminalConfig, InputFlags, OutputFlags, LocalFlags,
ControlChar, ControlChars, WindowSize, FlushQueue}`; `poll`/`select` usan
`Readiness`/`Interest`/`EpollOp`, y `sysvipc` solo conserva tipos/hooks
neutrales.
Las constantes de reloj neutrales viven en `kavrion_abi::types` y
`kavrion_abi::time`: `CLOCK_REALTIME=0`, `CLOCK_MONOTONIC=1`,
`CLOCK_PROCESS_CPUTIME_ID=2`, `CLOCK_THREAD_CPUTIME_ID=3`,
`CLOCK_MONOTONIC_RAW=4`, `CLOCK_REALTIME_COARSE=5`,
`CLOCK_MONOTONIC_COARSE=6`, `CLOCK_BOOTTIME=7`.

## Hooks ABI neutrales

Los servicios no conocen personalidades ABI. En lugar de escribir formatos o
errores Linux, los caminos de completion/eventos usan estados neutrales
`KvError::as_status()` y delegan la traducción en hooks que instala la capa
activa (`abi_linux::dispatch::install_kernel_hooks()` en el perfil compat):

- **Resultado de syscalls bloqueadas (`process/result.rs`).**
  `AbiResultEncoder = fn(AbiId, i64) -> i64`, `set_result_encoder`,
  `encode_result`, `complete_slot_result` y `complete_slot_value`. Los éxitos
  se escriben sin cambios y los errores salen de `KernelError::as_status()`;
  sin encoder el valor neutral se escribe tal cual. `repos/kernel/src/abi.rs::encode_result`
  traduce a `-errno` solo para `AbiId::LINUX` con feature `abi-linux`, y
  `init.rs` lo registra con `set_result_encoder`.
- **Política (`process/policy.rs`).** Conserva `no_new_privs` neutral e
  instala `set_policy_reset_hook`/`set_policy_inherit_hook` (`SlotHook`,
  `InheritHook`), con `policy_reset_slot`/`policy_inherit_slot`,
  `force_policy_trap` y `terminate_current_for_policy`. No hay constantes,
  structs ni motor seccomp en servicios: el motor y su estado viven en
  `repos/abi-linux/src/seccomp/` y registran esos hooks.
- **Señales (`signals.rs`).** Códigos internos neutrales `HANGUP`..`REALTIME_MAX`,
  bits `CHILD_BIT`/`KILL_BIT`/`STOP_BIT`, `DEFAULT_ACTION`/`IGNORE_ACTION`,
  flags compactos `action::{NO_CLD_STOP,NO_CLD_WAIT,DETAILED_INFO,RESTORER,ON_STACK,RESTART,NO_DEFER,RESET_HANDLER}`,
  `MaskOperation`, `TimerNotification`/`TimerCreateRequest` y `SIGNAL_CODE_*`.
  No existen constantes, structs ni flags de señal Linux en servicios.
  `SignalDelivery`, `SignalDeliverHook`,
  `SignalReturnHook`, `set_signal_frame_hooks` y `deliver`/`sigreturn`
  delegan el frame de usuario en la capa ABI; `abi-linux/src/signal_frame.rs`
  implementa el codec y sus tests de layout.
- **`waitid` (`process/waitid.rs`).** `WaitSelector {All,Pid,Pgid,Pidfd}`,
  `WaitOptions` con booleanos, `WaitEvent`, `WaitEventKind {Exited,Killed,Dumped,Stopped,Continued}`
  y `WaitIdWriter` (`set_waitid_writer`, `write_waitid_event`); la
  serialización de `siginfo_t` de 128 bytes vive en
  `abi-linux/src/dispatch/process.rs`.
- **`wait4` (`process/wait.rs`).** `Wait4Options {no_hang,report_stopped,report_continued}`,
  `ProcessExitStatus {Exited{code},Signaled{signal,core},Stopped{signal},Continued}`
  y `WaitStatusWriter` (`set_wait_status_writer`, `write_wait_status`); la
  codificación POSIX/Linux del wait status vive en `abi-linux`.
- **`rt_sigtimedwait` y signalfd.** `process/pending/signal_wait.rs` expone
  `SignalWaitInfo`, `SignalWaitWriter` y `set_signal_wait_writer`; `fd/signalfd.rs`
  expone `SignalfdEvent`, `set_signalfd_codec`, `signalfd_record_size` y
  `encode_signalfd_event`. El `siginfo_t` de 128 bytes y `signalfd_siginfo`
  se codifican en `abi-linux`; `SignalfdSiginfo` vive en
  `abi-linux/src/structs.rs`.
- **Inotify (`fd/inotify.rs`, `fd/notify_mask.rs`).** `NotifyMask` tiene bits
  propios de servicio (no Linux); `NotifyEvent`, `set_notify_codec`,
  `minimum_record_size`, `notify_event_size`/`encode`. `Inotify::read` devuelve
  `NotSupported` si no hay codec; `abi-linux/src/dispatch/inotify.rs` traduce
  `IN_*` ↔ `NotifyMask` y serializa `struct inotify_event`.
- **Timerfd (`fd/timerfd.rs`).** `TimerfdCreateFlags {cloexec,nonblock}`,
  `TimerfdSetFlags {abstime,cancel_on_set}`, `fd_timerfd_create(slot,clockid,flags)`
  y `Timerfd::settime(flags,...)`; `abi-linux/src/dispatch/time.rs` traduce
  `abi_linux::time::tfd::*`.
- **Red, identidad y vistas.** `NetSocket::take_error()` devuelve
  `Option<KernelError>` y el dispatch convierte a errno positivo en `SO_ERROR`.
  `net` usa APIs neutrales (`SocketOption`/`SocketOptionValue`/
  `SocketOptionKind`/`TimestampingFlags`/`DeviceName`, `AuxData`/`ReceivedAux`/
  `SocketRights` sin `cmsghdr`/`SCM_*`, `ShutdownHow`, `UnixAddr`/`Ipv4Addr`,
  `MAX_UNIX_PATH=108`, `MessageSocket`/`MessageProtocol`/`NetlinkOption`);
  `kernel_net::network` expone el modelo neutral de enlaces/rutas/vecinos.
  `kernel-fs::{procfs,sysfs,cgroup2,devfs,devpts}` son contenedores VFS
  neutrales con hooks de raíz/catálogo (`set_root_hook`, `ProcIdentity`/
  `set_proc_identity`, `DevPtsConventions`, `StaticLink`, `DevCatalog`,
  snapshots sysfs/input/net/DRM/VT, hooks cgroup2) y fallbacks mínimos;
  `abi-linux/src/linux_views/` implementa y registra las vistas Linux completas
  (`/proc` + `/proc/sys`, `/sys` y uevent, cgroup2, catálogo fijo de
  `/dev`/TPM/enlaces, `devpts`, `kmsg`) desde `linux_views::install()` en el
  arranque temprano del perfil compat. El perfil nativo no carga semántica
  Linux; los fallbacks mínimos de test se documentan en
  `repos/fs/docs/estructura.md`.
- **Consola, poll/select, SysV, klog y timer.** `console/terminal.rs` define
  `TerminalConfig`/`InputFlags`/`OutputFlags`/`LocalFlags`/`ControlChar(s)`/
  `WindowSize`/`FlushQueue`; `console.rs`/`pty.rs`/`console_io.rs` son
  neutrales y `termios`/`termios2`/`winsize`/`c_cc`/ioctls `TC*`/`TIOC*`/`VT_*`/`KD*`
  se traducen en `abi-linux/src/dispatch/io/console.rs`. `fd`/`poll_support`/
  `select` usan `Readiness`/`Interest`/`EpollOp` y límite epoll configurable;
  los layouts Linux (`pollfd`, `epoll_event`, `fd_set`, límite 1024, rutas
  especiales) viven en `abi-linux/src/dispatch/{poll,select}.rs`. `sysvipc`
  solo conserva `Caller`/`MessageReceiveFlags`/`MessageReceiveOutcome`/
  `SemaphoreOp`/`SemaphoreOpOutcome` y hooks; estado y uAPI en
  `abi-linux/src/dispatch/sysvipc/`. `console/klog.rs` es un ring buffer
  neutral (`LogRecord`, snapshot/push/capture) y `/dev/kmsg`/`/proc/kmsg` en
  `abi-linux/src/linux_views/kmsg.rs`. `timer` expone ns/`Timespec`
  (`TimerUpdate`, create/set/get/delete), con `Timeval`/`Itimerval`/
  `Itimerspec` y marshalling Linux en `abi-linux/src/dispatch/time/`; los
  timeouts de sockopt usan `Duration` neutral y
  `timeout_from_timeval`/`timeout_to_timeval` en `sockopt_uapi.rs`.
- **Input/DRM.** `services/input` expone `InputDeviceOps`/`InputEventCodec`/
  `InputIoctlHook` y emite `kernel_gfx::input::InputEvent` neutral;
  `services/drm` expone `DrmIoctlHook`/`DrmEventCodec` sobre el modelo neutral
  de `kernel-gfx`; la uAPI Linux (`input_event`, `EVIOC*`, `EV_*`, `drm_*`,
  `DRM_IOCTL_*`, codecs y conversiones) vive en
  `abi-linux/src/dispatch/io/{input,drm}/`.
- **Exec e imágenes (`exec/image.rs`, `exec/stack.rs`, `exec/file.rs`, `dynamic/`).**
  `ImageFormat` (`parse` + `required_prefix`), `ImageInfo`/`ImageSegment`,
  `set_image_format_hook`, `parse_image_required`, `clear_image_format_hook`;
  `AuxvProfile`, `AuxvProfileHook = fn(StackKind) -> Option<AuxvProfile>`,
  `AuxvInput`, `AuxvPair`, `StackLayout`/`StackFrame`, `set_auxv_profile_hook`,
  `build_with_profile`/`build_registered` y `size_registered`. El flujo
  `execve` resuelve VFS/initramfs, lee el intérprete por root/cwd, planifica
  ventanas, materializa páginas W^X y registra VMAs; sin hooks devuelve
  `NotSupported`. El parseo/validación ELF64 Linux, `PT_INTERP`, prefijo de
  ficheros grandes, `AT_*`/HWCAP/CLKTCK y la política de stack viven en
  `abi-linux/src/dispatch/process/exec/`. Los límites genéricos de heap/probe
  quedan en servicios; `PATH_MAX` se referencia desde
  `kernel-fs::path::MAX_PATH_LEN` (4096) en `abi-linux`, y `BINPRM_BUF_SIZE`
  (256) sigue en `exec_format.rs`.
- **Cache de personalidad (`process/table.rs`).** `CURRENT_ABI: AtomicU16`
  (`AbiId::NATIVE` inicial) y `publish_current_abi(&ProcessTable)` se
  actualizan en `init`, `exec`, scheduler y tests; `set_current_abi_id`
  mantiene la cache. `current_abi_id()` no toma
  `PROCESSES` por syscall y `repos/kernel/src/abi.rs::dispatch_current` hace match
  directo (`NATIVE => native_dispatch`, `LINUX => abi_linux::dispatch::dispatch`)
  sin trait object; `dispatch_for` conserva el registro estático para API/tests.
- **Helpers de test.** La feature `test-support = []` expone fixtures y
  helpers con `cfg(any(test, feature = "test-support"))` (por ejemplo
  `process::test_support`, `vfs::TEST_LOCK`, `clear_signal_frame_hooks` o
  `finish_signal_hook_test`); `abi-linux` declara `kernel-services` como
  dev-dependency con `features = ["test-support"]` y hace
  `pub use kernel_services`.

## Helpers extraídos del dispatcher

### user_mem

`user_mem` valida rangos contra las page tables (o contra un root explícito en
completion) y copia datos con errores neutrales:

```rust
pub const MAX_EXEC_STRING: usize = 128 * 1024;
pub fn read_user<T: Copy>(ptr: u64) -> KernelResult<T>;
pub fn write_user<T>(ptr: u64, value: T) -> KernelResult<()>;
pub fn write_user_u64(ptr: u64, value: u64) -> KernelResult<()>;
pub fn user_cstr(ptr: u64, max: usize) -> KernelResult<String>;
pub fn user_string_array(ptr: u64, max: usize) -> KernelResult<Vec<String>>;
pub fn exec_string_error(error: KernelError) -> KernelError;
pub fn read_string_array(
    max: usize,
    next: impl FnMut() -> KernelResult<Option<u64>>,
    decode: impl FnMut(u64) -> KernelResult<String>,
) -> KernelResult<Vec<String>>;
pub fn read_user_u64(ptr: u64) -> KernelResult<u64>;
pub fn user_slice(ptr: u64, len: usize) -> Option<&'static [u8]>;
pub fn user_slice_for(root: Frame, ptr: u64, len: usize) -> Option<&'static [u8]>;
pub fn user_slice_mut(ptr: u64, len: usize) -> Option<&'static mut [u8]>;
pub fn user_slice_mut_for(root: Frame, ptr: u64, len: usize) -> Option<&'static mut [u8]>;
```

### console_io

Disciplina de línea neutral y lectura no bloqueante del puerto serie/teclado:

```rust
pub enum ConsoleReadOutcome { Read(usize), WouldBlock, Signal(u64) }
pub fn console_read(buffer: &mut [u8]) -> KernelResult<usize>;
pub fn console_try_read(buffer: &mut [u8]) -> ConsoleReadOutcome;
pub fn console_has_input() -> bool;
```

Usa `console::console_config()` (`TerminalConfig`) y `console::isig_signal`;
los índices `c_cc`, flags `termios` y ioctls Linux de consola/PTY se traducen en
`abi-linux/src/dispatch/io/console.rs`. Lo usan `fd/ops/io`, `vfs/state`,
`process/pending/complete`, `fd/poll` y `process/sched`.

### timer

Calibración de ticks, temporizadores reales y POSIX. Expone:

```rust
pub const TIMER_TICKS_PER_SEC: u64 = 100;
pub const ALARM_SLOTS: usize = 16;
pub fn calibrated_nanos_per_tick() -> u64;
pub fn calibrate_nanos_per_tick() -> u64;
pub fn tick_deadline_for(now_ns: u64, deadline_ns: u64, now_ticks: u64) -> u64;
pub fn real_timer_state(pid: u64, now_ns: u64) -> Option<(u64, u64)>;
pub fn get_real_timer(pid: u64, now_ns: u64) -> Option<(u64, u64)>;
pub fn set_real_timer(pid: u64, now_ns: u64, value_ns: u64, interval_ns: u64);
pub fn take_expired_timers(out: &mut [u64]) -> usize;
pub fn next_alarm_deadline() -> Option<u64>;
```

También ofrece API neutral en ns/`Timespec` (`TimerUpdate`, create/set/get/
delete) y helpers de reloj (`timespec_to_nanos`, `nanos_to_timespec`,
`clock_kind`, `nominal_timespec`, `clock_resolution_ns`, `clock_now_nanos`,
`absolute_deadline`, `monotonic_seconds`). Los temporizadores POSIX están en
`timer/posix.rs`; `Timeval`/`Itimerval`/`Itimerspec` y el marshalling de
usuario (`sys_getitimer`/`sys_setitimer`/`sys_alarm`/`sys_timer_*`) viven en
`abi-linux/src/dispatch/time/{itimer.rs,posix.rs}`, y los timeouts de sockopt
usan `Duration` con `timeout_from_timeval`/`timeout_to_timeval` en
`sockopt_uapi.rs`. El scheduler usa `NICE_TO_WEIGHT` como política neutral.

### poll_support

Readiness neutral y hooks de completion (los layouts Linux viven en
`abi-linux/src/dispatch/poll.rs`):

```rust
pub struct PollRequest { pub fd: i32, pub readable: bool, pub writable: bool }
pub struct Readiness { pub readable: bool, pub writable: bool, pub error: bool,
                       pub hangup: bool, pub invalid: bool }
pub fn poll_request(slot: usize, request: PollRequest) -> Readiness;
pub fn poll_limit() -> usize;
pub fn set_poll_limit(limit: usize);
pub fn validate_poll_count(nfds: usize) -> KernelResult<()>;
pub fn set_poll_scan_hook(hook: PollScanHook);
pub fn set_poll_deadline_hook(hook: PollDeadlineHook);
pub fn set_epoll_write_hook(hook: EpollWriteHook);
pub fn poll_scan_for(root: Frame, slot: usize, fds_ptr: u64, nfds: usize) -> KernelResult<i64>;
pub fn poll_timerfd_deadline_for(root: Frame, slot: usize, fds_ptr: u64, nfds: u64) -> Option<u64>;
pub fn write_epoll_events_for(root: Frame, events_ptr: u64, maxevents: usize, events: &[(u32, u64)]) -> KernelResult<usize>;
```

`abi-linux` instala los hooks de escaneo `pollfd`, deadline de timerfd y
serialización `epoll_event`; el servicio solo conserva readiness semántica y el
límite configurable.

### select

`select.rs` contiene `FdSet` (bitmap neutral del tamaño de `FD_MAX`),
`SelectState` con campos públicos, constructor `new`, `scan` y `write_sets_for`
(hook de escritura para completion), más `validate_nfds` y
`deadline_from_nanos`. La lectura/escritura de `fd_set` y la decodificación de
`timeval`/`timespec` Linux viven en `abi-linux/src/dispatch/select.rs`; el
dispatcher ABI construye `SelectState` y usa `process::block_on_select`.

### sysvipc

`sysvipc.rs` solo conserva los tipos neutrales de petición (`Caller`,
`MessageReceiveFlags`, `MessageReceiveOutcome`, `SemaphoreOp`,
`SemaphoreOpOutcome`) y los hooks `MessageReceiveHook`/`SemaphoreOpHook` que
completion invoca para `Pending::MsgRecv`/`Pending::SemOp`. Las colas de
mensajes, los semáforos, los layouts Linux `msqid_ds`/`semid_ds`/`sembuf` y las
constantes `IPC_*`/`MSG_*`/`SEM_*` viven en
`abi-linux/src/dispatch/sysvipc/`; `install_kernel_hooks()` registra ambos
hooks. `wake_msg_waiters`/`wake_sem_waiters` siguen en `process/pending.rs`.


### Procesos

- `process::limits` (`limit_of_pid`, `store_limit_of_pid`) sustituye al antiguo
  `limit_of_pid_for_enforcement`; `process/mm.rs` y `process/table.rs` usan
  `process::limit_of_pid` directamente.
- `process::prctl` guarda el estado por PID y expone `pdeathsig_for_pid`,
  `is_subreaper_pid`, `get_pdeathsig`, `get_child_subreaper`,
  `dumpable_for_pid`, `set_dumpable`, `set_pdeathsig`,
  `set_child_subreaper` y `reset_dumpable_after_exec`.
- `process::priority` guarda los nice values y expone `nice_for_pid`,
  `set_nice_for_pid` e `inherit_priority` (usado por `fork`/`clone`).
- `complete_interrupted_sleep` no lo usa ningún servicio; permanece en el
  adaptador ABI.

## Deuda restante

- Extraído de servicios en esta oleada: red netlink/uevent Linux y uAPI de
  sockets (`sockopt_uapi.rs`, `cmsg.rs`, `unix_addr.rs`, `netlink_uapi.rs`,
  `netlink/**`, `linux_errno`); DRM/input uAPI (`ioctl*` e `input/ioctl.rs`
  eliminados); RLIMIT/`prlimit64`, seccomp, señales/frame, file caps/securebits/
  exec privilege, formato de ejecución Linux, montajes/`fsconfig`/`at` flags,
  vistas `/proc`/`/sys`/cgroup2/`/dev`/`/dev/pts`/`kmsg`, consola/termios/
  ioctls, poll/select Linux, SysV IPC estado/uAPI, klog y marshalling Linux de
  timers. Todo ello vive en `abi-linux`.
- Superficies residuales documentadas:
  - `kernel-services::proc_backend` es neutral (metadatos y hooks); las vistas
    Linux completas viven en `abi-linux/src/linux_views/` y se instalan con
    `linux_views::install()`. En `repos/fs` (`kernel-fs`) quedan la mecánica
    VFS, los contratos de hooks y los fallbacks mínimos
    (`repos/fs/src/sysfs/fallback.rs`, `repos/fs/src/devfs/catalog.rs`) para
    tests embebidos/nativos; ~62 menciones residuales
    (comentarios/fallback/hooks/tipo `Uevent`) están documentadas.
  - `repos/services/src/fd/mount.rs` conserva comentarios/adaptadores residuales;
    `repos/net/src/netlink/route.rs` mantiene el inventario neutral y la API
    pública `kernel_net::network` (`network/convert.rs` traduce), mientras el
    codec rtnetlink y `linux_errno` viven en
    `repos/abi-linux/src/dispatch/net/`; `net/netlink_socket` expone
    `MessageSocket`/`MessageProtocol`/`NetlinkOption` neutrales.
  - `repos/services/src/dynamic/mod.rs` conserva el wrapper neutral
    `dynamic::plan_main(&Elf64Header, &[u8])` y `ElfError` de `kernel-libs`
    consumido por `repos/abi-linux/src/dispatch/mm.rs`, y los fixtures sintéticos
    ELF de `exec::test_support` (solo feature `test-support`/tests).
  - La semántica de `kernel-core` (política W^X y layout de entrada) es
    configurable: `WriteExecutePolicy::{Strict,AllowUser}` (default de librería
    `AllowUser` por compatibilidad de tests; el kernel nativo instala `Strict`)
    y `SyscallEntryLayout` (`NEUTRAL_FMASK`, `set_entry_layout`).
  - Los servidores/servicios KNA-1 nativos completos (`TASK_SPAWN`, handles IPC
    transfer, VM shared/reserve/guard/parcial, timers con wait-queue,
    `EVENT_WAIT` con polling/yield), el userland ring3 nativo, ARM/aarch64 y
    microkernel son el siguiente gran bloque.
- `init.rs` mantiene el asignador de frames, la imagen initramfs/kernel y los
  helpers de espacio de direcciones usados por los servicios; `repos/kernel/src/init.rs`
  integra su inicialización con `kernel_services::init::with_frames` sin
  statics duplicados y llama `abi_linux::dispatch::install_kernel_hooks()` y
  `abi_linux::linux_views::install()` en compat.

## Validación

```bash
source scripts/env.sh
cargo check -p kernel-services --offline
cargo test -p kernel-services --lib --offline -- --test-threads=1
cargo test -p kernel-services --all-targets --offline -- --test-threads=1
cargo fmt -p kernel-services -p kavrion-abi
```

Referencia local: **705 tests de librería** en verde y 33 tests en
`kavrion-abi`; el total del workspace es 3006 passed / 0 failed / 1 ignored
(validación 2026-12-29).
