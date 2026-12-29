# Diseño técnico de kernel-services

## Propósito y límites

`kernel-services` implementa los servicios del kernel sin conocer ninguna
personalidad ABI. Todos los errores públicos usan `KernelError`/`KernelResult`
(re-export de `KvError`/`KvResult` desde `kavrion-abi`). El crate no referencia
`abi_linux`, `abi_native` ni `kernel`; los adaptadores ABI lo consumen. La
deuda restante de superficies de servicio/protocolo se detalla al final de
este documento: la limpieza de hooks no convierte todo el kernel en neutral.

Los tipos compartidos neutrales están en `kavrion-abi`: `Mode`, `Ino`, `Off`,
`Pid`, `Uid`, `Gid`, `Dev`, `Size`, `ClockId`, `Timespec`, `Timeval`,
`Rlimit`, `Termios`, `WinSize`, `Itimerval`, `Itimerspec`, `PeerCredentials`,
flags `OpenFlags`/`AccessMode`/xattr, bits de caps sin prefijo `CAP_` y bits de
mount (`RDONLY/NOSUID/NODEV/NOEXEC/...`). Los structs Linux/ABI (`UtsName`,
`SockaddrIn`, `SigEvent`, `SignalfdSiginfo`) viven en
`repos/abi-linux/src/structs.rs`, no en el contrato neutral.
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
  sin encoder el valor neutral se escribe tal cual. `kernel/src/abi.rs::encode_result`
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
- **Red y `ostype`.** `NetSocket::take_error()` devuelve
  `Option<KernelError>` y el dispatch convierte a errno positivo en `SO_ERROR`.
  `kernel-fs::procfs::ProcFs::set_proc_ostype`/`proc_ostype` y
  `kernel_services::proc_backend::{set_proc_ostype,proc_ostype}` configuran
  `/proc/sys/kernel/ostype` con default `kavrion_abi::identity::PRODUCT`
  (`Kavrion`); el perfil compat fija `abi_linux::identity::SYSNAME` (`Linux`).
- **Cache de personalidad (`process/table.rs`).** `CURRENT_ABI: AtomicU16`
  (`AbiId::NATIVE` inicial) y `publish_current_abi(&ProcessTable)` se
  actualizan en `init`, `exec`, scheduler y tests; `set_current_abi_id`
  mantiene la cache. `current_abi_id()` no toma
  `PROCESSES` por syscall y `kernel/src/abi.rs::dispatch_current` hace match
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

Disciplina de línea y lectura no bloqueante del puerto serie/teclado:

```rust
pub enum ConsoleReadOutcome { Read(usize), WouldBlock, Signal(u64) }
pub fn console_read(buffer: &mut [u8]) -> KernelResult<usize>;
pub fn console_try_read(buffer: &mut [u8]) -> ConsoleReadOutcome;
pub fn console_has_input() -> bool;
```

Incluye `CONSOLE_LINE` y los helpers internos de eco/lectura. Lo usan
`fd/ops/io`, `vfs/state`, `process/pending/complete`, `fd/poll` y
`process/sched`.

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
pub fn sys_getitimer(which: u64, ptr: u64) -> KernelResult<()>;
pub fn sys_setitimer(which: u64, new_ptr: u64, old_ptr: u64) -> KernelResult<()>;
pub fn sys_alarm(seconds: u64) -> KernelResult<i64>;
```

También ofrece `sys_timer_create/settime/gettime/getoverrun/delete` con
`KernelResult` y helpers de reloj (`timespec_to_nanos`, `nanos_to_timespec`,
`timeval_to_nanos`, `nanos_to_timeval`, `clock_kind`, `nominal_timespec`,
`clock_resolution_ns`, `clock_now_nanos`, `absolute_deadline`,
`monotonic_seconds`). Los temporizadores POSIX están en `timer/posix.rs`.

### poll_support

Escaneo y serialización de `pollfd`/`epoll_event`:

```rust
pub fn poll_scan(slot: usize, fds_ptr: u64, nfds: usize) -> KernelResult<i64>;
pub fn poll_scan_for(root: Frame, slot: usize, fds_ptr: u64, nfds: usize) -> KernelResult<i64>;
pub fn poll_timerfd_deadline_for(root: Frame, slot: usize, fds_ptr: u64, nfds: u64) -> Option<u64>;
pub fn write_epoll_events(events_ptr: u64, maxevents: usize, events: &[(u32, u64)]) -> KernelResult<usize>;
pub fn write_epoll_events_for(root: Frame, events_ptr: u64, maxevents: usize, events: &[(u32, u64)]) -> KernelResult<usize>;
pub fn write_epoll_events_buffer(buffer: &mut [u8], events: &[(u32, u64)]) -> usize;
```

### select

`select.rs` contiene `SelectState` con campos públicos, constructor `new`,
`scan`, `write_sets` y `write_sets_for` (todos con `KernelResult`), más los
helpers `read_set`, `write_set`, `write_set_for`, `validate_nfds`,
`deadline_from_nanos`, `select_deadline` y `pselect_deadline`. El dispatcher
ABI construirá `SelectState` y usará `process::block_on_select`.

### sysvipc

`sysvipc.rs` contiene la implementación completa de colas de mensajes y
semáforos SysV. API pública:

```rust
pub struct Sembuf { pub sem_num: u16, pub sem_op: i16, pub sem_flg: i16 }
pub struct Caller { pub uid: u32, pub gid: u32, pub pid: i32 }
pub fn try_msg_recv(..., root: Frame, caller: Caller) -> KernelResult<Option<usize>>;
pub fn try_semop(semid: i32, ops: &[Sembuf], pid: i32) -> KernelResult<()>;
pub fn sys_msgget(key: u64, flags: u64) -> KernelResult<i64>;
pub fn sys_msgsnd(msqid: u64, msgp: u64, msgsz: u64, msgflg: u64) -> KernelResult<i64>;
pub fn sys_msgrcv(msqid: u64, msgp: u64, msgsz: u64, msgtyp: u64, msgflg: u64) -> KernelResult<i64>;
pub fn sys_msgctl(msqid: u64, cmd: u64, buf: u64) -> KernelResult<i64>;
pub fn sys_semget(key: u64, nsems: u64, flags: u64) -> KernelResult<i64>;
pub fn sys_semop(semid: u64, sops: u64, nsops: u64) -> KernelResult<i64>;
pub fn sys_semtimedop(semid: u64, sops: u64, nsops: u64, timeout: u64) -> KernelResult<i64>;
pub fn sys_semctl(semid: u64, semnum: u64, cmd: u64, arg: u64) -> KernelResult<i64>;
```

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

- Eliminado de servicios: la codificación numérica de errores de frame,
  constantes/structs/BPF seccomp, constantes y flags Linux de señales, el
  módulo antiguo de máscaras de inotify (sustituido por `fd/notify_mask.rs`),
  constantes Linux de waitid, flags Linux de timerfd y el `ostype` fijo. Los
  frames/eventos usan estados neutrales y hooks.
- Siguen siendo superficies de servicio/protocolo, no capas de personalidad:
  - `/proc`, `/sys`, cgroup2 y sus backends en `kernel-fs`/servicios;
  - netlink y `net/netlink_socket`;
  - DRM/input/console termios e ioctls UAPI;
  - structs POSIX/Linux compartidos `Termios`, `WinSize`, `Timeval`,
    `Itimerval`, `Itimerspec` y `Rlimit` en `kavrion-abi`;
  - tablas wire 9P2002.L/netlink (`wire_error`, `linux_errno`), que son codecs
    de protocolo, no ABI de userspace;
  - loader ELF/auxv/platform Linux en servicios.
- `init.rs` mantiene el asignador de frames, la imagen initramfs/kernel y los
  helpers de espacio de direcciones usados por los servicios; `repos/kernel/src/init.rs`
  integra su inicialización con `kernel_services::init::with_frames` sin
  statics duplicados.
- Los servidores KNA-1 nativos completos (VM/IPC/FS por handles), el userland
  ring3 nativo, ARM/aarch64 y microkernel son el siguiente gran bloque.

## Validación

```bash
source scripts/env.sh
cargo check -p kernel-services --offline
cargo test -p kernel-services --lib --offline -- --test-threads=1
cargo test -p kernel-services --all-targets --offline -- --test-threads=1
cargo fmt -p kernel-services -p kavrion-abi
```

Referencia local: 779 tests de librería en verde y 22 tests en `kavrion-abi`.
