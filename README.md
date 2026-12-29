# kernel-services

Servicios neutrales del kernel Kavrion/X: procesos, descriptores, VFS glue,
consola, entrada, red de servicios, gráficos, almacenamiento y drivers. No
depende de personalidades ABI (`abi-linux`, `abi-native` ni `kernel`): expone
APIs seguras con errores neutrales `KernelError`/`KernelResult` (`KvError` de
`kavrion-abi`) para que los adaptadores ABI traduzcan sus contratos.

## Dependencias

`kavrion-abi`, `kernel-boot`, `kernel-core`, `kernel-fs`, `kernel-net`,
`kernel-drivers`, `kernel-gfx`, `kernel-libs`.

## Documentación

- [docs/README.md](docs/README.md): índice.
- [docs/tecnica.md](docs/tecnica.md): diseño, APIs extraídas y deuda.
- [docs/estructura.md](docs/estructura.md): mapa de módulos y dónde añadir código.

## Build y pruebas

```bash
source scripts/env.sh
cargo check -p kernel-services --offline
cargo test -p kernel-services --lib --offline -- --test-threads=1
cargo test -p kernel-services --all-targets --offline -- --test-threads=1
cargo fmt -p kernel-services -p kavrion-abi
```

Suite de host: **705 tests** de librería. El formato de este crate se valida
con `cargo fmt -p kernel-services -p kavrion-abi` y el workspace completo con
`cargo fmt --check`.

## Hooks ABI neutrales

Los servicios no conocen personalidades ABI; exponen hooks que instala la capa
activa (`abi_linux::dispatch::install_kernel_hooks()` en el perfil compat):

- `process::result`: `AbiResultEncoder`, `set_result_encoder`, `encode_result`
  y `complete_slot_result`/`complete_slot_value`; los frames de syscalls
  bloqueadas escriben `KvError::as_status()` y el encoder traduce a `-errno`
  solo para `AbiId::LINUX` con feature `abi-linux`.
- `process::policy`: `no_new_privs` neutral, `set_policy_reset_hook`/
  `set_policy_inherit_hook`, `force_policy_trap` y
  `terminate_current_for_policy`; el motor seccomp vive en `abi-linux`.
- `signals`: códigos y acciones neutrales, `set_signal_frame_hooks`,
  `SignalDelivery` y hooks de entrega/retorno; el codec Linux del frame está en
  `abi-linux/src/signal_frame.rs`.
- `waitid`/`wait4`: `WaitSelector`/`WaitOptions`/`WaitEvent`, `Wait4Options`/
  `ProcessExitStatus` y escritores hook (`set_waitid_writer`,
  `set_wait_status_writer`).
- `rt_sigtimedwait`/signalfd: `SignalWaitInfo`, `SignalfdEvent` y
  `set_signalfd_codec`; inotify: `NotifyMask` propio en `fd/notify_mask.rs`,
  `NotifyEvent` y `set_notify_codec`; timerfd: `TimerfdCreateFlags`/
  `TimerfdSetFlags`; red: `NetSocket::take_error() -> Option<KernelError>`,
  `SocketOption*`/`SocketOptionValue`/`SocketOptionKind`/`TimestampingFlags`/
  `DeviceName`, `AuxData`/`ReceivedAux`/`SocketRights` sin `cmsghdr`/`SCM_*`,
  `ShutdownHow`, `MessageSocket`/`MessageProtocol`/`NetlinkOption`;
  terminal/console: `TerminalConfig`/`InputFlags`/`OutputFlags`/`LocalFlags`/
  `ControlChar(s)`/`WindowSize`/`FlushQueue`; poll/select: `Readiness`/
  `Interest`/`EpollOp` y límite epoll configurable; SysV IPC: `Caller`,
  `MessageReceiveFlags`/`Outcome`, `SemaphoreOp`/`Outcome` y hooks; klog:
  ring neutral `LogRecord`/snapshot/push/capture; timer: API neutral en
  ns/`Timespec` (`TimerUpdate`, create/set/get/delete).
- `process/table`: cache lock-free `CURRENT_ABI: AtomicU16` con
  `publish_current_abi` y `set_current_abi_id`; `process/waitid.rs`/
  `process/wait.rs` usan `WaitSelector`/`WaitOptions`/`WaitEvent`/
  `WaitEventKind` y `Wait4Options`/`ProcessExitStatus`/`WaitStatusWriter`.
- `process/file_caps.rs`: `FilePrivilege`/`ExecImage`/`ExecPolicy`,
  `FilePrivilegeReader`/`ExecPolicyHook`, `PrivilegePolicy`;
  `services/vfs/security.rs` gestiona xattrs gestionados por nombre/hook sin el
  literal `security.capability` (la semántica Linux vive en
  `abi-linux/src/security_uapi/`).
- `exec`/`dynamic`: `ImageFormat` (`parse` + `required_prefix`),
  `ImageInfo`/`ImageSegment`, `set_image_format_hook`, `parse_image_required`;
  `AuxvProfile`/`StackKind`/`AuxvInput`/`AuxvPair`/`StackLayout`/`StackFrame`,
  `set_auxv_profile_hook`, `build_stack`/`build_registered`,
  `ScriptInvocationHook`; el intérprete, el parseo ELF Linux, `PT_INTERP`, los
  tags `AT_*`, el stack SysV y los límites de `#!` viven en
  `abi-linux/src/dispatch/process/exec/` y `exec_format.rs`. Sin hooks el
  perfil nativo no interpreta formatos de ejecución (`NotSupported`).
- `input`/`drm`: `InputDeviceOps`/`InputEventCodec`/`InputIoctlHook` y
  `DrmIoctlHook`/`DrmEventCodec`; los modelos neutrales viven en
  `kernel-gfx`, y toda la uAPI Linux en `abi-linux/src/dispatch/io/`.
- `vfs`: `MountRequest`/`UmountRequest` neutrales y `MountFlags` con
  `NOSYMFOLLOW`; `kernel-fs` conserva contenedores/hooks y las vistas Linux se
  instalan desde `abi-linux/src/linux_views/`.

La feature `test-support = []` expone helpers de prueba con
`cfg(any(test, feature = "test-support"))` sin afectar al build normal;
`abi-linux` la usa como dev-dependency.

## Deuda restante

Los servicios ya no contienen la semántica Linux de red, DRM/input, proceso/
exec/señales/file caps/RLIMIT, montajes, vistas, consola/termios, SysV IPC,
poll/select ni klog; esa uAPI y sus tablas viven en `abi-linux`. Deuda honesta
restante:

- `repos/services/src/dynamic/mod.rs` conserva el wrapper neutral
  `dynamic::plan_main(&Elf64Header, ...)` (y `repos/services/src/exec/` el resto
  del orquestador) y `ElfError` de `kernel-libs` que usa
  `repos/abi-linux/src/dispatch/mm.rs` (wrapper neutral/fixture).
- `repos/services/src/fd/mount.rs` y comentarios residuales; algunos comentarios/
  hooks en servicios mantienen referencias históricas a Linux.
- En red, `repos/net/src/netlink/route.rs` conserva el inventario neutral y la
  API pública (`network/convert.rs` traduce); el codec rtnetlink y `linux_errno`
  viven en `repos/abi-linux/src/dispatch/net/`. `repos/fs/src/sysfs/fallback.rs`
  y `repos/fs/src/devfs/catalog.rs` conservan catálogo mínimo neutral para tests
  nativos.
- El reloj/timers KNA usan polling/yield; `repos/core/src/policy.rs` mantiene
  `AllowUser` como default de librería (el kernel nativo instala `Strict`).
- Los servidores/servicios KNA-1 nativos completos (VM/IPC/FS por handles,
  `EVENT_WAIT` con cola de espera, `TASK_SPAWN`) y el userland ring3 nativo
  siguen pendientes.
- `init` mantiene el asignador de frames, initramfs/kernel image y espacios de
  direcciones; `repos/kernel/src/init.rs` lo integra con
  `kernel_services::init::with_frames` sin statics duplicados y llama a
  `abi_linux::dispatch::install_kernel_hooks()` y
  `abi_linux::linux_views::install()` en el perfil compat.
