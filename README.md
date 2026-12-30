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

Suite de host: **773 tests** de librería en verde (+2 ignorados). El formato de este crate se valida
con `cargo fmt -p kernel-services -p kavrion-abi` y el workspace completo con
`cargo fmt --check`.

## Actualización 2026-12-30

- `mmio_mapper.rs` reexporta el mapper de `kernel-core` y registra su hook de
  frames; el `unsafe impl MmioMapper` ya no vive en services.
- `input/model.rs` sustituye al eliminado `input/evdev.rs` con metadatos y
  capacidades neutrales; `process/mm/memory.rs` y
  `process/mm/file_access_tests.rs` concentran memoria VMA y pruebas.
- `iommu.rs` implementa DMA estricto por dispositivo (e1000e/NVMe/xHCI),
  context tables por bus, fault polling desde el timer y log RMRR/ATSR.
- `user_mem.rs` usa `UserRead`/`UserWrite` con commit explícito; `dynamic`/
  `exec`/`user` aplican ASLR de PIE/intérprete/stack; optimizaciones medidas
  de scheduler/timers/límites/red/VFS/overlay/SquashFS/free-list.
- `ping_group_range` se movió a `abi-linux`; se corrigieron `fd_reopen` +
  `O_EMPTYPATH`, `execveat`, inotify/utimensat/mount por `/proc/self/fd/N` y la
  resolución de xattrs/stat por proc-fd (`systemd-tmpfiles --create` rc=0).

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
  `publish_current_abi` y `set_current_abi_id`; `DEFAULT_UMASK = 0` neutral y
  `set_default_umask` (el perfil Linux instala `0o022` desde
  `abi-linux/src/dispatch/process/exec/mod.rs`); `process/waitid.rs`/
  `process/wait.rs` usan `WaitSelector`/`WaitOptions`/`WaitEvent`/
  `WaitEventKind` y `Wait4Options`/`ProcessExitStatus`/`WaitStatusWriter`;
  `ProcessExitStatus` no aplica máscaras POSIX (el truncado `& 0xff`/`& 0x7f`
  vive en `abi-linux/src/dispatch/process.rs`). Las transiciones de
  credenciales (`apply_setuid/.../apply_setfsgid` y fixups de capabilities)
  están en `abi-linux/src/dispatch/cred.rs` (`CredentialTransitions`); services
  conserva el modelo neutral de credenciales. `core::arch` expone la fachada
  neutral `TaskFrame`, `USER_BASE`, `USER_LIMIT` y helpers de frame/timer/tss;
  `services/src/process/**` no importa `kernel_core::arch::x86_64`.
- `sched` y `process/priority`: niveles/pesos neutrales `DEFAULT_WEIGHT = 1024`,
  `PRIORITY_LEVELS = 40`, `DEFAULT_PRIORITY_LEVEL = 20`,
  `default_weight_for_priority`/`weight_for_priority` y hook
  `PriorityWeightHook`/`set_priority_weight_hook`/`clear_priority_weight_hook`;
  `process/priority.rs` guarda el nivel por PID con `priority_for_pid`/
  `set_priority_for_pid`/`inherit_priority`. La tabla CFS Linux y la traducción
  nice/prioridad viven en `abi-linux/src/dispatch/process/priority.rs`, que
  instala el hook.
- `process/vma`: hook `ExecMapPolicyHook`/`set_exec_map_policy`/
  `clear_exec_map_policy` (y `allows_write_execute_for`/`allows_write_execute`)
  para decidir W+X por tipo de VMA; por defecto rechaza W+X y
  `abi-linux/src/dispatch/process/exec/mod.rs` instala la regla Linux
  (anónimo privado).
- `process/file_caps.rs`: `FilePrivilege`/`ExecImage`/`ExecPolicy`,
  `FilePrivilegeReader`/`ExecPolicyHook`, `PrivilegePolicy`;
  `services/vfs/security.rs` gestiona xattrs gestionados por nombre/hook sin el
  literal `security.capability` (la semántica Linux vive en
  `abi-linux/src/security_uapi/`).
- `exec`/`dynamic`: `ImageFormat` (`parse` + `required_prefix`),
  `ImageInfo`/`ImageSegment`, `set_image_format_hook`, `parse_image_required`;
  `AuxvProfile`/`StackKind`/`AuxvInput`/`AuxvPair`/`StackLayout`/`StackFrame`,
  `set_auxv_profile_hook`, `build_stack`/`build_registered`,
  `ScriptInvocationHook`; el intérprete, el parseo ELF64 Linux, `PT_INTERP`,
  los tags `AT_*`, el stack SysV y los límites de `#!` viven en
  `abi-linux/src/dispatch/process/exec/` (`linux_elf.rs`, `auxv.rs`) y
  `exec_format.rs`. `dynamic::plan_main_image(&ImageInfo)` es el planificador
  neutral que queda; no hay wrapper `plan_main(&Elf64Header, ...)` ni
  `image_info_from_elf` en producción. Sin hooks el perfil nativo no interpreta
  formatos de ejecución (`NotSupported`).
- `input`/`drm`: `InputDeviceOps`/`InputEventCodec`/`InputIoctlHook` y
  `DrmIoctlHook`/`DrmEventCodec`, más los hooks neutrales de ciclo de vida
  `set_file_open_hook`/`set_file_close_hook`/`set_vt_switch_hook` y números de
  nodo configurables `set_node_numbers`/`node_numbers`; master/auth y permisos
  de render viven en `abi-linux/src/dispatch/io/drm/master.rs`,
  `io::install_device_policy()` se llama desde `install_kernel_hooks()` y la
  uAPI Linux completa en `abi-linux/src/dispatch/io/`. `console/keymap.rs`
  concentra el keymap ASCII/terminal neutral con tests; `input/evdev.rs` es
  solo metadatos/capacidades internas neutrales. Firmware HID/PS2/virtio emite
  `kernel_gfx::input::InputEvent` neutral, `drivers::firmware` tiene default
  neutral sin raíces y la política Linux `/lib/firmware` vive en
  `abi-linux/src/dispatch/io/input/firmware.rs`.
- `vfs`/`fd`: `MountRequest`/`UmountRequest` neutrales y `MountFlags` con
  `NOSYMFOLLOW`; hooks neutrales `set_root_layout_hook`,
  `set_virtual_mount_hook`, `set_unmount_hook`, `set_mount_authorization_hook`,
  `set_mknod_authorization_hook`, `set_capability_gate_hook` y
  `set_socket_node_mode_hook`. El layout Linux de arranque, los FS virtuales,
  el cleanup cgroup/fscontext, la autorización y el modo de inodo socket se
  implementan en `abi-linux/src/dispatch/fs/mount.rs`; los modos de creación
  usan el hook de umask de `abi-linux/src/dispatch/fs/mod.rs`.
  `fd` expone `SealSet`/`SealCodec`/`set_seal_codec` (`F_SEAL_*` en
  `abi-linux/src/dispatch/fs/fd_seals.rs`), `EventfdFlags` (constantes `EFD_*`
  en `abi-linux/src/dispatch/misc.rs`), `NamespaceKind` (mapeo `CLONE_NEW*` en
  `abi-linux/src/dispatch/namespace.rs`) y `fd_block_device` para ioctls de
  bloque (`BLK*` en `abi-linux/src/dispatch/io.rs`). La clasificación de consola
  usa `Inode::is_terminal()`; la escritura de direcciones pendientes usa
  `PendingPeerAddress`/`PendingAddressWriter`/`set_pending_address_writer` con
  codec Linux en `abi-linux/src/dispatch/net.rs`; el empaquetado wire de
  `getdents`/`dirent` y el shim `SOCKADDR_UN_LEN`/`encode_addr` de `kernel-net`
  ya no viven en services. `kernel-fs` conserva contenedores/hooks y las vistas
  Linux se instalan desde `abi-linux/src/linux_views/`.

La feature `test-support = []` expone helpers de prueba con
`cfg(any(test, feature = "test-support"))` sin afectar al build normal;
`abi-linux` la usa como dev-dependency.

## Deuda restante

Los servicios ya no contienen la semántica Linux de red, DRM/input, proceso/
exec/señales/file caps/RLIMIT, montajes, vistas, consola/termios, SysV IPC,
poll/select, klog, ELF64, master/auth DRM ni el wire de `getdents`/rtnetlink;
esa uAPI, sus tablas y codecs viven en `abi-linux`. Deuda honesta restante:

- Modelo POSIX de proceso conservado como servicio neutral:
  `setpgid`/`setsid` en `process/session.rs`, tty de sesión en
  `process/tty.rs`, semántica fork/clone en `process/fork.rs`,
  `Resource`/`ResourceLimit` en `process/limits.rs` y nombres/comentarios
  `CLONE_NEWUTS` en `process/uts.rs`; la uAPI/flags Linux y los codecs de
  frame/wait están en `abi-linux`.
- DAC/chmod/chown de VFS en `vfs/permissions.rs` (owner/fsuid y capabilities
  neutrales de `kavrion-abi`; mount/mknod/capability ya están en hooks) y
  nombres de opciones tmpfs `is_tmpfs_option` en `fd/mount.rs`; el servicio
  neutral no interpreta la política completa de chmod/chown.
- Rutas de nodo DRM `dri/card0`/`dri/renderD128` y formateo sysfs de
  conectores/DPMS en `drm/mod.rs`/`drm/sysfs_hooks.rs`; números de nodo,
  master/auth y revocación por VT ya están en `abi-linux`.
- `input/model.rs` contiene el modelo/capacidades neutrales (sin layouts ni ioctls Linux); `input/evdev.rs` se eliminó.
- `ping_group_range` vive en `abi-linux/src/dispatch/net/ping_group_range.rs`;
  el catálogo de nodos Linux de host en `vfs/state/test_support.rs` solo bajo
  `cfg(test)`/`test-support`; producción usa catálogo vacío y recibe el de
  `abi-linux`.
- `kernel-net` conserva el modelo neutral de inventario/rutas
  (`kernel_net::network` y `netlink::route` sin wire ni `convert.rs`); toda la
  traducción rtnetlink/Linux está en
  `abi-linux/src/dispatch/net/netlink/route/linux.rs`. Los fallbacks
  `fs/src/sysfs/fallback.rs` y `fs/src/devfs/catalog.rs` son neutrales vacíos;
  las vistas Linux están en `abi-linux/src/linux_views/`.
- `repos/core/src/policy.rs` usa `WriteExecutePolicy::Strict` por defecto;
  `AllowUser` solo lo instala `abi-linux/src/linux_entry.rs`.
- `repos/abi-linux/abi-linux.toml` mantiene `signed=false`; `TASK_SPAWN` sigue
  reservado (`NotSupported`) y el reloj/timers KNA usan polling/yield. Los
  servicios KNA-1 nativos completos (transferencia de handles IPC, VM
  shared/reserve/guard/parcial, timers con wait-queue), el userland ring3
  nativo, ARM/aarch64/microkernel y el release firmado/hardware físico siguen
  pendientes.
- `repos/tests/userland/linux/` concentra los fixtures Linux x86_64;
  `build.sh` sin `KAVRION_ABI=linux`/`KAVRION_BUILD_LINUX_FIXTURES=1` sale con
  rc=2 por defecto.
- `init` mantiene el asignador de frames, initramfs/kernel image y espacios de
  direcciones; `repos/kernel/src/init.rs` lo integra con
  `kernel_services::init::with_frames` sin statics duplicados y llama a
  `abi_linux::linux_entry::install()`,
  `abi_linux::dispatch::install_kernel_hooks()` y
  `abi_linux::linux_views::install()` en el perfil compat.
