# Estructura de kernel-services

## Árbol por dominios

- `user_mem.rs`: validación/copia de memoria de usuario y cadenas exec.
- `console.rs`, `console/terminal.rs`, `console/keymap.rs`, `console/klog.rs`,
  `console_io.rs`: consola temprana, modelo neutral de terminal
  (`TerminalConfig`, `InputFlags`, `OutputFlags`, `LocalFlags`, `ControlChar`,
  `ControlChars`, `WindowSize`, `FlushQueue`), keymap ASCII/terminal neutral
  (~US, CR/DEL, control y secuencias xterm) movido desde `kernel-gfx` con sus
  tests, ring buffer de log neutral (`LogRecord`, snapshot/push/capture) y
  disciplina de línea neutral; la traducción
  `termios`/`termios2`/`winsize`/`c_cc`/ioctls `TC*`/`TIOC*`/`VT_*`/`KD*` y
  `/dev/kmsg` 1:11 viven en `abi-linux/src/dispatch/io/console.rs` y
  `abi-linux/src/linux_views/kmsg.rs`.
- `signals.rs`: eventos de señal neutrales (`HANGUP`..`REALTIME_MAX`), acciones
  compactas (`action::*`), `MaskOperation`, `TimerNotification`/
  `TimerCreateRequest`, `SIGNAL_CODE_*` y hooks de frame de señal; sin
  constantes, structs ni BPF seccomp Linux.
- `process/`: tabla (`CURRENT_ABI` y `publish_current_abi`, `DEFAULT_UMASK = 0`
  neutral y `set_default_umask`), scheduler (`DEFAULT_WEIGHT`,
  `PRIORITY_LEVELS`, `DEFAULT_PRIORITY_LEVEL`, `weight_for_priority` y hook
  `set_priority_weight_hook`), `priority.rs` con niveles neutrales por PID,
  credenciales neutrales, VMA/mm (hook `set_exec_map_policy` para W+X),
  futex, `pending/`, wait/waitid neutrales (`WaitSelector`/`WaitOptions`/
  `WaitEvent`/`WaitEventKind`, `Wait4Options`/`ProcessExitStatus` sin máscaras
  POSIX, escritores hook), señales neutrales (`SignalOrigin`,
  `MaskOperation`, `TimerNotification`), tty, UTS, RLIMIT neutral (`limits`
  con `Resource`/`ResourceLimit`), `file_caps.rs`
  (`FilePrivilege`/`ExecImage`/`ExecPolicy`/`FilePrivilegeReader`/
  `ExecPolicyHook`/`PrivilegePolicy`) y ayudantes `prctl`, `priority`,
  `limits`; `process/result.rs` (result encoder), `process/policy.rs`
  (`no_new_privs` y hooks de política), `process/pending/signal_wait.rs`
  (hook `SignalWaitWriter`). La fachada neutral `kernel_core::arch`
  (`TaskFrame`, `USER_BASE`, `USER_LIMIT`, helpers de frame) evita imports
  directos de `arch::x86_64` en `process/**`. Los tipos Linux de rlimit,
  señales/file caps, la tabla CFS y las transiciones de credenciales viven en
  `abi-linux` (`dispatch/process/{rlimit,priority}.rs`, `dispatch/cred.rs`,
  `signal_frame.rs`, `security_uapi/`).
- `process/pending/`: estado de syscalls bloqueadas y su completion neutral.
- `fd/`: tabla de descriptores (`SealSet`/`SealCodec` y `set_seal_codec` para
  seals neutrales), pipe, eventfd (`EventfdFlags` con semaphore/nonblock/cloexec
  neutrales), timerfd (`TimerfdCreateFlags`/`TimerfdSetFlags`), signalfd (codec
  por hook), inotify con `notify_mask.rs` (`NotifyMask` propio) y
  `NotifyEvent`, epoll, poll, flock, socket, mount/namespace fds
  (`NamespaceKind` neutral), `char.rs` (`fd_block_device`) y ops de ficheros.
  El wire `getdents`/`dirent`, los `F_SEAL_*`, `EFD_*`, `BLK*` y el mapeo
  `CLONE_NEW*` están en `abi-linux`.
- `dynamic/`, `exec/`, `user/`, `user_mem.rs`: orquestador `execve` neutral
  (`exec/{image,stack,file}.rs` con hooks `ImageFormat`/`AuxvProfile`/
  `ScriptInvocationHook`), planificador/materializador W^X
  (`dynamic/{mod,loader,stack}.rs`, con `plan_main_image(&ImageInfo)` neutral),
  loader estático/cpio y ventanas de usuario (`user.rs`, `user/map.rs`),
  validación/copia de memoria de usuario. El parseo ELF64 Linux
  (`linux_elf.rs`), `PT_INTERP`, `AT_*`, shebang/BINPRM y stack SysV viven en
  `abi-linux/src/dispatch/process/exec/` y `exec_format.rs`; `ElfError` de
  `kernel-libs` sigue tipando errores de carga/mapeo en `user`/`dynamic`.
- `vfs/`: estado global, namespace de mounts, path, mutaciones, permisos,
  seguridad (xattrs gestionados por nombre/hook sin el literal
  `security.capability`) y wrappers de montaje. `vfs/mount.rs` expone el
  modelo neutral (`MountRequest`, `UmountRequest`, `MountFlags` con
  `NOSYMFOLLOW` y atributos de `kavrion_abi::mount`) y hooks
  `set_virtual_mount_hook`/`set_unmount_hook`; `vfs/state.rs` expone
  `set_root_layout_hook`; `vfs/permissions.rs` expone
  `set_capability_gate_hook`/`set_mount_authorization_hook`/
  `set_mknod_authorization_hook`; `vfs/mutate.rs` expone
  `set_socket_node_mode_hook` y `Inode::is_terminal()` clasifica terminales.
  El layout Linux de arranque, los FS virtuales, el cleanup cgroup/fscontext y
  la política de socket viven en `abi-linux/src/dispatch/fs/mount.rs`; la
  decodificación de flags Linux (`MS_*`, `MNT_*`, `MOUNT_ATTR_*`,
  `MOVE_MOUNT_*`, `OPEN_TREE_*`, `fsconfig`, `at`) vive en
  `abi-linux/src/dispatch/{fs/mount.rs,mount_api.rs}`. El catálogo de nodos de
  host de test está aislado en `vfs/state/test_support.rs` (solo
  `cfg(test)`/`test-support`); producción usa catálogo vacío.
- `net/`: pila de sockets de servicio (UDP/TCP/UNIX/ICMP/netlink), `cmsg`
  neutral (`AuxData`/`ReceivedAux`), `rights` (`SocketRights`), `sockopt`
  tipado neutral (`SocketOption`/`SocketOptionValue`/`SocketOptionKind`/
  `TimestampingFlags`/`DeviceName`), `route` como traductor semántico sobre
  `kernel_net::network` y `netlink_socket` con `MessageSocket`/
  `MessageProtocol`/`NetlinkOption` neutrales; `NetSocket::take_error()`
  devuelve `Option<KernelError>`. `services/net/uevent.rs` se eliminó y el
  shim Unix de `kernel-net` ya no existe; la traducción de contrato Linux
  (`SO_*`, `cmsghdr`/`SCM_*`, `sockaddr_un`, `AF_*`/`SOCK_*`, netlink UAPI,
  rtnetlink y `linux_errno`) vive en `abi-linux/src/dispatch/net/`. Las
  direcciones pendientes de sockets se escriben mediante
  `PendingPeerAddress`/`PendingAddressWriter` (`process/pending/complete.rs`),
  con codec Linux en `abi-linux/src/dispatch/net.rs`; `ping_group_range` se
  movió a `abi-linux/src/dispatch/net/ping_group_range.rs` (services conserva
  el estado neutral).
- `input/`, `drm/`, `gfx/`: entrada neutral (`input/model.rs` con
  `InputDeviceInfo`/`InputEvent`/capacidades y `input/probe.rs`, PS/2/xHCI;
  `input/evdev.rs` se eliminó; `InputDeviceOps`,
  `InputEventCodec`/`InputIoctlHook`, `EventType`/`InputEvent` de `kernel-gfx`),
  DRM/KMS neutral (backends, props, eventos, `DrmIoctlHook`/`DrmEventCodec`,
  hooks de lifecycle/VT y números de nodo configurables) y framebuffer; la
  uAPI/ioctls Linux (`input_event`, `EVIOC*`, `EV_*`, structs `drm_*`,
  `DRM_IOCTL_*`, master/auth y codecs) viven en
  `abi-linux/src/dispatch/io/{input,drm}/` y
  `abi-linux/src/dispatch/io/drm/master.rs`. `drm/mod.rs` conserva las rutas
  `dri/card0`/`dri/renderD128` y `drm/sysfs_hooks.rs` el formateo sysfs de
  conectores/DPMS (residual documentado). Firmware: el default de
  `drivers::firmware` es neutral sin raíces y la política Linux está en
  `abi-linux/src/dispatch/io/input/firmware.rs`.
- `page_cache/`, `loop_device.rs`, `virtio_blk/`, `nvme.rs`, `ahci.rs`:
  almacenamiento y caché de páginas; `mmio_mapper.rs` es un wrapper fino que
  reexporta el mapper del TCB (`kernel_core::mmio_mapper`) y registra el hook
  de frames en `kernel_main`.
- `iommu.rs`: dominios VT-d estrictos por dispositivo; conserva las unidades,
  drena faults con throttling desde el timer, registra RMRR/ATSR y expone
  `restrict_device_dma_areas`; e1000e/NVMe/xHCI lo invocan antes de habilitar
  bus mastering. `user_mem.rs` expone `UserRead`/`UserWrite` con
  `commit()` explícito y validación de jerarquía; `dynamic`/`exec` aplican ASLR
  en PIE/intérprete/stack; `process/mm/memory.rs` y
  `process/mm/file_access_tests.rs` concentran la memoria VMA y sus pruebas.
- `acpi.rs`, `pci.rs`, `iommu.rs`, `smp.rs`, `tpm.rs`, `mmio_mapper.rs`,
  `virtio_blk/`, `virtio_modern.rs`, `virtio_gpu/`, `virtio_net/`, `e1000e.rs`:
  drivers e integración virtualizada.
- `timer.rs`, `timer/posix.rs`: calibración de tick, alarmas reales y timers
  POSIX con API neutral en ns/`Timespec` (`TimerUpdate`, create/set/get/delete);
  `Timeval`/`Itimerval`/`Itimerspec` y el marshalling usuario viven en
  `abi-linux/src/dispatch/time/{itimer.rs,posix.rs}`.
- `poll_support.rs`, `select.rs`, `sysvipc.rs`: readiness neutral
  (`PollRequest`/`Readiness`/`Interest`/`EpollOp`, límite epoll configurable),
  bitmaps `FdSet`/`SelectState` y tipos/hooks neutrales para SysV IPC
  (`Caller`, `MessageReceiveFlags`/`Outcome`, `SemaphoreOp`/`Outcome`); los
  layouts Linux (`pollfd`, `epoll_event`, `fd_set`, `timeval`, `msgbuf`,
  `sembuf`, `msqid_ds`, `semid_ds`), sus números, el límite 1024 y el estado
  SysV viven en `abi-linux/src/dispatch/{poll.rs,select.rs,sysvipc/}`.
- `init.rs`: asignador de frames, initramfs/kernel image y espacio de direcciones.
- `crypto/`, `kma.rs`, `proc_backend/`: soporte transversal; `proc_backend`
  es una caché neutral de metadatos de proceso (cmdline/exe, comm, grupos de
  hilos, ruta de cgroup y hook de heap) sin formateo Linux. El backend `/proc`
  y sus formatos se instalan desde `abi-linux/src/linux_views/`; la identidad
  base vive en `kavrion_abi::identity` y `kernel-fs::procfs::ProcIdentity`.
- `lib.rs`: declara módulos; la feature `test-support = []` expone helpers de
  prueba con `cfg(any(test, feature = "test-support"))`.

## Dónde añadir código

- Servicios nuevos: módulo de dominio en `src/` con API `KernelResult` y sin
  tipos de personalidad ABI.
- Traducción Linux/ABI: fuera de este crate (`repos/abi-linux`); si un servicio
  necesita un formato o estado ABI, expón un hook o codec neutral
  (`set_result_encoder`, `set_policy_*_hook`, `set_signal_frame_hooks`,
  `set_waitid_writer`, `set_wait_status_writer`, `set_signal_wait_writer`,
  `set_signalfd_codec`, `set_notify_codec`, `set_image_format_hook`,
  `set_auxv_profile_hook`, `set_file_privilege_reader`, `set_exec_policy_hook`,
  `set_ioctl_hook`, `set_event_codec`, hooks de poll/select/SysV y
  `set_root_hook`/catálogo de vistas) y registra la implementación en la capa
  ABI (`abi_linux::dispatch::install_kernel_hooks()`,
  `abi_linux::linux_views::install()`, `install_signal_frame_hooks()`).
- Helpers usados por completion con `PROCESSES` tomado: variantes `*_for(root, ...)`
  en `user_mem`, `poll_support` y `select`.
- Tests de host: `#[cfg(test)]` junto al módulo; los tests de syscall/dispatch
  pertenecen a `abi-linux`. Los tests de servicio no deben usar
  `crate::syscall`; los helpers compartidos con integración se exponen bajo
  `cfg(any(test, feature = "test-support"))`.

## Límites y reglas

- `no_std` + `alloc`; sin dependencias de `abi-linux`, `abi-native` o `kernel`.
- Errores tipados `KernelError`; sin `unwrap`/`expect`/`todo!` fuera de tests.
- Los caminos de completion/eventos/ABI de servicios ya no usan valores
  numéricos, constantes ni `errno` de Linux; los tipos compartidos viven en
  `kavrion-abi` (`Timespec`, escalares, `CLOCK_*`, `PeerCredentials`, metadata
  FS) y todos los contratos Linux en `abi-linux` (`seccomp/`, `signal_frame.rs`,
  `security_uapi/`, `linux_views/`, `dispatch/`, `structs.rs`). La deuda
  restante honesta está en `tecnica.md`: modelo POSIX de proceso
  (`process/{session,tty,fork}.rs`), DAC chmod/chown y nombres de opciones
  tmpfs (`vfs/permissions.rs`, `fd/mount.rs`), rutas/sysfs DRM, comentarios
  `CLONE_NEWUTS`,
  catálogo de test (`vfs/state/test_support.rs`), `abi-linux.toml signed=false`,
  `TASK_SPAWN`/handles IPC/VM shared/timers wait-queue pendientes, reloj/timers
  KNA con polling/yield y ARM/aarch64/microkernel.
- Documentación en español; identificadores y comentarios de código en inglés.
