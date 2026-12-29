# Estructura de kernel-services

## Árbol por dominios

- `user_mem.rs`: validación/copia de memoria de usuario y cadenas exec.
- `console.rs`, `console/terminal.rs`, `console/klog.rs`, `console_io.rs`:
  consola temprana, modelo neutral de terminal (`TerminalConfig`, `InputFlags`,
  `OutputFlags`, `LocalFlags`, `ControlChar`, `ControlChars`, `WindowSize`,
  `FlushQueue`), ring buffer de log neutral (`LogRecord`, snapshot/push/
  capture) y disciplina de línea neutral; la traducción
  `termios`/`termios2`/`winsize`/`c_cc`/ioctls `TC*`/`TIOC*`/`VT_*`/`KD*` y
  `/dev/kmsg` 1:11 viven en `abi-linux/src/dispatch/io/console.rs` y
  `abi-linux/src/linux_views/kmsg.rs`.
- `signals.rs`: eventos de señal neutrales (`HANGUP`..`REALTIME_MAX`), acciones
  compactas (`action::*`), `MaskOperation`, `TimerNotification`/
  `TimerCreateRequest`, `SIGNAL_CODE_*` y hooks de frame de señal; sin
  constantes, structs ni BPF seccomp Linux.
- `process/`: tabla (`CURRENT_ABI` y `publish_current_abi`), scheduler
  (`NICE_TO_WEIGHT` como política neutral), credenciales, VMA/mm, futex,
  `pending/`, wait/waitid neutrales (`WaitSelector`/`WaitOptions`/`WaitEvent`/
  `WaitEventKind`, `Wait4Options`/`ProcessExitStatus`, escritores hook),
  señales neutrales (`SignalOrigin`, `MaskOperation`, `TimerNotification`),
  tty, UTS, RLIMIT neutral (`limits` con `Resource`/`ResourceLimit`),
  `file_caps.rs` (`FilePrivilege`/`ExecImage`/`ExecPolicy`/
  `FilePrivilegeReader`/`ExecPolicyHook`/`PrivilegePolicy`) y ayudantes `prctl`,
  `priority`, `limits`; `process/result.rs` (result encoder),
  `process/policy.rs` (`no_new_privs` y hooks de política),
  `process/pending/signal_wait.rs` (hook `SignalWaitWriter`). Los tipos Linux
  de rlimit/señales/file caps viven en `abi-linux` (`dispatch/process/rlimit.rs`,
  `signal_frame.rs`, `security_uapi/`).
- `process/pending/`: estado de syscalls bloqueadas y su completion neutral.
- `fd/`: tabla de descriptores, pipe, eventfd, timerfd (`TimerfdCreateFlags`/
  `TimerfdSetFlags`), signalfd (codec por hook), inotify con
  `notify_mask.rs` (`NotifyMask` propio) y `NotifyEvent`, epoll, poll, flock,
  socket, mount/namespace fds y ops de ficheros.
- `dynamic/`, `exec/`, `user/`, `user_mem.rs`: orquestador `execve` neutral
  (`exec/{image,stack,file}.rs` con hooks `ImageFormat`/`AuxvProfile`/
  `ScriptInvocationHook`), planificador/materializador W^X
  (`dynamic/{mod,loader,stack}.rs`), loader estático/cpio y ventanas de usuario
  (`user.rs`, `user/map.rs`), validación/copia de memoria de usuario. El
  parseo ELF Linux, `PT_INTERP`, `AT_*`, shebang/BINPRM y stack SysV viven en
  `abi-linux/src/dispatch/process/exec/` y `exec_format.rs`. Queda el wrapper
  `dynamic::plan_main(&Elf64Header)`/`ElfError` de
  `repos/services/src/dynamic/mod.rs` usado por
  `repos/abi-linux/src/dispatch/mm.rs`.
- `vfs/`: estado global, namespace de mounts, path, mutaciones, permisos,
  seguridad (xattrs gestionados por nombre/hook sin el literal
  `security.capability`) y wrappers de montaje. `vfs/mount.rs` expone el
  modelo neutral (`MountRequest`, `UmountRequest`, `MountFlags` con
  `NOSYMFOLLOW` y atributos de `kavrion_abi::mount`); la decodificación de
  flags Linux (`MS_*`, `MNT_*`, `MOUNT_ATTR_*`, `MOVE_MOUNT_*`, `OPEN_TREE_*`,
  `fsconfig`, `at`) vive en `abi-linux/src/dispatch/{fs/mount.rs,mount_api.rs}`.
- `net/`: pila de sockets de servicio (UDP/TCP/UNIX/ICMP/netlink), `cmsg`
  neutral (`AuxData`/`ReceivedAux`), `rights` (`SocketRights`), `sockopt`
  tipado neutral (`SocketOption`/`SocketOptionValue`/`SocketOptionKind`/
  `TimestampingFlags`/`DeviceName`), `route` como adaptador de inventario
  neutral y `netlink_socket` con `MessageSocket`/`MessageProtocol`/
  `NetlinkOption` neutrales; `NetSocket::take_error()` devuelve
  `Option<KernelError>`. `services/net/uevent.rs` se eliminó; la traducción de
  contrato Linux (`SO_*`, `cmsghdr`/`SCM_*`, `sockaddr_un`, `AF_*`/`SOCK_*`,
  netlink UAPI, `linux_errno`) vive en `abi-linux/src/dispatch/net/`.
- `input/`, `drm/`, `gfx/`: entrada neutral (evdev/PS2/xHCI, `InputDeviceOps`,
  `InputEventCodec`/`InputIoctlHook`, `EventType`/`InputEvent` de `kernel-gfx`),
  DRM/KMS neutral (backends, props, eventos, `DrmIoctlHook`/`DrmEventCodec`) y
  framebuffer; la uAPI/ioctls Linux (`input_event`, `EVIOC*`, `EV_*`, structs
  `drm_*`, `DRM_IOCTL_*`, codecs) viven en `abi-linux/src/dispatch/io/`.
- `page_cache/`, `loop_device.rs`, `virtio_blk/`, `nvme.rs`, `ahci.rs`:
  almacenamiento y caché de páginas.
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
  restante honesta está en `tecnica.md`: wrapper `plan_main`/`ElfError` en
  `dynamic/mod.rs`, comentarios en `fd/mount.rs`, inventario neutral en
  `repos/net/src/netlink/route.rs`, fallbacks mínimos en
  `repos/fs/src/sysfs/fallback.rs` y `repos/fs/src/devfs/catalog.rs`, default
  `AllowUser` en `repos/core/src/policy.rs` y servicios KNA-1 nativos completos
  (`TASK_SPAWN`, transferencia de handles, VM shared/reserve/guard/parcial,
  timers wait-queue).
- Documentación en español; identificadores y comentarios de código en inglés.
