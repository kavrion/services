# Estructura de kernel-services

## Árbol por dominios

- `user_mem.rs`: validación/copia de memoria de usuario y cadenas exec.
- `console.rs`, `console_io.rs`: consola temprana, termios y disciplina de línea.
- `signals.rs`: eventos de señal neutrales (`HANGUP`..`REALTIME_MAX`), acciones
  compactas (`action::*`), `MaskOperation`, `TimerNotification`/
  `TimerCreateRequest`, `SIGNAL_CODE_*` y hooks de frame de señal; sin
  constantes, structs ni BPF seccomp Linux.
- `process/`: tabla (`CURRENT_ABI` y `publish_current_abi`), scheduler,
  credenciales, VMA/mm, futex, `pending/`, `wait`, `waitid`, señales, tty, UTS
  y ayudantes `prctl`, `priority`, `limits`; `process/result.rs` (result
  encoder), `process/policy.rs` (`no_new_privs` y hooks de política),
  `process/pending/signal_wait.rs` (hook `SignalWaitWriter`).
- `process/pending/`: estado de syscalls bloqueadas y su completion neutral.
- `fd/`: tabla de descriptores, pipe, eventfd, timerfd (`TimerfdCreateFlags`/
  `TimerfdSetFlags`), signalfd (codec por hook), inotify con
  `notify_mask.rs` (`NotifyMask` propio) y `NotifyEvent`, epoll, poll, flock,
  socket, mount/namespace fds y ops de ficheros.
- `dynamic/`, `exec/`, `user/`, `user_mem.rs`: loader ELF/cpio, stack SysV,
  ventanas de usuario y validación/copia de memoria de usuario.
- `vfs/`: estado global, namespace de mounts, path, mutaciones, permisos,
  seguridad (capabilities) y wrappers de montaje.
- `net/`: pila de sockets de servicio (UDP/TCP/UNIX/ICMP/netlink), cmsg,
  rights, sockopt y eventos de red; `NetSocket::take_error()` devuelve
  `Option<KernelError>`.
- `input/`, `drm/`, `gfx/`: entrada evdev/PS2/xHCI, DRM/KMS y framebuffer.
- `page_cache/`, `loop_device.rs`, `virtio_blk/`, `nvme.rs`, `ahci.rs`:
  almacenamiento y caché de páginas.
- `acpi.rs`, `pci.rs`, `iommu.rs`, `smp.rs`, `tpm.rs`, `mmio_mapper.rs`,
  `virtio_blk/`, `virtio_modern.rs`, `virtio_gpu/`, `virtio_net/`, `e1000e.rs`:
  drivers e integración virtualizada.
- `timer.rs`, `timer/posix.rs`: calibración de tick, alarmas reales y timers POSIX.
- `poll_support.rs`, `select.rs`, `sysvipc.rs`: soporte extraído para el
  dispatcher ABI (poll/epoll, select y System V IPC).
- `init.rs`: asignador de frames, initramfs/kernel image y espacio de direcciones.
- `crypto/`, `kma.rs`, `proc_backend/`: soporte transversal;
  `proc_backend::{set_proc_ostype, proc_ostype}` configura `ostype` con default
  `kavrion_abi::identity::PRODUCT`.
- `lib.rs`: declara módulos; la feature `test-support = []` expone helpers de
  prueba con `cfg(any(test, feature = "test-support"))`.

## Dónde añadir código

- Servicios nuevos: módulo de dominio en `src/` con API `KernelResult` y sin
  tipos de personalidad ABI.
- Traducción Linux/ABI: fuera de este crate (`repos/abi-linux`); si un servicio
  necesita un formato o estado ABI, expón un hook o codec neutral
  (`set_result_encoder`, `set_policy_*_hook`, `set_signal_frame_hooks`,
  `set_waitid_writer`, `set_wait_status_writer`, `set_signal_wait_writer`,
  `set_signalfd_codec`, `set_notify_codec`) y registra la implementación en la
  capa ABI.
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
  `kavrion-abi` y el resto de contratos Linux en `abi-linux` (`seccomp/`,
  `signal_frame.rs`, `dispatch/`). `kavrion-abi` mantiene solo los tipos
  neutrales compartidos (`Timespec`, `Timeval`, `Rlimit`, `Termios`, `WinSize`,
  `Itimerval`, `Itimerspec`, escalares, `CLOCK_*`, `seek`, `PeerCredentials`).
  Las superficies de servicio/protocolo (`/proc`, `/sys`, cgroup2, netlink,
  DRM/input/console termios e ioctls UAPI, loader ELF/auxv/platform Linux)
  siguen siendo deuda documentada en la sección «Deuda restante» de
  `tecnica.md`.
- Documentación en español; identificadores y comentarios de código en inglés.
