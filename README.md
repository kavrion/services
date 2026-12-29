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

Suite de host: **779 tests** de librería. El formato de este crate se valida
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
  `TimerfdSetFlags`; red: `NetSocket::take_error() -> Option<KernelError>`.
- `process::table`: cache lock-free `CURRENT_ABI: AtomicU16` con
  `publish_current_abi` y `set_current_abi_id`.

La feature `test-support = []` expone helpers de prueba con
`cfg(any(test, feature = "test-support"))` sin afectar al build normal;
`abi-linux` la usa como dev-dependency.

## Deuda restante

Las superficies de servicio/protocolo que siguen sin ser neutrales del todo
son `/proc`, `/sys`, cgroup2 y sus backends en `kernel-fs`/servicios; netlink y
`net/netlink_socket`; DRM/input/console termios e ioctls UAPI; los structs
POSIX/Linux compartidos (`Termios`, `WinSize`, `Timeval`, `Itimerval`,
`Itimerspec`, `Rlimit`) en `kavrion-abi`; las tablas wire 9P2002.L/netlink
(`wire_error`, `linux_errno`), que son codecs de protocolo; y el loader
ELF/auxv/platform Linux en servicios. No hay ya codificación Linux de frames,
señales, inotify, seccomp, waitid/wait4 ni `ostype` fijo en servicios.
`init` mantiene el asignador de frames, initramfs/kernel image y espacios de
direcciones; `repos/kernel/src/init.rs` lo integra con
`kernel_services::init::with_frames` sin statics duplicados.
