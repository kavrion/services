# Documentación de kernel-services

Índice de la documentación del crate neutral de servicios:

- [tecnica.md](tecnica.md): arquitectura, tipos neutrales, hooks ABI neutrales
  (red/sockets, DRM/input, proceso/exec/señales/file caps, scheduler/VMA/umask,
  VFS/montajes, terminal/keymap, poll/select, SysV IPC, klog, timer; toda su
  uAPI Linux vive en `abi-linux`), cache `CURRENT_ABI`, helpers extraídos del
  dispatcher, `test-support`, deuda restante y validación (703 tests).
- [estructura.md](estructura.md): árbol de módulos por dominio,
  responsabilidades, límites y dónde añadir código o tests.

La documentación de cada crate ABI vive en su propio repositorio
(`repos/abi`, `repos/abi-linux`, `repos/abi-native`).
