# Documentación de kernel-services

Índice de la documentación del crate neutral de servicios:

- [tecnica.md](tecnica.md): arquitectura, tipos neutrales, hooks ABI neutrales,
  cache `CURRENT_ABI`, helpers extraídos del dispatcher, `test-support`, deuda
  restante y validación (779 tests).
- [estructura.md](estructura.md): árbol de módulos por dominio,
  responsabilidades, límites y dónde añadir código o tests.

La documentación de cada crate ABI vive en su propio repositorio
(`repos/abi`, `repos/abi-linux`, `repos/abi-native`).
