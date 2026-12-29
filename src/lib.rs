//! kernel-services: neutral Kavrion kernel services.
//!
//! This crate owns processes, descriptors, VFS glue, console, storage, networking,
//! graphics and driver integration behind safe service APIs. It does not depend on
//! any ABI personality crate (`abi-linux`/`abi-native`); ABI adapters depend on
//! this crate and translate their syscall contracts to these services.
#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

pub mod acpi;
pub mod ahci;
pub mod console;
pub mod console_io;
pub mod crypto;
pub mod drm;
pub mod dynamic;
pub mod e1000e;
pub mod exec;
pub mod fd;
pub mod gfx;
pub mod init;
pub mod input;
pub mod iommu;
pub mod kma;
pub mod loop_device;
pub mod mmio_mapper;
pub mod net;
pub mod nvme;
pub mod page_cache;
pub mod pci;
pub mod poll_support;
pub mod proc_backend;
pub mod process;
pub mod pty;
pub mod sched;
pub mod select;
pub mod signals;
pub mod smp;
pub mod sysvipc;
pub mod timer;
pub mod tpm;
pub mod user;
pub mod user_mem;
pub mod vfs;
pub mod virtio_9p;
pub mod virtio_blk;
pub mod virtio_gpu;
pub mod virtio_modern;
pub mod virtio_net;
pub mod virtio_rng;

/// Service crates composed by the kernel.
pub use kernel_drivers as drivers;
pub use kernel_fs as fs;
pub use kernel_gfx as gfx_api;
pub use kernel_libs as libs;
pub use kernel_net as net_api;
