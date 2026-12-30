//! Neutral IPv4 network service and typed socket wrappers.
//!
//! [`init`] selects the first available NIC in a fixed order (legacy
//! virtio-net, then e1000e), runs a bounded synchronous DHCP probe before
//! exposing the network to userland, and publishes a single [`NetStack`]
//! guarded by [`SpinLock`]. The stack is generic over [`NetDevice`]; the NIC
//! wrapper dispatches to virtio-net or e1000e without duplicating
//! ARP/IPv4/UDP/TCP. When a lease arrives the interface uses the IP, mask,
//! gateway and DNS from the ACK; when the probe fails the static QEMU
//! user-mode configuration (`10.0.2.15/24`, gateway `10.0.2.2` and DNS
//! `10.0.2.3`) is kept as the fallback. The stack has no scheduler dependency:
//! the caller drains it with [`poll`]; blocking socket reads register
//! [`crate::process::Pending::NetRead`] and activity wakes the waiters with
//! [`crate::process::wake_net_waiters`].
//!
//! [`UdpSocket`], [`TcpSocket`], [`IcmpSocket`] and [`UnixSocket`] add the
//! descriptor-facing contract over the stack and local-socket registry: local
//! ephemeral ports, connected peers, source filtering, port release on drop,
//! bounded TCP handshake/accept loops, non-blocking state, readiness,
//! timestamps and credentials. [`NetSocket`] unifies the families behind
//! [`crate::fd::FdObject::Socket`]; descriptor rights are shared through
//! [`rights`] and the neutral [`cmsg`] model. `Pending::NetRead`/`NetAccept`
//! drive blocking receives and accepts, while local write/connect/shutdown
//! wake waiters. A missing stack reports `NetworkDown`; unconnected sends
//! report `DestinationAddressRequired`/`NotConnected`.
//!
//! [`NetlinkSocket`] is the documented neutral message-socket service for
//! inventory, control and device-event protocol roles: `bind` stores the
//! neutral port/group address, group membership is tracked through typed
//! options and the bounded queue exposes readiness. Compatibility protocol
//! numbers, option identifiers, address layouts, request handlers and
//! device-event snapshots live in the ABI adapter, which installs them through
//! the neutral transport hooks.
//!
//! Socket options are stored as neutral [`SocketOption`]/[`SocketOptionValue`]
//! pairs and applied by the wrappers where the stack can honour them:
//! keepalive, TCP buffers, IPv4 TOS, device binding and timeouts. Receive
//! timestamps, credential delivery and descriptor rights are serialized by
//! the ABI adapter; the service only exposes neutral metadata.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use kavrion_abi::types::PeerCredentials;
use kernel_core::console::Console;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};
use kernel_fs::sysfs::{NetDeviceInfo, NetDeviceType, NetLinkFlags, NetOperState};

// Neutral re-exports of the kernel-net API. Compatibility user ABI constants
// and wire layouts live in the ABI adapter; the service surface only exposes
// neutral types.
pub use kernel_net::{
    AddressFamily, ArpCache, ArpOperation, ArpPacket, DeviceType, DhcpClient, DhcpClientState,
    DhcpEvent, DhcpHeader, DhcpLease, DhcpMessage, DhcpMessageType, DhcpOptions, DhcpTimers,
    ETHERTYPE_ARP, ETHERTYPE_IPV4, EthernetHeader, ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST,
    ICMP_HEADER_LEN, IcmpHeader, IcmpKind, IpFamily, Ipv4Addr, Ipv4Header, LinkFlags,
    LoopbackDevice, MacAddr, NeighborState, NetConfig, NetDevice, NetStack, NetStats, NetdevFlags,
    NetlinkOption, NetlinkProtocol, NetlinkSocketType, OperState, RouteAddr, RouteEntry,
    RouteFlags, RouteIp, RouteKind, RouteLink, RouteNeighbor, RouteProtocol, RouteProvider,
    RouteScope, RouteSnapshot, RouteTable, ShutdownHow, Socket, SocketAddr, SocketTable,
    SocketType, TcpAccepted, TcpConnection, TcpConnectionInfo, TcpEvent, TcpHeader, TcpState,
    UdpHeader, UnixAddr, UnixSocketType, broadcast_route_addr, broadcast_route_entry,
    broadcast_route_link, broadcast_route_neighbor, clear_route_provider, route_snapshot,
    set_route_provider,
};
// `TCP_MAX_BACKLOG` lives in `kernel_net::stack`, not at the crate root.
pub use kernel_net::stack::TCP_MAX_BACKLOG;

/// Remove a pathname from the local-socket registry after a VFS `unlink`.
///
/// Callers pass either the raw userspace path or the canonical global VFS
/// path; remove every spelling that can match the canonical logical registry
/// key so a symlinked parent (`/var/run -> ../run`) or a chroot prefix does
/// not leave a stale entry behind.
/// Update a bound pathname socket's registry key after `rename(2)`.
pub fn rename_unix_path(old_path: &str, new_path: &str) {
    kernel_net::unix::rename_registered_path(old_path, new_path);
    let root = crate::process::current_fs_root();
    let cwd = crate::process::current_cwd();
    let resolved = (
        crate::vfs::resolve_root_path(root.as_str(), cwd.as_str(), old_path, false),
        crate::vfs::resolve_root_path(root.as_str(), cwd.as_str(), new_path, false),
    );
    if let (Ok(old_global), Ok(new_global)) = resolved
        && let (Ok(old_logical), Ok(new_logical)) = (
            crate::vfs::root_relative_global(root.as_str(), &old_global),
            crate::vfs::root_relative_global(root.as_str(), &new_global),
        )
        && (old_logical != old_path || new_logical != new_path)
    {
        kernel_net::unix::rename_registered_path(&old_logical, &new_logical);
    }
    if let (Ok(old_logical), Ok(new_logical)) = (
        crate::vfs::root_relative_global(root.as_str(), old_path),
        crate::vfs::root_relative_global(root.as_str(), new_path),
    ) && (old_logical != old_path || new_logical != new_path)
    {
        kernel_net::unix::rename_registered_path(&old_logical, &new_logical);
    }
}

pub fn forget_unix_path(path: &str) {
    kernel_net::unix::remove_registered_path(path);
    let root = crate::process::current_fs_root();
    let cwd = crate::process::current_cwd();
    if let Ok(global) = crate::vfs::resolve_root_path(root.as_str(), cwd.as_str(), path, false)
        && let Ok(logical) = crate::vfs::root_relative_global(root.as_str(), &global)
        && logical != path
    {
        kernel_net::unix::remove_registered_path(&logical);
    }
    if let Ok(logical) = crate::vfs::root_relative_global(root.as_str(), path)
        && logical != path
    {
        kernel_net::unix::remove_registered_path(&logical);
    }
}

use crate::e1000e::E1000eNet;
use crate::virtio_net::VirtioNet;

mod boot_dhcp;
pub mod cmsg;
mod dhcp_runtime;
mod icmp_socket;
mod net_socket;
mod netlink_socket;
#[doc(hidden)]
pub mod rights;
mod route;
mod sockopt;
mod tcp_socket;
mod udp_socket;
mod unix_socket;
pub use cmsg::{AuxData, ReceivedAux, SocketRights};
pub use icmp_socket::{
    DgramPingPolicyHook, IcmpSocket, clear_dgram_ping_policy_hook, ping_dgram_allowed,
    raw_icmp_allowed, set_dgram_ping_policy_hook,
};
pub use net_socket::{AcceptedSocket, NetSocket};
pub use netlink_socket::NetlinkSocket;
pub use sockopt::{
    DEFAULT_SOCKET_BUF, DeviceName, MAX_DEVICE_NAME, SockOptions, SocketOption, SocketOptionKind,
    SocketOptionValue, TimestampPrecision, TimestampState, TimestampingFlags,
};
pub use tcp_socket::TcpSocket;
pub use udp_socket::UdpSocket;
pub use unix_socket::UnixSocket;

/// Dirección IPv4 asignada a la interfaz de red activa.
pub const NET_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
/// Longitud de prefijo de la interfaz.
pub const NET_PREFIX_LEN: u8 = 24;
/// Puerta de enlace de QEMU user-mode.
pub const NET_GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
/// Servidor DNS de QEMU user-mode.
pub const NET_DNS: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 3);

/// Configuración estática de la interfaz, usada como fallback del arranque.
const NET_CONFIG: NetConfig = NetConfig {
    ip: NET_IP,
    prefix_len: NET_PREFIX_LEN,
    gateway: NET_GATEWAY,
    dns: Some(NET_DNS),
};

/// Unconfigured stack used by the temporary probe that emits DHCP DISCOVER.
const UNCONFIGURED: NetConfig = NetConfig {
    ip: Ipv4Addr::ANY,
    prefix_len: 0,
    gateway: Ipv4Addr::ANY,
    dns: None,
};

/// Número máximo de drenajes del dispositivo antes de rendirse con `EAGAIN`
/// cuando el ARP del siguiente salto aún no está resuelto.
const ARP_POLL_LIMIT: u32 = 10_000;

/// NIC concreta publicada por [`init`].
///
/// El wrapper implementa [`NetDevice`] para que [`NetStack`] sea el mismo para
/// virtio-net y e1000e; no contiene lógica de protocolos.
enum Nic {
    Virtio(Arc<VirtioNet>),
    E1000e(Arc<E1000eNet>),
}

impl NetDevice for Nic {
    fn name(&self) -> &str {
        match self {
            Self::Virtio(device) => device.name(),
            Self::E1000e(device) => device.name(),
        }
    }

    fn mac(&self) -> MacAddr {
        match self {
            Self::Virtio(device) => device.mac(),
            Self::E1000e(device) => device.mac(),
        }
    }

    fn mtu(&self) -> usize {
        match self {
            Self::Virtio(device) => device.mtu(),
            Self::E1000e(device) => device.mtu(),
        }
    }

    fn flags(&self) -> NetdevFlags {
        match self {
            Self::Virtio(device) => device.flags(),
            Self::E1000e(device) => device.flags(),
        }
    }

    fn send(&self, frame: &[u8]) -> KernelResult<()> {
        match self {
            Self::Virtio(device) => device.send(frame),
            Self::E1000e(device) => device.send(frame),
        }
    }

    fn recv(&self, buf: &mut [u8]) -> KernelResult<Option<usize>> {
        match self {
            Self::Virtio(device) => device.recv(buf),
            Self::E1000e(device) => device.recv(buf),
        }
    }
}

/// Pila IPv4/UDP única del kernel, creada por [`init`].
static STACK: SpinLock<Option<NetStack<Nic>>> = SpinLock::new(None);

/// Driver de la NIC activa, para el log `kernel: net device=...`.
static DEVICE_KIND: SpinLock<Option<&'static str>> = SpinLock::new(None);

/// Effective boot configuration: DHCP lease or static fallback.
static BOOT: SpinLock<Option<boot_dhcp::BootNetwork>> = SpinLock::new(None);

/// Credentials of the running process for credential ancillary data on local sockets.
///
/// Host tests and early boot without a process table fall back to the same
/// root `pid_t` convention used by the getuid/getgid syscalls.
pub fn current_ucred() -> PeerCredentials {
    PeerCredentials {
        pid: crate::process::current_tgid() as i32,
        uid: crate::process::current_uid().unwrap_or(0),
        gid: crate::process::current_gid().unwrap_or(0),
    }
}

/// Supplementary groups of the running slot (empty before process init).
pub fn current_groups() -> alloc::vec::Vec<u32> {
    crate::process::current_credentials_or_root()
        .groups()
        .to_vec()
}

/// Initialize the global stack exactly once.
///
/// Probing order is fixed: legacy virtio-net first and e1000e as the fallback
/// when virtio is absent. Before publishing the stack it runs a bounded
/// synchronous DHCP probe over a temporary stack without an IP; a lease is
/// applied, and otherwise the static QEMU user-mode configuration is kept. The
/// line `kernel: dhcp lease ...` or `kernel: dhcp fallback static` is written
/// to the boot log. Returns `Ok(())` whether or not a device exists; the caller
/// distinguishes both cases with [`is_up`]. A present but invalid device
/// propagates the error from [`crate::virtio_net::init`] or
/// [`crate::e1000e::init`] and leaves the stack unpublished.
pub fn init() -> KernelResult<()> {
    route::install_provider();
    let mut slot = STACK.lock();
    if slot.is_some() {
        return Ok(());
    }
    let device = match crate::virtio_net::init()? {
        Some(device) => {
            *DEVICE_KIND.lock() = Some("virtio");
            Nic::Virtio(device)
        }
        None => match crate::e1000e::init()? {
            Some(device) => {
                *DEVICE_KIND.lock() = Some("e1000e");
                Nic::E1000e(device)
            }
            None => return Ok(()),
        },
    };
    // The probe uses a disposable stack without an IP (source 0.0.0.0) and
    // port 68; it is dropped afterwards and the final stack is built with the
    // chosen configuration, before userland can open sockets.
    let device = Arc::new(device);
    let mac = device.mac();
    let mut probe_stack = NetStack::new(Arc::clone(&device), UNCONFIGURED);
    let probe = boot_dhcp::probe(&mut probe_stack, mac);
    drop(probe_stack);
    let lease = probe.as_ref().map(|(_, lease)| *lease);
    let boot = boot_dhcp::BootNetwork::decide(lease, NET_CONFIG);
    crate::console::EARLY_CONSOLE.write_str(&boot.log_line());
    *BOOT.lock() = Some(boot);
    let mut stack = NetStack::new(device, boot.config);
    if let Some((client, lease)) = probe
        && stack.udp_bind(kernel_net::dhcp::DHCP_CLIENT_PORT).is_ok()
    {
        let now_ms = kernel_core::arch::monotonic_nanos() / 1_000_000;
        dhcp_runtime::install(client, lease, boot.config, mac, now_ms);
    }
    *slot = Some(stack);
    drop(slot);
    route::broadcast_inventory();
    preload_arp(boot.config);
    Ok(())
}

/// Driver de la interfaz activa (`virtio` o `e1000e`), si hay pila.
pub fn device_kind() -> Option<&'static str> {
    *DEVICE_KIND.lock()
}

/// Nombre de la interfaz activa (`eth0`), si [`init`] publicó una pila.
///
/// Copia el nombre del [`NetDevice`] para no exponer el `Arc` interno; el
/// snapshot de eventos de dispositivo lo usa como `INTERFACE`.
pub fn interface_name() -> Option<String> {
    STACK
        .lock()
        .as_ref()
        .map(|stack| String::from(stack.device().name()))
}

/// Prime the ARP cache for the gateway and the DNS server.
///
/// The first UDP DNS query used to hit an unresolved ARP entry; the bounded
/// send retry returned `EAGAIN` before QEMU delivered the reply and glibc
/// treated the query as failed. Resolving both peers during boot costs about
/// two timer ticks and lets userland resolve names without retrying ARP.
fn preload_arp(config: NetConfig) {
    let mut targets = [config.gateway; 2];
    let mut count = 1;
    if let Some(dns) = config.dns
        && dns != config.gateway
    {
        targets[1] = dns;
        count = 2;
    }
    let mut resolved = 0u64;
    for ip in &targets[..count] {
        for _ in 0..20 {
            match arp_probe_step(*ip) {
                Ok(_) => {
                    resolved += 1;
                    break;
                }
                Err(KernelError::WouldBlock) => {}
                Err(_) => break,
            }
            kernel_core::arch::wait_ticks(1);
        }
    }
    crate::console::EARLY_CONSOLE.write_str("kernel: arp preload ");
    crate::console::write_u64(resolved);
    crate::console::EARLY_CONSOLE.write_str("/");
    crate::console::write_u64(count as u64);
    crate::console::EARLY_CONSOLE.write_str("\n");
}

/// Resolve one ARP peer with a single stack lock, polling on a miss.
fn arp_probe_step(ip: Ipv4Addr) -> KernelResult<MacAddr> {
    let now_ms = kernel_core::arch::monotonic_nanos() / 1_000_000;
    let mut config_update = None;
    let mut active = false;
    let result = {
        let mut slot = STACK.lock();
        let Some(stack) = slot.as_mut() else {
            return Err(KernelError::NetworkDown);
        };
        let result = stack.arp_resolve(ip);
        if matches!(result, Err(KernelError::WouldBlock)) {
            active = poll_stack_locked(stack, now_ms, &mut config_update);
        }
        result
    };
    finish_poll(active, config_update);
    result
}

/// Indica si [`init`] publicó una pila con dispositivo.
pub fn is_up() -> bool {
    STACK.lock().is_some()
}

/// Active interface configuration; the static one before [`init`].
pub fn active_config() -> NetConfig {
    BOOT.lock().as_ref().map_or(NET_CONFIG, |boot| boot.config)
}

/// Apply a configuration change to both the stack and the boot snapshot.
///
/// Used by DHCP renewal and message-socket address/route mutations; a changed
/// subnet or gateway invalidates the stack ARP cache.
pub fn set_active_config(config: NetConfig) {
    if let Some(stack) = STACK.lock().as_mut() {
        stack.set_config(config);
    }
    let mut boot = BOOT.lock();
    match boot.as_mut() {
        Some(entry) => entry.config = config,
        None => {
            *boot = Some(boot_dhcp::BootNetwork {
                config,
                source: boot_dhcp::BootSource::StaticFallback,
            });
        }
    }
}

/// Whether `name` is a live interface name (`lo` or the active NIC).
pub fn interface_exists(name: &str) -> bool {
    if name == "lo" {
        return true;
    }
    interface_name().as_deref() == Some(name)
}

/// Active local IP, after applying the DHCP lease when there was one.
pub fn local_ip() -> Ipv4Addr {
    active_config().ip
}

/// Active DNS server, exposed so boot can write `/etc/resolv.conf`.
///
/// The stack keeps a single DNS because [`DhcpLease`] only stores the first
/// one; additional servers from the ACK are ignored for now.
pub fn dns() -> Option<Ipv4Addr> {
    BOOT.lock().as_ref().and_then(|boot| boot.config.dns)
}

/// Contents of `/etc/resolv.conf` for the active DNS, when there is one.
pub fn resolv_conf() -> Option<String> {
    BOOT.lock()
        .as_ref()
        .and_then(boot_dhcp::BootNetwork::resolv_conf)
}

/// Drena una vez el dispositivo y procesa las tramas recibidas.
///
/// No bloquea: [`crate::virtio_net::VirtioNet::recv`] solo consulta el anillo
/// `used` y [`crate::e1000e::E1000eNet::recv`] recicla TX y consulta el anillo
/// RX. También ejecuta los temporizadores TCP y el cliente DHCP de
/// renovación/rebinding. Devuelve `true` si hubo actividad; en ese caso,
/// después de soltar el lock de la pila, despierta a los waiters de red.
/// Sin pila es un no-op que devuelve `false`.
pub fn poll() -> bool {
    let now_ms = kernel_core::arch::monotonic_nanos() / 1_000_000;
    let mut config_update = None;
    let active = {
        let mut slot = STACK.lock();
        slot.as_mut()
            .is_some_and(|stack| poll_stack_locked(stack, now_ms, &mut config_update))
    };
    finish_poll(active, config_update);
    active
}

/// Drain the stack and service DHCP while the caller holds `STACK`.
fn poll_stack_locked(
    stack: &mut NetStack<Nic>,
    now_ms: u64,
    config_update: &mut Option<NetConfig>,
) -> bool {
    let mut activity = stack.poll();
    activity |= dhcp_runtime::service(stack, now_ms, config_update);
    activity
}

/// Publish poll side effects after releasing `STACK`.
fn finish_poll(active: bool, config_update: Option<NetConfig>) {
    if let Some(config) = config_update {
        if let Some(boot) = BOOT.lock().as_mut() {
            boot.config = config;
        }
        route::broadcast_inventory();
    }
    if active {
        crate::process::wake_net_waiters();
    }
}

fn sysfs_device_type(kind: DeviceType) -> NetDeviceType {
    match kind {
        DeviceType::Loopback => NetDeviceType::Loopback,
        DeviceType::Ethernet => NetDeviceType::Ethernet,
        DeviceType::Other(value) => NetDeviceType::Other(value),
    }
}

fn sysfs_link_flags(flags: LinkFlags) -> NetLinkFlags {
    let mut out = NetLinkFlags::EMPTY;
    if flags.contains(LinkFlags::UP) {
        out |= NetLinkFlags::UP;
    }
    if flags.contains(LinkFlags::BROADCAST) {
        out |= NetLinkFlags::BROADCAST;
    }
    if flags.contains(LinkFlags::DEBUG) {
        out |= NetLinkFlags::DEBUG;
    }
    if flags.contains(LinkFlags::LOOPBACK) {
        out |= NetLinkFlags::LOOPBACK;
    }
    if flags.contains(LinkFlags::POINTOPOINT) {
        out |= NetLinkFlags::POINTOPOINT;
    }
    if flags.contains(LinkFlags::NOTRAILERS) {
        out |= NetLinkFlags::NOTRAILERS;
    }
    if flags.contains(LinkFlags::RUNNING) {
        out |= NetLinkFlags::RUNNING;
    }
    if flags.contains(LinkFlags::NOARP) {
        out |= NetLinkFlags::NOARP;
    }
    if flags.contains(LinkFlags::PROMISC) {
        out |= NetLinkFlags::PROMISC;
    }
    if flags.contains(LinkFlags::MASTER) {
        out |= NetLinkFlags::MASTER;
    }
    if flags.contains(LinkFlags::SLAVE) {
        out |= NetLinkFlags::SLAVE;
    }
    if flags.contains(LinkFlags::MULTICAST) {
        out |= NetLinkFlags::MULTICAST;
    }
    if flags.contains(LinkFlags::PORTSEL) {
        out |= NetLinkFlags::PORTSEL;
    }
    if flags.contains(LinkFlags::DYNAMIC) {
        out |= NetLinkFlags::DYNAMIC;
    }
    if flags.contains(LinkFlags::LOWER_UP) {
        out |= NetLinkFlags::LOWER_UP;
    }
    if flags.contains(LinkFlags::DORMANT) {
        out |= NetLinkFlags::DORMANT;
    }
    if flags.contains(LinkFlags::ECHO) {
        out |= NetLinkFlags::ECHO;
    }
    out
}

fn sysfs_operstate(state: OperState) -> NetOperState {
    match state {
        OperState::Unknown => NetOperState::Unknown,
        OperState::NotPresent => NetOperState::NotPresent,
        OperState::Down => NetOperState::Down,
        OperState::LowerLayerDown => NetOperState::LowerLayerDown,
        OperState::Testing => NetOperState::Testing,
        OperState::Dormant => NetOperState::Dormant,
        OperState::Up => NetOperState::Up,
    }
}

fn format_mac(address: MacAddr) -> String {
    let octets = address.octets();
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        octets[0], octets[1], octets[2], octets[3], octets[4], octets[5]
    )
}

/// Live network-interface inventory served to neutral sysfs snapshots.
///
/// Reads the route protocol snapshot provider and converts neutral link
/// metadata into the `kernel-fs` snapshot; personality views own class names
/// and attribute formatting.
pub fn sysfs_net_devices() -> Vec<NetDeviceInfo> {
    let snapshot = route_snapshot();
    snapshot
        .links
        .into_iter()
        .map(|link| {
            let address = format_mac(link.address);
            let mut info = NetDeviceInfo::new(
                &link.name,
                link.ifindex,
                sysfs_device_type(link.link_type),
                address.as_str(),
            );
            info.iflink = link.ifindex;
            info.addr_len = u8::try_from(link.address.octets().len()).unwrap_or(0);
            info.flags = sysfs_link_flags(link.flags);
            info.mtu = link.mtu;
            info.operstate = sysfs_operstate(link.operstate);
            info.carrier = u8::from(
                link.flags.contains(LinkFlags::RUNNING) || link.operstate == OperState::Up,
            );
            if link.link_type != DeviceType::Loopback {
                info.speed = Some(10_000);
            }
            info
        })
        .collect()
}

/// Read-only snapshot of the active network state for future `/proc/net`.
#[derive(Clone, Debug)]
pub struct NetworkSnapshot {
    pub config: NetConfig,
    pub interface: Option<String>,
    pub mac: Option<MacAddr>,
    pub mtu: usize,
    pub up: bool,
    pub stats: kernel_net::stack::NetStats,
    pub arp: alloc::vec::Vec<kernel_net::arp::ArpEntry>,
    pub udp_ports: alloc::vec::Vec<u16>,
    pub tcp: alloc::vec::Vec<kernel_net::stack::TcpConnectionInfo>,
}

/// Collect the current network state without mutating the stack.
pub fn snapshot() -> NetworkSnapshot {
    let mut snapshot = NetworkSnapshot {
        config: NET_CONFIG,
        interface: None,
        mac: None,
        mtu: 0,
        up: false,
        stats: kernel_net::stack::NetStats::default(),
        arp: alloc::vec::Vec::new(),
        udp_ports: alloc::vec::Vec::new(),
        tcp: alloc::vec::Vec::new(),
    };
    {
        let slot = STACK.lock();
        if let Some(stack) = slot.as_ref() {
            let device = stack.device();
            snapshot.config = active_config();
            snapshot.interface = Some(String::from(device.name()));
            snapshot.mac = Some(device.mac());
            snapshot.mtu = device.mtu();
            snapshot.up = stack.link_up();
            snapshot.stats = stack.stats();
            snapshot.arp = stack.arp_cache().entries().to_vec();
            snapshot.udp_ports = stack.udp_ports();
            snapshot.tcp = stack.tcp_connections();
        } else {
            snapshot.config = active_config();
        }
    }
    snapshot
}

/// Ejecuta `f` con la pila global bloqueada.
fn with_stack<R>(f: impl FnOnce(&mut NetStack<Nic>) -> KernelResult<R>) -> KernelResult<R> {
    let mut slot = STACK.lock();
    let stack = slot.as_mut().ok_or(KernelError::NetworkDown)?;
    f(stack)
}

/// Toma y limpia el error asíncrono de la conexión TCP (socket error/I/O).
fn tcp_take_error(port: u16) -> Option<KernelError> {
    STACK
        .lock()
        .as_mut()
        .and_then(|stack| stack.tcp_take_error(port))
}

/// Consulta el error asíncrono de la conexión TCP sin consumirlo.
fn tcp_error(port: u16) -> Option<KernelError> {
    STACK
        .lock()
        .as_ref()
        .and_then(|stack| stack.tcp_error(port))
}

/// Configura keepalive en la conexión TCP.
fn tcp_set_keepalive(port: u16, idle_ms: u64, interval_ms: u64, count: u32) {
    if let Some(stack) = STACK.lock().as_mut() {
        stack.tcp_set_keepalive(port, idle_ms, interval_ms, count);
    }
}

/// Desactiva keepalive en la conexión TCP.
fn tcp_clear_keepalive(port: u16) {
    if let Some(stack) = STACK.lock().as_mut() {
        stack.tcp_clear_keepalive(port);
    }
}

/// Aplica el límite de buffer de envío TCP.
fn tcp_set_send_buffer(port: u16, bytes: usize) {
    if let Some(stack) = STACK.lock().as_mut() {
        stack.tcp_set_send_buffer(port, bytes);
    }
}

/// Aplica el límite de buffer de recepción TCP.
fn tcp_set_recv_buffer(port: u16, bytes: usize) {
    if let Some(stack) = STACK.lock().as_mut() {
        stack.tcp_set_recv_buffer(port, bytes);
    }
}

/// Aplica el TOS IPv4 a los segmentos TCP de `port`.
fn tcp_set_tos(port: u16, tos: u8) {
    if let Some(stack) = STACK.lock().as_mut() {
        stack.tcp_set_tos(port, tos);
    }
}

/// Aplica el TOS IPv4 a los datagramas UDP de `port`.
fn udp_set_tos(port: u16, tos: u8) {
    if let Some(stack) = STACK.lock().as_mut() {
        stack.udp_set_tos(port, tos);
    }
}

/// Toma y limpia el error asíncrono del socket UDP (socket error/recv).
fn udp_take_error(port: u16) -> Option<KernelError> {
    STACK
        .lock()
        .as_mut()
        .and_then(|stack| stack.udp_take_error(port))
}

/// Reserva un puerto UDP efímero.
pub fn udp_alloc() -> KernelResult<u16> {
    with_stack(NetStack::udp_alloc)
}

/// Enlaza un puerto UDP concreto.
pub fn udp_bind(port: u16) -> KernelResult<()> {
    with_stack(|stack| stack.udp_bind(port))
}

/// Libera un puerto UDP; sin pila no hay nada que liberar.
pub fn udp_unbind(port: u16) {
    if let Some(stack) = STACK.lock().as_mut() {
        stack.udp_unbind(port);
    }
}

/// Envía un datagrama UDP desde `src_port`.
pub fn udp_send(src_port: u16, dst: Ipv4Addr, dst_port: u16, data: &[u8]) -> KernelResult<()> {
    with_stack(|stack| stack.udp_send(src_port, dst, dst_port, data))
}

/// Extrae un datagrama del puerto `port`, truncado a `buf`.
pub fn udp_recv(port: u16, buf: &mut [u8]) -> KernelResult<Option<(Ipv4Addr, u16, usize)>> {
    with_stack(|stack| stack.udp_recv(port, buf))
}

/// Indica si el puerto tiene datagramas encolados.
pub fn udp_readable(port: u16) -> bool {
    STACK
        .lock()
        .as_ref()
        .is_some_and(|stack| stack.udp_readable(port))
}

/// Indica si el siguiente salto de `dst` tiene un ARP pendiente.
fn arp_pending(hop: Ipv4Addr) -> bool {
    STACK
        .lock()
        .as_ref()
        .is_some_and(|stack| stack.arp_pending(hop))
}

/// Poll the stack once and report whether `hop` still has a pending ARP.
///
/// Polling and the pending check share one `STACK` guard.
fn poll_and_arp_pending(hop: Ipv4Addr) -> bool {
    let now_ms = kernel_core::arch::monotonic_nanos() / 1_000_000;
    let mut config_update = None;
    let (active, pending) = {
        let mut slot = STACK.lock();
        match slot.as_mut() {
            Some(stack) => {
                let active = poll_stack_locked(stack, now_ms, &mut config_update);
                (active, stack.arp_pending(hop))
            }
            None => (false, false),
        }
    };
    finish_poll(active, config_update);
    pending
}

/// Next hop the stack will use for `dst`.
///
/// Mirrors the `NetStack` decision (broadcast, own IP, on-link destination or
/// gateway) with the active configuration so callers know which ARP to await
/// without exposing internal state.
fn next_hop(dst: Ipv4Addr) -> Ipv4Addr {
    let config = active_config();
    if dst.is_broadcast() || dst == config.ip || is_subnet_broadcast(dst, &config) {
        return dst;
    }
    if is_on_link(dst, &config) {
        dst
    } else {
        config.gateway
    }
}

fn is_on_link(dst: Ipv4Addr, config: &NetConfig) -> bool {
    let prefix = u32::from(config.prefix_len.min(32));
    if prefix == 0 {
        return false;
    }
    let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
    (dst.to_u32() & mask) == (config.ip.to_u32() & mask)
}

fn is_subnet_broadcast(dst: Ipv4Addr, config: &NetConfig) -> bool {
    let prefix = u32::from(config.prefix_len.min(32));
    if prefix >= 31 {
        return false;
    }
    let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
    dst == Ipv4Addr::from_u32(config.ip.to_u32() | !mask)
}

/// Envía tolerando un ARP todavía sin resolver.
///
/// El primer [`udp_send`] emite la petición ARP y devuelve `WouldBlock`. En vez
/// de reenviar la petición en cada intento, se drena el dispositivo como mucho
/// [`ARP_POLL_LIMIT`] veces esperando a que el ARP deje de estar pendiente y se
/// reintenta el envío una sola vez. Sin dormir y sin bloquear.
fn send_with_arp_retry_generic<T>(
    dst: Ipv4Addr,
    mut attempt: impl FnMut() -> KernelResult<T>,
) -> KernelResult<T> {
    match attempt() {
        Err(KernelError::WouldBlock) => {}
        result => return result,
    }
    let hop = next_hop(dst);
    let mut polls = 0;
    while polls < ARP_POLL_LIMIT {
        let pending = poll_and_arp_pending(hop);
        polls += 1;
        if !pending {
            return match attempt() {
                Err(KernelError::WouldBlock) => Err(KernelError::WouldBlock),
                result => result,
            };
        }
    }
    Err(KernelError::WouldBlock)
}

fn send_with_arp_retry(
    src_port: u16,
    dst: Ipv4Addr,
    dst_port: u16,
    data: &[u8],
) -> KernelResult<()> {
    send_with_arp_retry_generic(dst, || udp_send(src_port, dst, dst_port, data))
}

/// Send an ICMP message retrying a pending ARP resolution once.
fn send_icmp_with_arp_retry(handle: u32, dst: Ipv4Addr, data: &[u8]) -> KernelResult<usize> {
    send_with_arp_retry_generic(dst, || icmp_send(handle, dst, data))
}

/// Open an ICMP socket on the global stack.
fn icmp_open(kind: kernel_net::IcmpKind) -> KernelResult<u32> {
    with_stack(|stack| stack.icmp_open(kind))
}

/// Close an ICMP socket on the global stack.
fn icmp_close(handle: u32) {
    if let Some(stack) = STACK.lock().as_mut() {
        stack.icmp_close(handle);
    }
}

/// Bind an ICMP socket on the global stack.
fn icmp_bind(handle: u32, ip: Ipv4Addr, id: u16) -> KernelResult<u16> {
    with_stack(|stack| stack.icmp_bind(handle, ip, id))
}

/// Send through an ICMP socket on the global stack.
fn icmp_send(handle: u32, dst: Ipv4Addr, data: &[u8]) -> KernelResult<usize> {
    with_stack(|stack| stack.icmp_send(handle, dst, data))
}

/// Receive from an ICMP socket on the global stack.
fn icmp_recv(handle: u32, buf: &mut [u8]) -> KernelResult<Option<(Ipv4Addr, usize, usize)>> {
    with_stack(|stack| stack.icmp_recv(handle, buf))
}

/// Whether an ICMP socket has queued messages.
fn icmp_readable(handle: u32) -> bool {
    STACK
        .lock()
        .as_ref()
        .is_some_and(|stack| stack.icmp_readable(handle))
}

/// Interface binding rule shared by UDP/TCP sockets.
fn bind_device_allows(options: &SockOptions, dst: Ipv4Addr) -> bool {
    let name = options.bind_device();
    if name.is_empty() {
        return true;
    }
    if name == "lo" {
        return dst.is_loopback() || dst == local_ip();
    }
    interface_name().as_deref() == Some(name) && !dst.is_loopback()
}

/// Convert a the receive timeout millisecond value into an absolute deadline.
fn recv_deadline(timeout_ms: u64) -> Option<u64> {
    if timeout_ms == 0 {
        return None;
    }
    Some(kernel_core::arch::monotonic_nanos().saturating_add(timeout_ms.saturating_mul(1_000_000)))
}

#[cfg(test)]
mod tests;
