//! Descriptor-facing ICMP ping/raw socket.
//!
//! [`kernel_net::stack`] owns the ICMP socket table and the echo/checksum
//! handling; this wrapper adds the descriptor contract: lazy stack handle,
//! automatic ping-id allocation, the receive timeout-agnostic blocking through
//! `Pending::NetRead`, connected-peer filtering and the stored socket option
//! options.
//!
//! Unprivileged datagram ping socket permission is delegated to an installed
//! [`DgramPingPolicyHook`]. Without a hook only callers holding `NET_RAW` are
//! allowed, so a native personality never silently grants the compatibility
//! policy. Raw ICMP sockets always require `NET_RAW`.

use kavrion_abi::caps::NET_RAW;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use kernel_net::Ipv4Addr;
use kernel_net::stack::IcmpKind;

use super::{
    SockOptions, SocketOption, SocketOptionValue, icmp_bind, icmp_close, icmp_open, icmp_readable,
    icmp_recv, is_up, local_ip, send_icmp_with_arp_retry,
};

/// Neutral permission hook for unprivileged datagram ICMP sockets.
pub type DgramPingPolicyHook = fn(&crate::process::Credentials) -> bool;

static DGRAM_PING_POLICY_HOOK: SpinLock<Option<DgramPingPolicyHook>> = SpinLock::new(None);

/// Install the datagram ping permission policy hook.
pub fn set_dgram_ping_policy_hook(hook: DgramPingPolicyHook) {
    *DGRAM_PING_POLICY_HOOK.lock() = Some(hook);
}

/// Remove the datagram ping permission policy hook.
pub fn clear_dgram_ping_policy_hook() {
    *DGRAM_PING_POLICY_HOOK.lock() = None;
}

/// Whether the caller may open an unprivileged datagram ping socket.
///
/// Delegates to the installed policy hook; without one only `NET_RAW` callers
/// are allowed.
pub fn ping_dgram_allowed(creds: &crate::process::Credentials) -> bool {
    let hook = *DGRAM_PING_POLICY_HOOK.lock();
    match hook {
        Some(hook) => hook(creds),
        None => creds.has_cap_effective(NET_RAW),
    }
}

/// Raw ICMP sockets require `NET_RAW`.
pub fn raw_icmp_allowed(creds: &crate::process::Credentials) -> bool {
    creds.has_cap_effective(NET_RAW)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IcmpState {
    handle: Option<u32>,
    id: Option<u16>,
    bound_ip: Option<Ipv4Addr>,
    peer: Option<Ipv4Addr>,
    nonblock: bool,
}

/// Descriptor-facing ICMP socket (datagram ping or raw).
pub struct IcmpSocket {
    kind: IcmpKind,
    state: SpinLock<IcmpState>,
    options: SpinLock<SockOptions>,
}

impl IcmpSocket {
    /// Create an ICMP socket of `kind`; the stack handle is opened lazily when
    /// the stack is not available yet.
    pub fn new(kind: IcmpKind) -> Self {
        let handle = icmp_open(kind).ok();
        Self {
            kind,
            state: SpinLock::new(IcmpState {
                handle,
                id: None,
                bound_ip: None,
                peer: None,
                nonblock: false,
            }),
            options: SpinLock::new(SockOptions::new()),
        }
    }

    /// datagram ping or raw semantics.
    pub fn kind(&self) -> IcmpKind {
        self.kind
    }

    /// Stored non-blocking state.
    pub fn nonblock(&self) -> bool {
        self.state.lock().nonblock
    }

    /// Store non-blocking flag/non-blocking.
    pub fn set_nonblock(&self, nonblock: bool) {
        self.state.lock().nonblock = nonblock;
    }

    fn ensure_handle(&self, state: &mut IcmpState) -> KernelResult<u32> {
        if let Some(handle) = state.handle {
            return Ok(handle);
        }
        let handle = icmp_open(self.kind)?;
        state.handle = Some(handle);
        Ok(handle)
    }

    fn ensure_bound(state: &mut IcmpState, handle: u32, kind: IcmpKind) -> KernelResult<()> {
        if kind == IcmpKind::Datagram && state.id.is_none() {
            let id = icmp_bind(handle, Ipv4Addr::ANY, 0)?;
            state.bound_ip = Some(Ipv4Addr::ANY);
            state.id = Some(id);
        }
        Ok(())
    }

    /// Bind the socket to `ip` and (for ping sockets) echo id `port`.
    ///
    /// Port zero lets the stack choose an ephemeral id; raw sockets ignore the
    /// port. A second bind is `EINVAL`, a non-local address `EADDRNOTAVAIL`.
    pub fn bind(&self, ip: Ipv4Addr, port: u16) -> KernelResult<()> {
        if !ip.is_unspecified() && ip != local_ip() && !ip.is_loopback() {
            return Err(KernelError::AddressNotAvailable);
        }
        let mut state = self.state.lock();
        if state.bound_ip.is_some() || (self.kind == IcmpKind::Datagram && state.id.is_some()) {
            return Err(KernelError::InvalidArgument);
        }
        let handle = self.ensure_handle(&mut state)?;
        let id = icmp_bind(handle, ip, port)?;
        state.bound_ip = Some(ip);
        if self.kind == IcmpKind::Datagram {
            state.id = Some(id);
        }
        Ok(())
    }

    /// Record the default destination; binds an ephemeral ping id when needed.
    pub fn connect(&self, dst: Ipv4Addr) -> KernelResult<()> {
        if !is_up() {
            return Err(KernelError::NetworkDown);
        }
        let mut state = self.state.lock();
        let handle = self.ensure_handle(&mut state)?;
        Self::ensure_bound(&mut state, handle, self.kind)?;
        state.peer = Some(dst);
        Ok(())
    }

    /// Send one ICMP message to `dst`.
    pub fn send_to(&self, dst: Ipv4Addr, data: &[u8]) -> KernelResult<usize> {
        let handle = self.send_handle()?;
        send_icmp_with_arp_retry(handle, dst, data)
    }

    /// Send to the peer fixed by [`connect`](Self::connect).
    pub fn send(&self, data: &[u8]) -> KernelResult<usize> {
        let (handle, peer) = {
            if !is_up() {
                return Err(KernelError::NetworkDown);
            }
            let mut state = self.state.lock();
            let handle = self.ensure_handle(&mut state)?;
            Self::ensure_bound(&mut state, handle, self.kind)?;
            (handle, state.peer)
        };
        let dst = peer.ok_or(KernelError::NotConnected)?;
        send_icmp_with_arp_retry(handle, dst, data)
    }

    fn send_handle(&self) -> KernelResult<u32> {
        if !is_up() {
            return Err(KernelError::NetworkDown);
        }
        let mut state = self.state.lock();
        let handle = self.ensure_handle(&mut state)?;
        Self::ensure_bound(&mut state, handle, self.kind)?;
        Ok(handle)
    }

    /// Receive one message with source, copied length and original length.
    pub fn recv_from_detail(
        &self,
        buf: &mut [u8],
    ) -> KernelResult<Option<(Ipv4Addr, usize, usize)>> {
        if !is_up() {
            return Err(KernelError::NetworkDown);
        }
        let handle = self.state.lock().handle;
        let Some(handle) = handle else {
            return Ok(None);
        };
        if !crate::process::completion_active() {
            crate::net::poll();
        }
        icmp_recv(handle, buf)
    }

    /// Receive one message filtering by the connected peer when set.
    pub fn recv(&self, buf: &mut [u8]) -> KernelResult<Option<(Ipv4Addr, u16, usize)>> {
        let peer = self.state.lock().peer;
        loop {
            let Some((src, copied, _)) = self.recv_from_detail(buf)? else {
                return Ok(None);
            };
            if peer.is_none_or(|ip| ip == src) {
                return Ok(Some((src, 0, copied)));
            }
        }
    }

    /// Receive one message without peer filtering.
    pub fn recv_from(&self, buf: &mut [u8]) -> KernelResult<Option<(Ipv4Addr, u16, usize)>> {
        let Some((src, copied, _)) = self.recv_from_detail(buf)? else {
            return Ok(None);
        };
        Ok(Some((src, 0, copied)))
    }

    /// Bound local address and echo id (zero id for raw sockets).
    pub fn local_addr(&self) -> Option<(Ipv4Addr, u16)> {
        let state = self.state.lock();
        if state.bound_ip.is_none() && state.id.is_none() {
            return None;
        }
        Some((
            state.bound_ip.unwrap_or(Ipv4Addr::ANY),
            state.id.unwrap_or(0),
        ))
    }

    /// Connected peer address (port zero).
    pub fn peer_addr(&self) -> Option<(Ipv4Addr, u16)> {
        self.state.lock().peer.map(|ip| (ip, 0))
    }

    /// Readiness: queued ICMP message.
    pub fn readable(&self) -> bool {
        if !is_up() {
            return false;
        }
        let handle = self.state.lock().handle;
        let Some(handle) = handle else {
            return false;
        };
        if !crate::process::completion_active() {
            crate::net::poll();
        }
        icmp_readable(handle)
    }

    /// Readiness: the stack exists and sends only need ARP resolution.
    pub fn writable(&self) -> bool {
        is_up()
    }

    /// Store one typed option.
    pub fn set_option(&self, option: SocketOption, value: SocketOptionValue) -> KernelResult<()> {
        self.options.lock().set(option, value, false)
    }

    /// Answer one stored typed option.
    pub fn get_option(&self, option: SocketOption) -> KernelResult<SocketOptionValue> {
        self.options.lock().get(option, false)
    }

    /// Receive timestamp configuration for `recvmsg(2)`.
    pub fn timestamp_state(&self) -> super::TimestampState {
        self.options.lock().timestamp_state()
    }
}

impl Drop for IcmpSocket {
    fn drop(&mut self) {
        let handle = self.state.lock().handle.take();
        if let Some(handle) = handle {
            icmp_close(handle);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::Credentials;
    use kavrion_abi::caps::NET_RAW;

    static POLICY_TEST_LOCK: SpinLock<()> = SpinLock::new(());

    fn creds_without_caps(egid: u32, groups: &[u32]) -> Credentials {
        let mut creds = Credentials::root();
        creds.uid = 1000;
        creds.euid = 1000;
        creds.gid = egid;
        creds.egid = egid;
        creds.caps.effective = 0;
        creds.caps.permitted = 0;
        creds.caps.bounding = 0;
        creds.set_groups(groups).unwrap();
        creds
    }

    fn group_member_policy(creds: &Credentials) -> bool {
        creds.has_cap_effective(NET_RAW) || creds.egid == 2500 || creds.groups().contains(&2500)
    }

    #[test]
    fn dgram_policy_hook_controls_permission_with_neutral_fallback() {
        let _guard = POLICY_TEST_LOCK.lock();
        clear_dgram_ping_policy_hook();

        let member = creds_without_caps(2500, &[]);
        assert!(!ping_dgram_allowed(&member));
        assert!(!raw_icmp_allowed(&member));

        let mut privileged = creds_without_caps(1000, &[]);
        privileged.caps.effective = 1u64 << NET_RAW;
        assert!(ping_dgram_allowed(&privileged));
        assert!(raw_icmp_allowed(&privileged));

        set_dgram_ping_policy_hook(group_member_policy);
        assert!(ping_dgram_allowed(&member));
        assert!(ping_dgram_allowed(&creds_without_caps(1000, &[2500])));
        assert!(!ping_dgram_allowed(&creds_without_caps(1000, &[])));
        assert!(ping_dgram_allowed(&privileged));
        assert!(!raw_icmp_allowed(&member));

        clear_dgram_ping_policy_hook();
        assert!(!ping_dgram_allowed(&member));
    }

    #[test]
    fn socket_without_a_stack_reports_enetdown() {
        let socket = IcmpSocket::new(IcmpKind::Datagram);
        assert_eq!(socket.local_addr(), None);
        assert_eq!(socket.peer_addr(), None);
        assert!(!socket.readable());
        // The host has no published NIC stack.
        assert!(!socket.writable());
        assert_eq!(
            socket.send_to(Ipv4Addr::LOOPBACK, &[8, 0, 0, 0, 0, 0, 0, 0]),
            Err(KernelError::NetworkDown)
        );
        assert_eq!(
            socket.bind(Ipv4Addr::new(192, 0, 2, 1), 0),
            Err(KernelError::AddressNotAvailable)
        );
    }
}
