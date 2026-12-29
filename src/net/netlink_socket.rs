//! Neutral message-socket protocol service behind [`crate::fd::FdObject::Socket`].
//!
//! `kernel-net` owns the neutral transport state: protocol role, bind
//! bookkeeping, auto-assigned port id, bounded queue with sender metadata and
//! the bound-socket registry for unicast/multicast delivery. This wrapper adds
//! per-descriptor typed option storage, forwards readiness to poll/epoll and
//! notifies the active ABI personality after a successful bind through the
//! neutral bind hook. Protocol numbers, option identifiers, wire layouts and
//! Linux-specific validation or kernel request handling live in the ABI
//! adapter (`abi-linux`), not in this service.
//!
//! `recv` returns `WouldBlock` on an empty queue so poll-driven callers retry.

use kavrion_abi::types::PeerCredentials;
use kernel_core::KernelResult;
use kernel_core::sync::SpinLock;

use kernel_net::netlink::{
    MessageOption, MessageProtocol, MessageReceived, MessageSocket, MessageSocketType, notify_bound,
};

use super::{SockOptions, SocketOption, SocketOptionValue, TimestampState};

/// Message socket stored by [`super::NetSocket::Netlink`].
pub struct NetlinkSocket {
    inner: MessageSocket,
    options: SpinLock<SockOptions>,
}

impl NetlinkSocket {
    /// Create an unbound message socket for `protocol`.
    pub fn new(protocol: MessageProtocol, socket_type: MessageSocketType) -> Self {
        Self {
            inner: MessageSocket::new(protocol, socket_type),
            options: SpinLock::new(SockOptions::new()),
        }
    }

    /// Protocol selected at creation.
    pub fn protocol(&self) -> MessageProtocol {
        self.inner.protocol()
    }

    /// Message delivery mode selected at creation.
    pub fn socket_type(&self) -> MessageSocketType {
        self.inner.socket_type()
    }

    /// Bind a port/group address pair; a zero `pid` is auto-assigned.
    ///
    /// After a successful bind the neutral hook registry is notified so the
    /// active ABI personality can replay protocol-specific inventory on this
    /// socket. The snapshot is per socket, so two descriptors that bind receive
    /// their own copies. Failed binds queue nothing.
    pub fn bind(&self, pid: u32, groups: u32) -> KernelResult<()> {
        self.inner.bind(pid, groups)?;
        notify_bound(&self.inner, groups);
        Ok(())
    }

    /// Join or leave one multicast group by 1-based group number.
    pub fn set_membership(&self, group: u32, add: bool) -> KernelResult<()> {
        self.inner.set_membership(group, add)
    }

    /// Current multicast group mask.
    pub fn groups_mask(&self) -> u32 {
        self.inner.groups_mask()
    }

    /// Bound `(pid, groups)`, or `None` before `bind`.
    pub fn local_addr(&self) -> Option<(u32, u32)> {
        self.inner.local_addr()
    }

    /// Stored non-blocking state.
    pub fn nonblock(&self) -> bool {
        self.inner.nonblock()
    }

    /// Store the descriptor non-blocking flag.
    pub fn set_nonblock(&self, nonblock: bool) {
        self.inner.set_nonblock(nonblock);
    }

    /// Send a datagram to a port id and/or group mask with explicit sender
    /// credentials for credential ancillary data.
    pub fn send_message(
        &self,
        pid: u32,
        groups: u32,
        data: &[u8],
        creds: PeerCredentials,
    ) -> KernelResult<usize> {
        let sent = self.inner.send_message(pid, groups, data, creds)?;
        if pid != 0
            || groups != 0
            || !matches!(self.inner.protocol(), MessageProtocol::DeviceEvents)
        {
            crate::process::wake_net_waiters();
        }
        Ok(sent)
    }

    /// Send to the kernel default peer (`pid = 0`, no groups), used by
    /// `write(2)` on a message descriptor.
    pub fn send(&self, data: &[u8]) -> KernelResult<usize> {
        let sent = self
            .inner
            .send_message(0, 0, data, PeerCredentials::default())?;
        if !matches!(self.inner.protocol(), MessageProtocol::DeviceEvents) {
            crate::process::wake_net_waiters();
        }
        Ok(sent)
    }

    /// Copy the next queued datagram without consuming it.
    pub fn peek_message(&self, buf: &mut [u8]) -> KernelResult<MessageReceived> {
        self.inner.peek_message(buf)
    }

    /// Pop one queued datagram and return its source metadata and credentials.
    pub fn recv_message(&self, buf: &mut [u8]) -> KernelResult<MessageReceived> {
        self.inner.recv_message(buf)
    }

    /// Store a supported boolean message-socket option.
    pub fn set_message_option(&self, option: MessageOption, value: bool) -> KernelResult<()> {
        self.inner.set_option_flag(option, value)
    }

    /// Read a supported boolean message-socket option.
    pub fn message_option(&self, option: MessageOption) -> KernelResult<bool> {
        self.inner.option_flag(option)
    }

    /// Whether source-metadata ancillary delivery is enabled.
    pub fn pktinfo(&self) -> bool {
        self.inner.pktinfo()
    }

    /// Length of the next queued datagram without consuming it.
    pub fn peek_len(&self) -> Option<usize> {
        self.inner.peek_len()
    }

    /// Pop one queued message; an empty queue is `EAGAIN`.
    pub fn recv(&self, buf: &mut [u8]) -> KernelResult<usize> {
        self.inner.recv(buf)
    }

    /// Whether the per-socket queue has a datagram ready.
    pub fn readable(&self) -> bool {
        self.inner.readable()
    }

    /// Always writable: sends are non-blocking.
    pub fn writable(&self) -> bool {
        self.inner.writable()
    }

    /// Whether credential ancillary delivery is enabled.
    pub fn passcred(&self) -> bool {
        self.options.lock().passcred()
    }

    /// Receive timestamp configuration for ancillary data.
    pub fn timestamp_state(&self) -> TimestampState {
        self.options.lock().timestamp_state()
    }

    /// Store one typed option; queue sizes and timeouts stay hints.
    pub fn set_option(&self, option: SocketOption, value: SocketOptionValue) -> KernelResult<()> {
        self.options.lock().set(option, value, false)
    }

    /// Answer one stored typed option.
    pub fn get_option(&self, option: SocketOption) -> KernelResult<SocketOptionValue> {
        self.options.lock().get(option, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernel_core::KernelError;

    #[test]
    fn message_route_bind_is_never_readable() {
        let _guard = crate::vfs::TEST_LOCK.lock();
        let socket = NetlinkSocket::new(MessageProtocol::Inventory, MessageSocketType::Raw);
        socket.bind(0, 0x1).unwrap();
        assert!(!socket.readable());
        assert!(socket.writable());
        assert!(matches!(
            socket.recv(&mut [0u8; 8]),
            Err(KernelError::WouldBlock)
        ));
    }
}
