//! Neutral typed per-socket option storage.
//!
//! The socket service records options using neutral option identifiers and
//! values; ABI adapters translate their numeric option levels/numbers and wire
//! layouts into these types and serialize the answers back. Values are applied
//! by the descriptor wrappers where the stack can honour them:
//! `SendBuffer`/`ReceiveBuffer` resize TCP buffering, `KeepAlive` and the
//! `TcpKeep*` options arm keepalive probes, `IpTypeOfService` selects the IPv4
//! TOS byte, `BindToDevice` restricts the socket to an interface, and the two
//! timeout options bound blocking and retry loops. `Priority` is stored and
//! reported; the single-interface stack has no qdisc to apply it to.
//!
//! Options that only exist for one protocol (`TcpNoDelay` on a datagram socket)
//! return `NoProtocolOption`. Read-only socket metadata (`type`, `error`,
//! `domain`, `protocol`, `acceptconn`, peer credentials) is answered by the
//! descriptor service itself; adapters query the neutral socket properties.

mod device;

pub use device::DeviceName;

use core::time::Duration;

use kavrion_abi::types::PeerCredentials;
use kernel_core::{KernelError, KernelResult};

/// Largest interface name stored by `BindToDevice`.
pub const MAX_DEVICE_NAME: usize = 16;

/// Default send/receive buffer size for a new socket (KNA-1 neutral default).
///
/// This is the stored neutral buffer size before any `SO_SNDBUF`/`SO_RCVBUF`
/// change; the compatibility personality reports/accepts it using its own
/// wire policy.
pub const DEFAULT_SOCKET_BUF: i32 = 212_992;
/// Minimum stored receive buffer size (KNA-1 neutral floor, 2304 bytes).
const MIN_RECEIVE_BUFFER: i32 = 2_304;
/// Minimum stored send buffer size (KNA-1 neutral floor, 4608 bytes).
const MIN_SEND_BUFFER: i32 = 4_608;
/// Basic unprivileged input cap for buffer-resize options (4 MiB); the stored
/// value is twice this input cap (8 MiB), matching the Linux storage policy.
const MAX_SOCKET_BUF_INPUT: i32 = 4 * 1024 * 1024;

/// Receive timestamp precision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimestampPrecision {
    /// `timeval` (microsecond) timestamp.
    Microsecond,
    /// `timespec` (nanosecond) timestamp.
    Nanosecond,
}

/// Opaque timestamping flag bits validated by the ABI adapter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TimestampingFlags(u32);

impl TimestampingFlags {
    /// No timestamping flags.
    pub const NONE: Self = Self(0);

    /// Wrap raw adapter-validated flag bits.
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    /// Raw flag bits for the ABI adapter.
    pub const fn bits(self) -> u32 {
        self.0
    }
}

/// Neutral option identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketOption {
    ReuseAddress,
    KeepAlive,
    ReceiveBuffer,
    SendBuffer,
    ReceiveBufferForce,
    SendBufferForce,
    ReceiveTimeout,
    SendTimeout,
    PassCredentials,
    PassPidDescriptor,
    PassRights,
    ReceiveTimestamp {
        precision: TimestampPrecision,
        wide: bool,
    },
    Timestamping {
        wide: bool,
    },
    Priority,
    BindToDevice,
    TcpNoDelay,
    TcpKeepIdle,
    TcpKeepInterval,
    TcpKeepCount,
    TcpUserTimeout,
    IpTypeOfService,
    IpReceiveTtl,
    IpReceiveError,
    IpRecordOptions,
    IpPacketInfo,
}

/// Kind of wire value expected when setting an option.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketOptionKind {
    /// Boolean flag carried as an integer in the ABI payload.
    Flag,
    /// Signed integer payload.
    Integer,
    /// Timeout payload.
    Timeout,
    /// Timestamping configuration.
    Timestamping,
    /// Interface name bytes.
    Device,
}

/// Neutral socket option payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketOptionValue {
    /// Boolean flag.
    Flag(bool),
    /// Signed integer.
    Integer(i32),
    /// Neutral timeout duration.
    Timeout(Duration),
    /// Timestamping flags plus optional PHC binding.
    Timestamping {
        flags: TimestampingFlags,
        bind_phc: i32,
    },
    /// Bound interface name.
    Device(DeviceName),
    /// Read-only peer credentials returned by adapters.
    PeerCredentials(PeerCredentials),
}

/// Receive timestamp configuration for ancillary-data emission.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TimestampState {
    /// Receive timestamps were requested.
    pub enabled: bool,
    /// Use nanosecond (`timespec`) precision.
    pub nanosecond: bool,
    /// Use the wide 64-bit timestamp selector.
    pub wide_time: bool,
    /// Adapter-validated timestamping flags.
    pub timestamping_flags: TimestampingFlags,
}

/// Values stored by `set` and reported by `get`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockOptions {
    reuse_addr: bool,
    keepalive: bool,
    recv_buf: i32,
    send_buf: i32,
    recv_timeout: Duration,
    send_timeout: Duration,
    tcp_nodelay: bool,
    passcred: bool,
    passpidfd: bool,
    passrights: bool,
    recv_tstamp: bool,
    recv_tstamp_ns: bool,
    tstamp_wide: bool,
    timestamping_flags: TimestampingFlags,
    timestamping_bind_phc: i32,
    tos: i32,
    priority: i32,
    keepidle: i32,
    keepintvl: i32,
    keepcnt: i32,
    user_timeout: i32,
    bind_device: DeviceName,
    recvttl: bool,
    recverr: bool,
    retopts: bool,
    pktinfo: bool,
}

impl SockOptions {
    /// Neutral KNA-1 defaults before the socket sets anything.
    ///
    /// Both buffers default to [`DEFAULT_SOCKET_BUF`] (212992 bytes), timeouts
    /// are infinite (`Duration::ZERO`), flags are off, `Priority` is 0, and
    /// TCP keepalive defaults are 7200/75/9 (idle/interval/count).
    pub const fn new() -> Self {
        Self {
            reuse_addr: false,
            keepalive: false,
            recv_buf: DEFAULT_SOCKET_BUF,
            send_buf: DEFAULT_SOCKET_BUF,
            recv_timeout: Duration::ZERO,
            send_timeout: Duration::ZERO,
            tcp_nodelay: false,
            passcred: false,
            passpidfd: false,
            passrights: false,
            recv_tstamp: false,
            recv_tstamp_ns: false,
            tstamp_wide: false,
            timestamping_flags: TimestampingFlags::NONE,
            timestamping_bind_phc: 0,
            tos: 0,
            priority: 0,
            keepidle: 7200,
            keepintvl: 75,
            keepcnt: 9,
            user_timeout: 0,
            bind_device: DeviceName::empty(),
            recvttl: false,
            recverr: false,
            retopts: false,
            pktinfo: false,
        }
    }

    /// Kind of payload accepted by `set` for `option`.
    ///
    /// `is_stream` selects whether TCP-only options exist for this socket.
    /// Adapters can validate the option and read user memory only afterwards.
    pub fn set_kind(option: SocketOption, is_stream: bool) -> KernelResult<SocketOptionKind> {
        let kind = match option {
            SocketOption::ReuseAddress
            | SocketOption::KeepAlive
            | SocketOption::PassCredentials
            | SocketOption::PassPidDescriptor
            | SocketOption::PassRights
            | SocketOption::ReceiveTimestamp { .. }
            | SocketOption::IpReceiveTtl
            | SocketOption::IpReceiveError
            | SocketOption::IpRecordOptions
            | SocketOption::IpPacketInfo => SocketOptionKind::Flag,
            SocketOption::ReceiveBuffer
            | SocketOption::SendBuffer
            | SocketOption::ReceiveBufferForce
            | SocketOption::SendBufferForce
            | SocketOption::Priority
            | SocketOption::IpTypeOfService => SocketOptionKind::Integer,
            SocketOption::ReceiveTimeout | SocketOption::SendTimeout => SocketOptionKind::Timeout,
            SocketOption::Timestamping { .. } => SocketOptionKind::Timestamping,
            SocketOption::BindToDevice => SocketOptionKind::Device,
            SocketOption::TcpNoDelay => {
                if !is_stream {
                    return Err(KernelError::NoProtocolOption);
                }
                SocketOptionKind::Flag
            }
            SocketOption::TcpKeepIdle
            | SocketOption::TcpKeepInterval
            | SocketOption::TcpKeepCount
            | SocketOption::TcpUserTimeout => {
                if !is_stream {
                    return Err(KernelError::NoProtocolOption);
                }
                SocketOptionKind::Integer
            }
        };
        Ok(kind)
    }

    /// Store one neutral option value.
    pub fn set(
        &mut self,
        option: SocketOption,
        value: SocketOptionValue,
        is_stream: bool,
    ) -> KernelResult<()> {
        let _ = Self::set_kind(option, is_stream)?;
        match option {
            SocketOption::ReuseAddress => self.reuse_addr = flag(value)?,
            SocketOption::KeepAlive => self.keepalive = flag(value)?,
            SocketOption::PassCredentials => self.passcred = flag(value)?,
            SocketOption::PassPidDescriptor => self.passpidfd = flag(value)?,
            SocketOption::PassRights => self.passrights = flag(value)?,
            SocketOption::ReceiveTimestamp { precision, wide } => self.set_receive_timestamp(
                flag(value)?,
                precision == TimestampPrecision::Nanosecond,
                wide,
            ),
            SocketOption::Timestamping { wide } => {
                let SocketOptionValue::Timestamping { flags, bind_phc } = value else {
                    return Err(KernelError::InvalidArgument);
                };
                self.timestamping_flags = flags;
                self.timestamping_bind_phc = bind_phc;
                self.tstamp_wide = wide;
            }
            SocketOption::ReceiveBuffer => {
                self.recv_buf = doubled_buffer(value, false, MIN_RECEIVE_BUFFER)?
            }
            SocketOption::ReceiveBufferForce => {
                self.recv_buf = doubled_buffer(value, true, MIN_RECEIVE_BUFFER)?
            }
            SocketOption::SendBuffer => {
                self.send_buf = doubled_buffer(value, false, MIN_SEND_BUFFER)?
            }
            SocketOption::SendBufferForce => {
                self.send_buf = doubled_buffer(value, true, MIN_SEND_BUFFER)?
            }
            SocketOption::ReceiveTimeout => self.recv_timeout = timeout(value)?,
            SocketOption::SendTimeout => self.send_timeout = timeout(value)?,
            SocketOption::Priority => {
                let value = integer(value)?;
                if value < 0 {
                    return Err(KernelError::InvalidArgument);
                }
                self.priority = value;
            }
            SocketOption::BindToDevice => {
                let SocketOptionValue::Device(device) = value else {
                    return Err(KernelError::InvalidArgument);
                };
                let len = device.len().min(MAX_DEVICE_NAME);
                self.bind_device = DeviceName::from_bytes(&device.as_bytes()[..len])?;
            }
            SocketOption::TcpNoDelay => self.tcp_nodelay = flag(value)?,
            SocketOption::TcpKeepIdle
            | SocketOption::TcpKeepInterval
            | SocketOption::TcpKeepCount => {
                let value = integer(value)?;
                if value <= 0 {
                    return Err(KernelError::InvalidArgument);
                }
                match option {
                    SocketOption::TcpKeepIdle => self.keepidle = value,
                    SocketOption::TcpKeepInterval => self.keepintvl = value,
                    _ => self.keepcnt = value,
                }
            }
            SocketOption::TcpUserTimeout => {
                let value = integer(value)?;
                if value < 0 {
                    return Err(KernelError::InvalidArgument);
                }
                self.user_timeout = value;
            }
            SocketOption::IpTypeOfService => self.tos = integer(value)?,
            SocketOption::IpReceiveTtl => self.recvttl = flag(value)?,
            SocketOption::IpReceiveError => self.recverr = flag(value)?,
            SocketOption::IpRecordOptions => self.retopts = flag(value)?,
            SocketOption::IpPacketInfo => self.pktinfo = flag(value)?,
        }
        Ok(())
    }

    /// Answer one stored neutral option value.
    pub fn get(&self, option: SocketOption, is_stream: bool) -> KernelResult<SocketOptionValue> {
        let _ = Self::set_kind(option, is_stream)?;
        match option {
            SocketOption::ReuseAddress => Ok(SocketOptionValue::Flag(self.reuse_addr)),
            SocketOption::KeepAlive => Ok(SocketOptionValue::Flag(self.keepalive)),
            SocketOption::PassCredentials => Ok(SocketOptionValue::Flag(self.passcred)),
            SocketOption::PassPidDescriptor => Ok(SocketOptionValue::Flag(self.passpidfd)),
            SocketOption::PassRights => Ok(SocketOptionValue::Flag(self.passrights)),
            SocketOption::ReceiveTimestamp { precision, wide } => {
                Ok(SocketOptionValue::Flag(match (precision, wide) {
                    (TimestampPrecision::Microsecond, false) => {
                        self.recv_tstamp && !self.tstamp_wide && !self.recv_tstamp_ns
                    }
                    (TimestampPrecision::Nanosecond, false) => {
                        self.recv_tstamp_ns && !self.tstamp_wide
                    }
                    (TimestampPrecision::Microsecond, true) => self.recv_tstamp && self.tstamp_wide,
                    (TimestampPrecision::Nanosecond, true) => {
                        self.recv_tstamp_ns && self.tstamp_wide
                    }
                }))
            }
            SocketOption::Timestamping { wide } => {
                let visible = !wide || self.tstamp_wide;
                Ok(SocketOptionValue::Timestamping {
                    flags: if visible {
                        self.timestamping_flags
                    } else {
                        TimestampingFlags::NONE
                    },
                    bind_phc: if visible {
                        self.timestamping_bind_phc
                    } else {
                        0
                    },
                })
            }
            SocketOption::ReceiveBuffer => Ok(SocketOptionValue::Integer(self.recv_buf)),
            SocketOption::SendBuffer => Ok(SocketOptionValue::Integer(self.send_buf)),
            SocketOption::ReceiveBufferForce | SocketOption::SendBufferForce => {
                Err(KernelError::NoProtocolOption)
            }
            SocketOption::ReceiveTimeout => Ok(SocketOptionValue::Timeout(self.recv_timeout)),
            SocketOption::SendTimeout => Ok(SocketOptionValue::Timeout(self.send_timeout)),
            SocketOption::Priority => Ok(SocketOptionValue::Integer(self.priority)),
            SocketOption::BindToDevice => Ok(SocketOptionValue::Device(self.bind_device)),
            SocketOption::TcpNoDelay => Ok(SocketOptionValue::Flag(self.tcp_nodelay)),
            SocketOption::TcpKeepIdle => Ok(SocketOptionValue::Integer(self.keepidle)),
            SocketOption::TcpKeepInterval => Ok(SocketOptionValue::Integer(self.keepintvl)),
            SocketOption::TcpKeepCount => Ok(SocketOptionValue::Integer(self.keepcnt)),
            SocketOption::TcpUserTimeout => Ok(SocketOptionValue::Integer(self.user_timeout)),
            SocketOption::IpTypeOfService => Ok(SocketOptionValue::Integer(self.tos)),
            SocketOption::IpReceiveError => Ok(SocketOptionValue::Flag(self.recverr)),
            SocketOption::IpReceiveTtl => Ok(SocketOptionValue::Flag(self.recvttl)),
            SocketOption::IpRecordOptions => Ok(SocketOptionValue::Flag(self.retopts)),
            SocketOption::IpPacketInfo => Ok(SocketOptionValue::Flag(self.pktinfo)),
        }
    }

    /// Whether credential delivery is enabled on this socket.
    pub fn passcred(&self) -> bool {
        self.passcred
    }

    /// Whether TCP keepalive probes are enabled.
    pub fn keepalive(&self) -> bool {
        self.keepalive
    }

    /// Keepalive idle time in milliseconds.
    pub fn keepalive_idle_ms(&self) -> u64 {
        u64::try_from(self.keepidle)
            .unwrap_or(0)
            .saturating_mul(1_000)
    }

    /// Keepalive probe interval in milliseconds.
    pub fn keepalive_interval_ms(&self) -> u64 {
        u64::try_from(self.keepintvl)
            .unwrap_or(0)
            .saturating_mul(1_000)
    }

    /// Keepalive probe count.
    pub fn keepalive_count(&self) -> u32 {
        u32::try_from(self.keepcnt).unwrap_or(1).max(1)
    }

    /// Stored send buffer size in bytes.
    pub fn send_buf(&self) -> usize {
        usize::try_from(self.send_buf).unwrap_or(DEFAULT_SOCKET_BUF as usize)
    }

    /// Stored receive buffer size in bytes.
    pub fn recv_buf(&self) -> usize {
        usize::try_from(self.recv_buf).unwrap_or(DEFAULT_SOCKET_BUF as usize)
    }

    /// Stored IPv4 TOS byte.
    pub fn tos(&self) -> u8 {
        (self.tos & 0xff) as u8
    }

    /// Stored `Priority` value.
    pub fn priority(&self) -> i32 {
        self.priority
    }

    /// Receive timeout in milliseconds (0 = infinite).
    pub fn recv_timeout_ms(&self) -> u64 {
        timeout_ms(self.recv_timeout)
    }

    /// Send timeout in milliseconds (0 = infinite).
    pub fn send_timeout_ms(&self) -> u64 {
        timeout_ms(self.send_timeout)
    }

    /// Whether the TCP no-delay option is set.
    pub fn tcp_nodelay(&self) -> bool {
        self.tcp_nodelay
    }

    /// Interface name from `BindToDevice`, empty when unbound.
    pub fn bind_device(&self) -> &str {
        self.bind_device.as_str()
    }

    /// Snapshot of the receive timestamp options for ancillary emission.
    pub fn timestamp_state(&self) -> TimestampState {
        TimestampState {
            enabled: self.recv_tstamp,
            nanosecond: self.recv_tstamp_ns,
            wide_time: self.tstamp_wide,
            timestamping_flags: self.timestamping_flags,
        }
    }

    /// Apply a receive timestamp option: disabling clears the receive flags
    /// but preserves the wide-time ABI selector.
    fn set_receive_timestamp(&mut self, enabled: bool, nanosecond: bool, wide: bool) {
        self.recv_tstamp = enabled;
        self.recv_tstamp_ns = enabled && nanosecond;
        if enabled {
            self.tstamp_wide = wide;
        }
    }
}

impl Default for SockOptions {
    fn default() -> Self {
        Self::new()
    }
}

fn integer(value: SocketOptionValue) -> KernelResult<i32> {
    match value {
        SocketOptionValue::Integer(value) => Ok(value),
        SocketOptionValue::Flag(value) => Ok(i32::from(value)),
        SocketOptionValue::Timeout(_)
        | SocketOptionValue::Timestamping { .. }
        | SocketOptionValue::Device(_)
        | SocketOptionValue::PeerCredentials(_) => Err(KernelError::InvalidArgument),
    }
}

fn flag(value: SocketOptionValue) -> KernelResult<bool> {
    match value {
        SocketOptionValue::Flag(value) => Ok(value),
        SocketOptionValue::Integer(value) => Ok(value != 0),
        SocketOptionValue::Timeout(_)
        | SocketOptionValue::Timestamping { .. }
        | SocketOptionValue::Device(_)
        | SocketOptionValue::PeerCredentials(_) => Err(KernelError::InvalidArgument),
    }
}

/// Apply the neutral KNA-1 socket buffer storage policy.
///
/// Negative inputs are invalid. Non-force requests cap the input at
/// [`MAX_SOCKET_BUF_INPUT`] (4 MiB) before doubling to an 8 MiB stored value;
/// force requests cap only at `i32::MAX / 2` before doubling. The doubled
/// value is clamped up to `minimum` (2304 for receive, 4608 for send).
fn doubled_buffer(value: SocketOptionValue, force: bool, minimum: i32) -> KernelResult<i32> {
    let value = integer(value)?;
    if value < 0 {
        return Err(KernelError::InvalidArgument);
    }
    let input = if force {
        value.min(i32::MAX / 2)
    } else {
        value.min(MAX_SOCKET_BUF_INPUT)
    };
    let doubled = input.saturating_mul(2);
    Ok(doubled.max(minimum))
}

fn timeout(value: SocketOptionValue) -> KernelResult<Duration> {
    match value {
        SocketOptionValue::Timeout(timeout) => Ok(timeout),
        _ => Err(KernelError::InvalidArgument),
    }
}

fn timeout_ms(value: Duration) -> u64 {
    u64::try_from(value.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod contract_tests {
    use super::*;

    fn int(value: i32) -> SocketOptionValue {
        SocketOptionValue::Integer(value)
    }

    #[test]
    fn kna1_socket_option_defaults_are_explicit_contract() {
        assert_eq!(DEFAULT_SOCKET_BUF, 212_992);
        assert_eq!(MIN_RECEIVE_BUFFER, 2_304);
        assert_eq!(MIN_SEND_BUFFER, 4_608);
        assert_eq!(MAX_SOCKET_BUF_INPUT, 4 * 1024 * 1024);
        let options = SockOptions::new();
        assert_eq!(options.recv_buf(), 212_992);
        assert_eq!(options.send_buf(), 212_992);
        assert_eq!(options.priority(), 0);
        assert_eq!(options.recv_timeout_ms(), 0);
        assert_eq!(options.send_timeout_ms(), 0);
        assert!(!options.passcred());
        assert!(!options.keepalive());
        assert_eq!(options.keepalive_idle_ms(), 7_200_000);
        assert_eq!(options.keepalive_interval_ms(), 75_000);
        assert_eq!(options.keepalive_count(), 9);
        assert_eq!(options.tos(), 0);
        assert!(!options.tcp_nodelay());
        assert!(options.bind_device().is_empty());
        assert_eq!(options.timestamp_state(), TimestampState::default());
    }

    #[test]
    fn kna1_socket_buffer_doubling_minimum_and_cap_policy() {
        // Minimum stored buffers: receive 2304, send 4608.
        assert_eq!(doubled_buffer(int(0), false, MIN_RECEIVE_BUFFER), Ok(2_304));
        assert_eq!(
            doubled_buffer(int(1_152), false, MIN_RECEIVE_BUFFER),
            Ok(2_304)
        );
        assert_eq!(
            doubled_buffer(int(1_153), false, MIN_RECEIVE_BUFFER),
            Ok(2_306)
        );
        assert_eq!(
            doubled_buffer(int(2_303), false, MIN_SEND_BUFFER),
            Ok(4_608)
        );
        assert_eq!(
            doubled_buffer(int(2_304), false, MIN_SEND_BUFFER),
            Ok(4_608)
        );
        assert_eq!(
            doubled_buffer(int(2_305), false, MIN_SEND_BUFFER),
            Ok(4_610)
        );
        // Regular doubling.
        assert_eq!(
            doubled_buffer(int(65_536), false, MIN_RECEIVE_BUFFER),
            Ok(131_072)
        );
        // Unprivileged input cap is 4 MiB, stored doubled to 8 MiB.
        assert_eq!(
            doubled_buffer(int(MAX_SOCKET_BUF_INPUT), false, MIN_RECEIVE_BUFFER),
            Ok(8 * 1024 * 1024)
        );
        assert_eq!(
            doubled_buffer(int(8 * 1024 * 1024), false, MIN_RECEIVE_BUFFER),
            Ok(8 * 1024 * 1024)
        );
        assert_eq!(
            doubled_buffer(int(i32::MAX), false, MIN_SEND_BUFFER),
            Ok(8 * 1024 * 1024)
        );
        // Force skips the unprivileged input cap but still clamps safely.
        assert_eq!(
            doubled_buffer(int(MAX_SOCKET_BUF_INPUT + 1), true, MIN_RECEIVE_BUFFER),
            Ok(8 * 1024 * 1024 + 2)
        );
        assert_eq!(
            doubled_buffer(int(i32::MAX), true, MIN_SEND_BUFFER),
            Ok(i32::MAX - 1)
        );
        // Negative input is rejected.
        assert_eq!(
            doubled_buffer(int(-1), false, MIN_RECEIVE_BUFFER),
            Err(KernelError::InvalidArgument)
        );
        // End-to-end set/get applies the same policy.
        let mut options = SockOptions::new();
        assert_eq!(
            options.set(SocketOption::ReceiveBuffer, int(65_536), false),
            Ok(())
        );
        assert_eq!(options.recv_buf(), 131_072);
        assert_eq!(
            options.set(SocketOption::SendBuffer, int(2_000), false),
            Ok(())
        );
        assert_eq!(options.send_buf(), 4_608);
        assert_eq!(
            options.set(
                SocketOption::ReceiveBufferForce,
                int(MAX_SOCKET_BUF_INPUT + 1),
                false
            ),
            Ok(())
        );
        assert_eq!(options.recv_buf(), 8 * 1024 * 1024 + 2);
    }
}
