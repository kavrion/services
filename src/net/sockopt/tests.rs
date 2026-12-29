use core::time::Duration;

use super::*;
use kernel_core::KernelError;

fn int(value: i32) -> SocketOptionValue {
    SocketOptionValue::Integer(value)
}

fn flag(value: bool) -> SocketOptionValue {
    SocketOptionValue::Flag(value)
}

#[test]
fn defaults_match_the_stored_neutral_values() {
    let options = SockOptions::new();
    assert_eq!(
        options.get(SocketOption::ReceiveBuffer, false),
        Ok(int(DEFAULT_SOCKET_BUF))
    );
    assert_eq!(
        options.get(SocketOption::SendBuffer, true),
        Ok(int(DEFAULT_SOCKET_BUF))
    );
    assert_eq!(options.get(SocketOption::KeepAlive, false), Ok(flag(false)));
    assert_eq!(
        options.get(SocketOption::ReceiveTimeout, false),
        Ok(SocketOptionValue::Timeout(Duration::ZERO))
    );
    assert_eq!(options.get(SocketOption::TcpNoDelay, true), Ok(flag(false)));
    assert_eq!(
        options.get(SocketOption::TcpNoDelay, false),
        Err(KernelError::NoProtocolOption)
    );
    assert_eq!(
        options.get(SocketOption::IpTypeOfService, false),
        Ok(int(0))
    );
}

#[test]
fn set_and_get_roundtrip() {
    let mut options = SockOptions::new();
    let values = [
        (SocketOption::ReuseAddress, flag(true)),
        (SocketOption::KeepAlive, flag(true)),
        (SocketOption::ReceiveBuffer, int(65_536)),
        (SocketOption::SendBuffer, int(32_768)),
        (SocketOption::IpTypeOfService, int(0x10)),
        (SocketOption::TcpNoDelay, flag(true)),
    ];
    for (option, value) in values {
        assert_eq!(options.set(option, value, true), Ok(()));
        let expected = match (option, value) {
            (SocketOption::ReceiveBuffer, SocketOptionValue::Integer(value))
            | (SocketOption::SendBuffer, SocketOptionValue::Integer(value)) => int(value * 2),
            _ => value,
        };
        assert_eq!(options.get(option, true), Ok(expected));
    }

    let timeout = Duration::new(2, 500_000_000);
    assert_eq!(
        options.set(
            SocketOption::ReceiveTimeout,
            SocketOptionValue::Timeout(timeout),
            false
        ),
        Ok(())
    );
    assert_eq!(
        options.get(SocketOption::ReceiveTimeout, false),
        Ok(SocketOptionValue::Timeout(timeout))
    );
}

#[test]
fn invalid_values_and_protocol_mismatches_are_rejected() {
    let mut options = SockOptions::new();
    assert_eq!(
        options.set(SocketOption::TcpNoDelay, flag(true), false),
        Err(KernelError::NoProtocolOption)
    );
    assert_eq!(
        options.set(
            SocketOption::IpTypeOfService,
            SocketOptionValue::Timeout(Duration::ZERO),
            false
        ),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        options.set(SocketOption::ReceiveBuffer, int(-1), false),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        options.set(
            SocketOption::ReceiveTimeout,
            SocketOptionValue::Integer(1),
            false
        ),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        SockOptions::set_kind(SocketOption::TcpNoDelay, false),
        Err(KernelError::NoProtocolOption)
    );
    assert_eq!(
        SockOptions::set_kind(SocketOption::ReceiveTimeout, false),
        Ok(SocketOptionKind::Timeout)
    );
    assert_eq!(
        SockOptions::set_kind(SocketOption::Timestamping { wide: false }, false),
        Ok(SocketOptionKind::Timestamping)
    );
}

#[test]
fn receive_timestamp_options_roundtrip_old_and_new() {
    let old_micro = SocketOption::ReceiveTimestamp {
        precision: TimestampPrecision::Microsecond,
        wide: false,
    };
    let new_micro = SocketOption::ReceiveTimestamp {
        precision: TimestampPrecision::Microsecond,
        wide: true,
    };
    let old_nano = SocketOption::ReceiveTimestamp {
        precision: TimestampPrecision::Nanosecond,
        wide: false,
    };
    let new_nano = SocketOption::ReceiveTimestamp {
        precision: TimestampPrecision::Nanosecond,
        wide: true,
    };
    let mut options = SockOptions::new();
    assert_eq!(options.timestamp_state(), TimestampState::default());
    assert_eq!(options.get(old_micro, false), Ok(flag(false)));

    options.set(old_micro, flag(true), false).unwrap();
    assert_eq!(options.get(old_micro, false), Ok(flag(true)));
    assert_eq!(options.get(new_micro, false), Ok(flag(false)));
    assert_eq!(options.get(old_nano, false), Ok(flag(false)));
    assert_eq!(
        options.timestamp_state(),
        TimestampState {
            enabled: true,
            nanosecond: false,
            wide_time: false,
            timestamping_flags: TimestampingFlags::NONE,
        }
    );

    options.set(new_nano, flag(true), false).unwrap();
    assert_eq!(options.get(new_nano, false), Ok(flag(true)));
    assert_eq!(options.get(old_nano, false), Ok(flag(false)));
    assert_eq!(options.get(new_micro, false), Ok(flag(true)));
    assert_eq!(
        options.timestamp_state(),
        TimestampState {
            enabled: true,
            nanosecond: true,
            wide_time: true,
            timestamping_flags: TimestampingFlags::NONE,
        }
    );

    // Disabling clears the receive flags but preserves the ABI selector.
    options.set(old_micro, flag(false), false).unwrap();
    assert_eq!(options.get(new_micro, false), Ok(flag(false)));
    assert_eq!(options.get(new_nano, false), Ok(flag(false)));
    assert!(!options.timestamp_state().enabled);

    options.set(new_micro, flag(true), false).unwrap();
    assert_eq!(options.get(new_micro, false), Ok(flag(true)));
    assert_eq!(options.get(old_micro, false), Ok(flag(false)));
    assert!(options.timestamp_state().wide_time);
}

#[test]
fn timestamping_roundtrips_flags_and_phc_binding() {
    let mut options = SockOptions::new();
    let flags = TimestampingFlags::from_bits(0x18);
    options
        .set(
            SocketOption::Timestamping { wide: false },
            SocketOptionValue::Timestamping { flags, bind_phc: 0 },
            false,
        )
        .unwrap();
    assert_eq!(
        options.get(SocketOption::Timestamping { wide: false }, false),
        Ok(SocketOptionValue::Timestamping { flags, bind_phc: 0 })
    );
    assert_eq!(
        options.get(SocketOption::Timestamping { wide: true }, false),
        Ok(SocketOptionValue::Timestamping {
            flags: TimestampingFlags::NONE,
            bind_phc: 0,
        })
    );
    options
        .set(
            SocketOption::Timestamping { wide: true },
            SocketOptionValue::Timestamping { flags, bind_phc: 3 },
            false,
        )
        .unwrap();
    assert_eq!(
        options.get(SocketOption::Timestamping { wide: true }, false),
        Ok(SocketOptionValue::Timestamping { flags, bind_phc: 3 })
    );
    assert_eq!(options.timestamp_state().timestamping_flags, flags);
}

#[test]
fn new_socket_options_store_and_apply_limits() {
    let mut options = SockOptions::new();
    assert_eq!(options.set(SocketOption::Priority, int(6), true), Ok(()));
    assert_eq!(options.priority(), 6);
    assert_eq!(options.get(SocketOption::Priority, true), Ok(int(6)));
    let device = DeviceName::from_bytes(b"lo").unwrap();
    assert_eq!(
        options.set(
            SocketOption::BindToDevice,
            SocketOptionValue::Device(device),
            true
        ),
        Ok(())
    );
    assert_eq!(options.bind_device(), "lo");
    assert_eq!(
        options.get(SocketOption::BindToDevice, true),
        Ok(SocketOptionValue::Device(device))
    );
    for (option, value) in [
        (SocketOption::TcpKeepIdle, 60),
        (SocketOption::TcpKeepInterval, 10),
        (SocketOption::TcpKeepCount, 4),
    ] {
        assert_eq!(options.set(option, int(value), true), Ok(()));
    }
    assert_eq!(options.keepalive_idle_ms(), 60_000);
    assert_eq!(options.keepalive_interval_ms(), 10_000);
    assert_eq!(options.keepalive_count(), 4);
    assert_eq!(
        options.set(SocketOption::TcpKeepIdle, int(0), true),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        options.set(SocketOption::IpReceiveTtl, flag(true), false),
        Ok(())
    );
    assert_eq!(
        options.get(SocketOption::IpReceiveTtl, false),
        Ok(flag(true))
    );
    let timeout = Duration::new(1, 500_000_000);
    options
        .set(
            SocketOption::ReceiveTimeout,
            SocketOptionValue::Timeout(timeout),
            false,
        )
        .unwrap();
    assert_eq!(options.recv_timeout_ms(), 1_500);
    assert_eq!(
        options.set(SocketOption::Priority, int(-1), true),
        Err(KernelError::InvalidArgument)
    );
}

#[test]
fn force_buffers_skip_the_unprivileged_cap() {
    let mut options = SockOptions::new();
    options
        .set(SocketOption::ReceiveBuffer, int(8 * 1024 * 1024), false)
        .unwrap();
    assert_eq!(options.recv_buf(), 8 * 1024 * 1024);
    options
        .set(SocketOption::ReceiveBufferForce, int(70_000), false)
        .unwrap();
    assert_eq!(options.recv_buf(), 140_000);
}

#[test]
fn passrights_option_roundtrips() {
    let mut options = SockOptions::new();
    options
        .set(SocketOption::PassRights, flag(true), false)
        .unwrap();
    assert_eq!(options.get(SocketOption::PassRights, false), Ok(flag(true)));
}
