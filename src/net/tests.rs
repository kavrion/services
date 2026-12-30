use super::*;

#[test]
fn poll_without_a_stack_reports_no_activity() {
    assert!(!poll());
}

#[test]
fn next_hop_uses_the_gateway_only_off_link() {
    assert_eq!(next_hop(NET_IP), NET_IP);
    assert_eq!(
        next_hop(Ipv4Addr::new(10, 0, 2, 2)),
        Ipv4Addr::new(10, 0, 2, 2)
    );
    assert_eq!(
        next_hop(Ipv4Addr::new(10, 0, 2, 255)),
        Ipv4Addr::new(10, 0, 2, 255)
    );
    assert_eq!(next_hop(Ipv4Addr::new(10, 0, 3, 1)), NET_GATEWAY);
    assert_eq!(next_hop(Ipv4Addr::BROADCAST), Ipv4Addr::BROADCAST);
}

#[test]
fn socket_without_stack_addresses_and_readiness() {
    let socket = UdpSocket::new();
    assert_eq!(socket.local_addr(), None);
    assert_eq!(socket.peer_addr(), None);
    assert!(!socket.readable());
    assert!(!socket.writable());
    assert_eq!(
        socket.send(b"x").unwrap_err(),
        KernelError::DestinationAddressRequired
    );
    assert_eq!(
        socket.recv(&mut [0u8; 1]).unwrap_err(),
        KernelError::NetworkDown
    );
    assert_eq!(
        socket.bind(Ipv4Addr::new(192, 0, 2, 1), 0).unwrap_err(),
        KernelError::AddressNotAvailable
    );
    assert_eq!(
        socket.bind(Ipv4Addr::ANY, 0).unwrap_err(),
        KernelError::NetworkDown
    );
}

#[test]
fn tcp_socket_without_stack_reports_enetdown_and_no_peer() {
    let socket = TcpSocket::new();
    assert_eq!(socket.local_addr(), None);
    assert_eq!(socket.peer_addr(), None);
    assert!(!socket.readable());
    assert!(!socket.writable());
    assert_eq!(
        socket
            .connect((Ipv4Addr::new(10, 0, 2, 2), 45_679))
            .unwrap_err(),
        KernelError::NetworkDown
    );
    assert_eq!(socket.send(b"ping").unwrap_err(), KernelError::NetworkDown);
    assert_eq!(
        socket.read(&mut [0u8; 1]).unwrap_err(),
        KernelError::NetworkDown
    );
    assert_eq!(socket.shutdown(ShutdownHow::Read), Ok(()));
    assert_eq!(
        socket.bind(Ipv4Addr::new(192, 0, 2, 1), 0).unwrap_err(),
        KernelError::AddressNotAvailable
    );
    assert_eq!(
        socket.bind(Ipv4Addr::ANY, 0).unwrap_err(),
        KernelError::NetworkDown
    );
}

#[test]
fn neutral_net_source_has_no_linux_ping_group_policy() {
    let socket_source = include_str!("icmp_socket.rs");
    let net_source = include_str!("../net.rs");
    for needle in [
        "ping_group_range",
        "PING_GROUP_RANGE",
        "0x7fff_ffff",
        "systemd",
        "sysctl",
        "50-default.conf",
    ] {
        assert!(
            !socket_source.contains(needle),
            "services icmp_socket.rs contains Linux policy {needle}"
        );
        assert!(
            !net_source.contains(needle),
            "services net.rs contains Linux policy {needle}"
        );
    }
}
