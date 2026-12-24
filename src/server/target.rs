//! The server a ProxyMode session relays to, and the one way to connect to it.

use std::{
    fmt,
    io,
    net::{
        IpAddr,
        Ipv4Addr,
        Ipv6Addr,
        SocketAddr,
    },
    time::Duration,
};

use ipnet::{
    Ipv4Net,
    Ipv6Net,
};
use tokio::net::{
    lookup_host,
    TcpStream,
};

/// How long one address has to answer before the next is tried.
const DIAL_TIMEOUT: Duration = Duration::from_secs(5);

/// The IPv4 blocks that are not public.
const NOT_PUBLIC_V4: [Ipv4Net; 10] = [
    Ipv4Net::new_assert(Ipv4Addr::new(0, 0, 0, 0), 8),
    Ipv4Net::new_assert(Ipv4Addr::new(10, 0, 0, 0), 8),
    Ipv4Net::new_assert(Ipv4Addr::new(100, 64, 0, 0), 10),
    Ipv4Net::new_assert(Ipv4Addr::new(127, 0, 0, 0), 8),
    Ipv4Net::new_assert(Ipv4Addr::new(169, 254, 0, 0), 16),
    Ipv4Net::new_assert(Ipv4Addr::new(172, 16, 0, 0), 12),
    Ipv4Net::new_assert(Ipv4Addr::new(192, 0, 0, 0), 24),
    Ipv4Net::new_assert(Ipv4Addr::new(192, 168, 0, 0), 16),
    Ipv4Net::new_assert(Ipv4Addr::new(198, 18, 0, 0), 15),
    // Multicast, and everything above it.
    Ipv4Net::new_assert(Ipv4Addr::new(224, 0, 0, 0), 3),
];

/// The IPv6 block public addresses come from.
const PUBLIC_V6: Ipv6Net =
    Ipv6Net::new_assert(Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3);

/// The blocks inside [`PUBLIC_V6`] that are not public: protocol assignments,
/// and 6to4, whose addresses carry an IPv4 one.
const NOT_PUBLIC_V6: [Ipv6Net; 2] = [
    Ipv6Net::new_assert(Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
    Ipv6Net::new_assert(Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
];

/// The server a session relays to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Target {
    /// The server the prover named, as `<name>:<port>`. It is reached at its
    /// public addresses only.
    Named(String),
    /// The upstream override the notary was started with, wherever it is.
    Override(SocketAddr),
}

/// Why no connection to a [`Target`] came about.
#[derive(Debug, thiserror::Error)]
pub(super) enum DialError {
    #[error("the name does not resolve: {0}")]
    Unresolved(io::Error),
    #[error("the name has no public address")]
    NoPublicAddress,
    /// Every address failed; this is the last of them.
    #[error("{address}: {error}")]
    Unreachable {
        address: SocketAddr,
        error: io::Error,
    },
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Named(authority) => f.write_str(authority),
            Self::Override(address) => address.fmt(f),
        }
    }
}

impl Target {
    /// Connects to the first address that answers. A name is resolved once, and
    /// only the addresses checked here are dialled.
    pub(super) async fn dial(&self) -> Result<TcpStream, DialError> {
        match self {
            Self::Named(authority) => {
                let resolved = lookup_host(authority)
                    .await
                    .map_err(DialError::Unresolved)?;
                dial_first(public(resolved)).await
            }
            Self::Override(address) => dial_first([*address]).await,
        }
    }
}

/// The public ones of `addresses`, in their order.
fn public(
    addresses: impl Iterator<Item = SocketAddr>,
) -> impl Iterator<Item = SocketAddr> {
    addresses.filter(|address| is_public(address.ip()))
}

/// The first of `addresses` that answers, asked in turn.
async fn dial_first(
    addresses: impl IntoIterator<Item = SocketAddr>,
) -> Result<TcpStream, DialError> {
    let mut failed = DialError::NoPublicAddress;
    for address in addresses {
        let error =
            match tokio::time::timeout(DIAL_TIMEOUT, TcpStream::connect(address)).await {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(error)) => error,
                Err(elapsed) => elapsed.into(),
            };
        failed = DialError::Unreachable { address, error };
    }
    Err(failed)
}

/// Whether `ip` is a public address. An IPv4 address in an IPv6 one is not.
fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => !NOT_PUBLIC_V4.iter().any(|block| block.contains(&ip)),
        IpAddr::V6(ip) => {
            PUBLIC_V6.contains(&ip)
                && !NOT_PUBLIC_V6.iter().any(|block| block.contains(&ip))
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::{
        net::{
            TcpListener,
            TcpSocket,
        },
        time::Instant,
    };

    use super::*;

    const LOOPBACK: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    /// The first and the last address of every block, and their neighbours
    /// outside it.
    #[test]
    fn every_block_ends_where_it_should() {
        for (ip, public) in [
            ("0.0.0.0", false),
            ("0.255.255.255", false),
            ("1.0.0.0", true),
            ("9.255.255.255", true),
            ("10.0.0.0", false),
            ("10.255.255.255", false),
            ("11.0.0.0", true),
            ("100.63.255.255", true),
            ("100.64.0.0", false),
            ("100.127.255.255", false),
            ("100.128.0.0", true),
            ("126.255.255.255", true),
            ("127.0.0.0", false),
            ("127.255.255.255", false),
            ("128.0.0.0", true),
            ("169.253.255.255", true),
            ("169.254.0.0", false),
            ("169.254.255.255", false),
            ("169.255.0.0", true),
            ("172.15.255.255", true),
            ("172.16.0.0", false),
            ("172.31.255.255", false),
            ("172.32.0.0", true),
            ("191.255.255.255", true),
            ("192.0.0.0", false),
            ("192.0.0.255", false),
            ("192.0.1.0", true),
            ("192.167.255.255", true),
            ("192.168.0.0", false),
            ("192.168.255.255", false),
            ("192.169.0.0", true),
            ("198.17.255.255", true),
            ("198.18.0.0", false),
            ("198.19.255.255", false),
            ("198.20.0.0", true),
            ("223.255.255.255", true),
            ("224.0.0.0", false),
            ("239.255.255.255", false),
            ("240.0.0.0", false),
            ("255.255.255.255", false),
            ("::", false),
            ("::1", false),
            ("::ffff:8.8.8.8", false),
            ("64:ff9b::808:808", false),
            ("1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false),
            ("2000::", true),
            ("2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true),
            ("2001::", false),
            ("2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff", false),
            ("2001:200::", true),
            ("2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true),
            ("2002::", false),
            ("2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false),
            ("2003::", true),
            ("3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true),
            ("4000::", false),
            ("fc00::", false),
            ("fe80::1", false),
            ("ff02::1", false),
        ] {
            assert_eq!(is_public(ip.parse().unwrap()), public, "{ip}");
        }
    }

    #[test]
    fn a_mixed_answer_keeps_its_public_addresses() {
        let resolved = [
            "10.0.0.1:443",
            "8.8.8.8:443",
            "[::1]:443",
            "[2606:4700::1111]:443",
            "169.254.1.1:443",
        ]
        .map(|address| address.parse().unwrap());
        assert_eq!(
            public(resolved.into_iter()).collect::<Vec<_>>(),
            [resolved[1], resolved[3]]
        );
    }

    /// `localhost` resolves, and the listener would take the connection.
    #[tokio::test]
    async fn a_name_without_a_public_address_is_not_dialled() {
        let listener = TcpListener::bind(LOOPBACK).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let refused = Target::Named(format!("localhost:{port}")).dial().await;
        assert!(
            matches!(refused, Err(DialError::NoPublicAddress)),
            "{refused:?}"
        );
        let dialled =
            tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
        assert!(dialled.is_err(), "{dialled:?}");
    }

    #[tokio::test]
    async fn an_override_is_dialled_wherever_it_is() {
        let listener = TcpListener::bind(LOOPBACK).await.unwrap();
        let address = listener.local_addr().unwrap();
        let stream = Target::Override(address).dial().await.unwrap();
        assert_eq!(stream.peer_addr().unwrap(), address);
    }

    /// A listener that never accepts, its queue full: a further connection gets
    /// no answer. The streams keep the queue full.
    async fn silent() -> (TcpListener, Vec<TcpStream>) {
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind(LOOPBACK).unwrap();
        let listener = socket.listen(1).unwrap();
        let address = listener.local_addr().unwrap();
        let mut queued = Vec::new();
        while let Ok(stream) =
            tokio::time::timeout(Duration::from_millis(500), TcpStream::connect(address))
                .await
        {
            queued.push(stream.unwrap());
        }
        (listener, queued)
    }

    #[tokio::test]
    async fn an_address_that_does_not_answer_costs_five_seconds() {
        let (listener, _queued) = silent().await;
        let quiet = listener.local_addr().unwrap();
        let answering = TcpListener::bind(LOOPBACK).await.unwrap();
        let address = answering.local_addr().unwrap();

        let started = Instant::now();
        // A system gives up by itself too, after eight seconds or more.
        let in_time = DIAL_TIMEOUT + Duration::from_secs(2);
        let stream = tokio::time::timeout(in_time, dial_first([quiet, address]))
            .await
            .expect("the next address was not tried")
            .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), address);
        assert!(started.elapsed() >= DIAL_TIMEOUT, "{:?}", started.elapsed());
    }

    #[tokio::test]
    async fn the_last_failure_is_the_one_told() {
        let mut closed = [LOOPBACK; 2];
        for address in &mut closed {
            let listener = TcpListener::bind(LOOPBACK).await.unwrap();
            *address = listener.local_addr().unwrap();
        }
        let failed = dial_first(closed).await.unwrap_err();
        assert!(
            matches!(failed, DialError::Unreachable { address, .. } if address == closed[1]),
            "{failed}"
        );
    }
}
