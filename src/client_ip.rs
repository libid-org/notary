//! The client a public request counts against, as `--client-ip-header` says.

use std::net::IpAddr;

use axum::http::HeaderMap;
use libid_limits::{
    client_ip::{
        self,
        CfConnectingIp,
        ClientSource,
        XForwardedFor,
    },
    ClientKey,
    Unattributed,
};

use crate::config::ClientIpHeader;

impl ClientIpHeader {
    /// The client a public request from `peer` with `headers` counts against.
    ///
    /// `Peer` is the socket peer, provided no proxy's header is present: one
    /// means the request came through a proxy, and the peer is then the proxy.
    /// A header mode is its source's word, and never the peer.
    pub fn client(
        &self,
        peer: IpAddr,
        headers: &HeaderMap,
    ) -> Result<ClientKey, Unattributed> {
        match self {
            Self::Peer => client_ip::peer(peer, headers),
            Self::XForwardedFor => XForwardedFor.resolve(headers),
            Self::CfConnectingIp => CfConnectingIp.resolve(headers),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{
        IpAddr,
        Ipv4Addr,
    };

    use axum::http::{
        HeaderMap,
        HeaderValue,
    };
    use libid_limits::{
        ClientKey,
        Unattributed,
    };

    use crate::config::ClientIpHeader;

    const PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));

    fn with(header: &'static str, value: &'static str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header, HeaderValue::from_static(value));
        headers
    }

    fn key(addr: &str) -> ClientKey {
        ClientKey::from_ip(addr.parse().unwrap())
    }

    /// `peer` keys on the socket peer, and refuses a request a proxy
    /// forwarded rather than key on the proxy.
    #[test]
    fn peer_mode_is_the_socket_peer_unless_proxied() {
        assert_eq!(
            ClientIpHeader::Peer.client(PEER, &HeaderMap::new()),
            Ok(key("203.0.113.7"))
        );
        for header in ["x-forwarded-for", "cf-connecting-ip"] {
            assert_eq!(
                ClientIpHeader::Peer.client(PEER, &with(header, "9.9.9.9")),
                Err(Unattributed::Proxied(header))
            );
        }
    }

    /// A header mode is its source's word: the peer is never read, and a
    /// request the source cannot attribute is refused, not keyed on the peer.
    #[test]
    fn a_header_mode_is_its_sources_word_and_never_the_peer() {
        assert_eq!(
            ClientIpHeader::XForwardedFor
                .client(PEER, &with("x-forwarded-for", "9.9.9.9, 198.51.100.4")),
            Ok(key("198.51.100.4"))
        );
        assert_eq!(
            ClientIpHeader::CfConnectingIp
                .client(PEER, &with("cf-connecting-ip", "198.51.100.4")),
            Ok(key("198.51.100.4"))
        );
        for mode in [
            ClientIpHeader::XForwardedFor,
            ClientIpHeader::CfConnectingIp,
        ] {
            assert_eq!(
                mode.client(PEER, &HeaderMap::new()),
                Err(Unattributed::Missing),
                "{mode}"
            );
        }
    }
}
