//! The browser's side of a ProxyMode WebSocket, and the server it talks to,
//! for the tests.

use std::{
    iter::StepBy,
    net::SocketAddr,
    ops::Range,
};

use axum::{
    extract::ConnectInfo,
    Extension,
};
use futures_util::{
    stream::{
        SplitSink,
        SplitStream,
    },
    SinkExt,
    StreamExt,
};
use hyper::server::conn::http1;
use hyper_util::{
    rt::TokioIo,
    service::TowerToHyperService,
};
use libid_tlsn::AbortOnDrop;
use tokio::{
    io,
    io::{
        duplex,
        AsyncReadExt,
        AsyncWriteExt,
        DuplexStream,
        ReadHalf,
        WriteHalf,
    },
    net::{
        TcpListener,
        TcpStream,
    },
    task::JoinHandle,
};
use tokio_tungstenite::{
    client_async,
    connect_async,
    tungstenite::{
        client::IntoClientRequest,
        http::{
            HeaderValue,
            Request,
        },
        Message as WsMessage,
    },
    MaybeTlsStream,
    WebSocketStream,
};

use super::{
    NotaryState,
    Tier,
};
use crate::{
    limits::{
        RELAY_PIPE_BYTES,
        RELAY_READ_BYTES,
    },
    server::routes::router,
};

/// What the browser saw of one ProxyMode WebSocket: every binary
/// message, and how it ended.
pub(super) struct BrowserSide {
    pub(super) binary: Vec<Vec<u8>>,
    pub(super) end: End,
}

/// How a ProxyMode WebSocket ended.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum End {
    /// The notary closed it and gave no reason.
    Clean,
    /// The notary closed it with this code and reason.
    Closed(u16, String),
    /// The prover was gone when a message came for it.
    ProverGone,
}

impl Tier {
    /// The client a session on it is opened as: named in
    /// `X-Forwarded-For` on the public route, as the load balancer
    /// would; nothing on the internal route, which refuses the header.
    pub(super) fn test_client(self) -> Option<&'static str> {
        match self {
            Tier::Public => Some("203.0.113.7"),
            Tier::Internal => None,
        }
    }
}

/// The upgrade request for `tier`'s route on `notary_addr`, naming
/// the client in `X-Forwarded-For` when the tier has one.
pub(super) fn upgrade_from(notary_addr: SocketAddr, tier: Tier) -> Request<()> {
    let mut request = format!("ws://{notary_addr}{}", tier.route())
        .into_client_request()
        .unwrap();
    if let Some(client) = tier.test_client() {
        request
            .headers_mut()
            .insert("x-forwarded-for", HeaderValue::from_str(client).unwrap());
    }
    request
}

/// The socket a browser holds.
type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// The bytes the prover sends, on their way to the notary.
struct ToNotary {
    pipe: ReadHalf<DuplexStream>,
    socket: SplitSink<Socket, WsMessage>,
}

impl ToNotary {
    /// Runs until either side is gone.
    async fn pump(mut self) {
        let mut buf = vec![0u8; RELAY_READ_BYTES];
        while let Ok(n @ 1..) = self.pipe.read(&mut buf).await {
            let message = WsMessage::Binary(buf[..n].to_vec().into());
            if self.socket.send(message).await.is_err() {
                break;
            }
        }
    }
}

/// The notary's messages, on their way to the prover.
struct FromNotary {
    socket: SplitStream<Socket>,
    pipe: WriteHalf<DuplexStream>,
}

impl FromNotary {
    /// Runs until either side is gone, and answers what came.
    async fn pump(mut self) -> BrowserSide {
        let mut seen = BrowserSide {
            binary: Vec::new(),
            end: End::Clean,
        };
        while let Some(message) = self.socket.next().await {
            match message.unwrap() {
                WsMessage::Binary(data) => {
                    seen.binary.push(data.to_vec());
                    if self.pipe.write_all(&data).await.is_err() {
                        seen.end = End::ProverGone;
                        break;
                    }
                }
                WsMessage::Close(frame) => {
                    if let Some(frame) = frame {
                        seen.end =
                            End::Closed(frame.code.into(), frame.reason.to_string());
                    }
                    let _ = self.pipe.shutdown().await;
                    break;
                }
                _ => {}
            }
        }
        seen
    }
}

/// Open a ProxyMode WebSocket on `tier`'s route and pump it to and
/// from a duplex the prover drives, the way tlsn_wasm's transport
/// does in the browser.
pub(super) async fn browser(
    notary_addr: SocketAddr,
    tier: Tier,
) -> (DuplexStream, JoinHandle<BrowserSide>) {
    let (websocket, _) = connect_async(upgrade_from(notary_addr, tier))
        .await
        .unwrap();
    let (ws_tx, ws_rx) = websocket.split();
    let (browser_io, pump_io) = duplex(RELAY_PIPE_BYTES);
    let (pipe_reader, pipe_writer) = io::split(pump_io);
    let to_notary = ToNotary {
        pipe: pipe_reader,
        socket: ws_tx,
    };
    let from_notary = FromNotary {
        socket: ws_rx,
        pipe: pipe_writer,
    };
    let pump = tokio::spawn(async move {
        // Its own task, so its end does not stop the read of what follows.
        let outbound = AbortOnDrop::new(tokio::spawn(to_notary.pump()));
        let seen = from_notary.pump().await;
        drop(outbound);
        seen
    });
    (browser_io, pump)
}

/// A client's WebSocket on `tier`'s route over a pipe in memory, where only
/// the pipe's [`RELAY_PIPE_BYTES`] each way lie between it and the notary.
pub(super) async fn in_memory(
    state: NotaryState,
    tier: Tier,
) -> WebSocketStream<DuplexStream> {
    let peer = SocketAddr::from(([127, 0, 0, 1], 7048));
    let service = router(state, true).layer(Extension(ConnectInfo(peer)));
    let (client_io, notary_io) = duplex(RELAY_PIPE_BYTES);
    tokio::spawn(
        http1::Builder::new()
            .serve_connection(TokioIo::new(notary_io), TowerToHyperService::new(service))
            .with_upgrades(),
    );
    let (socket, _) = client_async(upgrade_from(peer, tier), client_io)
        .await
        .unwrap();
    socket
}

/// Serve `router(state, true)` -- both routes -- on an ephemeral
/// port; the task is aborted by the test that spawned it.
pub(super) async fn serve(state: NotaryState) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        axum::serve(
            listener,
            router(state, true).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    (addr, task)
}

/// `browser_io` with one bit flipped in each byte of `at` that the prover
/// sends, as a prover that computes wrong values would send them.
pub(super) fn corrupted(
    browser_io: DuplexStream,
    at: StepBy<Range<usize>>,
) -> DuplexStream {
    let (prover_io, corrupting_io) = duplex(RELAY_PIPE_BYTES);
    tokio::spawn(async move {
        let (mut from_prover, mut to_prover) = io::split(corrupting_io);
        let (mut from_notary, mut to_notary) = io::split(browser_io);
        let upstream = async {
            let mut sent = 0;
            let mut buf = vec![0u8; RELAY_READ_BYTES];
            while let Ok(n @ 1..) = from_prover.read(&mut buf).await {
                for flipped in at.clone().filter(|at| (sent..sent + n).contains(at)) {
                    buf[flipped - sent] ^= 1;
                }
                sent += n;
                if to_notary.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        };
        let downstream = async {
            let _ = io::copy(&mut from_notary, &mut to_prover).await;
            let _ = to_prover.shutdown().await;
        };
        tokio::join!(upstream, downstream);
    });
    prover_io
}
