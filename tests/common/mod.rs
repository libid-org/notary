//! Shared by the integration tests: a public HTTP port for the server under
//! test, and the retry that absorbs the race in picking one.
//!
//! `--ws-port 0` means "disabled", so the public port cannot be ephemeral;
//! the tests bind-then-drop to learn a free number and hand it to the
//! server. Between the drop and the server's bind another test -- they run
//! in parallel -- can take the same number, and then the start fails with
//! `AddrInUse`. That loss is retried on a fresh port; every other error is
//! the test's.

#![allow(
    dead_code,
    reason = "each test binary uses a different subset of this module"
)]

use std::time::Duration;

use futures_util::StreamExt;
use notary::{
    server,
    NotaryServerConfig,
    NotaryServerHandle,
};
use tokio::{
    net::{
        TcpListener,
        TcpStream,
    },
    time::timeout,
};
use tokio_tungstenite::{
    tungstenite::Message,
    MaybeTlsStream,
    WebSocketStream,
};

/// The browser's end of a session.
pub(crate) type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// What the notary does with a session, as its browser sees it.
pub(crate) trait Session {
    /// The session is still running `wait` later: the notary may talk on the
    /// socket -- its session does -- but has not closed it.
    async fn holds(&mut self, wait: Duration) -> bool;

    /// The close code and reason the notary ended the session with.
    async fn close_reason(&mut self) -> (u16, String);
}

impl Session for Socket {
    async fn holds(&mut self, wait: Duration) -> bool {
        let closed = async {
            loop {
                match self.next().await {
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => return,
                    Some(Ok(_)) => {}
                }
            }
        };
        timeout(wait, closed).await.is_err()
    }

    async fn close_reason(&mut self) -> (u16, String) {
        let next = timeout(Duration::from_secs(5), self.next())
            .await
            .expect("the notary never answered");
        match next {
            Some(Ok(Message::Close(Some(frame)))) => {
                (frame.code.into(), frame.reason.to_string())
            }
            other => panic!("expected a close frame, got: {other:?}"),
        }
    }
}

/// An upgrade that the notary refused.
pub(crate) trait RefusedUpgrade {
    /// The status, and the seconds that `Retry-After` names, if any.
    fn status_and_retry(&self) -> (u16, Option<String>);
}

impl RefusedUpgrade for tungstenite::Error {
    fn status_and_retry(&self) -> (u16, Option<String>) {
        let tungstenite::Error::Http(response) = self else {
            panic!("expected an HTTP refusal, got: {self}");
        };
        let retry = response.headers().get("retry-after");
        (
            response.status().as_u16(),
            retry.map(|v| v.to_str().unwrap().into()),
        )
    }
}

/// How many free ports are tried before the start is given up on.
pub(crate) const TRIES: usize = 16;

/// Reserve an ephemeral port for the public HTTP server: bind-then-drop to
/// learn a free port number. The number is free now, not at the server's
/// bind; see [`start_server`].
pub(crate) async fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap().port()
}

/// Whether `err` is the bind that lost the port race: the OS's
/// `EADDRINUSE`, as it reads on macOS (os error 48) and Linux (98).
pub(crate) fn is_addr_in_use(err: &impl std::fmt::Display) -> bool {
    err.to_string().contains("Address already in use")
}

/// Start the server on a free public port, built by `build` from that
/// port. A start that lost the port race is retried on another port, up
/// to [`TRIES`] times; any other error fails the test.
pub(crate) async fn start_server(
    build: impl Fn(u16) -> NotaryServerConfig,
) -> (NotaryServerHandle, u16) {
    for _ in 0..TRIES {
        let port = free_port().await;
        match server::run_with(build(port), None).await {
            Ok(handle) => return (handle, port),
            Err(error) if is_addr_in_use(&error) => continue,
            Err(error) => panic!("server start: {error}"),
        }
    }
    panic!("no free public port in {TRIES} tries")
}
