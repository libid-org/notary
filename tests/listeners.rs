//! The route is the classifier: when the internal ProxyMode route exists,
//! what it refuses and what it does not count, how a store that cannot be
//! reached fails the start, and what SIGTERM does to the real binary.

mod common;

use common::{
    RefusedUpgrade as _,
    Session as _,
    Socket,
};

use std::{
    io::Read,
    net::SocketAddr,
    process::{
        Child,
        Command,
        Stdio,
    },
    time::Duration,
};

use clap::Parser;
use futures_util::{
    SinkExt,
    StreamExt,
};
use notary::{
    server,
    NotaryServerConfig,
    NotaryServerHandle,
};
use serde::Deserialize;
use tokio::{
    io::{
        AsyncReadExt,
        AsyncWriteExt,
    },
    net::{
        TcpSocket,
        TcpStream,
    },
    time::{
        sleep,
        timeout,
    },
};
use tokio_tungstenite::{
    client_async,
    connect_async,
    tungstenite::{
        client::IntoClientRequest,
        http::HeaderValue,
        Message,
    },
};

/// anvil #0 — public test key.
const TEST_KEY: &str = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

/// The real binary.
const NOTARY: &str = env!("CARGO_BIN_EXE_notary");

/// The CLI as `main` parses it, on top of the signing key alone.
fn parse(args: &[&str]) -> NotaryServerConfig {
    let mut all = vec!["notary", "--signing-key", TEST_KEY];
    all.extend_from_slice(args);
    NotaryServerConfig::parse_from(all)
}

/// The public ProxyMode route on `addr`.
fn public_url(addr: impl std::fmt::Display) -> String {
    format!("ws://{addr}/notarize-proxy")
}

/// The internal ProxyMode route, on the same port as the public one.
fn internal_url(addr: impl std::fmt::Display) -> String {
    format!("ws://{addr}/internal/notarize-proxy")
}

/// Open a ProxyMode session and start it, the way the browser does, naming
/// `client` in `X-Forwarded-For` as the load balancer would -- or naming
/// nobody, as a service inside the cluster does on the internal route.
async fn session_from(
    url: &str,
    client: Option<&str>,
) -> Result<Socket, tungstenite::Error> {
    let mut request = url.into_client_request().unwrap();
    if let Some(client) = client {
        request
            .headers_mut()
            .insert("x-forwarded-for", HeaderValue::from_str(client).unwrap());
    }
    let (mut socket, _) = connect_async(request).await?;
    socket
        .send(Message::Binary(b"\x16\x03\x01".to_vec().into()))
        .await
        .expect("the browser sends its first TLS bytes");
    Ok(socket)
}

/// How an upgrade was refused.
trait Refused {
    /// The status and the body, as the browser sees them.
    fn refusal(self) -> (u16, String);
}

impl Refused for tungstenite::Error {
    fn refusal(self) -> (u16, String) {
        let tungstenite::Error::Http(response) = self else {
            panic!("expected an HTTP refusal, got: {self}");
        };
        let body = response
            .body()
            .as_deref()
            .map(|body| String::from_utf8_lossy(body).into_owned())
            .unwrap_or_default();
        (response.status().as_u16(), body)
    }
}

/// Without `--internal-proxy-route` the internal route does not exist: a
/// 404 like any other path, header or no header.
#[tokio::test(flavor = "multi_thread")]
async fn the_internal_route_is_absent_unless_configured() {
    let (handle, _) =
        common::start_server(|ws_port| parse(&["--ws-port", &ws_port.to_string()])).await;
    let internal = internal_url(handle.ws_local_addr().unwrap());

    for client in [None, Some("203.0.113.7")] {
        let (status, _) = session_from(&internal, client)
            .await
            .expect_err("the internal route must not exist")
            .refusal();
        assert_eq!(status, 404, "client {client:?}");
    }
    handle.shutdown();
}

/// With `--internal-proxy-route` the route admits a request that came from
/// inside the cluster -- no forwarding header -- and refuses one that came
/// through a proxy, whichever header the proxy set, with 403 and a body
/// that names the rule. The balancer is meant to answer that 403 itself;
/// this is the backstop.
#[tokio::test(flavor = "multi_thread")]
async fn the_internal_route_refuses_a_proxied_request_and_admits_a_direct_one() {
    let (handle, _) = common::start_server(|ws_port| {
        parse(&["--ws-port", &ws_port.to_string(), "--internal-proxy-route"])
    })
    .await;
    let internal = internal_url(handle.ws_local_addr().unwrap());

    for header in ["x-forwarded-for", "cf-connecting-ip"] {
        let mut request = internal.as_str().into_client_request().unwrap();
        request
            .headers_mut()
            .insert(header, HeaderValue::from_static("203.0.113.7"));
        let (status, body) = connect_async(request)
            .await
            .expect_err("a proxied request must be refused")
            .refusal();
        assert_eq!(status, 403, "{header}");
        assert_eq!(
            body, "internal route is not served through a proxy",
            "{header}"
        );
    }

    let mut direct = session_from(&internal, None)
        .await
        .expect("a direct request is admitted");
    assert!(
        direct.holds(Duration::from_millis(300)).await,
        "the direct session was closed"
    );
    handle.shutdown();
}

/// The route rides the public port, so asking for it with that port off is
/// a configuration that cannot mean anything: a startup error, not a
/// notary that comes up without the route it was told to serve.
#[tokio::test(flavor = "multi_thread")]
async fn the_internal_route_needs_the_public_port() {
    let error =
        server::run_with(parse(&["--ws-port", "0", "--internal-proxy-route"]), None)
            .await
            .err()
            .expect("--internal-proxy-route with --ws-port 0 must not start")
            .to_string();
    assert!(error.contains("--internal-proxy-route"), "{error}");
    assert!(error.contains("--ws-port 0"), "{error}");
}

/// Every per-client limit is on and set to one; the internal route ignores
/// all of them, and the public route refuses the second session -- at the
/// upgrade, with 429, because the upgrades window is checked before the
/// session's lease is taken.
#[tokio::test(flavor = "multi_thread")]
async fn the_internal_route_counts_nothing_per_client() {
    let (handle, _) = common::start_server(|ws_port| {
        parse(&[
            "--ws-port",
            &ws_port.to_string(),
            "--internal-proxy-route",
            "--max-sessions-per-ip",
            "1",
            "--per-ip-upgrades",
            "1/1h",
            "--per-ip-bytes",
            "1KB/1h",
        ])
    })
    .await;
    let internal = internal_url(handle.ws_local_addr().unwrap());
    let public = public_url(handle.ws_local_addr().unwrap());

    // Three at once from one peer, all past the upgrade and the first
    // frame, and all still running: no lease, no window, no header.
    let mut internal_sessions = Vec::new();
    for n in 1..=3 {
        let socket = session_from(&internal, None)
            .await
            .unwrap_or_else(|e| panic!("internal session {n}: {e}"));
        internal_sessions.push(socket);
    }
    for (n, socket) in internal_sessions.iter_mut().enumerate() {
        assert!(
            socket.holds(Duration::from_millis(300)).await,
            "internal session {} was refused or closed",
            n + 1
        );
    }

    // One client on the public route: one session, then 429.
    let mut first = session_from(&public, Some("203.0.113.7"))
        .await
        .expect("the first public session");
    assert!(first.holds(Duration::from_millis(300)).await);
    let refused = session_from(&public, Some("203.0.113.7"))
        .await
        .expect_err("a second public session from one client must be refused");
    assert_eq!(refused.status_and_retry(), (429, Some("60".into())));

    // Still nothing on the internal side has been touched by it.
    for socket in internal_sessions.iter_mut() {
        assert!(socket.holds(Duration::from_millis(100)).await);
    }

    handle.shutdown();
}

/// A store that cannot be reached is a startup error naming the store, not
/// a notary that comes up and refuses every public client.
#[tokio::test(flavor = "multi_thread")]
async fn an_unreachable_limits_store_fails_the_start() {
    let ws_port = common::free_port().await;
    let config = parse(&[
        "--host",
        "0.0.0.0",
        "--ws-port",
        &ws_port.to_string(),
        "--limits-store",
        "postgres://127.0.0.1:1/x",
    ]);
    let error = server::run_with(config, None)
        .await
        .err()
        .expect("an unreachable store must not start the notary")
        .to_string();
    assert!(error.contains("limits store"), "{error}");
    assert!(error.contains("postgres://127.0.0.1:1/x"), "{error}");
}

/// `/healthcheck` answers 200 on the public port, with or without the
/// internal route mounted beside it.
#[tokio::test(flavor = "multi_thread")]
async fn healthcheck_is_ok_with_and_without_the_internal_route() {
    for flags in [&[][..], &["--internal-proxy-route"][..]] {
        let (handle, _) = common::start_server(|ws_port| {
            let mut args = vec!["--ws-port"];
            let port = ws_port.to_string();
            args.push(&port);
            args.extend_from_slice(flags);
            parse(&args)
        })
        .await;
        let addr = handle.ws_local_addr().unwrap();
        let response = reqwest::Client::new()
            .get(format!("http://{addr}/healthcheck"))
            .send()
            .await
            .expect("GET /healthcheck");
        assert_eq!(response.status(), 200, "{flags:?}");
        let body: Health = response.json().await.unwrap();
        assert_eq!(body.status, "ok", "{flags:?}");
        handle.shutdown();
    }
}

/// A connection that the server is to end.
trait UntilClosed {
    /// Everything received until the server closes it. A socket still open
    /// after `wait` fails the test.
    async fn until_closed(&mut self, wait: Duration) -> String;
}

impl UntilClosed for TcpStream {
    async fn until_closed(&mut self, wait: Duration) -> String {
        let mut received = Vec::new();
        timeout(wait, self.read_to_end(&mut received))
            .await
            .expect("the server must close the connection")
            .unwrap();
        String::from_utf8_lossy(&received).into_owned()
    }
}

/// A server with both ProxyMode routes and these deadlines.
async fn server_with_deadlines(
    setup: Duration,
    connection: Duration,
) -> NotaryServerHandle {
    let (handle, _) = common::start_server(|ws_port| {
        parse(&[
            "--ws-port",
            &ws_port.to_string(),
            "--internal-proxy-route",
            "--setup-deadline-secs",
            &setup.as_secs().to_string(),
            "--connection-deadline-secs",
            &connection.as_secs().to_string(),
        ])
    })
    .await;
    handle
}

/// A server with both ProxyMode routes, whose setup deadline is `deadline`.
async fn server_with_setup_deadline(deadline: Duration) -> NotaryServerHandle {
    server_with_deadlines(deadline, Duration::from_secs(300)).await
}

/// A connection that has not sent its request headers by the setup deadline
/// is closed, whether it sent nothing or half a request. Until then it holds
/// nothing a limit counts, so the deadline is its only bound.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_without_a_request_is_closed_at_the_setup_deadline() {
    let deadline = Duration::from_secs(1);
    let handle = server_with_setup_deadline(deadline).await;
    let addr = handle.ws_local_addr().unwrap();

    for opening in ["", "GET /info HTTP/1.1\r\nHost: notary\r\n"] {
        // The server's clock starts at accept, during the connect; taken
        // any later, the lower bound below is off by that gap.
        let started = std::time::Instant::now();
        let mut socket = TcpStream::connect(addr).await.unwrap();
        socket.write_all(opening.as_bytes()).await.unwrap();
        let reply = socket.until_closed(deadline * 5).await;
        assert!(
            started.elapsed() >= deadline,
            "closed before the deadline on {opening:?}"
        );
        assert_eq!(reply, "", "opening {opening:?}");
    }
    handle.shutdown();
}

/// A connection whose receive buffer is as small as the system allows.
async fn small_buffer(addr: SocketAddr) -> TcpStream {
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    socket.connect(addr).await.unwrap()
}

/// An answer that is not taken by the setup deadline ends the connection.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_has_a_time_limit() {
    let deadline = Duration::from_secs(1);
    let handle = server_with_setup_deadline(deadline).await;
    let started = std::time::Instant::now();
    let mut socket = small_buffer(handle.ws_local_addr().unwrap()).await;

    let requests = "GET /info HTTP/1.1\r\nHost: notary\r\n\r\n".repeat(500);
    let closed = async { while socket.write_all(requests.as_bytes()).await.is_ok() {} };
    timeout(deadline * 10, closed)
        .await
        .expect("the answers wait without a limit");
    assert!(started.elapsed() >= deadline, "closed before the deadline");
    handle.shutdown();
}

/// The limit of an answer is not one of a session: what a session sends may
/// wait past the setup deadline.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_is_not_under_the_limit_of_an_answer() {
    const PINGS: usize = 100_000;
    let deadline = Duration::from_secs(1);
    let handle = server_with_setup_deadline(deadline).await;
    let addr = handle.ws_local_addr().unwrap();
    let (mut session, _) = client_async(internal_url(addr), small_buffer(addr).await)
        .await
        .unwrap();
    let first = Message::Binary(b"\x16\x03\x01".to_vec().into());
    session.send(first).await.unwrap();
    for _ in 0..PINGS {
        session
            .feed(Message::Ping(vec![0; 125].into()))
            .await
            .unwrap();
    }
    session.flush().await.unwrap();
    sleep(deadline * 3).await;

    session.send(Message::Ping("last".into())).await.unwrap();
    let answers = async {
        let mut before = 0;
        loop {
            match session.next().await.unwrap().unwrap() {
                Message::Pong(answer) if answer == "last" => return before,
                Message::Pong(_) => before += 1,
                _ => {}
            }
        }
    };
    let before = timeout(Duration::from_secs(10), answers)
        .await
        .expect("the last ping was not answered");
    // With no room left an answer to a ping is dropped.
    assert!(before < PINGS, "the answers never had to wait");
    handle.shutdown();
}

/// A connection that keeps asking, and takes each answer, ends at the
/// connection deadline.
#[tokio::test(flavor = "multi_thread")]
async fn an_http_connection_has_a_time_limit() {
    let deadline = Duration::from_secs(2);
    let handle = server_with_deadlines(Duration::from_secs(1), deadline).await;
    let started = std::time::Instant::now();
    let mut socket = TcpStream::connect(handle.ws_local_addr().unwrap())
        .await
        .unwrap();

    let asking = async {
        let mut answer = [0; 1024];
        let mut answers = 0;
        loop {
            let request = b"GET /healthcheck HTTP/1.1\r\nHost: notary\r\n\r\n";
            if socket.write_all(request).await.is_err() {
                return answers;
            }
            match socket.read(&mut answer).await {
                Ok(0) | Err(_) => return answers,
                Ok(_) => answers += 1,
            }
            sleep(Duration::from_millis(200)).await;
        }
    };
    let answers = timeout(deadline * 5, asking)
        .await
        .expect("the connection lasts without a limit");
    assert!(started.elapsed() >= deadline, "closed before the deadline");
    assert!(answers > 1, "the connection was not kept between requests");
    handle.shutdown();
}

/// A session has the whole connection deadline from its own start, however
/// long its connection was open before.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_is_not_under_the_limit_of_its_http_connection() {
    let deadline = Duration::from_secs(3);
    let handle = server_with_deadlines(Duration::from_secs(15), deadline).await;
    let url = internal_url(handle.ws_local_addr().unwrap());
    let (mut session, _) = connect_async(url).await.unwrap();
    sleep(deadline * 2 / 3).await;

    let first = Message::Binary(b"\x16\x03\x01".to_vec().into());
    session.send(first).await.unwrap();
    assert!(
        session.holds(deadline * 2 / 3).await,
        "the session ended with the limit of its connection"
    );
    handle.shutdown();
}

/// `shutdown` refuses an upgrade whose request had begun before it, and leaves
/// the session that is running alone.
#[tokio::test(flavor = "multi_thread")]
async fn shutdown_refuses_a_late_upgrade_and_leaves_a_running_session() {
    let (handle, _) = common::start_server(|ws_port| {
        parse(&["--ws-port", &ws_port.to_string(), "--internal-proxy-route"])
    })
    .await;
    let addr = handle.ws_local_addr().unwrap();
    let mut running = ws_session(&internal_url(addr), None).await;

    let mut late = TcpStream::connect(addr).await.unwrap();
    late.write_all(b"GET /internal/notarize-proxy HTTP/1.1\r\nHost: notary\r\n")
        .await
        .unwrap();
    // A connection that has sent nothing is closed without an answer, and
    // nothing says when the server has read these lines.
    sleep(Duration::from_millis(200)).await;
    handle.shutdown();
    late.write_all(
        b"Connection: Upgrade\r\n\
          Upgrade: websocket\r\n\
          Sec-WebSocket-Version: 13\r\n\
          Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
    )
    .await
    .unwrap();

    let reply = late.until_closed(Duration::from_secs(5)).await;
    assert!(reply.starts_with("HTTP/1.1 503"), "{reply}");
    assert!(reply.ends_with("notary is draining"), "{reply}");
    assert!(
        running.holds(Duration::from_millis(200)).await,
        "the running session was cut off by the shutdown"
    );
}

/// The public port speaks HTTP/1.1 only: the HTTP/2 preface ends the
/// connection without a reply, at once.
#[tokio::test(flavor = "multi_thread")]
async fn the_http2_preface_is_refused() {
    let (handle, _) =
        common::start_server(|ws_port| parse(&["--ws-port", &ws_port.to_string()])).await;
    let mut socket = TcpStream::connect(handle.ws_local_addr().unwrap())
        .await
        .unwrap();
    socket
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(socket.until_closed(Duration::from_secs(5)).await, "");
    handle.shutdown();
}

/// The two listeners of a spawned notary, on ports reserved up front: its
/// stdout is not read, so ephemeral ports could not be learned.
struct Ports {
    mpc: u16,
    public: u16,
}

impl Ports {
    async fn free() -> Self {
        Self {
            mpc: common::free_port().await,
            public: common::free_port().await,
        }
    }

    fn public(&self) -> String {
        public_url(format!("127.0.0.1:{}", self.public))
    }

    fn internal(&self) -> String {
        internal_url(format!("127.0.0.1:{}", self.public))
    }
}

/// The real binary, with the memory store and the internal route, on two
/// ports reserved up front; returns once its public health check answers
/// 200. A start that
/// lost a port race exits at once instead, and is retried on fresh ports,
/// up to [`common::TRIES`] times; an exit for any other reason fails the
/// test with the process's stderr.
async fn spawn_notary() -> (Spawned, Ports) {
    spawn_by(|| Command::new(NOTARY)).await
}

/// [`spawn_notary`], with `command` to start the binary.
async fn spawn_by(command: impl Fn() -> Command) -> (Spawned, Ports) {
    for _ in 0..common::TRIES {
        let ports = Ports::free().await;
        let mut notary = ports.spawn(command());
        match notary.until_up(ports.public).await {
            Ok(()) => return (notary, ports),
            Err(stderr) if common::is_addr_in_use(&stderr) => continue,
            Err(stderr) => {
                panic!("the notary exited before answering its health check:\n{stderr}")
            }
        }
    }
    panic!("no free ports in {} tries", common::TRIES)
}

impl Ports {
    /// The real binary, on these ports, with the memory store and the internal
    /// route, its stderr kept.
    fn spawn(&self, mut command: Command) -> Spawned {
        let mut child = command
            .args([
                "--host",
                "127.0.0.1",
                "--port",
                &self.mpc.to_string(),
                "--ws-port",
                &self.public.to_string(),
                "--internal-proxy-route",
                "--limits-store",
                "memory",
                "--signing-key",
                TEST_KEY,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the notary binary starts");
        // Drained as it is written: a full pipe would block the notary's logs,
        // and with them the notary.
        let mut pipe = child.stderr.take().expect("stderr is piped");
        let stderr = std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = pipe.read_to_end(&mut bytes);
            bytes
        });
        Spawned {
            child,
            stderr: Some(stderr),
        }
    }
}

impl Spawned {
    /// Wait for its public health check on `port` to answer 200, or for
    /// the process to exit first -- an `Err` carrying its stderr.
    async fn until_up(&mut self, port: u16) -> Result<(), String> {
        let up = async {
            loop {
                if health(port).await == Some(200) {
                    return Ok(());
                }
                if self.child.try_wait().unwrap().is_some() {
                    return Err(self.stderr());
                }
                sleep(Duration::from_millis(50)).await;
            }
        };
        match timeout(Duration::from_secs(20), up).await {
            Ok(result) => result,
            Err(elapsed) => panic!(
                "the notary never answered its health check ({elapsed}):\n{}",
                self.stderr()
            ),
        }
    }

    /// Its exit status within `within`, or a panic.
    async fn exit_status(&mut self, within: Duration) -> std::process::ExitStatus {
        let exited = async {
            loop {
                if let Some(status) = self.child.try_wait().unwrap() {
                    return status;
                }
                sleep(Duration::from_millis(20)).await;
            }
        };
        timeout(within, exited)
            .await
            .unwrap_or_else(|_| panic!("the notary did not exit within {within:?}"))
    }
}

/// The health check's answer.
#[derive(Deserialize)]
struct Health {
    status: String,
}

/// The health check's status on `port`, or `None` while nothing answers.
async fn health(port: u16) -> Option<u16> {
    reqwest::Client::new()
        .get(format!("http://127.0.0.1:{port}/healthcheck"))
        .send()
        .await
        .ok()
        .map(|r| r.status().as_u16())
}

/// Wait for the health check to say `draining`, within 2s of the signal.
async fn until_draining(port: u16) {
    let draining = async {
        while health(port).await != Some(503) {
            sleep(Duration::from_millis(20)).await;
        }
        let body: Health = reqwest::Client::new()
            .get(format!("http://127.0.0.1:{port}/healthcheck"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(body.status, "draining");
    };
    timeout(Duration::from_secs(2), draining)
        .await
        .expect("the health check did not flip to 503 within 2s of SIGTERM");
}

/// A ProxyMode session past its first frame on `url`: the drain must wait
/// for it. `client` is named in `X-Forwarded-For`, which the public route
/// requires and the internal route refuses.
async fn ws_session(url: &str, client: Option<&str>) -> Socket {
    let mut socket = session_from(url, client).await.expect("upgrade");
    assert!(socket.holds(Duration::from_millis(200)).await);
    socket
}

/// Whose session is the last one a drain waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Last {
    Public,
    Internal,
    Mpc,
}

impl Last {
    /// The real binary under SIGTERM: the health check flips to 503 at once,
    /// new upgrades are refused with 503, and the process exits -- with 0 --
    /// only once the last session has ended. One session is held on each
    /// route and on the MPC port, the other two are closed first, and this
    /// one alone must keep the process alive: each is counted on its own.
    async fn ends_the_drain(self) {
        let (mut notary, ports) = spawn_notary().await;

        // One session on each route and on the MPC port, each past the point
        // where it counts: the browser's first frame, the prover's first byte.
        let mut public = Some(ws_session(&ports.public(), Some("203.0.113.7")).await);
        let mut internal = Some(ws_session(&ports.internal(), None).await);
        let mut mpc = TcpStream::connect(("127.0.0.1", ports.mpc))
            .await
            .expect("MPC connect");
        mpc.write_all(b"\x16")
            .await
            .expect("the prover's first byte");
        let mut mpc = Some(mpc);
        sleep(Duration::from_millis(100)).await;

        notary.signal(libc::SIGTERM);
        until_draining(ports.public).await;
        assert!(
            notary.child.try_wait().unwrap().is_none(),
            "the notary exited with sessions still in flight"
        );

        // Nothing new is taken while draining -- and the listener is still
        // open to say so, because a closed port reads as a crash. The client is
        // named, so the draining check is the only thing that can refuse.
        let mut request = ports.public().into_client_request().unwrap();
        request
            .headers_mut()
            .insert("x-forwarded-for", HeaderValue::from_static("203.0.113.7"));
        let refused = connect_async(request)
            .await
            .expect_err("a new session was accepted while draining");
        let tungstenite::Error::Http(response) = refused else {
            panic!("expected an HTTP 503 while draining, got: {refused}");
        };
        assert_eq!(response.status(), 503);
        assert!(
            public
                .as_mut()
                .unwrap()
                .holds(Duration::from_millis(200))
                .await,
            "the public session in flight was cut off by the drain"
        );
        assert!(
            internal
                .as_mut()
                .unwrap()
                .holds(Duration::from_millis(200))
                .await,
            "the internal session in flight was cut off by the drain"
        );

        // Everything but this one ends; it alone keeps the process alive.
        let mut end = |which: Last| match which {
            Last::Public => drop(public.take()),
            Last::Internal => drop(internal.take()),
            Last::Mpc => drop(mpc.take()),
        };
        for which in [Last::Public, Last::Internal, Last::Mpc] {
            if which != self {
                end(which);
            }
        }
        sleep(Duration::from_millis(500)).await;
        assert!(
            notary.child.try_wait().unwrap().is_none(),
            "the notary exited with a {self:?} session still in flight"
        );

        end(self);
        let status = notary.exit_status(Duration::from_secs(5)).await;
        assert!(status.success(), "exit status: {status}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sigterm_waits_for_the_public_session_then_exits_zero() {
    Last::Public.ends_the_drain().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sigterm_waits_for_the_internal_session_then_exits_zero() {
    Last::Internal.ends_the_drain().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sigterm_waits_for_the_mpc_session_then_exits_zero() {
    Last::Mpc.ends_the_drain().await;
}

/// A second SIGTERM while draining is an operator who will not wait: the
/// process exits at once, still with 0, and the session it was waiting for
/// is cut off. Any session will do; the internal route's needs no client.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_sigterm_exits_zero_without_waiting() {
    let (mut notary, ports) = spawn_notary().await;
    let mut holder = ws_session(&ports.internal(), None).await;

    notary.signal(libc::SIGTERM);
    until_draining(ports.public).await;
    sleep(Duration::from_millis(300)).await;
    assert!(
        notary.child.try_wait().unwrap().is_none(),
        "one SIGTERM must wait for the session in flight"
    );

    notary.signal(libc::SIGTERM);
    let status = notary.exit_status(Duration::from_secs(2)).await;
    assert!(status.success(), "exit status: {status}");
    assert!(
        !holder.holds(Duration::from_secs(2)).await,
        "the session outlived the process"
    );
}

/// Out of file descriptors, the MPC listener tries again once a second.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_accept_is_tried_again_after_a_pause() {
    const FILES: usize = 64;
    let (mut notary, ports) = spawn_by(|| {
        let mut shell = Command::new("sh");
        shell.args([
            "-c",
            &format!("ulimit -n {FILES}; exec \"$0\" \"$@\" >&2"),
            NOTARY,
        ]);
        shell
    })
    .await;
    // The log goes to stdout; the shell sends it where stderr is collected.
    let mut provers = Vec::new();
    for _ in 0..FILES {
        provers.push(
            TcpStream::connect(("127.0.0.1", ports.mpc))
                .await
                .expect("MPC connect"),
        );
    }
    sleep(Duration::from_millis(2500)).await;
    let log = notary.stderr();
    let failed = log.matches("TCP accept failed").count();
    assert!((1..=4).contains(&failed), "{failed} failed accepts in 2.5s");
}

/// The spawned notary, killed if the test fails before it exits.
struct Spawned {
    child: Child,
    /// Everything the process writes to stderr, collected until it exits;
    /// taken by [`Spawned::stderr`].
    stderr: Option<std::thread::JoinHandle<Vec<u8>>>,
}

impl Spawned {
    fn signal(&self, signal: libc::c_int) {
        let pid = libc::pid_t::try_from(self.child.id()).expect("a pid");
        // SAFETY: kill(2) on a pid this test spawned and still owns.
        let rc = unsafe { libc::kill(pid, signal) };
        assert_eq!(rc, 0, "kill: {}", std::io::Error::last_os_error());
    }

    /// Kill the process if it is still running, reap it, and return all it
    /// wrote to stderr.
    fn stderr(&mut self) -> String {
        self.reap();
        let bytes = self
            .stderr
            .take()
            .and_then(|drained| drained.join().ok())
            .unwrap_or_default();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    fn reap(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

impl Drop for Spawned {
    fn drop(&mut self) {
        self.reap();
    }
}
