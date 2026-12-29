//! Regression test for the health-probe session leak, ported from
//! libid-tlsn's `driver_task_leak` test to the notary's real TCP listener: a
//! client that connects and immediately disconnects (the kubelet `tcpSocket`
//! probe pattern, ~540x/hour in prod) must leave no live task behind.
//!
//! Before the libid-tlsn v0.2.0 fix this failed two ways:
//! - Racy wedge: when the session driver observed EOF before the verifier's
//!   protocol request was registered, `verifier()` pended forever — pinning
//!   the per-connection handler task and its MPC buffers. Observed in prod as
//!   an unbounded RSS climb on idle notary pods.
//! - Detached driver: every `?` early return dropped the driver `JoinHandle`,
//!   which detaches the task instead of cancelling it.

mod common;

use std::time::Duration;

use futures_util::SinkExt;
use tokio::{
    net::TcpStream,
    runtime::{
        Builder,
        Handle,
    },
    time::{
        sleep,
        timeout,
    },
};

use clap::Parser;
use notary::{
    server,
    NotaryServerConfig,
};
use tokio_tungstenite::{
    connect_async,
    tungstenite::Message,
};

/// anvil #0 — public test key.
const TEST_KEY: &str = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

/// Number of connect-then-disconnect cycles. The pre-fix wedge hits within a
/// handful of cycles, and each wedged handler (or leaked driver) is one live
/// task above baseline, so both failure modes are unambiguous.
const CYCLES: usize = 20;

#[test]
fn probe_connections_leave_no_live_tasks() {
    // A dedicated runtime whose only tasks are the server's, so
    // `num_alive_tasks` counts leaked handlers/drivers and nothing else.
    let runtime = Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build runtime");

    runtime.block_on(async {
        // TCP wire listener on an ephemeral port; HTTP/WS server disabled
        // (ws_port 0) so the only long-lived task is the accept loop, which
        // exits on shutdown.
        let config = NotaryServerConfig::parse_from([
            "notary",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--ws-port",
            "0",
            "--signing-key",
            TEST_KEY,
        ]);
        let handle = server::run_with(config, None).await.expect("server starts");
        let addr = handle.local_addr().expect("mpc port enabled");

        // The probe pattern: connect, then go away before speaking the
        // protocol. Each cycle spawns one handler task, whose verifier must
        // fail fast on the dead socket instead of wedging.
        for cycle in 0..CYCLES {
            let stream = TcpStream::connect(addr)
                .await
                .unwrap_or_else(|e| panic!("cycle {cycle}: connect: {e}"));
            drop(stream);
        }

        // The server must still accept fresh connections after the probe
        // storm — i.e. nothing wedged the accept path.
        let probe = timeout(Duration::from_secs(5), TcpStream::connect(addr))
            .await
            .expect("server unresponsive after probe connections")
            .expect("server refused a connection after probe connections");
        drop(probe);

        // Let the per-connection handlers observe their dead sockets and
        // finish, then stop the long-lived tasks.
        sleep(Duration::from_secs(2)).await;
        handle.shutdown();
        sleep(Duration::from_millis(500)).await;
    });

    // Only the block_on future ran on this runtime, and it has completed, so
    // every task still alive is a leaked handler or session driver.
    let alive = runtime.metrics().num_alive_tasks();
    assert_eq!(
        alive, 0,
        "{alive} task(s) leaked after {CYCLES} aborted connections"
    );
}

/// More pongs than the buffers of a loopback connection hold.
const PINGS: usize = 100_000;
/// The largest payload of a ping.
const PING_BYTES: usize = 125;
/// `--connection-deadline-secs` of the notary under test.
const DEADLINE: Duration = Duration::from_secs(4);

/// A browser that reads nothing fills its connection with the answers to its
/// pings, so the notary cannot write the end of the session to it. The
/// session's tasks end with it all the same, at the connection deadline, while
/// the browser still holds its socket.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sessions_tasks_end_with_it() {
    let (handle, _) = common::start_server(|ws_port| {
        NotaryServerConfig::parse_from([
            "notary",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--ws-port",
            &ws_port.to_string(),
            "--internal-proxy-route",
            "--connection-deadline-secs",
            &DEADLINE.as_secs().to_string(),
            "--setup-deadline-secs",
            "60",
            "--signing-key",
            TEST_KEY,
        ])
    })
    .await;
    let metrics = Handle::current().metrics();
    let idle = metrics.num_alive_tasks();

    let addr = handle.ws_local_addr().expect("the public port is on");
    let url = format!("ws://{addr}/internal/notarize-proxy");
    let (mut browser, _) = connect_async(url).await.expect("upgrade");
    for _ in 0..PINGS {
        let ping = Message::Ping(vec![0; PING_BYTES].into());
        browser.feed(ping).await.expect("the notary reads on");
    }
    // No mux frame starts like this, so the session fails at once.
    let garbage = Message::Binary(vec![0xff; 64].into());
    browser.send(garbage).await.expect("the notary reads on");

    sleep(DEADLINE / 2).await;
    assert!(
        metrics.num_alive_tasks() > idle,
        "the session ended before its deadline, so nothing held its end up"
    );
    sleep(DEADLINE).await;
    assert_eq!(
        metrics.num_alive_tasks(),
        idle,
        "tasks of the session outlived it"
    );
    drop(browser);
    handle.shutdown();
}
