//! What a notary binary does after parsing its configuration: log setup,
//! the runtime, the server, and the stop signals that drain it. Shared by
//! the release binary and the one the e2e suite runs, so a signal is handled
//! the same way in both.

use tokio::runtime::Builder;
#[cfg(unix)]
use tokio::signal::unix::Signal;

use crate::{
    server::{
        self,
        Upstream,
    },
    NotaryServerConfig,
};

/// Log to stdout, filtered by `RUST_LOG`, `info` by default.
pub fn init_tracing() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".parse().expect("static filter parses")),
        )
        .init();
}

impl NotaryServerConfig {
    /// Run a notary with this configuration until the first stop signal, then
    /// drain; a second signal while draining exits at once, still successfully
    /// -- nothing failed.
    pub fn serve(self, upstream: Option<Upstream>) -> anyhow::Result<()> {
        Builder::new_multi_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let handle = server::run_with(self, upstream).await?;
                tracing::info!(
                    mpc = ?handle.local_addr(),
                    ws = ?handle.ws_local_addr(),
                    "Notary server up"
                );
                let mut signals = StopSignals::new()?;
                let signal = signals.next().await;
                tracing::info!(signal, "stop requested; draining");
                tokio::select! {
                    () = handle.drain() => {}
                    signal = signals.next() => {
                        tracing::info!(signal, "second signal: stopping without waiting");
                        handle.shutdown();
                    }
                }
                Ok(())
            })
    }
}

struct StopSignals {
    #[cfg(unix)]
    sigint: Signal,
    #[cfg(unix)]
    sigterm: Signal,
}

impl StopSignals {
    fn new() -> std::io::Result<Self> {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{
                signal,
                SignalKind,
            };
            Ok(Self {
                sigint: signal(SignalKind::interrupt())?,
                sigterm: signal(SignalKind::terminate())?,
            })
        }
        #[cfg(not(unix))]
        {
            Ok(Self {})
        }
    }

    /// The next stop signal, by name.
    async fn next(&mut self) -> &'static str {
        #[cfg(unix)]
        {
            tokio::select! {
                () = self.sigint.delivered() => "SIGINT",
                () = self.sigterm.delivered() => "SIGTERM",
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
            "ctrl-c"
        }
    }
}

/// A stream of one stop signal.
#[cfg(unix)]
trait Delivered {
    /// One delivery of the signal. A stream that can deliver no more is not a
    /// signal: it pends, so the other stream still decides.
    async fn delivered(&mut self);
}

#[cfg(unix)]
impl Delivered for Signal {
    async fn delivered(&mut self) {
        match self.recv().await {
            Some(()) => {}
            None => std::future::pending().await,
        }
    }
}
