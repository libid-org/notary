//! Operator-tunable resource limits: how a setting is parsed and how the
//! limit is enforced. The server decides *where* each limit applies and what a
//! client sees when it trips; that lives in `server`.

use std::{
    fmt,
    future::pending,
    io::{
        self,
        IoSlice,
    },
    num::NonZeroUsize,
    pin::Pin,
    str::FromStr,
    sync::{
        atomic::{
            AtomicUsize,
            Ordering,
        },
        Arc,
    },
    task::{
        Context,
        Poll,
    },
    time::Duration,
};

use tokio::{
    io::{
        AsyncRead,
        AsyncWrite,
        ReadBuf,
    },
    sync::watch,
    time::{
        timeout,
        Instant,
    },
};

/// Bytes one relay read takes from a socket at a time: a few TLS records.
pub const RELAY_READ_BYTES: usize = 1 << 16;

/// Capacity of the in-memory pipe between a WebSocket pump and the verifier:
/// two reads, so one side can fill it while the other drains.
pub const RELAY_PIPE_BYTES: usize = 2 * RELAY_READ_BYTES;

/// Bytes that may wait to be sent to one WebSocket client. The attestation is
/// one message and has to fit: the browser client takes 4 KiB sent and 32 KiB
/// received, which come to at most 150 KB of JSON when all of it is revealed.
pub const CLIENT_BACKLOG_BYTES: usize = 8 * RELAY_READ_BYTES;

/// Concurrent ProxyMode sessions a pool admits unless configured otherwise.
pub const DEFAULT_MAX_SESSIONS: usize = 1024;

/// A concurrency limit: an absolute count (`16`) or a multiple of the cores
/// the process may use (`4x`). A multiplier is resolved once, at startup, so a
/// container that is later resized keeps the number it started with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Concurrency {
    /// Exactly this many.
    Raw(NonZeroUsize),
    /// This many per core, see [`Concurrency::resolve`].
    PerCore(NonZeroUsize),
}

impl Concurrency {
    /// The number of sessions this setting allows on a machine with `cores`
    /// cores. `None` means the count could not be determined: a multiplier
    /// then behaves as on a single core, which is the conservative reading.
    pub fn resolve(self, cores: Option<NonZeroUsize>) -> usize {
        match self {
            Self::Raw(n) => n.get(),
            Self::PerCore(per_core) => {
                let cores = cores.map_or(1, NonZeroUsize::get);
                per_core.get().saturating_mul(cores)
            }
        }
    }
}

impl Default for Concurrency {
    /// Four sessions per core: MPC-TLS is CPU-bound, so beyond a few sessions
    /// per core they only slow each other down.
    fn default() -> Self {
        Self::PerCore(NonZeroUsize::new(4).expect("4 is not zero"))
    }
}

impl fmt::Display for Concurrency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Raw(n) => write!(f, "{n}"),
            Self::PerCore(n) => write!(f, "{n}x"),
        }
    }
}

impl FromStr for Concurrency {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let invalid = || {
            format!(
                "expected a positive integer (\"16\") or a core multiplier (\"4x\"), \
                 got {s:?}"
            )
        };
        let s = s.trim();
        let (digits, per_core) = match s.strip_suffix(['x', 'X']) {
            Some(digits) => (digits, true),
            None => (s, false),
        };
        let n: NonZeroUsize = digits.parse().map_err(|_| invalid())?;
        Ok(if per_core {
            Self::PerCore(n)
        } else {
            Self::Raw(n)
        })
    }
}

/// The cores this process may run on, as the runtime sees them.
///
/// `available_parallelism` honours cgroup CPU quotas and affinity masks, so in
/// a container this is the container's share and not the host's core count.
/// `None` when the platform cannot say; the warning tells the operator to set
/// a raw value instead of a multiplier.
pub fn available_cores() -> Option<NonZeroUsize> {
    match std::thread::available_parallelism() {
        Ok(cores) => Some(cores),
        Err(error) => {
            tracing::warn!(
                %error,
                "cannot determine the available core count; a per-core limit \
                 resolves as for one core -- set a raw value to override"
            );
            None
        }
    }
}

/// Bytes one ProxyMode session has relayed so far, both directions combined,
/// against the cap it may not cross.
///
/// Shared between the two halves of the relayed stream, so the cap is on the
/// session and not on a direction. Once crossed it stays crossed: every later
/// read or write fails too, and [`DataCap::exceeded`] tells the session's
/// owner that the cap, and not the peer, ended the relay.
#[derive(Debug)]
pub struct DataCap {
    limit: usize,
    used: AtomicUsize,
}

impl DataCap {
    /// A fresh counter that allows `limit` bytes.
    pub fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            limit,
            used: AtomicUsize::new(0),
        })
    }

    /// The cap in bytes.
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Bytes counted so far, including the operation that crossed the cap.
    pub fn used(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }

    /// Whether some read or write has crossed the cap.
    pub fn exceeded(&self) -> bool {
        self.used() > self.limit
    }

    /// Count `n` more bytes; the error names the totals so it reads on its own.
    fn charge(&self, n: usize) -> io::Result<()> {
        let used = self.used.fetch_add(n, Ordering::Relaxed).saturating_add(n);
        if used > self.limit {
            return Err(io::Error::other(format!(
                "PROXY_DATA_CAP_EXCEEDED: relayed {used} bytes, cap {}",
                self.limit
            )));
        }
        Ok(())
    }
}

/// An I/O stream whose reads and writes count against a shared [`DataCap`].
///
/// The count is taken as the bytes flow: each `poll_read` and `poll_write`
/// charges what it moved and fails the moment the session's total crosses the
/// cap. The stream is never cut short, so no consumer can mistake the cap for
/// the peer ending the conversation -- the operation that crosses it errors,
/// and the session that owns the stream fails with it. At most one I/O buffer
/// is moved beyond the cap, so memory stays bounded by the cap plus that.
#[derive(Debug)]
pub struct CappedIo<T> {
    inner: T,
    cap: Arc<DataCap>,
}

impl<T> CappedIo<T> {
    /// Wrap `inner` so that its traffic counts against `cap`.
    pub fn new(inner: T, cap: Arc<DataCap>) -> Self {
        Self { inner, cap }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for CappedIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.cap.exceeded() {
            return Poll::Ready(this.cap.charge(0));
        }
        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let read = buf.filled().len() - before;
                Poll::Ready(this.cap.charge(read))
            }
            other => other,
        }
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for CappedIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.cap.exceeded() {
            return Poll::Ready(this.cap.charge(0).map(|()| 0));
        }
        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(written)) => {
                Poll::Ready(this.cap.charge(written).map(|()| written))
            }
            other => other,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// A stream whose first bytes have already been read, put back in front of it.
///
/// The notary reads a connection's first byte before it will spend a session
/// slot on it: a client that has sent nothing is not a prover, and must not be
/// able to reserve the expensive resource by connecting alone. That byte
/// belongs to the protocol, so it is replayed here and the session reads the
/// stream it would have read.
#[derive(Debug)]
pub struct PeekedIo<T> {
    prefix: Vec<u8>,
    taken: usize,
    inner: T,
}

impl<T> PeekedIo<T> {
    /// Wrap `inner` so that `prefix` is read from it first.
    pub fn new(prefix: Vec<u8>, inner: T) -> Self {
        Self {
            prefix,
            taken: 0,
            inner,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for PeekedIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let left = &this.prefix[this.taken..];
        if !left.is_empty() {
            let n = left.len().min(buf.remaining());
            buf.put_slice(&left[..n]);
            this.taken += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for PeekedIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// A stream that tells its [`Untaken`] since when a write waits for the peer.
///
/// The wait begins with the first write that finds no room and is over at the
/// next flush, which the writer asks for once nothing is left to write. Taking
/// a part of what is written does not end it. The next write that finds no room
/// begins a new wait: this bounds each wait, not their sum.
#[derive(Debug)]
pub struct AnswerIo<T> {
    inner: T,
    waits_since: watch::Sender<Option<Instant>>,
}

impl<T> AnswerIo<T> {
    /// Wrap `inner`, and the view of what its peer has not taken.
    pub fn new(inner: T) -> (Self, Untaken) {
        let (waits_since, seen) = watch::channel(None);
        (Self { inner, waits_since }, Untaken(seen))
    }

    /// Notes whether `written` found room.
    fn note<R>(&self, written: Poll<R>) -> Poll<R> {
        if written.is_pending() {
            self.waits_since.send_if_modified(|since| {
                let begins = since.is_none();
                since.get_or_insert_with(Instant::now);
                begins
            });
        }
        written
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for AnswerIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for AnswerIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let written = Pin::new(&mut this.inner).poll_write(cx, buf);
        this.note(written)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let written = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        this.note(written)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let flushed = Pin::new(&mut this.inner).poll_flush(cx);
        if flushed.is_ready() {
            this.waits_since
                .send_if_modified(|since| since.take().is_some());
        }
        flushed
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// What the peer of an [`AnswerIo`] has not taken yet.
#[derive(Debug)]
pub struct Untaken(watch::Receiver<Option<Instant>>);

impl Untaken {
    /// Returns once a write has waited for `limit`; never, if none does.
    pub async fn past(&mut self, limit: Duration) {
        loop {
            let since = *self.0.borrow_and_update();
            let changed = match since {
                None => self.0.changed().await,
                Some(since) => {
                    let left = limit.saturating_sub(since.elapsed());
                    match timeout(left, self.0.changed()).await {
                        Ok(changed) => changed,
                        Err(_) => return,
                    }
                }
            };
            if changed.is_err() {
                // The stream is gone, and nothing waits any more.
                return pending().await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io,
        num::NonZeroUsize,
        pin::Pin,
        task::{
            Context,
            Poll,
        },
    };

    use tokio::io::{
        duplex,
        AsyncRead,
        AsyncReadExt,
        AsyncWrite,
        AsyncWriteExt,
        ReadBuf,
    };

    use super::{
        CappedIo,
        Concurrency,
        DataCap,
        PeekedIo,
    };

    fn nz(n: usize) -> NonZeroUsize {
        NonZeroUsize::new(n).unwrap()
    }

    #[test]
    fn concurrency_parses_a_raw_count_and_a_multiplier() {
        assert_eq!("16".parse::<Concurrency>(), Ok(Concurrency::Raw(nz(16))));
        assert_eq!("4x".parse::<Concurrency>(), Ok(Concurrency::PerCore(nz(4))));
        assert_eq!(
            " 2X ".parse::<Concurrency>(),
            Ok(Concurrency::PerCore(nz(2)))
        );
        assert_eq!(Concurrency::default().to_string(), "4x");
        assert_eq!(Concurrency::Raw(nz(16)).to_string(), "16");
    }

    #[test]
    fn concurrency_rejects_zero_and_garbage_naming_the_accepted_forms() {
        for bad in ["", "0", "0x", "x", "abc", "4 x", "-1", "1.5x"] {
            let error = bad
                .parse::<Concurrency>()
                .expect_err(&format!("{bad:?} must not parse"));
            assert!(
                error.contains("\"16\"") && error.contains("\"4x\""),
                "{error}"
            );
            assert!(error.contains(&format!("{bad:?}")), "{error}");
        }
    }

    #[test]
    fn multiplier_resolves_against_the_core_count_and_falls_back_to_one() {
        assert_eq!(Concurrency::PerCore(nz(4)).resolve(Some(nz(10))), 40);
        assert_eq!(Concurrency::PerCore(nz(4)).resolve(None), 4);
        assert_eq!(Concurrency::Raw(nz(16)).resolve(Some(nz(10))), 16);
        assert_eq!(Concurrency::Raw(nz(16)).resolve(None), 16);
    }

    /// Reads and writes on one stream share the cap, and the operation that
    /// crosses it fails rather than delivering a shortened stream.
    #[tokio::test]
    async fn capped_io_counts_both_directions_and_fails_on_the_crossing_call() {
        let cap = DataCap::new(10);
        let (near, mut far) = duplex(64);
        let mut capped = CappedIo::new(near, cap.clone());

        capped.write_all(&[1; 6]).await.unwrap();
        far.write_all(&[2; 4]).await.unwrap();
        let mut buf = [0u8; 4];
        capped.read_exact(&mut buf).await.unwrap();
        assert_eq!(cap.used(), 10);
        assert!(!cap.exceeded(), "exactly the cap is allowed");

        far.write_all(&[3; 1]).await.unwrap();
        let error = capped.read(&mut buf).await.unwrap_err();
        assert!(cap.exceeded());
        assert!(
            error.to_string().contains("PROXY_DATA_CAP_EXCEEDED"),
            "{error}"
        );
        assert_eq!(cap.used(), 11, "the crossing byte is counted, not hidden");

        // Once crossed, every later operation fails too.
        assert!(capped.write_all(&[4; 1]).await.is_err());
        assert!(capped.read(&mut buf).await.is_err());
    }

    #[tokio::test]
    async fn capped_io_fails_on_the_crossing_write_and_counts_it() {
        let cap = DataCap::new(10);
        let (near, far) = duplex(64);
        let mut capped = CappedIo::new(near, cap.clone());

        capped.write_all(&[1; 6]).await.unwrap();
        let error = capped.write_all(&[2; 5]).await.unwrap_err();
        assert!(
            error.to_string().contains("PROXY_DATA_CAP_EXCEEDED"),
            "{error}"
        );
        assert!(cap.exceeded());
        assert_eq!(cap.used(), 11, "the crossing write is counted whole");
        assert!(capped.write_all(&[3; 1]).await.is_err());
        drop(far);
    }

    #[tokio::test]
    async fn capped_io_charges_only_what_the_inner_accepted() {
        let cap = DataCap::new(100);
        // A duplex of four takes four bytes of a ten-byte write.
        let (near, far) = duplex(4);
        let mut capped = CappedIo::new(near, cap.clone());

        let written = capped.write(&[7; 10]).await.unwrap();
        assert_eq!(written, 4);
        assert_eq!(
            cap.used(),
            4,
            "charged what went through, not what was offered"
        );
        drop(far);
    }

    /// An inner stream that fails every read and write.
    struct Broken;

    impl AsyncRead for Broken {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::other("broken")))
        }
    }

    impl AsyncWrite for Broken {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::Error::other("broken")))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn capped_io_charges_nothing_for_a_failed_or_empty_operation() {
        let cap = DataCap::new(10);
        let mut capped = CappedIo::new(Broken, cap.clone());
        let mut buf = [0u8; 4];
        assert!(capped.read(&mut buf).await.is_err());
        assert!(capped.write(&[1; 3]).await.is_err());
        assert_eq!(cap.used(), 0, "a failed operation relayed nothing");

        let cap = DataCap::new(10);
        let (near, far) = duplex(64);
        drop(far);
        let mut capped = CappedIo::new(near, cap.clone());
        assert_eq!(capped.read(&mut buf).await.unwrap(), 0, "end of stream");
        assert_eq!(cap.used(), 0, "end of stream relayed nothing");
    }

    #[tokio::test]
    async fn capped_io_flush_and_shutdown_pass_through_even_past_the_cap() {
        let cap = DataCap::new(2);
        let (near, mut far) = duplex(64);
        let mut capped = CappedIo::new(near, cap.clone());

        assert!(capped.write_all(&[1; 3]).await.is_err());
        assert!(cap.exceeded());
        capped.flush().await.unwrap();
        capped.shutdown().await.unwrap();

        let mut buf = [0u8; 8];
        let n = far.read(&mut buf).await.unwrap();
        assert_eq!(
            &buf[..n],
            &[1; 3],
            "the crossing write reached the inner before it was refused"
        );
        assert_eq!(
            far.read(&mut buf).await.unwrap(),
            0,
            "shutdown reached the inner"
        );
    }

    #[tokio::test]
    async fn peeked_io_replays_the_first_byte_then_reads_the_rest() {
        let (mut client, server) = duplex(64);
        client.write_all(b"ello").await.unwrap();

        let mut peeked = PeekedIo::new(b"h".to_vec(), server);
        let mut seen = [0u8; 5];
        peeked.read_exact(&mut seen).await.unwrap();

        assert_eq!(&seen, b"hello");
    }

    #[tokio::test]
    async fn peeked_io_replays_a_prefix_longer_than_one_read() {
        let (client, server) = duplex(64);
        drop(client);

        let mut peeked = PeekedIo::new(b"abcd".to_vec(), server);
        let mut one = [0u8; 1];
        for expected in b"abcd" {
            peeked.read_exact(&mut one).await.unwrap();
            assert_eq!(one[0], *expected);
        }
        assert_eq!(peeked.read(&mut one).await.unwrap(), 0);
    }
}
