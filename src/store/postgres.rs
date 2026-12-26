//! The shared store: every replica's counts in one Postgres.
//!
//! Every comparison, and every window's start, uses the database's clock:
//! the windows are `WindowLimits::at` the database's `now()`.
//! Pods disagree about the time by whatever their clocks drift; one clock
//! means one answer, and a lease's expiry means the same thing to the pod
//! that took it and the pod that sweeps it.
//!
//! `try_lease` and `count` read a client's state and then write it, and two
//! replicas doing that for the same client at once must not both see room.
//! Each takes a transaction-scoped advisory lock on the client's key first,
//! so the read-then-write of one client is serialised across every replica
//! while different clients never wait on each other.
//!
//! The lock only orders what is read after it: every transaction here is
//! begun `READ COMMITTED` explicitly, so the read sees what the previous
//! holder committed. Under a `REPEATABLE READ` default the snapshot would be
//! taken before the lock was granted, and two racers would both see room.
//!
//! Every connection carries a lock, statement and idle-in-transaction
//! timeout, so a lock held elsewhere or a slow statement fails one call and
//! frees its connection. The database keeps those; a database that falls
//! silent keeps none, so the notary bounds each call and each connection's
//! return to the pool by [`ANSWER_TIMEOUT`] on its own clock.

use std::{
    future::Future,
    io,
    str::FromStr,
    time::Duration,
};
use tokio::time::timeout;

use sqlx::{
    postgres::{
        PgConnectOptions,
        PgPoolOptions,
    },
    Connection,
    Executor,
    PgConnection,
    PgPool,
    Postgres,
    Transaction,
};

use super::{
    Dimension,
    LeaseId,
    LimitStore,
    PostgresUrl,
    StoreError,
    WindowLimits,
};
use libid_limits::{
    ClientKey,
    Window,
};

/// How long startup waits for the database, connection and schema together.
/// A database that is down should fail the process, not hang it.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// A limit store keeps a connection only for the length of one small
/// transaction, so a handful is enough; a request that cannot get one within
/// this is refused rather than queued behind a stalled database.
const MAX_CONNECTIONS: u32 = 5;
const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(2);

/// How long a call, and a connection on its way back to the pool, waits for
/// the database.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(3);

/// Set on every connection, in milliseconds. A call that waits longer than
/// this for a client's lock, for a statement, or between statements of its
/// own transaction fails instead of keeping its pool slot: one request is
/// refused, and the other connections keep answering everyone else.
const SESSION_OPTIONS: [(&str, &str); 3] = [
    ("lock_timeout", "1000"),
    ("statement_timeout", "2000"),
    ("idle_in_transaction_session_timeout", "5000"),
];

/// The migration connection's timeouts: a minute to wait for another
/// replica's migration under sqlx's lock, ten minutes for one statement,
/// which is an index on a full table. A request's timeouts would fail a
/// startup that is merely waiting its turn.
const MIGRATION_OPTIONS: [(&str, &str); 3] = [
    ("lock_timeout", "60000"),
    ("statement_timeout", "600000"),
    ("idle_in_transaction_session_timeout", "600000"),
];

/// How long startup gives the migrations, all of them, after connecting.
const MIGRATION_TIMEOUT: Duration = Duration::from_secs(600);

/// How every transaction here begins. Pinned rather than inherited:
/// `default_transaction_isolation` is settable per role, per database and
/// per server, and under `REPEATABLE READ` the advisory lock no longer
/// orders the reads (see the module docs).
const BEGIN_READ_COMMITTED: &str = include_str!("sql/begin_read_committed.sql");

/// Every statement is a file under `sql/`, one per file, so a query change
/// is a diff of that query. `sweep_windows.sql` carries the expression the
/// migration indexes, verbatim; the EXPLAIN test holds them together.
const LOCK_CLIENT: &str = include_str!("sql/lock_client.sql");
const COUNT_LIVE_LEASES: &str = include_str!("sql/count_live_leases.sql");
const INSERT_LEASE: &str = include_str!("sql/insert_lease.sql");
const DELETE_LEASE: &str = include_str!("sql/delete_lease.sql");
const SWEEP_LEASES: &str = include_str!("sql/sweep_leases.sql");
const NOW_SECS: &str = include_str!("sql/now_secs.sql");
const READ_WINDOW: &str = include_str!("sql/read_window.sql");
const UPSERT_WINDOW: &str = include_str!("sql/upsert_window.sql");
const SWEEP_WINDOWS: &str = include_str!("sql/sweep_windows.sql");

impl From<sqlx::Error> for StoreError {
    fn from(e: sqlx::Error) -> Self {
        Self(e.to_string())
    }
}

/// Per-client counts in Postgres, shared by every replica.
#[derive(Debug)]
pub struct PostgresStore {
    pool: PgPool,
    description: String,
}

impl PostgresStore {
    /// Connect to `url`, create the tables if they are missing, and fail
    /// within ten seconds if the database does not answer. The URL's
    /// password never appears in the error.
    ///
    /// The schema goes in over a connection of its own, opened under
    /// `CONNECT_TIMEOUT`: the pool bounds every acquire, the first
    /// included, by `ACQUIRE_TIMEOUT`, which is right for a request and
    /// short for a cold start. The pool itself connects on first use.
    pub async fn connect(url: &str) -> Result<Self, StoreError> {
        let description = format!("postgres ({})", PostgresUrl::new(url));
        let base = PgConnectOptions::from_str(url)
            .map_err(|e| StoreError(format!("{description}: {e}")))?;
        let mut conn = timeout(
            CONNECT_TIMEOUT,
            PgConnection::connect_with(&base.clone().options(MIGRATION_OPTIONS)),
        )
        .await
        .map_err(|_| {
            StoreError(format!(
                "{description}: no answer within {}s",
                CONNECT_TIMEOUT.as_secs()
            ))
        })?
        .map_err(|e| StoreError(format!("{description}: {e}")))?;
        // migrations/: every replica runs this at startup; sqlx's advisory
        // lock serialises them, the first applies what is pending and the
        // rest find nothing to do. The pod is not ready until it returns.
        timeout(MIGRATION_TIMEOUT, sqlx::migrate!().run_direct(&mut conn))
            .await
            .map_err(|_| {
                StoreError(format!(
                    "{description}: migrations did not finish within {}s",
                    MIGRATION_TIMEOUT.as_secs()
                ))
            })?
            .map_err(|e| StoreError(format!("{description}: migrations: {e}")))?;
        conn.close()
            .await
            .map_err(|e| StoreError(format!("{description}: {e}")))?;
        let pool = PgPoolOptions::new()
            .max_connections(MAX_CONNECTIONS)
            .acquire_timeout(ACQUIRE_TIMEOUT)
            // sqlx asks a returned connection for a sign of life and waits as
            // long as it takes. Asked here first, a silent one is closed.
            .after_release(|conn, _| {
                Box::pin(async move {
                    timeout(ANSWER_TIMEOUT, conn.ping())
                        .await
                        .map_err(io::Error::from)??;
                    Ok(true)
                })
            })
            .connect_lazy_with(base.options(SESSION_OPTIONS));
        Ok(Self { pool, description })
    }

    /// What `call` answers, or an error once it took [`ANSWER_TIMEOUT`].
    pub(super) async fn in_time<T>(
        call: impl Future<Output = Result<T, StoreError>>,
    ) -> Result<T, StoreError> {
        timeout(ANSWER_TIMEOUT, call).await.unwrap_or_else(|_| {
            Err(StoreError(format!(
                "no answer within {}s",
                ANSWER_TIMEOUT.as_secs()
            )))
        })
    }

    /// A pooled transaction at the isolation this module is written for.
    async fn begin(&self) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
        self.pool.begin_with(BEGIN_READ_COMMITTED).await
    }
}

/// A transaction that decides on one client's counts.
trait ClientLock {
    /// Serialise every read-then-write for `client` across all replicas, for
    /// the rest of this transaction.
    async fn lock_client(&mut self, client: &str) -> Result<(), sqlx::Error>;
}

impl ClientLock for Transaction<'_, Postgres> {
    async fn lock_client(&mut self, client: &str) -> Result<(), sqlx::Error> {
        sqlx::query(LOCK_CLIENT)
            .bind(client)
            .execute(&mut **self)
            .await?;
        Ok(())
    }
}

/// `units` as the column type; a count past `i64` is not a count anyone set.
fn as_db_units(units: u64) -> Result<i64, StoreError> {
    i64::try_from(units)
        .map_err(|_| StoreError(format!("{units} units do not fit a bigint")))
}

/// The windows of `limits` at the database's `now()`. Inside a transaction
/// that is the transaction's start, the same for every statement in it.
async fn windows<'e, E>(exec: E, limits: &WindowLimits) -> Result<Vec<Window>, StoreError>
where
    E: Executor<'e, Database = Postgres>,
{
    let now: i64 = sqlx::query_scalar(NOW_SECS).fetch_one(exec).await?;
    let now = u64::try_from(now)
        .map_err(|_| StoreError(format!("the database's clock reads {now}s")))?;
    Ok(limits.at(now))
}

/// What `client` has used of `dimension` in `window`; nothing, if no row yet.
async fn used<'e, E>(
    exec: E,
    client: &str,
    dimension: Dimension,
    window: &Window,
) -> Result<u64, StoreError>
where
    E: Executor<'e, Database = Postgres>,
{
    let used: Option<i64> = sqlx::query_scalar(READ_WINDOW)
        .bind(client)
        .bind(dimension.as_str())
        .bind(as_db_units(window.secs)?)
        .bind(as_db_units(window.start)?)
        .fetch_optional(exec)
        .await?;
    Ok(used.map_or(0, |u| u64::try_from(u).unwrap_or(0)))
}

/// Add `units` to `client`'s `window`.
async fn add<'e, E>(
    exec: E,
    client: &str,
    dimension: Dimension,
    window: &Window,
    units: i64,
) -> Result<(), StoreError>
where
    E: Executor<'e, Database = Postgres>,
{
    sqlx::query(UPSERT_WINDOW)
        .bind(client)
        .bind(dimension.as_str())
        .bind(as_db_units(window.secs)?)
        .bind(as_db_units(window.start)?)
        .bind(units)
        .execute(exec)
        .await?;
    Ok(())
}

impl LimitStore for PostgresStore {
    async fn try_lease(
        &self,
        client: &ClientKey,
        limit: usize,
        ttl: Duration,
    ) -> Result<Option<LeaseId>, StoreError> {
        let client = client.to_string();
        let mut tx = self.begin().await?;
        tx.lock_client(&client).await?;
        let live: i64 = sqlx::query_scalar(COUNT_LIVE_LEASES)
            .bind(&client)
            .fetch_one(&mut *tx)
            .await?;
        if live >= i64::try_from(limit).unwrap_or(i64::MAX) {
            tx.commit().await?;
            return Ok(None);
        }
        let id = LeaseId::new();
        sqlx::query(INSERT_LEASE)
            .bind(id.0)
            .bind(&client)
            .bind(ttl.as_secs_f64())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Some(id))
    }

    async fn release(&self, lease: &LeaseId) -> Result<(), StoreError> {
        sqlx::query(DELETE_LEASE)
            .bind(lease.0)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn count(
        &self,
        client: &ClientKey,
        dimension: Dimension,
        units: u64,
        limits: &WindowLimits,
    ) -> Result<bool, StoreError> {
        if limits.is_empty() {
            return Ok(true);
        }
        let client = client.to_string();
        let mut tx = self.begin().await?;
        tx.lock_client(&client).await?;
        let windows = windows(&mut *tx, limits).await?;
        for w in &windows {
            let used = used(&mut *tx, &client, dimension, w).await?;
            if !w.fits(used, units) {
                tx.commit().await?;
                return Ok(false);
            }
        }
        let db_units = as_db_units(units)?;
        for w in &windows {
            add(&mut *tx, &client, dimension, w, db_units).await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    async fn would_fit(
        &self,
        client: &ClientKey,
        dimension: Dimension,
        units: u64,
        limits: &WindowLimits,
    ) -> Result<bool, StoreError> {
        if limits.is_empty() {
            return Ok(true);
        }
        let client = client.to_string();
        for w in windows(&self.pool, limits).await? {
            let used = used(&self.pool, &client, dimension, &w).await?;
            if !w.fits(used, units) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    async fn charge(
        &self,
        client: &ClientKey,
        dimension: Dimension,
        units: u64,
        limits: &WindowLimits,
    ) -> Result<(), StoreError> {
        if limits.is_empty() {
            return Ok(());
        }
        let db_units = as_db_units(units)?;
        let client = client.to_string();
        // One transaction: a connection lost mid-way must not leave the
        // short windows charged and the long ones not.
        let mut tx = self.begin().await?;
        for w in windows(&mut *tx, limits).await? {
            add(&mut *tx, &client, dimension, &w, db_units).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn sweep(&self) -> Result<u64, StoreError> {
        let leases = sqlx::query(SWEEP_LEASES)
            .execute(&self.pool)
            .await?
            .rows_affected();
        let windows = sqlx::query(SWEEP_WINDOWS)
            .execute(&self.pool)
            .await?
            .rows_affected();
        Ok(leases + windows)
    }

    fn describe(&self) -> String {
        self.description.clone()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::{
        io::copy_bidirectional,
        net::{
            TcpListener,
            TcpStream,
        },
        sync::{
            oneshot,
            watch,
            watch::Sender,
        },
        time::{
            sleep,
            timeout,
        },
    };

    use super::*;
    use crate::store::{
        tests::{
            conformance,
            fresh_client,
        },
        LimitsStoreSpec,
        Store,
    };

    /// `NOTARY_TEST_DATABASE_URL`, or `None` with a note: a checkout
    /// without a database still passes, and CI with one runs these with no
    /// extra flags. CI without one is a broken workflow, not a checkout
    /// without a database: it fails here rather than passing on skips.
    fn url() -> Option<String> {
        match std::env::var("NOTARY_TEST_DATABASE_URL") {
            Ok(url) if !url.trim().is_empty() => Some(url),
            _ if std::env::var_os("CI").is_some() => panic!(
                "NOTARY_TEST_DATABASE_URL is unset under CI: the Postgres store tests \
                 would skip silently. Restore the env line on the test step in \
                 .github/workflows/ci.yml"
            ),
            _ => {
                println!("skipped: NOTARY_TEST_DATABASE_URL not set");
                None
            }
        }
    }

    /// The store under [`url`], or `None` when there is none.
    async fn store() -> Result<Option<PostgresStore>, StoreError> {
        match url() {
            Some(url) => Ok(Some(PostgresStore::connect(&url).await?)),
            None => Ok(None),
        }
    }

    /// What `call` answers once it gets the client's lock. Its wait for one ends
    /// with `lock_timeout`, which twenty racers on a busy machine can reach.
    async fn once_locked<T, F>(mut call: impl FnMut() -> F) -> Result<T, StoreError>
    where
        F: Future<Output = Result<T, StoreError>>,
    {
        loop {
            match call().await {
                Err(StoreError(why)) if why.contains("due to lock timeout") => {}
                answer => return answer,
            }
        }
    }

    impl PostgresStore {
        /// Twenty tasks ask for a lease at once, four allowed; how many got one.
        async fn leases_granted_to_twenty_racers(
            self: Arc<Self>,
        ) -> Result<usize, StoreError> {
            let client = fresh_client();
            let racers: Vec<_> = (0..20)
                .map(|_| {
                    let store = self.clone();
                    tokio::spawn(async move {
                        once_locked(|| {
                            store.try_lease(&client, 4, Duration::from_secs(60))
                        })
                        .await
                    })
                })
                .collect();
            let mut granted = 0;
            for racer in racers {
                if racer.await.expect("racer ran")?.is_some() {
                    granted += 1;
                }
            }
            Ok(granted)
        }

        /// Twenty tasks count one upgrade at once, four allowed in the hour;
        /// how many were counted.
        async fn counts_granted_to_twenty_racers(
            self: Arc<Self>,
        ) -> Result<usize, StoreError> {
            let client = fresh_client();
            let limits = Arc::new("4/1h".parse::<WindowLimits>().unwrap());
            let racers: Vec<_> = (0..20)
                .map(|_| {
                    let (store, limits) = (self.clone(), limits.clone());
                    tokio::spawn(async move {
                        once_locked(|| {
                            store.count(&client, Dimension::Upgrades, 1, &limits)
                        })
                        .await
                    })
                })
                .collect();
            let mut counted = 0;
            for racer in racers {
                if racer.await.expect("racer ran")? {
                    counted += 1;
                }
            }
            Ok(counted)
        }
    }

    #[tokio::test]
    async fn conforms() -> Result<(), StoreError> {
        let Some(store) = store().await? else {
            return Ok(());
        };
        assert!(store.describe().starts_with("postgres ("));
        conformance(&store).await
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn twenty_racers_get_exactly_four_leases() -> Result<(), StoreError> {
        let Some(store) = store().await? else {
            return Ok(());
        };
        assert_eq!(Arc::new(store).leases_granted_to_twenty_racers().await?, 4);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn twenty_racers_count_exactly_four() -> Result<(), StoreError> {
        let Some(store) = store().await? else {
            return Ok(());
        };
        assert_eq!(Arc::new(store).counts_granted_to_twenty_racers().await?, 4);
        Ok(())
    }

    /// A window starts where the database's clock says: the hour `now()`
    /// falls in, read before and after the charge in case it crosses one.
    #[tokio::test]
    async fn a_window_starts_on_the_databases_clock() -> Result<(), StoreError> {
        let Some(store) = store().await? else {
            return Ok(());
        };
        let hour_start = "SELECT floor(extract(epoch FROM now()) / 3600)::bigint * 3600";
        let client = fresh_client();
        let limits = "5/1h".parse::<WindowLimits>().unwrap();
        let before: i64 = sqlx::query_scalar(hour_start)
            .fetch_one(&store.pool)
            .await?;
        store.charge(&client, Dimension::Bytes, 3, &limits).await?;
        let after: i64 = sqlx::query_scalar(hour_start)
            .fetch_one(&store.pool)
            .await?;
        let (secs, start, units): (i64, i64, i64) = sqlx::query_as(
            "SELECT window_secs, extract(epoch FROM window_start)::bigint, units \
             FROM notary_windows WHERE client_key = $1",
        )
        .bind(client.to_string())
        .fetch_one(&store.pool)
        .await?;
        assert_eq!((secs, units), (3600, 3));
        assert!(
            start == before || start == after,
            "{start} not {before}/{after}"
        );
        Ok(())
    }

    /// `name` as an SQL identifier: `ALTER DATABASE` takes a name, not a
    /// parameter.
    fn quote_ident(name: &str) -> String {
        format!("\"{}\"", name.replace('"', "\"\""))
    }

    /// The isolation is pinned per transaction, not inherited: with the
    /// database defaulting to `REPEATABLE READ`, a store that merely
    /// `BEGIN`s takes its snapshot before the advisory lock and grants
    /// twice the cap. The default is set database-wide, which is where an
    /// operator would set it, and reset whether or not the racers pass. A
    /// test process killed in between leaves it set; `ALTER DATABASE ...
    /// RESET default_transaction_isolation` puts it back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn twenty_racers_get_exactly_four_under_repeatable_read(
    ) -> Result<(), StoreError> {
        let Some(url) = url() else {
            return Ok(());
        };
        let mut admin = PgConnection::connect(&url).await?;
        let db: String = sqlx::query_scalar("SELECT current_database()")
            .fetch_one(&mut admin)
            .await?;
        let db = quote_ident(&db);
        sqlx::query(&format!(
            "ALTER DATABASE {db} SET default_transaction_isolation = 'repeatable read'"
        ))
        .execute(&mut admin)
        .await?;
        // A task of its own, so a panic inside is a `JoinError` here and the
        // reset below still runs.
        let outcome = tokio::spawn(async move {
            let store = Arc::new(PostgresStore::connect(&url).await?);
            let default: String =
                sqlx::query_scalar("SHOW default_transaction_isolation")
                    .fetch_one(&store.pool)
                    .await?;
            assert_eq!(default, "repeatable read", "the new default did not take");
            let named =
                |what| move |StoreError(why)| StoreError(format!("{what}: {why}"));
            let leases = store
                .clone()
                .leases_granted_to_twenty_racers()
                .await
                .map_err(named("leases"))?;
            let counts = store
                .counts_granted_to_twenty_racers()
                .await
                .map_err(named("counts"))?;
            Ok::<_, StoreError>((leases, counts))
        })
        .await;
        sqlx::query(&format!(
            "ALTER DATABASE {db} RESET default_transaction_isolation"
        ))
        .execute(&mut admin)
        .await?;
        assert_eq!(outcome.expect("racers ran")?, (4, 4), "(leases, counts)");
        Ok(())
    }

    /// A client's lock held elsewhere (a replica mid-transaction, a stuck
    /// backend) fails that client's call within `lock_timeout` instead of
    /// parking it: the pool slot comes back, and other clients never notice.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_lock_held_elsewhere_fails_fast_for_that_client_only(
    ) -> Result<(), StoreError> {
        let Some(store) = store().await? else {
            return Ok(());
        };
        let url = url().expect("a store means a url");
        let (stuck, other) = (fresh_client(), fresh_client());
        let (locked_tx, locked_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let holder = tokio::spawn(async move {
            let mut conn = PgConnection::connect(&url).await?;
            // The same key `lock_client` takes, as a session lock.
            sqlx::query("SELECT pg_advisory_lock(hashtext($1)::bigint)")
                .bind(stuck.to_string())
                .execute(&mut conn)
                .await?;
            locked_tx.send(()).expect("test is waiting");
            // Released on request, or after long enough that a call with
            // no lock timeout comes back granted and fails the test rather
            // than hanging it.
            let _ = timeout(Duration::from_secs(8), release_rx).await;
            conn.close().await
        });
        locked_rx.await.expect("holder took the lock");

        let long = Duration::from_secs(60);
        let started = std::time::Instant::now();
        let err = store
            .try_lease(&stuck, 1, long)
            .await
            .expect_err("the lock is held");
        assert!(err.to_string().contains("lock timeout"), "{err}");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "took {:?}",
            started.elapsed()
        );
        assert!(
            store.try_lease(&other, 1, long).await?.is_some(),
            "another client, meanwhile"
        );

        release_tx.send(()).expect("holder is waiting");
        holder.await.expect("holder ran")?;
        assert!(
            store.try_lease(&stuck, 1, long).await?.is_some(),
            "once released"
        );
        Ok(())
    }

    /// The sweep's window predicate is served by `notary_windows_ends_at`:
    /// with sequential scans priced out, the planner reaches for it, which
    /// it can only do if the expression is indexable and matches the index
    /// verbatim. The old start-only index is gone.
    #[tokio::test]
    async fn the_sweep_predicate_is_indexed() -> Result<(), StoreError> {
        let Some(store) = store().await? else {
            return Ok(());
        };
        drop(store);
        let url = url().expect("a store means a url");
        let mut conn = PgConnection::connect(&url).await?;
        sqlx::query("SET enable_seqscan = off")
            .execute(&mut conn)
            .await?;
        let plan: Vec<String> = sqlx::query_scalar(&format!("EXPLAIN {SWEEP_WINDOWS}"))
            .fetch_all(&mut conn)
            .await?;
        let plan = plan.join("\n");
        assert!(
            plan.contains("Index Scan on notary_windows_ends_at")
                || plan.contains("Index Scan using notary_windows_ends_at"),
            "{plan}"
        );
        let old: Option<String> =
            sqlx::query_scalar("SELECT to_regclass('notary_windows_window_start')::text")
                .fetch_one(&mut conn)
                .await?;
        assert_eq!(old, None, "the start-only index was not dropped");
        Ok(())
    }

    #[tokio::test]
    async fn a_dead_database_is_an_error_with_the_password_redacted() {
        for (url, shown) in [
            (
                "postgres://notary:hunter2@127.0.0.1:1/limits",
                "postgres://notary:***@127.0.0.1:1/limits",
            ),
            (
                "postgres://notary@127.0.0.1:1/limits?password=hunter2",
                "postgres://notary:***@127.0.0.1:1/limits?password=***",
            ),
        ] {
            let err = PostgresStore::connect(url)
                .await
                .expect_err("nothing listens on port 1");
            let msg = err.to_string();
            assert!(msg.contains(&format!("postgres ({shown})")), "{msg}");
            assert!(!msg.contains("hunter2"), "{msg}");
        }
    }

    /// A line to the test database that can fall silent, as when the
    /// database's machine is gone: its connections stay open and carry
    /// nothing, for good. Those made once it speaks again work.
    struct Line {
        url: String,
        silent: Sender<bool>,
    }

    impl Line {
        async fn open(url: &str) -> Self {
            let mut url = url::Url::parse(url).unwrap();
            let database = (
                url.host_str().unwrap().to_owned(),
                url.port().unwrap_or(5432),
            );
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let here = listener.local_addr().unwrap();
            url.set_host(Some("127.0.0.1")).unwrap();
            url.set_port(Some(here.port())).unwrap();
            let (silent, heard) = watch::channel(false);
            tokio::spawn(async move {
                loop {
                    let (mut client, _) = listener.accept().await.unwrap();
                    let mut server = TcpStream::connect(&database).await.unwrap();
                    let mut heard = heard.clone();
                    tokio::spawn(async move {
                        tokio::select! {
                            _ = copy_bidirectional(&mut client, &mut server) => {}
                            _ = async { heard.wait_for(|silent| *silent).await.map(drop) } => {
                                std::future::pending::<()>().await;
                            }
                        }
                    });
                }
            });
            Self {
                url: url.into(),
                silent,
            }
        }
    }

    /// Five calls hold the whole pool when the database falls silent. Each
    /// fails in time, and once the database answers again so does the pool.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_silent_database_fails_its_calls_and_frees_the_pool(
    ) -> Result<(), StoreError> {
        const LEASE: Duration = Duration::from_secs(60);
        let Some(url) = url() else {
            return Ok(());
        };
        let line = Line::open(&url).await;
        let spec = LimitsStoreSpec::Postgres(PostgresUrl::new(&line.url));
        let store = Store::connect(&spec).await?;

        // Another replica holds the client's lock, so all five wait inside it.
        let client = fresh_client();
        let mut holder = PgConnection::connect(&url).await?;
        let mut held = holder.begin().await?;
        held.lock_client(&client.to_string()).await?;
        let calls: Vec<_> = (0..MAX_CONNECTIONS)
            .map(|_| {
                let store = store.clone();
                tokio::spawn(async move { store.try_lease(&client, 1, LEASE).await })
            })
            .collect();
        // Nothing announces a wait for a lock, and it lasts a second at most.
        timeout(Duration::from_secs(5), async {
            loop {
                let waiting: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM pg_locks AS waiting JOIN pg_locks AS held \
                     USING (locktype, database, classid, objid, objsubid) \
                     WHERE held.pid = pg_backend_pid() AND held.granted \
                     AND locktype = 'advisory' AND NOT waiting.granted",
                )
                .fetch_one(&mut *held)
                .await?;
                if waiting == i64::from(MAX_CONNECTIONS) {
                    return Ok::<_, StoreError>(());
                }
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("five calls wait for the lock at once")?;
        line.silent.send_replace(true);
        held.commit().await?;

        for call in calls {
            let answer = timeout(2 * ANSWER_TIMEOUT, call)
                .await
                .expect("a call outlived a silent database")
                .expect("the call ran");
            assert!(answer.is_err(), "{answer:?}");
        }

        line.silent.send_replace(false);
        timeout(3 * ANSWER_TIMEOUT, async {
            while store.try_lease(&fresh_client(), 1, LEASE).await.is_err() {}
        })
        .await
        .expect("the pool did not recover");
        Ok(())
    }
}
