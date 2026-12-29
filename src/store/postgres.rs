//! The shared store: every replica's counts in one Postgres.
//!
//! Every comparison, and every window's start, uses the database's clock:
//! the windows are `WindowLimits::at` it, and a call that waited for a
//! client's lock goes by the time at which it got the lock.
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
const UPSERT_WINDOWS: &str = include_str!("sql/upsert_windows.sql");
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
        let mut conn = tokio::time::timeout(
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
        tokio::time::timeout(MIGRATION_TIMEOUT, sqlx::migrate!().run_direct(&mut conn))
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
                    tokio::time::timeout(ANSWER_TIMEOUT, conn.ping())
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
        tokio::time::timeout(ANSWER_TIMEOUT, call)
            .await
            .unwrap_or_else(|_| {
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

/// A transaction that holds one client's lock: every read-then-write for the
/// client goes through one, so across all replicas they come one at a time.
struct ClientTx<'t> {
    tx: Transaction<'t, Postgres>,
    client: String,
    /// The database's clock in Unix seconds, read once the lock was held.
    now: u64,
}

impl<'t> ClientTx<'t> {
    /// Takes `client`'s lock for the rest of `tx`. The clock comes with it: a
    /// read of its own would keep the next call waiting for one more round
    /// trip.
    async fn lock(
        mut tx: Transaction<'t, Postgres>,
        client: &ClientKey,
    ) -> Result<Self, StoreError> {
        let client = client.to_string();
        let now = sqlx::query_scalar(LOCK_CLIENT)
            .bind(&client)
            .fetch_one(&mut *tx)
            .await?;
        let now = unix_secs(now)?;
        Ok(Self { tx, client, now })
    }

    /// How many of the client's leases are live.
    async fn live_leases(&mut self) -> Result<i64, StoreError> {
        Ok(sqlx::query_scalar(COUNT_LIVE_LEASES)
            .bind(&self.client)
            .fetch_one(&mut *self.tx)
            .await?)
    }

    /// A new lease for the client, which ends by itself after `ttl`.
    async fn lease(&mut self, ttl: Duration) -> Result<LeaseId, StoreError> {
        let id = LeaseId::new();
        sqlx::query(INSERT_LEASE)
            .bind(id.0)
            .bind(&self.client)
            .bind(ttl.as_secs_f64())
            .execute(&mut *self.tx)
            .await?;
        Ok(id)
    }

    /// Counts `units` in every window of `limits` if each has room for them;
    /// `false`, and nothing counted, otherwise.
    async fn count(
        &mut self,
        dimension: Dimension,
        units: u64,
        limits: &WindowLimits,
    ) -> Result<bool, StoreError> {
        let windows = limits.at(self.now);
        for w in &windows {
            let used = used(&mut *self.tx, &self.client, dimension, w).await?;
            if !w.fits(used, units) {
                return Ok(false);
            }
        }
        let units = as_db_units(units)?;
        add(&mut *self.tx, &self.client, dimension, &windows, units).await?;
        Ok(true)
    }

    /// Commits, which lets go of the lock.
    async fn commit(self) -> Result<(), StoreError> {
        Ok(self.tx.commit().await?)
    }
}

/// The database's clock as [`WindowLimits::at`] takes it.
fn unix_secs(now: i64) -> Result<u64, StoreError> {
    u64::try_from(now)
        .map_err(|_| StoreError(format!("the database's clock reads {now}s")))
}

/// `units` as the column type; a count past `i64` is not a count anyone set.
fn as_db_units(units: u64) -> Result<i64, StoreError> {
    i64::try_from(units)
        .map_err(|_| StoreError(format!("{units} units do not fit a bigint")))
}

/// The windows of `limits` at the database's clock.
async fn windows<'e, E>(exec: E, limits: &WindowLimits) -> Result<Vec<Window>, StoreError>
where
    E: Executor<'e, Database = Postgres>,
{
    let now = sqlx::query_scalar(NOW_SECS).fetch_one(exec).await?;
    Ok(limits.at(unix_secs(now)?))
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

/// Add `units` to each of `client`'s `windows`.
async fn add<'e, E>(
    exec: E,
    client: &str,
    dimension: Dimension,
    windows: &[Window],
    units: i64,
) -> Result<(), StoreError>
where
    E: Executor<'e, Database = Postgres>,
{
    let secs = windows.iter().map(|w| as_db_units(w.secs));
    let starts = windows.iter().map(|w| as_db_units(w.start));
    sqlx::query(UPSERT_WINDOWS)
        .bind(client)
        .bind(dimension.as_str())
        .bind(secs.collect::<Result<Vec<_>, _>>()?)
        .bind(starts.collect::<Result<Vec<_>, _>>()?)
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
        let mut tx = ClientTx::lock(self.begin().await?, client).await?;
        let has_room = tx.live_leases().await? < i64::try_from(limit).unwrap_or(i64::MAX);
        let lease = match has_room {
            true => Some(tx.lease(ttl).await?),
            false => None,
        };
        tx.commit().await?;
        Ok(lease)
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
        let mut tx = ClientTx::lock(self.begin().await?, client).await?;
        let has_counted = tx.count(dimension, units, limits).await?;
        tx.commit().await?;
        Ok(has_counted)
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
        let mut tx = self.begin().await?;
        let windows = windows(&mut *tx, limits).await?;
        add(&mut *tx, &client, dimension, &windows, db_units).await?;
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

    use tokio::net::{
        TcpListener,
        TcpStream,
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

    /// Twenty tasks run `race` at once; how many of them got a yes.
    async fn granted_of_twenty<F>(race: impl Fn() -> F) -> Result<usize, StoreError>
    where
        F: Future<Output = Result<bool, StoreError>> + Send + 'static,
    {
        let racers: Vec<_> = (0..20).map(|_| tokio::spawn(race())).collect();
        let mut granted = 0;
        for racer in racers {
            granted += usize::from(racer.await.expect("racer ran")?);
        }
        Ok(granted)
    }

    impl PostgresStore {
        /// Twenty tasks ask for a lease at once, four allowed; how many got one.
        async fn leases_granted_to_twenty_racers(
            self: &Arc<Self>,
        ) -> Result<usize, StoreError> {
            let client = fresh_client();
            let ttl = Duration::from_secs(60);
            granted_of_twenty(|| {
                let store = Arc::clone(self);
                async move {
                    let lease = once_locked(|| store.try_lease(&client, 4, ttl)).await?;
                    Ok(lease.is_some())
                }
            })
            .await
        }

        /// Twenty tasks count one upgrade at once, four allowed in the hour;
        /// how many were counted.
        async fn counts_granted_to_twenty_racers(
            self: &Arc<Self>,
        ) -> Result<usize, StoreError> {
            let client = fresh_client();
            let limits = Arc::new("4/1h".parse::<WindowLimits>().unwrap());
            granted_of_twenty(|| {
                let (store, limits) = (Arc::clone(self), Arc::clone(&limits));
                async move {
                    once_locked(|| store.count(&client, Dimension::Upgrades, 1, &limits))
                        .await
                }
            })
            .await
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
        let (locked_tx, locked_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let holder = tokio::spawn(async move {
            let mut conn = PgConnection::connect(&url).await?;
            // The same key `ClientTx::lock` takes, as a session lock.
            sqlx::query("SELECT pg_advisory_lock(hashtext($1)::bigint)")
                .bind(stuck.to_string())
                .execute(&mut conn)
                .await?;
            locked_tx.send(()).expect("test is waiting");
            // Released on request, or after long enough that a call with
            // no lock timeout comes back granted and fails the test rather
            // than hanging it.
            let _ = tokio::time::timeout(Duration::from_secs(8), release_rx).await;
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

    impl ClientTx<'_> {
        /// How many calls wait for the lock.
        async fn waiting(&mut self) -> Result<i64, StoreError> {
            Ok(sqlx::query_scalar(
                "SELECT count(*) FROM pg_locks AS waiting JOIN pg_locks AS held \
                 USING (locktype, database, classid, objid, objsubid) \
                 WHERE held.pid = pg_backend_pid() AND held.granted \
                 AND locktype = 'advisory' AND NOT waiting.granted",
            )
            .fetch_one(&mut *self.tx)
            .await?)
        }

        /// Returns once `calls` of them wait.
        async fn waited_on_by(&mut self, calls: u32) -> Result<(), StoreError> {
            // Nothing announces a wait for a lock, and it lasts a second at most.
            tokio::time::timeout(Duration::from_secs(5), async {
                while self.waiting().await? < i64::from(calls) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                Ok(())
            })
            .await
            .expect("the calls wait for the lock at once")
        }
    }

    /// `client`'s lock, held as another replica's transaction holds it.
    struct Held {
        locked: ClientTx<'static>,
    }

    impl Held {
        /// Takes the lock in the middle of a second of the database's clock:
        /// a call that waits for the next second waits for half of
        /// `lock_timeout`, so a busy machine does not run it out.
        async fn take(
            store: &PostgresStore,
            client: &ClientKey,
        ) -> Result<Self, StoreError> {
            let mut tx = store.begin().await?;
            sqlx::query(
                "SELECT pg_sleep(CASE WHEN part <= 0.5 THEN 0.5 - part ELSE 1.5 - part END) \
                 FROM (SELECT extract(epoch FROM clock_timestamp()) % 1 AS part) AS clock",
            )
            .execute(&mut *tx)
            .await?;
            let locked = ClientTx::lock(tx, client).await?;
            Ok(Self { locked })
        }

        /// Lets go once a call waits for the lock and the database's clock
        /// has reached its next second, and answers that second.
        async fn release_in_the_next_second(mut self) -> Result<i64, StoreError> {
            self.locked.waited_on_by(1).await?;
            sqlx::query("SELECT pg_sleep(1 - extract(epoch FROM clock_timestamp()) % 1)")
                .execute(&mut *self.locked.tx)
                .await?;
            let second = sqlx::query_scalar(
                "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint",
            )
            .fetch_one(&mut *self.locked.tx)
            .await?;
            self.locked.commit().await?;
            Ok(second)
        }
    }

    /// A count that waited for its client's lock goes into the window that
    /// runs once it holds the lock, not the one it began to wait in.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_count_that_waited_is_counted_when_it_gets_the_lock(
    ) -> Result<(), StoreError> {
        let Some(store) = store().await?.map(Arc::new) else {
            return Ok(());
        };
        let client = fresh_client();
        let held = Held::take(&store, &client).await?;
        let waiting = tokio::spawn({
            let store = store.clone();
            async move {
                let limits = "1/1s".parse::<WindowLimits>().unwrap();
                store.count(&client, Dimension::Upgrades, 1, &limits).await
            }
        });
        let released = held.release_in_the_next_second().await?;
        assert!(waiting.await.expect("the call ran")?);
        let start: i64 = sqlx::query_scalar(
            "SELECT extract(epoch FROM window_start)::bigint \
             FROM notary_windows WHERE client_key = $1",
        )
        .bind(client.to_string())
        .fetch_one(&store.pool)
        .await?;
        assert!(start >= released, "{start} began before {released}");
        Ok(())
    }

    /// A lease that ends while a call waits for the lock makes room for that
    /// call, and the lease it gets lasts from then on.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_lease_that_ends_during_the_wait_makes_room() -> Result<(), StoreError> {
        const LEASE: Duration = Duration::from_secs(60);
        let Some(store) = store().await?.map(Arc::new) else {
            return Ok(());
        };
        let client = fresh_client();
        let mut held = Held::take(&store, &client).await?;
        sqlx::query(
            "INSERT INTO notary_leases (lease_id, client_key, expires_at) \
             VALUES ($1, $2, date_trunc('second', clock_timestamp()) + interval '1 second')",
        )
        .bind(LeaseId::new().0)
        .bind(client.to_string())
        .execute(&mut *held.locked.tx)
        .await?;
        let waiting = tokio::spawn({
            let store = store.clone();
            async move { store.try_lease(&client, 1, LEASE).await }
        });
        let released = held.release_in_the_next_second().await?;
        let lease = waiting.await.expect("the call ran")?.expect("room for one");
        let ends: f64 = sqlx::query_scalar(
            "SELECT extract(epoch FROM expires_at)::float8 \
             FROM notary_leases WHERE lease_id = $1",
        )
        .bind(lease.0)
        .fetch_one(&store.pool)
        .await?;
        let whole = released as f64 + LEASE.as_secs_f64();
        assert!(ends >= whole, "{ends} is before {whole}");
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
        silent: tokio::sync::watch::Sender<bool>,
    }

    /// One connection over a [`Line`].
    #[derive(Clone)]
    struct Connection {
        database: (String, u16),
        heard: tokio::sync::watch::Receiver<bool>,
    }

    impl Connection {
        /// Carries `client`'s bytes until the line falls silent, then holds
        /// both ends open.
        async fn carry(mut self, mut client: TcpStream) {
            let mut server = TcpStream::connect(&self.database).await.unwrap();
            tokio::select! {
                _ = tokio::io::copy_bidirectional(&mut client, &mut server) => {}
                _ = async { self.heard.wait_for(|silent| *silent).await.map(drop) } => {
                    std::future::pending::<()>().await;
                }
            }
        }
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
            let (silent, heard) = tokio::sync::watch::channel(false);
            let connection = Connection { database, heard };
            tokio::spawn(async move {
                loop {
                    let (client, _) = listener.accept().await.unwrap();
                    tokio::spawn(connection.clone().carry(client));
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
        let mut held = ClientTx::lock(holder.begin().await?, &client).await?;
        let calls: Vec<_> = (0..MAX_CONNECTIONS)
            .map(|_| {
                let store = store.clone();
                tokio::spawn(async move { store.try_lease(&client, 1, LEASE).await })
            })
            .collect();
        held.waited_on_by(MAX_CONNECTIONS).await?;
        line.silent.send_replace(true);
        held.commit().await?;

        for call in calls {
            let answer = tokio::time::timeout(2 * ANSWER_TIMEOUT, call)
                .await
                .expect("a call outlived a silent database")
                .expect("the call ran");
            assert!(answer.is_err(), "{answer:?}");
        }

        line.silent.send_replace(false);
        tokio::time::timeout(3 * ANSWER_TIMEOUT, async {
            while store.try_lease(&fresh_client(), 1, LEASE).await.is_err() {}
        })
        .await
        .expect("the pool did not recover");
        Ok(())
    }
}
