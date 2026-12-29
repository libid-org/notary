//! A store for tests that answers one way whatever it is asked.

use std::{
    sync::{
        Arc,
        Mutex,
    },
    time::Duration,
};

use libid_limits::ClientKey;
use tokio::sync::{
    Notify,
    Semaphore,
};

use super::{
    Dimension,
    LeaseId,
    LimitStore,
    StoreError,
    WindowLimits,
};

/// The store: what it was asked, and how it answers. Clones are one store.
#[derive(Clone)]
pub struct FakeStore {
    calls: Arc<Mutex<Vec<&'static str>>>,
    answer: Answer,
}

/// How every call of the store answers.
#[derive(Clone)]
enum Answer {
    /// With an error.
    Down,
    /// Once the gate is open; then everything fits.
    Parked(Arc<Gate>),
}

/// Where calls park until the test opens it, so the notary can be looked at
/// while admission is in progress.
pub struct Gate {
    /// Told of each call that parks.
    pub entered: Notify,
    /// One permit, which each call hands on, is an open gate.
    go: Semaphore,
}

impl Gate {
    /// A closed gate.
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            entered: Notify::new(),
            go: Semaphore::new(0),
        })
    }

    /// Lets every call through, those to come too.
    pub fn open(&self) {
        self.go.add_permits(1);
    }

    async fn park(&self) {
        self.entered.notify_one();
        drop(self.go.acquire().await.expect("never closed"));
    }
}

impl FakeStore {
    /// A store whose every call is an error.
    pub fn down() -> Self {
        Self::of(Answer::Down)
    }

    /// A store whose calls park at `gate`.
    pub fn parked(gate: &Arc<Gate>) -> Self {
        Self::of(Answer::Parked(Arc::clone(gate)))
    }

    fn of(answer: Answer) -> Self {
        Self {
            calls: Arc::default(),
            answer,
        }
    }

    /// What it was asked so far, in order.
    pub fn calls(&self) -> Vec<&'static str> {
        self.calls.lock().unwrap().clone()
    }

    /// The answer to `call`: `fits` from a store that answers.
    async fn answer<T>(&self, call: &'static str, fits: T) -> Result<T, StoreError> {
        self.calls.lock().unwrap().push(call);
        match &self.answer {
            Answer::Down => Err(StoreError("down".into())),
            Answer::Parked(gate) => {
                gate.park().await;
                Ok(fits)
            }
        }
    }
}

impl LimitStore for FakeStore {
    async fn try_lease(
        &self,
        _: &ClientKey,
        _: usize,
        _: Duration,
    ) -> Result<Option<LeaseId>, StoreError> {
        self.answer("try_lease", Some(LeaseId::new())).await
    }

    async fn release(&self, _: &LeaseId) -> Result<(), StoreError> {
        self.answer("release", ()).await
    }

    async fn count(
        &self,
        _: &ClientKey,
        _: Dimension,
        _: u64,
        _: &WindowLimits,
    ) -> Result<bool, StoreError> {
        self.answer("count", true).await
    }

    async fn would_fit(
        &self,
        _: &ClientKey,
        _: Dimension,
        _: u64,
        _: &WindowLimits,
    ) -> Result<bool, StoreError> {
        self.answer("would_fit", true).await
    }

    async fn charge(
        &self,
        _: &ClientKey,
        _: Dimension,
        _: u64,
        _: &WindowLimits,
    ) -> Result<(), StoreError> {
        self.answer("charge", ()).await
    }

    async fn sweep(&self) -> Result<u64, StoreError> {
        self.answer("sweep", 0).await
    }

    fn describe(&self) -> String {
        match self.answer {
            Answer::Down => "down",
            Answer::Parked(_) => "parked",
        }
        .into()
    }
}
