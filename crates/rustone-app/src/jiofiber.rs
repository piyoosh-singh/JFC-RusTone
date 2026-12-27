//! The router's client (`rustone_router`), and running its blocking requests
//! on worker threads ([`Job`]).

use std::sync::mpsc::{self, Receiver, TryRecvError};

use fastframe_shell::Waker;
pub use rustone_router::*;

/// A blocking task on a thread of its own; [`Job::poll`] takes its result.
pub struct Job<T>(Receiver<T>);

impl<T> std::fmt::Debug for Job<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Job")
    }
}

impl<T: Send + 'static> Job<T> {
    pub fn start(waker: &Waker, work: impl FnOnce() -> T + Send + 'static) -> Self {
        let (tx, rx) = mpsc::channel();
        let waker = waker.clone();
        std::thread::spawn(move || {
            let _ = tx.send(work());
            waker.wake();
        });
        Self(rx)
    }

    /// The result once the task has finished.
    pub fn poll(&self) -> Option<T> {
        match self.0.try_recv() {
            Ok(value) => Some(value),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => panic!("a router task ended without a result"),
        }
    }
}
