//! Bounded event queue shared by runners.

use std::{
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use futures_core::Stream;
use tokio::sync::mpsc;
use x0x_symphony_core::RunnerEvent;

use crate::EventOverflowPolicy;

/// Queue of runner events with a fixed size.
#[derive(Clone)]
pub struct BoundedEventQueue {
    sender: mpsc::Sender<RunnerEvent>,
    receiver: Arc<Mutex<mpsc::Receiver<RunnerEvent>>>,
    high_water_mark: usize,
    overflow_policy: EventOverflowPolicy,
}

impl BoundedEventQueue {
    /// Create a queue. The second value is the shared receiver to stream from.
    #[must_use]
    pub fn new(
        capacity: usize,
        high_water_mark: usize,
        overflow_policy: EventOverflowPolicy,
    ) -> (Self, Arc<Mutex<mpsc::Receiver<RunnerEvent>>>) {
        let (sender, receiver) = mpsc::channel(capacity);
        let receiver = Arc::new(Mutex::new(receiver));
        (
            Self {
                sender,
                receiver: Arc::clone(&receiver),
                high_water_mark,
                overflow_policy,
            },
            receiver,
        )
    }

    /// Add an event, making room as the overflow policy says.
    pub fn send(&self, event: RunnerEvent) {
        self.warn_if_high_water();
        match self.sender.try_send(event) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(event)) => match self.overflow_policy {
                // Exhaustive match: adding a future variant (e.g. `Block`)
                // forces the compiler to decide how to handle backpressure
                // here, so a new policy can never be silently ignored.
                EventOverflowPolicy::DropOldest => self.drop_oldest_and_send(event),
            },
            Err(mpsc::error::TrySendError::Closed(_event)) => {
                tracing::warn!("dropping runner event because receiver is closed");
            }
        }
    }

    fn warn_if_high_water(&self) {
        let occupied = self.sender.max_capacity() - self.sender.capacity();
        if occupied >= self.high_water_mark {
            tracing::warn!(
                occupied,
                capacity = self.sender.max_capacity(),
                "runner event channel reached high-water mark"
            );
        }
    }

    fn drop_oldest_and_send(&self, event: RunnerEvent) {
        let Ok(mut receiver) = self.receiver.lock() else {
            tracing::warn!("runner event channel receiver mutex is poisoned; dropping event");
            return;
        };
        match receiver.try_recv() {
            Ok(_dropped) => {
                tracing::warn!("runner event channel full; dropped oldest event");
            }
            Err(mpsc::error::TryRecvError::Empty) => {
                tracing::warn!("runner event channel reported full but no event was available");
            }
            Err(mpsc::error::TryRecvError::Disconnected) => {
                tracing::warn!("runner event channel disconnected while dropping oldest event");
            }
        }
        match self.sender.try_send(event) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_event)) => {
                tracing::warn!("runner event channel stayed full after dropping oldest event");
            }
            Err(mpsc::error::TrySendError::Closed(_event)) => {
                tracing::warn!("dropping runner event because receiver is closed");
            }
        }
    }
}

/// Streams events from a shared receiver.
pub struct SharedReceiverStream {
    receiver: Arc<Mutex<mpsc::Receiver<RunnerEvent>>>,
}

impl SharedReceiverStream {
    /// Stream what arrives at `receiver`.
    #[must_use]
    pub const fn new(receiver: Arc<Mutex<mpsc::Receiver<RunnerEvent>>>) -> Self {
        Self { receiver }
    }
}

impl Stream for SharedReceiverStream {
    type Item = RunnerEvent;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if let Ok(mut receiver) = self.receiver.lock() {
            Pin::new(&mut *receiver).poll_recv(cx)
        } else {
            tracing::warn!("runner event stream receiver mutex is poisoned");
            Poll::Ready(None)
        }
    }
}
