//! Who may use the machine's models now. One at a time: a machine that thinks
//! for one person has little room for two.

use std::sync::Arc;

use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};

pub(super) struct Turns {
    place: Arc<Semaphore>,
    /// How many requests of the owner wait.
    owner: watch::Sender<usize>,
}

/// Counts as waiting for as long as it lives.
struct Waits<'a>(&'a watch::Sender<usize>);

impl Default for Turns {
    fn default() -> Self {
        Self {
            place: Arc::new(Semaphore::new(1)),
            owner: watch::Sender::new(0),
        }
    }
}

impl Turns {
    /// The owner is next, whoever waits already.
    pub(super) async fn owner(&self) -> Option<OwnedSemaphorePermit> {
        let _waits = Waits::new(&self.owner);
        Arc::clone(&self.place).acquire_owned().await.ok()
    }

    /// Friends wait for each other, and for the owner.
    pub(super) async fn friend(&self) -> Option<OwnedSemaphorePermit> {
        let mut owner = self.owner.subscribe();
        loop {
            drop(owner.wait_for(|waiting| *waiting == 0).await.ok()?);
            let turn = Arc::clone(&self.place).acquire_owned().await.ok()?;
            if *self.owner.borrow() == 0 {
                return Some(turn);
            }
        }
    }

    #[cfg(test)]
    pub(super) fn is_free(&self) -> bool {
        self.place.available_permits() > 0
    }
}

impl<'a> Waits<'a> {
    fn new(owner: &'a watch::Sender<usize>) -> Self {
        owner.send_modify(|waiting| *waiting += 1);
        Self(owner)
    }
}

impl Drop for Waits<'_> {
    fn drop(&mut self) {
        self.0.send_modify(|waiting| *waiting -= 1);
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::time::{sleep, timeout};

    #[tokio::test]
    async fn the_owner_goes_before_friends_who_wait_already() {
        let turns = Arc::new(Turns::default());
        let first = turns.friend().await.expect("free");
        let (said, mut order) = tokio::sync::mpsc::unbounded_channel();
        for who in ["friend", "friend", "owner"] {
            let (turns, said) = (Arc::clone(&turns), said.clone());
            tokio::spawn(async move {
                let turn = match who {
                    "owner" => turns.owner().await,
                    _ => turns.friend().await,
                };
                said.send(who).expect("said");
                drop(turn);
            });
            sleep(Duration::from_millis(30)).await;
        }
        drop(first);
        for who in ["owner", "friend", "friend"] {
            let next = timeout(Duration::from_secs(5), order.recv()).await;
            assert_eq!(next.expect("in time"), Some(who));
        }
    }

    #[tokio::test]
    async fn an_owner_who_gives_up_holds_nobody() {
        let turns = Turns::default();
        let first = turns.friend().await.expect("free");
        let given_up = timeout(Duration::from_millis(20), turns.owner()).await;
        assert!(given_up.is_err());
        drop(first);
        let next = timeout(Duration::from_secs(5), turns.friend()).await;
        assert!(next.expect("in time").is_some());
    }
}
