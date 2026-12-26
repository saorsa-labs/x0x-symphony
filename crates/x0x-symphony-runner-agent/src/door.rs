//! Loopback listeners that close completely.

use std::{future::Future, sync::Arc, time::Duration};

use rand::Rng;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::{AbortHandle, JoinHandle, JoinSet},
};

use crate::{Error, Result};

const MOST_CONNECTIONS: usize = 64;

/// A listener on a loopback port. Closing it also cuts every open
/// connection, which is what makes a stop immediate.
#[derive(Debug)]
pub(crate) struct Door {
    port: u16,
    task: JoinHandle<()>,
}

impl Door {
    pub(crate) async fn open<F, Fut>(handle: F) -> Result<Self>
    where
        F: Fn(TcpStream) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|source| Error::io("127.0.0.1", source))?;
        Self::on(listener, handle)
    }

    /// Answer on a port that is already held.
    pub(crate) fn on<F, Fut>(listener: TcpListener, handle: F) -> Result<Self>
    where
        F: Fn(TcpStream) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let port = listener
            .local_addr()
            .map_err(|source| Error::io("127.0.0.1", source))?
            .port();
        let task = tokio::spawn(async move {
            let room = Arc::new(Semaphore::new(MOST_CONNECTIONS));
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => match accepted {
                        Ok((stream, _from)) => {
                            let Ok(place) = Arc::clone(&room).try_acquire_owned() else { continue };
                            let work = handle(stream);
                            connections.spawn(async move {
                                work.await;
                                drop(place);
                            });
                        }
                        Err(error) => {
                            tracing::warn!(%error, "could not accept a connection");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    },
                    Some(_ended) = connections.join_next(), if !connections.is_empty() => {}
                }
            }
        });
        Ok(Self { port, task })
    }

    pub(crate) const fn port(&self) -> u16 {
        self.port
    }

    /// Ends the listener and its connections from anywhere, at once.
    pub(crate) fn cutter(&self) -> AbortHandle {
        self.task.abort_handle()
    }

    /// Stop listening and drop every connection before returning.
    pub(crate) async fn close(mut self) {
        self.task.abort();
        let _ = (&mut self.task).await;
    }
}

impl Drop for Door {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A random token that is only good for one session's own listeners.
pub(crate) fn new_token() -> String {
    use base64::Engine;
    let bytes: [u8; 32] = rand::rng().random();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Compare without giving away how much matched.
pub(crate) fn same_token(expected: &str, given: &str) -> bool {
    expected.len() == given.len()
        && expected
            .bytes()
            .zip(given.bytes())
            .fold(0_u8, |difference, (a, b)| difference | (a ^ b))
            == 0
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn cutting_a_door_ends_open_connections() {
        let door = Door::open(|mut stream| async move {
            let _ = stream.write_all(b"x").await;
            std::future::pending::<()>().await;
        })
        .await
        .expect("door");
        let address = (std::net::Ipv4Addr::LOCALHOST, door.port());
        let mut client = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect");
        assert_eq!(client.read_u8().await.expect("open"), b'x');
        door.cutter().abort();
        let mut rest = Vec::new();
        let ended = client.read_to_end(&mut rest);
        tokio::time::timeout(std::time::Duration::from_secs(5), ended)
            .await
            .expect("still open")
            .ok();
        assert!(tokio::net::TcpStream::connect(address).await.is_err());
    }
}
