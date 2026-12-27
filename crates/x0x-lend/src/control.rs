//! How the other commands reach the one that keeps the loans open: one line of
//! JSON each way, over a socket that only the owner can use.

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use x0x_symphony_runner_agent::lending::NewLoan;

use crate::place::Place;

/// What can be asked.
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Ask {
    Lend(NewLoan),
    Loans,
    Unlend(String),
    Pause(bool),
    Battery(bool),
    /// Without a word, only how it is.
    Home(Option<bool>),
}

#[cfg(unix)]
pub(crate) const SOCKET: &str = "control";
#[cfg(unix)]
const LONGEST: u64 = 1024 * 1024;
/// Longer than x0xd and a model server may take.
#[cfg(unix)]
const ANSWER_LIMIT: std::time::Duration = std::time::Duration::from_mins(2);

/// Ask, and wait for the answer.
#[cfg(unix)]
pub(crate) async fn ask(place: &Place, ask: &Ask) -> Result<Value> {
    use anyhow::Context;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Ok(mut stream) = tokio::net::UnixStream::connect(place.data.join(SOCKET)).await else {
        bail!("nothing keeps loans open here. Start it with `x0x-lend background on`");
    };
    let mut line = serde_json::to_vec(ask)?;
    line.push(b'\n');
    stream.write_all(&line).await?;
    let mut text = Vec::new();
    let mut answer = stream.take(LONGEST);
    let read = answer.read_to_end(&mut text);
    let read = tokio::time::timeout(ANSWER_LIMIT, read).await;
    read.context("no answer came")??;
    let mut answer: Value = serde_json::from_slice(&text).context("it stopped while we asked")?;
    if let Some(Value::String(why)) = answer.get("error") {
        bail!(why.clone());
    }
    Ok(answer["ok"].take())
}

/// Read what one of our commands asks.
#[cfg(unix)]
pub(crate) async fn read(stream: &mut tokio::net::UnixStream) -> Result<Ask> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
    let mut line = Vec::new();
    BufReader::new(stream.take(LONGEST))
        .read_until(b'\n', &mut line)
        .await?;
    Ok(serde_json::from_slice(&line)?)
}

/// There is no such socket on this system.
#[cfg(not(unix))]
#[allow(clippy::unused_async)]
pub(crate) async fn ask(_place: &Place, _ask: &Ask) -> Result<Value> {
    bail!("lending does not work on this system yet")
}
