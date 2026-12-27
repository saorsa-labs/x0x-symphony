//! Error types for the agent runner.

use std::{io, path::PathBuf};

use thiserror::Error;
use x0x_symphony_core::SymphonyError;

/// Result alias for agent-runner operations.
pub type Result<T> = std::result::Result<T, Error>;

/// What can go wrong when configuring or running an agent.
#[derive(Debug, Error)]
pub enum Error {
    /// Configuration is present but not usable.
    #[error("{place}: {message}")]
    Config {
        /// File or key with the problem.
        place: String,
        /// What is wrong with it.
        message: String,
    },
    /// Another one of us works in this folder.
    #[error("{0}: another daemon already uses this folder")]
    FolderInUse(PathBuf),
    /// The agent's program is not on this machine.
    #[error("{agent} is not installed: looked for {looked_for}")]
    NotInstalled {
        /// Agent name.
        agent: String,
        /// Program names and folders tried.
        looked_for: String,
    },
    /// The owner has to sign in again before this agent can work.
    #[error("sign in again: {0}")]
    SignIn(String),
    /// The job may not use any more.
    #[error("{0}")]
    LimitReached(String),
    /// The sandbox refused or failed.
    #[error(transparent)]
    Sandbox(#[from] saorsa_sandbox::Error),
    /// The agent did not follow its protocol.
    #[error("the agent did not answer as expected: {0}")]
    Protocol(String),
    /// Reading or writing a file or socket failed.
    #[error("{place}: {source}")]
    Io {
        /// File or socket.
        place: PathBuf,
        /// Cause.
        #[source]
        source: io::Error,
    },
    /// The HTTP client could not be set up.
    #[error("model gateway: {0}")]
    Http(#[from] reqwest::Error),
    /// x0xd refused something, or did not answer.
    #[error("{0}")]
    X0x(String),
    /// A friend could come in at the door for the owner's own machines.
    #[error(
        "x0x lets a friend reach port {0}, which is for your own machines. End that loan or \
         grant first"
    )]
    FriendComesIn(u16),
    /// There is no such loan.
    #[error("there is no loan {0}")]
    UnknownLoan(String),
    /// No such session, or it has ended.
    #[error("agent session {0} is not active")]
    UnknownSession(String),
}

impl Error {
    pub(crate) fn config(place: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Config {
            place: place.into(),
            message: message.into(),
        }
    }

    pub(crate) fn io(place: impl Into<PathBuf>, source: io::Error) -> Self {
        Self::Io {
            place: place.into(),
            source,
        }
    }
}

impl From<Error> for SymphonyError {
    fn from(value: Error) -> Self {
        match value {
            Error::LimitReached(why) => Self::LimitReached(why),
            other => Self::Runner(other.to_string()),
        }
    }
}
