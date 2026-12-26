//! Orchestrator error type.

use std::path::PathBuf;

use thiserror::Error;
use x0x_symphony_core::SymphonyError;

use crate::trust_gate::TrustLevelParseError;
use x0x_symphony_signing::{status_means_later, was_cut_short};

/// Result alias for orchestrator operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors produced while dispatching and reconciling issues.
#[derive(Debug, Error)]
pub enum Error {
    /// A dependency returned a structured core error.
    #[error(transparent)]
    Core(#[from] SymphonyError),

    /// A claim heartbeat timestamp could not be parsed as RFC3339.
    ///
    /// Freshness and reconciliation rely on the heartbeat timestamp written by
    /// the tracker adapter; an unparseable value is treated as a hard failure
    /// rather than silently assuming freshness.
    #[error("unparseable heartbeat timestamp {timestamp:?}: {source}")]
    BadHeartbeat {
        /// The offending timestamp string.
        timestamp: String,
        /// Underlying parse error.
        #[source]
        source: chrono::ParseError,
    },

    /// The orchestrator was asked to do work for an issue it cannot dispatch.
    #[error("issue {id} is not eligible for dispatch: {reason}")]
    NotEligible {
        /// Issue identifier.
        id: String,
        /// Why the issue was rejected.
        reason: String,
    },

    /// The reqwest client for trust lookups could not be constructed.
    #[error("failed to construct x0xd trust HTTP client: {source}")]
    TrustClientBuild {
        /// Underlying reqwest error.
        #[source]
        source: reqwest::Error,
    },

    /// A trust lookup request failed before a response was received.
    #[error("trust request to {url} failed: {source}")]
    TrustRequest {
        /// Request URL.
        url: String,
        /// Underlying reqwest error.
        #[source]
        source: reqwest::Error,
    },

    /// A trust lookup response could not be decoded.
    #[error("failed to decode trust response from {url}: {source}")]
    TrustDecode {
        /// Request URL.
        url: String,
        /// Underlying reqwest error.
        #[source]
        source: reqwest::Error,
    },

    /// x0xd returned a non-success status for a trust lookup.
    #[error("x0xd trust lookup returned HTTP {status}: {body}")]
    TrustHttp {
        /// HTTP status code.
        status: reqwest::StatusCode,
        /// Response body text.
        body: String,
    },

    /// x0xd returned a trust level outside the contacts API contract.
    #[error("invalid trust level in x0xd contacts response: {source}")]
    TrustLevel {
        /// Trust level parse error.
        #[source]
        source: TrustLevelParseError,
    },

    /// A proof artefact filesystem operation failed.
    #[error("proof artefact I/O error at {path}: {source}")]
    ProofIo {
        /// Path involved in the failed operation.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// A proof artefact path failed containment validation.
    #[error("proof artefact path rejected: {reason}")]
    ProofContainment {
        /// Human-readable containment failure.
        reason: String,
    },

    /// Serializing proof manifest JSON failed.
    #[error("proof manifest JSON serialization failed: {source}")]
    ProofJson {
        /// Underlying JSON error.
        #[source]
        source: serde_json::Error,
    },

    /// The background proof event writer task failed to join.
    #[error("proof event writer task failed: {message}")]
    ProofTask {
        /// Join failure message.
        message: String,
    },
}

impl Error {
    /// Whether the tracker or x0xd could not be reached, so that waiting may help.
    #[must_use]
    pub fn is_unavailable(&self) -> bool {
        match self {
            Self::Core(source) => source.is_unavailable(),
            Self::TrustRequest { source, .. } => !source.is_builder(),
            Self::TrustDecode { source, .. } => was_cut_short(source),
            Self::TrustHttp { status, .. } => status_means_later(*status),
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::trust_gate::{TrustClient, X0xdTrustClient};

    #[tokio::test]
    async fn a_trust_lookup_can_wait_for_x0xd() -> Result<(), Box<dyn std::error::Error>> {
        // Nothing listens on this port any more.
        let closed = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
        let trust = X0xdTrustClient::with_token(&format!("http://{closed}"), None)?;
        let lookup = trust.trust_level("someone").await;
        assert!(lookup.is_err_and(|error| error.is_unavailable()));
        Ok(())
    }
}
