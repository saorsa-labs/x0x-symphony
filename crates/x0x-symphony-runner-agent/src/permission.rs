//! Answering an agent's permission requests.
//!
//! This is for convenience and for the record. The sandbox is what enforces
//! limits, because an agent may not ask.

use std::collections::BTreeSet;

use async_trait::async_trait;
use serde_json::Value;

/// What an agent asks to do.
#[derive(Clone, Debug)]
pub struct PermissionRequest {
    /// Kind of action, such as `read`, `edit` or `execute`; `other` if the
    /// agent did not say.
    pub kind: String,
    /// The agent's own description. Untrusted text.
    pub title: String,
    /// The whole request as the agent sent it. Untrusted.
    pub details: Value,
}

/// The answer to one request. There is no "always".
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    /// Yes, this once.
    Allow,
    /// No.
    Refuse,
}

/// Decides on permission requests. No answer in time counts as no.
#[async_trait]
pub trait Decider: Send + Sync {
    /// Decide on one request.
    async fn decide(&self, request: &PermissionRequest) -> Decision;
}

/// Says yes to the kinds the owner listed and no to everything else.
#[derive(Clone, Debug, Default)]
pub struct AllowedKinds(pub BTreeSet<String>);

#[async_trait]
impl Decider for AllowedKinds {
    async fn decide(&self, request: &PermissionRequest) -> Decision {
        if self.0.contains(&request.kind) {
            Decision::Allow
        } else {
            Decision::Refuse
        }
    }
}
