//! Stand-in for systems that have no strict sandbox yet: nothing can start.

use std::{convert::Infallible, path::Path};

use tokio::process::Child;

use crate::{CommandPlan, Error, Result, StopReport, StrictPolicy};

/// An agent running inside a strict sandbox. Cannot exist on this system.
#[derive(Debug)]
pub struct ConfinedChild(Infallible);

impl ConfinedChild {
    /// Always fails on this system.
    ///
    /// # Errors
    ///
    /// Always returns [`Error::SandboxUnavailable`].
    #[allow(clippy::unused_async)]
    pub async fn launch(policy: &StrictPolicy, plan: &CommandPlan, _: &Path) -> Result<Self> {
        policy.wrap(plan)?;
        Err(Error::SandboxUnavailable {
            backend: "strict".to_owned(),
            message: "not implemented on this system".to_owned(),
        })
    }

    /// The agent's process, for its streams and exit status.
    pub fn child(&mut self) -> &mut Child {
        match self.0 {}
    }

    /// Ask the helper whether it is still there.
    #[allow(clippy::unused_async)]
    pub async fn helper_answers(&mut self) -> bool {
        match self.0 {}
    }

    /// Kill the agent and everything it started, then check.
    #[allow(clippy::unused_async)]
    pub async fn stop(&mut self) -> StopReport {
        match self.0 {}
    }
}
