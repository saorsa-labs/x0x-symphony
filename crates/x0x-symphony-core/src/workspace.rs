//! Workspace trait and hook outcome types.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::{Hook, Issue, Result, SymphonyError};

/// Environment passed to a workspace hook.
///
/// The map is an explicit allow-list; implementations must not forward the
/// process environment wholesale.
///
/// # Examples
///
/// ```
/// use x0x_symphony_core::HookEnv;
///
/// let env = HookEnv::new().with_var("RUST_LOG", "info");
/// assert_eq!(env.vars.get("RUST_LOG").map(String::as_str), Some("info"));
/// ```
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct HookEnv {
    /// Allowed hook environment variables.
    pub vars: BTreeMap<String, String>,
}

impl HookEnv {
    /// Construct an empty hook environment.
    ///
    /// # Examples
    ///
    /// ```
    /// use x0x_symphony_core::HookEnv;
    ///
    /// let env = HookEnv::new();
    /// assert!(env.vars.is_empty());
    /// ```
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Return a copy with one variable added.
    ///
    /// # Examples
    ///
    /// ```
    /// use x0x_symphony_core::HookEnv;
    ///
    /// let env = HookEnv::new().with_var("RUST_LOG", "debug");
    /// assert_eq!(env.vars.get("RUST_LOG").map(String::as_str), Some("debug"));
    /// ```
    #[must_use]
    pub fn with_var(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.vars.insert(key.into(), value.into());
        self
    }
}

/// Hook execution status.
///
/// # Examples
///
/// ```
/// use x0x_symphony_core::HookStatus;
///
/// assert!(HookStatus::Succeeded.is_success());
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookStatus {
    /// Hook completed successfully.
    Succeeded,
    /// Hook process returned a failing exit status.
    Failed,
    /// Hook exceeded its timeout.
    TimedOut,
}

impl HookStatus {
    /// Return true for a successful hook.
    ///
    /// # Examples
    ///
    /// ```
    /// use x0x_symphony_core::HookStatus;
    ///
    /// assert!(HookStatus::Succeeded.is_success());
    /// assert!(!HookStatus::Failed.is_success());
    /// ```
    #[must_use]
    pub const fn is_success(&self) -> bool {
        matches!(self, Self::Succeeded)
    }
}

/// Outcome produced by a workspace hook.
///
/// # Examples
///
/// ```
/// use x0x_symphony_core::{HookOutcome, HookStatus};
///
/// let outcome = HookOutcome::new(HookStatus::Succeeded).with_exit_code(0);
/// assert_eq!(outcome.exit_code, Some(0));
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HookOutcome {
    /// Hook status.
    pub status: HookStatus,
    /// Exit code when a process completed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// Captured stdout, truncated by implementations as needed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout: Option<String>,
    /// Captured stderr, truncated by implementations as needed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
}

impl HookOutcome {
    /// Construct a hook outcome without output or exit code.
    ///
    /// # Examples
    ///
    /// ```
    /// use x0x_symphony_core::{HookOutcome, HookStatus};
    ///
    /// let outcome = HookOutcome::new(HookStatus::Succeeded);
    /// assert!(outcome.status.is_success());
    /// ```
    #[must_use]
    pub fn new(status: HookStatus) -> Self {
        Self {
            status,
            exit_code: None,
            stdout: None,
            stderr: None,
        }
    }

    /// Return a copy with an exit code.
    ///
    /// # Examples
    ///
    /// ```
    /// use x0x_symphony_core::{HookOutcome, HookStatus};
    ///
    /// let outcome = HookOutcome::new(HookStatus::Succeeded).with_exit_code(0);
    /// assert_eq!(outcome.exit_code, Some(0));
    /// ```
    #[must_use]
    pub fn with_exit_code(mut self, exit_code: i32) -> Self {
        self.exit_code = Some(exit_code);
        self
    }

    /// Return a copy with stdout.
    ///
    /// # Examples
    ///
    /// ```
    /// use x0x_symphony_core::{HookOutcome, HookStatus};
    ///
    /// let outcome = HookOutcome::new(HookStatus::Succeeded).with_stdout("ok");
    /// assert_eq!(outcome.stdout.as_deref(), Some("ok"));
    /// ```
    #[must_use]
    pub fn with_stdout(mut self, stdout: impl Into<String>) -> Self {
        self.stdout = Some(stdout.into());
        self
    }

    /// Return a copy with stderr.
    ///
    /// # Examples
    ///
    /// ```
    /// use x0x_symphony_core::{HookOutcome, HookStatus};
    ///
    /// let outcome = HookOutcome::new(HookStatus::Failed).with_stderr("boom");
    /// assert_eq!(outcome.stderr.as_deref(), Some("boom"));
    /// ```
    #[must_use]
    pub fn with_stderr(mut self, stderr: impl Into<String>) -> Self {
        self.stderr = Some(stderr.into());
        self
    }
}

/// Handle for a prepared issue workspace.
///
/// # Examples
///
/// ```
/// use std::path::PathBuf;
/// use x0x_symphony_core::{IssueId, WorkspaceHandle};
///
/// let handle = WorkspaceHandle::new(IssueId::new("XSY-0002")?, PathBuf::from("/tmp/XSY-0002"), true);
/// assert!(handle.created_now);
/// # Ok::<(), x0x_symphony_core::SymphonyError>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WorkspaceHandle {
    /// Issue identifier this workspace belongs to.
    pub issue_id: crate::IssueId,
    /// Absolute workspace path.
    pub path: PathBuf,
    /// Whether the workspace directory was created for this call.
    pub created_now: bool,
    /// Commit that holds the workspace as it was before any work, when it
    /// started from a project.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_commit: Option<String>,
}

impl WorkspaceHandle {
    /// Construct a workspace handle.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use x0x_symphony_core::{IssueId, WorkspaceHandle};
    ///
    /// let handle = WorkspaceHandle::new(IssueId::new("XSY-0002")?, PathBuf::from("/tmp/XSY-0002"), false);
    /// assert!(!handle.created_now);
    /// # Ok::<(), x0x_symphony_core::SymphonyError>(())
    /// ```
    #[must_use]
    pub fn new(issue_id: crate::IssueId, path: PathBuf, created_now: bool) -> Self {
        Self {
            issue_id,
            path,
            created_now,
            start_commit: None,
        }
    }
}

/// What a job has finished, for its owner to look at.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FinishedWork {
    /// Title of the issue.
    pub title: String,
    /// Who did the work.
    pub agent: String,
    /// What the agent said at the end.
    pub summary: Option<String>,
    /// Names of the files that differ from the start, relative to the workspace.
    pub files: Vec<String>,
}

/// One workspace-root entry refused during a scan.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RefusedWorkspace {
    /// Best-effort issue identifier or directory name associated with the refusal.
    pub issue_id: String,
    /// Path that failed scan-time validation.
    pub path: PathBuf,
    /// Human-readable refusal reason.
    pub reason: String,
}

impl RefusedWorkspace {
    /// Construct a refused workspace scan entry.
    #[must_use]
    pub fn new(
        issue_id: impl Into<String>,
        path: impl Into<PathBuf>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            issue_id: issue_id.into(),
            path: path.into(),
            reason: reason.into(),
        }
    }
}

/// Result of scanning a workspace root for issue directories.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct WorkspaceScan {
    /// Valid, containment-checked workspace directories.
    pub workspaces: Vec<WorkspaceHandle>,
    /// Entries that looked like workspaces but failed validation.
    pub refused: Vec<RefusedWorkspace>,
}

impl WorkspaceScan {
    /// Construct an empty scan result.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

/// Workspace lifecycle abstraction used by the orchestrator.
///
/// # Examples
///
/// ```no_run
/// use async_trait::async_trait;
/// use std::path::{Path, PathBuf};
/// use x0x_symphony_core::{Hook, HookEnv, HookOutcome, HookStatus, Issue, Result, Workspace, WorkspaceHandle};
///
/// struct NoopWorkspace { root: PathBuf }
///
/// #[async_trait]
/// impl Workspace for NoopWorkspace {
///     fn root(&self) -> &Path { &self.root }
///     async fn create(&self, issue: &Issue) -> Result<WorkspaceHandle> {
///         Ok(WorkspaceHandle::new(issue.id.clone(), self.root.join(issue.identifier.as_str()), false))
///     }
///     async fn run_hook(&self, _hook: &Hook, _env: &HookEnv) -> Result<HookOutcome> {
///         Ok(HookOutcome::new(HookStatus::Succeeded))
///     }
///     async fn destroy(&self, _handle: WorkspaceHandle) -> Result<()> { Ok(()) }
/// }
/// ```
#[async_trait]
pub trait Workspace: Send + Sync {
    /// Return the configured workspace root.
    fn root(&self) -> &Path;

    /// Create or reuse a workspace for an issue.
    async fn create(&self, issue: &Issue) -> Result<WorkspaceHandle>;

    /// Execute one configured workspace hook at the implementation's default scope.
    async fn run_hook(&self, hook: &Hook, env: &HookEnv) -> Result<HookOutcome>;

    /// Execute one configured workspace hook inside a specific workspace handle.
    ///
    /// The default implementation preserves compatibility for older or test
    /// implementations. Real workspace managers used by dispatch should
    /// override this method so lifecycle hooks run in the per-issue directory.
    async fn run_hook_in(
        &self,
        _handle: &WorkspaceHandle,
        _hook: &Hook,
        _env: &HookEnv,
    ) -> Result<HookOutcome> {
        Err(SymphonyError::Workspace(
            "workspace implementation does not support handle-scoped hooks".into(),
        ))
    }

    /// List existing workspace directories under the configured root.
    ///
    /// The default implementation returns an empty scan so pre-existing test or
    /// out-of-tree workspace implementations remain source-compatible. Real
    /// filesystem managers should return only containment-validated direct
    /// children and report refused entries in [`WorkspaceScan::refused`].
    async fn list_workspaces(&self) -> Result<WorkspaceScan> {
        Ok(WorkspaceScan::new())
    }

    /// Move a workspace into an implementation-managed quarantine directory.
    ///
    /// `quarantine_namespace` is a caller-supplied, sanitized timestamp or
    /// batch identifier. Implementations must re-validate both the source and
    /// destination containment before moving and must not delete the source.
    async fn quarantine_workspace(
        &self,
        _handle: &WorkspaceHandle,
        _quarantine_namespace: &str,
    ) -> Result<PathBuf> {
        Err(SymphonyError::Workspace(
            "workspace implementation does not support quarantine".into(),
        ))
    }

    /// Save finished work outside the workspace, just before it is handed over.
    /// Nothing is saved unless the workspace started from a project.
    ///
    /// An error means that the workspace holds the only copy.
    async fn save_work(&self, _handle: &WorkspaceHandle, _work: FinishedWork) -> Result<()> {
        Ok(())
    }

    /// Whether the handoff of work that [`Workspace::save_work`] saved went
    /// through. `None` means that this is not known, and the work stays.
    async fn settle_work(
        &self,
        _handle: &WorkspaceHandle,
        _handed_over: Option<bool>,
    ) -> Result<()> {
        Ok(())
    }

    /// Destroy a workspace after a terminal state transition.
    async fn destroy(&self, handle: WorkspaceHandle) -> Result<()>;
}
