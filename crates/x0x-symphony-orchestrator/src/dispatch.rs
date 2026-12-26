//! Dispatch helpers: eligibility gate and the per-issue run/retry flow.
//!
//! [`claimable_for`] decides which polled candidates this agent may take right
//! now (free, or already owned-and-fresh). [`Orchestrator::run_claim`] runs a
//! claimed issue through the retry loop, handing off on success and blocking on
//! exhaustion. Graceful shutdown cancels an in-flight run, releases the claim
//! with `shutdown`, and preserves the workspace.
//!
//! Ownership contract: the caller of `run_claim` first acquires a budget slot
//! and registers the claim as in-flight (done by [`Orchestrator::claim_next`]
//! and the resume path). `run_claim` releases that slot on every exit path.

use std::{
    collections::BTreeSet, future::Future, path::Path, process::Stdio, sync::Arc, time::Duration,
};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use tokio::process::Command;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tracing::warn;
use x0x_symphony_core::{
    approval_decision, content_hash, sha256_hex, AgentId, ApprovalConsumed, ApprovalDecision,
    ApprovalEvent, ApprovalState, ApprovalValidity, Claim, FinishedWork, Handoff, HookEnv,
    HookName, HookOutcome, HookStatus, Issue, IssueId, IssueSource, Prompt, ReleaseReason,
    ReleaseReasonCode, Runner, SessionContext, SignatureEnvelope, SignatureProvenance,
    SymphonyError, Tracker, TurnStatus, ValidationResult, ValidationStatus, Workspace,
    WorkspaceHandle, APPROVAL_CONSUMED_CONTEXT, APPROVAL_CONTEXT, SIGN_ALGORITHM,
};
use x0x_symphony_signing::{SigningClient, SigningError, TrustedKeyResolver, VerifyOutcome};

use crate::{NetworkDispatchPolicy, TrustLevel};

use crate::{
    clock::Clock,
    error::{Error, Result},
    proofs::{join_event_writer, ProofRun},
    reconcile::is_fresh_self,
    DispatchEvent, Orchestrator,
};

/// Why a polled candidate may (or may not) be taken by this agent now.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Claimable {
    /// No active claim — anyone may claim.
    Free,
    /// Claimed by this agent and still within the TTL — resume it.
    FreshSelf,
}

/// Classify a polled candidate's claim state from this agent's perspective.
///
/// Returns `Ok(None)` when the issue is claimed by someone else, or owned by
/// this agent but stale (it must be reconciled, not dispatched fresh).
///
/// # Errors
///
/// Propagates [`Error::BadHeartbeat`] when a present claim's heartbeat cannot
/// be parsed.
pub fn claimable_for(
    issue: &Issue,
    owner: &x0x_symphony_core::AgentId,
    clock: &dyn Clock,
    ttl: chrono::Duration,
) -> Result<Option<Claimable>> {
    match &issue.claim {
        None => Ok(Some(Claimable::Free)),
        Some(claim) => {
            if is_fresh_self(claim, owner, clock, ttl)? {
                Ok(Some(Claimable::FreshSelf))
            } else {
                Ok(None)
            }
        }
    }
}

/// RAII owner of a held claim's cleanup while [`Orchestrator::run_claim`] runs.
///
/// It guarantees that the concurrency-budget slot acquired by `claim_next` is
/// freed on **every** exit path — success, block, shutdown, or `?` error — by
/// releasing it in `Drop`, and that the background heartbeat task is aborted at
/// the transition point ([`Self::cancel_heartbeat`]) rather than only on drop.
/// This is the single source of truth for slot release inside `run_claim`;
/// there are no manual `release_slot` calls in that method.
struct HeldClaim<'a, T, R, W> {
    orch: &'a Orchestrator<T, R, W>,
    claim: &'a x0x_symphony_core::Claim,
    heartbeat: Option<JoinHandle<()>>,
}

impl<'a, T, R, W> HeldClaim<'a, T, R, W> {
    fn new(orch: &'a Orchestrator<T, R, W>, claim: &'a x0x_symphony_core::Claim) -> Self {
        Self {
            orch,
            claim,
            heartbeat: None,
        }
    }

    /// Spawn a background task that refreshes the claim's heartbeat at `interval`
    /// for as long as the run is in flight. It is cancelled either at a
    /// transition via [`Self::cancel_heartbeat`] or when this guard drops.
    ///
    /// The task captures only an `Arc<T>` clone of the tracker and an owned
    /// clone of the claim, so the spawned future is `Send` whenever `T` is.
    fn spawn_heartbeat(
        &mut self,
        tracker: Arc<T>,
        claim: x0x_symphony_core::Claim,
        interval: Duration,
    ) where
        T: Tracker + Send + Sync + 'static,
    {
        let handle = tokio::spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                // Heartbeats are best-effort: a failure must not abort the run.
                let _ = tracker.heartbeat(&claim).await;
            }
        });
        self.heartbeat = Some(handle);
    }

    /// Abort the heartbeat task at a transition (handoff/block/shutdown) so it
    /// does not fire on an already-released claim before the guard itself drops.
    fn cancel_heartbeat(&mut self) {
        if let Some(handle) = self.heartbeat.take() {
            handle.abort();
        }
    }
}

impl<T, R, W> Drop for HeldClaim<'_, T, R, W> {
    fn drop(&mut self) {
        // Abort first, then release the slot, so a still-running heartbeat can
        // never observe a half-released claim.
        self.cancel_heartbeat();
        self.orch.release_slot(self.claim);
    }
}

/// Outcome of running a single claimed issue to resolution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Resolution {
    /// The runner succeeded and the issue was handed off to `review`.
    Completed,
    /// The issue was moved to `blocked`: its retries ran out, the job reached
    /// its owner's limit, a hook failed, or the dispatch gate refused it.
    Blocked,
    /// The claim was released and the issue awaits a signed approval before
    /// re-dispatch.
    PendingApproval,
    /// Graceful shutdown cancelled the run; the claim was released with
    /// `shutdown` and the workspace was preserved.
    ShutdownReleased,
    /// The runner succeeded, but the claim had ended by then, for example
    /// because another agent took over during an outage. Nothing was handed
    /// off and the workspace was preserved.
    ClaimLost,
}

/// Dispatch-gate decision before any workspace, hook, or runner work starts.
enum DispatchGateOutcome {
    /// Network policy allows the dispatch to proceed.
    Proceed,
    /// The gate refused the dispatch permanently for the current issue view.
    Blocked,
    /// The gate released the claim while waiting for signed approval.
    PendingApproval,
}

/// Cryptographic approval-signature verification result used by the gate.
enum CryptoVerify {
    /// The approval signature verified under the trusted approver key.
    Valid,
    /// The event is forged, malformed, or from an unknown approver.
    Invalid,
    /// Verification could not complete; dispatch must fail closed.
    TransportError,
}

/// What a verification attempt says about a signature. That x0xd is away says
/// nothing, so it is an error: dispatch must wait.
fn crypto_verify(outcome: x0x_symphony_signing::Result<VerifyOutcome>) -> Result<CryptoVerify> {
    let away = match outcome {
        Ok(VerifyOutcome::Valid) => return Ok(CryptoVerify::Valid),
        Ok(VerifyOutcome::Invalid(_reason)) => return Ok(CryptoVerify::Invalid),
        Ok(VerifyOutcome::TransportError(reason)) => reason,
        Err(error) if error.is_unavailable() => error.to_string(),
        Err(
            SigningError::Request { .. } | SigningError::Decode { .. } | SigningError::Http { .. },
        ) => return Ok(CryptoVerify::TransportError),
        Err(_) => return Ok(CryptoVerify::Invalid),
    };
    Err(Error::Core(SymphonyError::Unavailable(away)))
}

/// Carries a runner session through `select!` so shutdown can preempt it.
struct RunTurnOutcome {
    status: TurnStatus,
    summary: Option<String>,
    session: x0x_symphony_core::SessionHandle,
}

/// Result of racing one runner turn against a shutdown signal.
enum RunSelection {
    /// Shutdown won the race and still owns the runner session.
    Shutdown(x0x_symphony_core::SessionHandle),
    /// The runner turn completed or errored.
    Turn(Result<RunTurnOutcome>),
}

/// Completed runner turn data needed after session cleanup.
struct CompletedTurn {
    status: TurnStatus,
    summary: Option<String>,
}

/// Outcome of one dispatch attempt.
enum AttemptOutcome {
    /// Shutdown won the race and the claim was released.
    ShutdownReleased,
    /// The runner turn completed and can be classified by the retry loop.
    Completed(CompletedTurn),
}

/// Lets `select!` await `run_turn` while keeping the session handle for the
/// later `stop_session`. The core `Runner` trait takes the session by value, so
/// we wrap the call and thread the handle back out.
///
/// The `allow(async_fn_in_trait)` attribute below documents a private helper
/// trait whose async future is awaited locally inside `run_claim`'s `select!` and is never spawned
/// or sent across threads, so the lint's `Send`-bound concern does not apply.
/// Declared and signed off in the XSY-0006 audit follow-up.
#[allow(async_fn_in_trait)]
trait RunTurnExt {
    /// Run one prompt turn, returning the status and the (still-open) session.
    ///
    /// # Errors
    /// Propagates runner errors.
    async fn run_turn_prompt(
        &self,
        session: x0x_symphony_core::SessionHandle,
        prompt: Prompt,
    ) -> Result<RunTurnOutcome>;
}

impl<R: Runner> RunTurnExt for R {
    async fn run_turn_prompt(
        &self,
        mut session: x0x_symphony_core::SessionHandle,
        prompt: Prompt,
    ) -> Result<RunTurnOutcome> {
        let outcome = self.run_turn(&mut session, prompt).await?;
        Ok(RunTurnOutcome {
            status: outcome.status,
            summary: outcome.summary,
            session,
        })
    }
}

/// Turn a runner error into a failed attempt, with its reason in the proof
/// folder: not every runner reports its errors as events.
fn failed_attempt(issue: &Issue, proof: &ProofRun, error: &Error) -> Result<AttemptOutcome> {
    warn!(issue_id = issue.id.as_str(), %error, "the runner could not run this issue");
    let reason = error.to_string();
    if matches!(error, Error::Core(SymphonyError::LimitReached(_))) {
        // `stop_at_limit` records the reason.
        return Ok(AttemptOutcome::Completed(CompletedTurn {
            status: TurnStatus::LimitReached,
            summary: Some(reason),
        }));
    }
    proof.record_failed_attempt(&reason)?;
    Ok(AttemptOutcome::Completed(CompletedTurn {
        status: TurnStatus::Failed,
        summary: Some(reason),
    }))
}

/// Whether saving finished work went well. The proof says so if not.
fn was_saved(
    handle: &WorkspaceHandle,
    proof: &ProofRun,
    result: x0x_symphony_core::Result<()>,
) -> bool {
    let Err(error) = result else {
        return true;
    };
    let issue_id = handle.issue_id.as_str();
    warn!(issue_id, %error, "finished work was not saved; its workspace is kept");
    if let Err(error) = proof.record_unsaved_work(&error.to_string()) {
        warn!(issue_id, %error, "the proof does not say that work was not saved");
    }
    false
}

/// Whether the issue went to review with a handoff that is known to come from
/// the owner of `claim`.
fn was_handed_off_by(issue: &Issue, claim: &Claim) -> bool {
    let handoff = issue.handoff.as_ref();
    let signer = handoff.and_then(|handoff| handoff.signer_agent_id.as_deref());
    issue.claim.is_none() && issue.state.as_str() == "review" && signer == Some(claim.by.as_str())
}

/// Tells the owner why a job stopped at its limit and what is left of it.
/// `changed` is `None` when the number of changed files is not known.
fn paused_text(summary: Option<&str>, changed: Option<usize>) -> String {
    let summary = summary
        .map(|summary| summary.trim().trim_end_matches('.'))
        .filter(|summary| !summary.is_empty())
        .unwrap_or("the job has used up what its owner allows");
    let kept = match changed {
        None => "The copy is kept.".to_owned(),
        Some(0) => "No files changed; the copy is kept.".to_owned(),
        Some(1) => "1 file changed; the copy is kept.".to_owned(),
        Some(count) => format!("{count} files changed; the copy is kept."),
    };
    format!("Paused: {summary}. {kept}")
}

fn describe_hook_outcome(outcome: &HookOutcome) -> String {
    let status = match &outcome.status {
        HookStatus::Succeeded => "succeeded",
        HookStatus::Failed => "failed",
        HookStatus::TimedOut => "timed_out",
    };
    match outcome.exit_code {
        Some(code) => format!("status={status}, exit_code={code}"),
        None => format!("status={status}"),
    }
}

fn claim_env_id(claim: &Claim) -> String {
    match &claim.issue_id {
        Some(issue_id) => format!("{}:{}:{}", issue_id.as_str(), claim.by.as_str(), claim.at),
        None => format!("{}:{}", claim.by.as_str(), claim.at),
    }
}

fn hook_status_name(status: &HookStatus) -> &'static str {
    match status {
        HookStatus::Succeeded => "succeeded",
        HookStatus::Failed => "failed",
        HookStatus::TimedOut => "timed_out",
    }
}

fn turn_exit_code(status: &TurnStatus, summary: Option<&str>) -> i32 {
    match status {
        TurnStatus::Succeeded => parse_exit_code(summary).unwrap_or(0),
        TurnStatus::Failed | TurnStatus::TimedOut | TurnStatus::Cancelled => {
            parse_exit_code(summary)
                .filter(|code| *code != 0)
                .unwrap_or(1)
        }
        TurnStatus::LimitReached => 1,
    }
}

fn parse_exit_code(summary: Option<&str>) -> Option<i32> {
    let summary = summary?;
    for part in summary.split(|ch: char| ch.is_whitespace() || ch == ',' || ch == ';') {
        if let Some(raw) = part.strip_prefix("exit_code=") {
            if let Ok(value) = raw.parse::<i32>() {
                return Some(value);
            }
        }
    }
    None
}

const GIT_DIFF_TIMEOUT: Duration = Duration::from_mins(1);
/// Only for runners that run checks themselves.
const VALIDATION_TIMEOUT: Duration = Duration::from_hours(1);

/// Lists what differs from the commit `$1`, new files included.
///
/// The agent can write inside `.git`, so this trusts nothing there that could
/// hide a change: not the index, replaced commits, or `.git/info/exclude`. What
/// it committed counts too, even if a `.gitignore` names it.
///
/// Each name ends with a NUL, and one can come more than once.
const CHANGED_SINCE: &str = r#"
own=$(mktemp -d "${TMPDIR:-/tmp}/changed.XXXXXX") || exit
export GIT_INDEX_FILE="$own/index" GIT_NO_REPLACE_OBJECTS=1
git read-tree "$1" &&
    git diff --name-only -z "$1" &&
    git diff --name-only -z "$1" HEAD &&
    git ls-files --others --exclude-per-directory=.gitignore -z
result=$?
rm -rf "$own"
exit $result
"#;

async fn changed_files(runner: &impl Runner, workspace: &WorkspaceHandle) -> Result<Vec<String>> {
    let command = match &workspace.start_commit {
        Some(start) => vec!["sh", "-c", CHANGED_SINCE, "sh", start],
        None => vec!["git", "diff", "--name-only", "-z"],
    };
    let names = output_of(runner, &workspace.path, &command).await?;
    match names.and_then(|names| file_names(&names)) {
        Ok(names) => Ok(names),
        // The repository was fine when the job started, so the work broke it.
        // "Nothing changed" would be wrong.
        Err(problem) if workspace.start_commit.is_some() => Err(Error::Core(
            SymphonyError::Runner(format!("git could not list the changed files: {problem}")),
        )),
        Err(problem) => {
            warn!(
                workspace = %workspace.path.display(),
                problem,
                "git could not list the changed files; handoff files_changed left empty"
            );
            Ok(Vec::new())
        }
    }
}

/// How many files a stopped job changed, if that is known. Without the commit
/// the job started from, new files would be missed.
async fn count_changed_files(runner: &impl Runner, workspace: &WorkspaceHandle) -> Option<usize> {
    workspace.start_commit.as_ref()?;
    match changed_files(runner, workspace).await {
        Ok(files) => Some(files.len()),
        Err(error) => {
            warn!(%error, "the changed files could not be counted safely");
            None
        }
    }
}

/// What a short command says about the workspace, or why it says nothing.
async fn output_of(
    runner: &impl Runner,
    workspace: &Path,
    command: &[&str],
) -> Result<std::result::Result<String, String>> {
    let owned: Vec<String> = command.iter().map(|part| (*part).to_owned()).collect();
    if let Some(outcome) = runner
        .run_check(workspace, &owned, GIT_DIFF_TIMEOUT)
        .await?
    {
        return Ok(match outcome.exit_code {
            Some(0) => Ok(outcome.stdout),
            code => Err(format!("exit code {code:?}")),
        });
    }
    let output = Command::new(command[0])
        .args(&command[1..])
        .current_dir(workspace)
        .kill_on_drop(true)
        .output();
    Ok(match timeout(GIT_DIFF_TIMEOUT, output).await {
        Ok(Ok(output)) if output.status.success() => {
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        }
        Ok(Ok(output)) => Err(String::from_utf8_lossy(&output.stderr).trim().to_owned()),
        Ok(Err(error)) => Err(error.to_string()),
        Err(_) => Err("it took too long".to_owned()),
    })
}

/// Split a list in which each name ends with a NUL. A runner cuts output that
/// is too long, and then the end is missing.
fn file_names(text: &str) -> std::result::Result<Vec<String>, String> {
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let names = text.strip_suffix('\0').ok_or("the list is not complete")?;
    let names: BTreeSet<&str> = names.split('\0').collect();
    Ok(names.into_iter().map(ToOwned::to_owned).collect())
}

/// What checking finished work showed.
#[derive(Default)]
struct WorkChecks {
    validation: Vec<ValidationResult>,
    files_changed: Vec<String>,
}

impl WorkChecks {
    async fn run(
        runner: &impl Runner,
        workspace: &WorkspaceHandle,
        commands: &[String],
    ) -> Result<Self> {
        Ok(Self {
            validation: run_validation_commands(runner, &workspace.path, commands).await?,
            files_changed: changed_files(runner, workspace).await?,
        })
    }
}

async fn run_validation_commands(
    runner: &impl Runner,
    workspace_path: &Path,
    commands: &[String],
) -> Result<Vec<ValidationResult>> {
    let mut results = Vec::with_capacity(commands.len());
    for command in commands
        .iter()
        .map(|command| command.trim())
        .filter(|command| !command.is_empty())
    {
        results.push(run_validation_command(runner, workspace_path, command).await?);
    }
    Ok(results)
}

async fn run_validation_command(
    runner: &impl Runner,
    workspace_path: &Path,
    command: &str,
) -> Result<ValidationResult> {
    let shell = ["sh", "-c", command].map(str::to_owned);
    if let Some(outcome) = runner
        .run_check(workspace_path, &shell, VALIDATION_TIMEOUT)
        .await?
    {
        return Ok(validation_result(command, outcome.exit_code));
    }

    let mut process = shell_command(command);
    process.current_dir(workspace_path);
    process.stdin(Stdio::null());
    process.stdout(Stdio::null());
    process.stderr(Stdio::null());

    Ok(match process.status().await {
        Ok(status) => validation_result(command, status.code()),
        Err(source) => {
            warn!(
                workspace = %workspace_path.display(),
                command = %command,
                error = %source,
                "validation command failed to start; recording failed validation"
            );
            ValidationResult::new(command, ValidationStatus::Failed)
        }
    })
}

fn validation_result(command: &str, exit_code: Option<i32>) -> ValidationResult {
    let status = if exit_code == Some(0) {
        ValidationStatus::Passed
    } else {
        ValidationStatus::Failed
    };
    let result = ValidationResult::new(command, status);
    match exit_code {
        Some(code) => result.with_exit_code(code),
        None => result,
    }
}

fn shell_command(command: &str) -> Command {
    let mut process = platform_shell();
    process.arg(command);
    process
}

#[cfg(windows)]
fn platform_shell() -> Command {
    let mut process = Command::new("cmd");
    process.arg("/C");
    process
}

#[cfg(not(windows))]
fn platform_shell() -> Command {
    let mut process = Command::new("sh");
    process.arg("-c");
    process
}

fn configured_validation_commands(configured: &[String], issue: &Issue) -> Vec<String> {
    if !configured.is_empty() {
        return configured.to_vec();
    }
    let issue_validation = issue_extra_string_list(issue, "validation");
    if !issue_validation.is_empty() {
        return issue_validation;
    }
    issue_extra_string_list(issue, "acceptance")
        .into_iter()
        .filter_map(|entry| acceptance_validation_command(&entry))
        .collect()
}

fn acceptance_validation_command(entry: &str) -> Option<String> {
    for prefix in ["validation:", "validation command:", "command:"] {
        let Some(command) = entry.strip_prefix(prefix) else {
            continue;
        };
        let trimmed = command.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    None
}

fn approval_request_signer(issue: &Issue) -> Option<AgentId> {
    let Some(SignatureProvenance::Verified { signer_agent_id }) = &issue.signature_provenance
    else {
        return None;
    };
    let trimmed = signer_agent_id.trim();
    if trimmed.is_empty() {
        return None;
    }
    AgentId::new(trimmed.to_owned()).ok()
}

fn issue_extra_string_list(issue: &Issue, key: &str) -> Vec<String> {
    let Some(value) = issue.extra.get(key) else {
        return Vec::new();
    };
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|value| value.as_str())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn follow_ups_from_summary(summary: Option<&str>) -> Vec<String> {
    let Some(summary) = summary else {
        return Vec::new();
    };
    summary
        .lines()
        .filter_map(|line| follow_up_line(line.trim()))
        .collect()
}

fn follow_up_line(line: &str) -> Option<String> {
    for prefix in ["follow_up:", "follow-up:", "follow_up="] {
        let Some(note) = line.strip_prefix(prefix) else {
            continue;
        };
        let trimmed = note.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    None
}

impl<T, R, W> Orchestrator<T, R, W>
where
    // `T` is shared with the background heartbeat task spawned below; `R`/`W`
    // are driven only on the calling task and need no extra bounds.
    T: x0x_symphony_core::Tracker + Send + Sync + 'static,
    R: Runner,
    W: Workspace,
{
    /// Run one claimed issue through the retry loop to resolution.
    ///
    /// The claim is held across retries and the workspace is reused across
    /// attempts. A background heartbeat task refreshes the claim at
    /// one quarter of the issue's claim TTL for
    /// as long as the run is in flight, so a run that outlasts the TTL keeps its
    /// claim fresh. On success the issue is handed off to `review`; on exhaustion
    /// it is moved to `blocked`; on shutdown the run is cancelled and the claim
    /// released with `shutdown`. A job that reached its owner's limit is moved to
    /// `blocked` without a retry. Workspaces are destroyed only when the state
    /// reached by the dispatch transition is configured as terminal; retries,
    /// shutdown releases and reached limits preserve the workspace for
    /// resumption.
    ///
    /// # Ownership contract
    ///
    /// The caller first acquires a budget slot and registers the claim as
    /// in-flight (done by [`Orchestrator::claim_next`] and the resume path). The
    /// internal `HeldClaim` guard created here owns slot release and heartbeat
    /// cancellation, so the slot is freed on **every** exit path, including the
    /// `?` error paths below.
    ///
    /// While the tracker cannot be reached, a finished run waits to hand its
    /// result over. One that has not started yet gives the claim back.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] when a tracker/workspace call fails for reasons
    /// other than the run itself failing.
    pub async fn run_claim(&self, claim: x0x_symphony_core::Claim) -> Result<Resolution> {
        let result = self.work_on(&claim).await;
        if let Err(error) = &result {
            if error.is_unavailable() && !self.is_shutdown() {
                self.give_back(&claim, error).await?;
            }
        }
        result
    }

    /// Release `claim`, whose work has not started, because the tracker went
    /// away.
    pub(crate) async fn give_back(&self, claim: &Claim, error: &Error) -> Result<()> {
        self.tracker_is_away(error);
        let reason = ReleaseReason::new(ReleaseReasonCode::Other, error.to_string());
        self.end_claim(claim, || self.tracker.release(claim, reason.clone()))
            .await?;
        Ok(())
    }

    async fn work_on(&self, claim: &Claim) -> Result<Resolution> {
        let mut guard = HeldClaim::new(self, claim);
        let issue = self.fetch_claim_issue(claim).await?;
        if let Some(resolution) = self
            .dispatch_gate_resolution(&mut guard, claim, &issue)
            .await?
        {
            return Ok(resolution);
        }
        self.spawn_claim_heartbeat(&mut guard, claim, &issue);
        let mut proof = ProofRun::start(
            &self.config.proofs_dir,
            &issue,
            &self.config.agent_id,
            self.runner.name(),
            self.runner.capabilities(),
            self.clock.now(),
        )?;
        let Some(handle) = self
            .prepare_workspace(&mut guard, claim, &issue, &mut proof)
            .await?
        else {
            return Ok(Resolution::Blocked);
        };
        let workspace_path = handle.path.clone();

        if self
            .block_if_hook_failed(
                &mut guard,
                claim,
                &handle,
                HookName::AfterCreate,
                &mut proof,
            )
            .await?
        {
            self.cleanup_if_terminal(claim, &handle, "blocked", &mut proof)
                .await?;
            proof.finish(1, self.clock.now())?;
            return Ok(Resolution::Blocked);
        }

        let max_attempts = self.config.retry.max_attempts();
        let mut attempts = 0_u32;
        loop {
            attempts += 1;
            if self
                .block_if_hook_failed(&mut guard, claim, &handle, HookName::BeforeRun, &mut proof)
                .await?
            {
                self.cleanup_if_terminal(claim, &handle, "blocked", &mut proof)
                    .await?;
                proof.finish(1, self.clock.now())?;
                return Ok(Resolution::Blocked);
            }

            let outcome = match self
                .run_attempt(claim, &mut guard, &issue, &workspace_path, &mut proof)
                .await?
            {
                AttemptOutcome::ShutdownReleased => return Ok(Resolution::ShutdownReleased),
                AttemptOutcome::Completed(outcome) => outcome,
            };

            self.warn_after_run_hook_failure(claim, &handle, &mut proof)
                .await;
            let (outcome, checks) = self.check_work(&issue, &handle, outcome).await;
            let exit_code = turn_exit_code(&outcome.status, outcome.summary.as_deref());

            match outcome.status {
                TurnStatus::Succeeded => {
                    let handoff = self.build_success_handoff(&proof, attempts, &outcome, checks);
                    let resolution = self
                        .hand_over(&mut guard, &issue, &handle, &outcome, handoff, &mut proof)
                        .await?;
                    proof.finish(exit_code, self.clock.now())?;
                    return Ok(resolution);
                }
                TurnStatus::LimitReached => {
                    self.stop_at_limit(&mut guard, claim, &handle, &outcome, &proof)
                        .await?;
                    proof.finish(exit_code, self.clock.now())?;
                    return Ok(Resolution::Blocked);
                }
                TurnStatus::Failed | TurnStatus::TimedOut | TurnStatus::Cancelled
                    if attempts >= max_attempts =>
                {
                    guard.cancel_heartbeat();
                    let detail = format!(
                        "runner '{}' failed after {attempts} attempt(s)",
                        self.runner.name()
                    );
                    self.block(claim, ReleaseReasonCode::RetryExhausted, detail)
                        .await?;
                    self.cleanup_if_terminal(claim, &handle, "blocked", &mut proof)
                        .await?;
                    proof.finish(exit_code, self.clock.now())?;
                    return Ok(Resolution::Blocked);
                }
                TurnStatus::Failed | TurnStatus::TimedOut | TurnStatus::Cancelled => {
                    // Retry: back off, then loop. The claim stays in_progress
                    // and the heartbeat task keeps it fresh.
                    sleep(self.config.retry.backoff_after(attempts)).await;
                }
            }
        }
    }

    /// Nothing if this job may not go on in its workspace. Then it waits for its
    /// owner, and other jobs go on. Any other error can concern them all.
    async fn prepare_workspace(
        &self,
        guard: &mut HeldClaim<'_, T, R, W>,
        claim: &Claim,
        issue: &Issue,
        proof: &mut ProofRun,
    ) -> Result<Option<WorkspaceHandle>> {
        match self.workspace.create(issue).await {
            Err(SymphonyError::LimitReached(why)) => {
                let detail = paused_text(Some(&why), None);
                self.pause_job(guard, claim, detail, proof).await?;
                proof.finish(1, self.clock.now())?;
                Ok(None)
            }
            created => Ok(Some(created?)),
        }
    }

    /// Hand finished work over, unless the claim ended in the meantime. The
    /// workspace stays if it may hold the only copy of the work.
    async fn hand_over(
        &self,
        guard: &mut HeldClaim<'_, T, R, W>,
        issue: &Issue,
        handle: &WorkspaceHandle,
        outcome: &CompletedTurn,
        handoff: Handoff,
        proof: &mut ProofRun,
    ) -> Result<Resolution> {
        let claim = guard.claim;
        let work = FinishedWork {
            title: issue.title.clone(),
            agent: proof.agent().to_owned(),
            summary: outcome.summary.clone(),
            files: handoff.files_changed.clone(),
        };
        let from_project = handle.start_commit.is_some();
        let mut is_saved = true;
        if from_project {
            // This can take a while, so the claim must not go stale meanwhile.
            let saved = self.workspace.save_work(handle, work).await;
            is_saved = was_saved(handle, proof, saved);
        }
        guard.cancel_heartbeat();
        let ended = self
            .end_claim(claim, || self.tracker.handoff(claim, handoff.clone()))
            .await;
        // After an error the handoff may have gone through all the same.
        let handed_over = ended.as_ref().ok().map(|issue| {
            issue
                .as_ref()
                .is_none_or(|issue| was_handed_off_by(issue, claim))
        });
        if from_project && is_saved {
            let settled = self.workspace.settle_work(handle, handed_over).await;
            is_saved = was_saved(handle, proof, settled);
        }
        ended?;
        if handed_over == Some(false) {
            return Ok(Resolution::ClaimLost);
        }
        self.runner.job_done(&handle.issue_id).await;
        if is_saved {
            self.cleanup_if_terminal(claim, handle, "review", proof)
                .await?;
        }
        Ok(Resolution::Completed)
    }

    /// Block a job that used up what its owner allows. Its workspace is kept
    /// even if `blocked` is terminal, so that the owner can allow more and the
    /// job can go on from there.
    async fn stop_at_limit(
        &self,
        guard: &mut HeldClaim<'_, T, R, W>,
        claim: &Claim,
        handle: &WorkspaceHandle,
        outcome: &CompletedTurn,
        proof: &ProofRun,
    ) -> Result<()> {
        let changed = count_changed_files(self.runner.as_ref(), handle).await;
        let detail = paused_text(outcome.summary.as_deref(), changed);
        self.pause_job(guard, claim, detail, proof).await
    }

    async fn pause_job(
        &self,
        guard: &mut HeldClaim<'_, T, R, W>,
        claim: &Claim,
        detail: String,
        proof: &ProofRun,
    ) -> Result<()> {
        proof.record_failed_attempt(&detail)?;
        guard.cancel_heartbeat();
        // It waits for its owner's yes, and this is the reason that lists can
        // reopen. A code of its own would be unreadable for older members.
        self.block(claim, ReleaseReasonCode::AwaitingApproval, detail)
            .await
    }

    async fn dispatch_gate_resolution(
        &self,
        guard: &mut HeldClaim<'_, T, R, W>,
        claim: &Claim,
        issue: &Issue,
    ) -> Result<Option<Resolution>> {
        Ok(
            match self
                .block_if_network_dispatch_refused(guard, claim, issue)
                .await?
            {
                DispatchGateOutcome::Proceed => None,
                DispatchGateOutcome::Blocked => Some(Resolution::Blocked),
                DispatchGateOutcome::PendingApproval => {
                    Some(self.pending_approval_resolution(issue))
                }
            },
        )
    }

    fn pending_approval_resolution(&self, issue: &Issue) -> Resolution {
        if let Some(signer_agent_id) = approval_request_signer(issue) {
            self.emit(DispatchEvent::ApprovalRequested {
                issue_id: issue.id.clone(),
                signer_agent_id,
            });
        }
        Resolution::PendingApproval
    }

    fn spawn_claim_heartbeat(
        &self,
        guard: &mut HeldClaim<'_, T, R, W>,
        claim: &Claim,
        issue: &Issue,
    ) {
        guard.spawn_heartbeat(
            Arc::clone(&self.tracker),
            claim.clone(),
            self.issue_heartbeat_interval(issue),
        );
    }

    async fn block_if_network_dispatch_refused(
        &self,
        guard: &mut HeldClaim<'_, T, R, W>,
        claim: &Claim,
        issue: &Issue,
    ) -> Result<DispatchGateOutcome> {
        // Self-enforcing classification: treat the issue as network-sourced when
        // the adapter marked it OR when signature provenance is attached. A
        // provenance-bearing issue must never slip past an absent/Local marker —
        // the gate cannot rely on every present-and-future adapter remembering
        // to stamp the source field (fail-closed against delegation gaps).
        let is_network_sourced = IssueSource::from_issue(issue) == IssueSource::NetworkSourced
            || issue.signature_provenance.is_some();
        if !is_network_sourced {
            return Ok(DispatchGateOutcome::Proceed);
        }

        // Self-authored provenance: the daemon signed this issue itself when it
        // created the task through the x0x CRDT tracker. Self-authored is local
        // by definition, so it bypasses every network-dispatch policy gate
        // (off/approve/auto). The exception is cryptographic — it requires
        // *verified* provenance whose signer is this daemon's own agent_id —
        // and can never be claimed through an unauthenticated source field.
        if let Some(SignatureProvenance::Verified { signer_agent_id }) = &issue.signature_provenance
        {
            let signer = signer_agent_id.trim();
            if !signer.is_empty() && signer == self.config.agent_id.as_str() {
                return Ok(DispatchGateOutcome::Proceed);
            }
        }

        if self.config.network_dispatch == NetworkDispatchPolicy::Off {
            self.block_for_dispatch_refusal(
                guard,
                claim,
                ReleaseReasonCode::NetworkDispatchDisabled,
                "network-sourced dispatch is disabled by security.network_dispatch_enabled"
                    .to_owned(),
            )
            .await?;
            return Ok(DispatchGateOutcome::Blocked);
        }

        let signer = match &issue.signature_provenance {
            Some(SignatureProvenance::Verified { signer_agent_id })
                if !signer_agent_id.trim().is_empty() =>
            {
                AgentId::new(signer_agent_id.trim().to_owned())?
            }
            Some(SignatureProvenance::Verified { .. }) | None => {
                self.block_for_dispatch_refusal(
                    guard,
                    claim,
                    ReleaseReasonCode::MissingVerifiedSignature,
                    "network-sourced issue lacks verified ML-DSA-65 signature provenance"
                        .to_owned(),
                )
                .await?;
                return Ok(DispatchGateOutcome::Blocked);
            }
            Some(SignatureProvenance::Invalid { reason }) => {
                self.block_for_dispatch_refusal(
                    guard,
                    claim,
                    ReleaseReasonCode::InvalidSignature,
                    format!("network-sourced issue signature is invalid: {reason}"),
                )
                .await?;
                return Ok(DispatchGateOutcome::Blocked);
            }
            Some(SignatureProvenance::TransportError { reason }) => {
                self.block_for_dispatch_refusal(
                    guard,
                    claim,
                    ReleaseReasonCode::VerifyTransportError,
                    format!(
                        "network-sourced issue signature verification transport failed: {reason}"
                    ),
                )
                .await?;
                return Ok(DispatchGateOutcome::Blocked);
            }
        };

        // Non-self signers only reach here (the self-authored exception already
        // returned above), so the trust lookup is unconditional. The daemon's
        // own agent_id is never in its own x0xd contacts, which is why the
        // exception must fire before this check.
        let trust_level = self.trust_client.trust_level(signer.as_str()).await?;
        let refusal = if trust_level == TrustLevel::Blocked {
            Some((
                ReleaseReasonCode::BlockedSigner,
                format!("network-sourced issue signer {signer} is blocked in x0xd contacts"),
            ))
        } else if trust_level == TrustLevel::Unknown {
            Some((
                ReleaseReasonCode::UnknownSigner,
                format!("network-sourced issue signer {signer} is unknown to x0xd contacts"),
            ))
        } else if trust_level < self.config.required_trust {
            Some((
                ReleaseReasonCode::UntrustedSigner,
                format!(
                    "network-sourced issue signer {signer} has trust {trust_level}; required {}",
                    self.config.required_trust
                ),
            ))
        } else {
            None
        };
        if let Some((code, detail)) = refusal {
            self.block_for_dispatch_refusal(guard, claim, code, detail)
                .await?;
            return Ok(DispatchGateOutcome::Blocked);
        }

        match self.config.network_dispatch {
            NetworkDispatchPolicy::Auto => Ok(DispatchGateOutcome::Proceed),
            NetworkDispatchPolicy::Approve => {
                self.approval_gate_decision(guard, claim, issue, &signer)
                    .await
            }
            NetworkDispatchPolicy::Off => Ok(DispatchGateOutcome::Blocked),
        }
    }

    async fn approval_gate_decision(
        &self,
        guard: &mut HeldClaim<'_, T, R, W>,
        claim: &Claim,
        issue: &Issue,
        signer: &AgentId,
    ) -> Result<DispatchGateOutcome> {
        let state = self.tracker.load_approval_state(&issue.id).await?;
        let now = self.now_rfc3339();
        let Some((signing_client, key_resolver)) =
            self.require_approval_crypto(guard, claim).await?
        else {
            return Ok(DispatchGateOutcome::PendingApproval);
        };

        let Some(verified_consumed) = self
            .verified_consumed_records(
                guard,
                claim,
                issue,
                signing_client.as_ref(),
                key_resolver.as_ref(),
                &state.consumed,
            )
            .await?
        else {
            return Ok(DispatchGateOutcome::PendingApproval);
        };

        let mut kept = Vec::new();
        let mut emitted_expired = false;
        for event in &state.events {
            let validity =
                self.approval_event_validity(event, issue, signer, &now, &verified_consumed);
            self.emit_approval_expired_once(issue, validity, &mut emitted_expired);
            if validity != ApprovalValidity::Valid {
                continue;
            }
            match self
                .verify_approval_signature(signing_client.as_ref(), key_resolver.as_ref(), event)
                .await?
            {
                CryptoVerify::Valid => kept.push(event.clone()),
                CryptoVerify::Invalid => {
                    // Make forged/stale/unknown-approver approval events visible to
                    // operators rather than silently dropping them. A spike of these
                    // is a signal of either a misconfigured approver or an attempted
                    // consent forgery against the dispatch gate.
                    warn!(
                        issue_id = %issue.id,
                        approver = %event.approver_agent_id,
                        "dropping approval event: cryptographic signature verification failed; event treated as invalid"
                    );
                }
                CryptoVerify::TransportError => {
                    self.block_for_dispatch_refusal(
                        guard,
                        claim,
                        ReleaseReasonCode::VerifyTransportError,
                        "approval signature verification transport failed".to_owned(),
                    )
                    .await?;
                    return Ok(DispatchGateOutcome::PendingApproval);
                }
            }
        }
        let effective_state = ApprovalState {
            events: kept,
            consumed: verified_consumed,
        };
        match approval_decision(
            &effective_state.events,
            issue,
            signer,
            &now,
            self.config.approval_ttl,
            &effective_state.consumed,
        ) {
            ApprovalDecision::Approved => {
                self.consume_approval_and_proceed(
                    guard,
                    claim,
                    issue,
                    signer,
                    &now,
                    signing_client.as_ref(),
                )
                .await
            }
            ApprovalDecision::Denied => {
                self.park_awaiting_approval(
                    guard,
                    claim,
                    format!(
                        "network-sourced dispatch was denied for signer {signer} and current payload"
                    ),
                )
                .await
            }
            ApprovalDecision::Pending => {
                self.park_awaiting_approval(
                    guard,
                    claim,
                    format!(
                        "network-sourced dispatch requires a valid approval for signer {signer} and current payload"
                    ),
                )
                .await
            }
        }
    }

    /// Current clock time as RFC3339 UTC text with nanosecond precision.
    fn now_rfc3339(&self) -> String {
        self.clock
            .now()
            .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
    }

    /// Return the configured approval signing client and trusted-key resolver.
    ///
    /// Fail-closed: Approve-policy dispatch requires cryptographic approval
    /// verification. A `None` verifier means operator consent cannot be
    /// confirmed — the claim is parked (`Ok(None)`) rather than falling back
    /// to the weaker envelope-consistency path.
    async fn require_approval_crypto(
        &self,
        guard: &mut HeldClaim<'_, T, R, W>,
        claim: &Claim,
    ) -> Result<Option<(Arc<dyn SigningClient>, Arc<dyn TrustedKeyResolver>)>> {
        if let (Some(signing_client), Some(key_resolver)) =
            (&self.signing_client, &self.key_resolver)
        {
            Ok(Some((signing_client.clone(), key_resolver.clone())))
        } else {
            self.block_for_dispatch_refusal(
                guard,
                claim,
                ReleaseReasonCode::ApprovalVerifierUnconfigured,
                "approval verifier not configured for Approve-policy dispatch".to_owned(),
            )
            .await?;
            Ok(None)
        }
    }

    /// Park the claim as blocked/`awaiting_approval` with the given detail.
    async fn park_awaiting_approval(
        &self,
        guard: &mut HeldClaim<'_, T, R, W>,
        claim: &Claim,
        detail: String,
    ) -> Result<DispatchGateOutcome> {
        self.block_for_dispatch_refusal(guard, claim, ReleaseReasonCode::AwaitingApproval, detail)
            .await?;
        Ok(DispatchGateOutcome::PendingApproval)
    }

    fn approval_event_validity(
        &self,
        event: &ApprovalEvent,
        issue: &Issue,
        signer: &AgentId,
        now: &str,
        consumed: &[ApprovalConsumed],
    ) -> ApprovalValidity {
        event.is_valid(issue, signer, now, self.config.approval_ttl, consumed)
    }

    fn emit_approval_expired_once(
        &self,
        issue: &Issue,
        validity: ApprovalValidity,
        emitted_expired: &mut bool,
    ) {
        if validity == ApprovalValidity::Expired && !*emitted_expired {
            self.emit(DispatchEvent::ApprovalExpired {
                issue_id: issue.id.clone(),
            });
            *emitted_expired = true;
        }
    }

    async fn verify_approval_signature(
        &self,
        signing_client: &dyn SigningClient,
        key_resolver: &dyn TrustedKeyResolver,
        event: &ApprovalEvent,
    ) -> Result<CryptoVerify> {
        let public_key = match key_resolver.resolve(event.approver_agent_id.as_str()).await {
            Ok(public_key) => public_key,
            Err(error) => return crypto_verify(Err(error)),
        };
        let payload = match event.signing_payload_bytes() {
            Ok(payload) => payload,
            Err(_source) => return Ok(CryptoVerify::Invalid),
        };
        let Some(signature) = &event.signature else {
            return Ok(CryptoVerify::Invalid);
        };
        let signature_bytes = match BASE64.decode(&signature.signature_b64) {
            Ok(signature_bytes) => signature_bytes,
            Err(_source) => return Ok(CryptoVerify::Invalid),
        };
        let outcome = signing_client
            .verify(APPROVAL_CONTEXT, &payload, &signature_bytes, &public_key)
            .await;
        crypto_verify(outcome)
    }

    /// Mint, sign, and durably store the consumption record for an approved
    /// dispatch, then let the dispatch proceed.
    ///
    /// Fail-closed: the gate never dispatches without a durable signed
    /// consumption record — an unrecorded dispatch would be replayable the
    /// next time the approval is evaluated.
    async fn consume_approval_and_proceed(
        &self,
        guard: &mut HeldClaim<'_, T, R, W>,
        claim: &Claim,
        issue: &Issue,
        signer: &AgentId,
        now: &str,
        signing_client: &dyn SigningClient,
    ) -> Result<DispatchGateOutcome> {
        let consumed = match self
            .signed_consumed_event(signing_client, issue, signer, now)
            .await
        {
            Ok(consumed) => consumed,
            Err(error) if error.is_unavailable() => return Err(error),
            Err(error) => {
                self.block_for_dispatch_refusal(
                    guard,
                    claim,
                    ReleaseReasonCode::VerifyTransportError,
                    format!(
                        "failed to sign approval-consumption record: {error}; refusing dispatch"
                    ),
                )
                .await?;
                return Ok(DispatchGateOutcome::PendingApproval);
            }
        };
        self.tracker.store_consumed(&consumed).await?;
        Ok(DispatchGateOutcome::Proceed)
    }

    /// Verify every stored consumption record before trusting it. Consumption
    /// state gates replay ("was this approval already spent?"), so a record
    /// that cannot be cryptographically verified is fail-closed: refuse to
    /// dispatch rather than guess in either direction — ignoring a genuine
    /// record would re-dispatch a spent approval, and silently honoring a
    /// forged one would hide a consent forgery from the operator.
    ///
    /// Returns `Ok(None)` when the gate already refused (parked) the claim.
    async fn verified_consumed_records(
        &self,
        guard: &mut HeldClaim<'_, T, R, W>,
        claim: &Claim,
        issue: &Issue,
        signing_client: &dyn SigningClient,
        key_resolver: &dyn TrustedKeyResolver,
        consumed_records: &[ApprovalConsumed],
    ) -> Result<Option<Vec<ApprovalConsumed>>> {
        let mut verified = Vec::with_capacity(consumed_records.len());
        for consumed in consumed_records {
            match self
                .verify_consumed_signature(signing_client, key_resolver, consumed)
                .await?
            {
                CryptoVerify::Valid => verified.push(consumed.clone()),
                CryptoVerify::Invalid => {
                    warn!(
                        issue_id = %issue.id,
                        nonce = %consumed.nonce,
                        "approval consumption record failed cryptographic verification; refusing dispatch"
                    );
                    self.block_for_dispatch_refusal(
                        guard,
                        claim,
                        ReleaseReasonCode::InvalidSignature,
                        "approval consumption record failed signature verification; consumption state is unverifiable"
                            .to_owned(),
                    )
                    .await?;
                    return Ok(None);
                }
                CryptoVerify::TransportError => {
                    self.block_for_dispatch_refusal(
                        guard,
                        claim,
                        ReleaseReasonCode::VerifyTransportError,
                        "approval consumption signature verification transport failed".to_owned(),
                    )
                    .await?;
                    return Ok(None);
                }
            }
        }
        Ok(Some(verified))
    }

    /// Verify one stored approval-consumption record cryptographically.
    ///
    /// Mirrors [`Self::verify_approval_signature`]: envelope consistency is
    /// checked first, then the signer's trusted key is resolved and the
    /// detached ML-DSA-65 signature verified under
    /// [`APPROVAL_CONSUMED_CONTEXT`].
    async fn verify_consumed_signature(
        &self,
        signing_client: &dyn SigningClient,
        key_resolver: &dyn TrustedKeyResolver,
        consumed: &ApprovalConsumed,
    ) -> Result<CryptoVerify> {
        if !consumed.signature_envelope_is_consistent() {
            return Ok(CryptoVerify::Invalid);
        }
        let public_key = match key_resolver
            .resolve(consumed.signature.signer_agent_id.as_str())
            .await
        {
            Ok(public_key) => public_key,
            Err(error) => return crypto_verify(Err(error)),
        };
        let payload = match consumed.signing_payload_bytes() {
            Ok(payload) => payload,
            Err(_source) => return Ok(CryptoVerify::Invalid),
        };
        let signature_bytes = match BASE64.decode(&consumed.signature.signature_b64) {
            Ok(signature_bytes) => signature_bytes,
            Err(_source) => return Ok(CryptoVerify::Invalid),
        };
        let outcome = signing_client
            .verify(
                APPROVAL_CONSUMED_CONTEXT,
                &payload,
                &signature_bytes,
                &public_key,
            )
            .await;
        crypto_verify(outcome)
    }

    /// Build and sign the approval-consumption record for this dispatch.
    ///
    /// The record is signed through the x0xd signing client (same pattern as
    /// approval events) so a replicated writer cannot forge or tamper
    /// consumption state undetected; [`Self::verify_consumed_signature`]
    /// re-verifies these signatures before any stored record is trusted.
    async fn signed_consumed_event(
        &self,
        signing_client: &dyn SigningClient,
        issue: &Issue,
        signer: &AgentId,
        consumed_at: &str,
    ) -> Result<ApprovalConsumed> {
        let content_hash = content_hash(issue);
        // A random component keeps nonces unique even when the binding fields
        // and timestamp repeat exactly; the signature still binds issue id,
        // content hash, and signer, so uniqueness no longer depends on input
        // variety.
        let entropy: u128 = rand::random();
        let nonce_source = format!(
            "{}:{}:{}:{}:{}:{entropy:032x}",
            issue.id, content_hash, signer, consumed_at, self.config.agent_id
        );
        let nonce = sha256_hex(nonce_source.as_bytes());
        let placeholder = SignatureEnvelope::new(
            SIGN_ALGORITHM,
            APPROVAL_CONSUMED_CONTEXT,
            "",
            "",
            "unsigned",
            self.config.agent_id.to_string(),
        );
        let mut consumed = ApprovalConsumed::new(
            issue.id.clone(),
            content_hash,
            signer.clone(),
            nonce,
            consumed_at.to_owned(),
            placeholder,
        );
        let payload = consumed.signing_payload_bytes()?;
        let response = signing_client
            .sign(APPROVAL_CONSUMED_CONTEXT, &payload)
            .await
            .map_err(|source| {
                let reason = format!("approval-consumption signing failed: {source}");
                Error::Core(if source.is_unavailable() {
                    SymphonyError::Unavailable(reason)
                } else {
                    SymphonyError::Tracker(reason)
                })
            })?;
        if response.algorithm != SIGN_ALGORITHM {
            return Err(Error::Core(SymphonyError::Tracker(format!(
                "approval-consumption sign response algorithm {} did not match {SIGN_ALGORITHM}",
                response.algorithm
            ))));
        }
        if response.context != APPROVAL_CONSUMED_CONTEXT {
            return Err(Error::Core(SymphonyError::Tracker(format!(
                "approval-consumption sign response context {} did not match {APPROVAL_CONSUMED_CONTEXT}",
                response.context
            ))));
        }
        consumed.signature = SignatureEnvelope::new(
            response.algorithm,
            response.context,
            response.public_key_b64,
            response.signature_b64,
            sha256_hex(&payload),
            response.agent_id,
        );
        Ok(consumed)
    }

    async fn block_for_dispatch_refusal(
        &self,
        guard: &mut HeldClaim<'_, T, R, W>,
        claim: &Claim,
        code: ReleaseReasonCode,
        detail: String,
    ) -> Result<()> {
        guard.cancel_heartbeat();
        let issue_id = match &claim.issue_id {
            Some(id) => id.to_string(),
            None => "(no issue)".to_owned(),
        };
        warn!(
            issue_id = issue_id.as_str(),
            reason_code = code.as_str(),
            detail = detail.as_str(),
            "network-sourced issue refused by dispatch gate"
        );
        self.block(claim, code, detail).await
    }

    async fn block(&self, claim: &Claim, code: ReleaseReasonCode, detail: String) -> Result<()> {
        let reason = ReleaseReason::new(code, detail);
        self.end_claim(claim, || self.tracker.block(claim, reason.clone()))
            .await?;
        Ok(())
    }

    /// Make the change that ends `claim`. While the tracker cannot be reached,
    /// wait for it, or for shutdown.
    ///
    /// Returns the issue instead if the claim had already ended. An earlier try
    /// may have worked although its answer was lost, or another agent may have
    /// taken over in the meantime.
    async fn end_claim<F>(&self, claim: &Claim, change: impl Fn() -> F) -> Result<Option<Issue>>
    where
        F: Future<Output = x0x_symphony_core::Result<()>>,
    {
        loop {
            let Err(refusal) = change().await else {
                return Ok(None);
            };
            let mut error = Error::from(refusal);
            if !error.is_unavailable() {
                match self.fetch_claim_issue(claim).await {
                    Err(source) if source.is_unavailable() => error = source,
                    Ok(issue) if issue.claim.as_ref().is_none_or(|now| now.by != claim.by) => {
                        warn!(issue_id = %issue.id, %error, "this agent does not hold the claim");
                        return Ok(Some(issue));
                    }
                    _ => return Err(error),
                }
            }
            if self.is_shutdown() {
                return Err(error);
            }
            self.tracker_is_away(&error);
            self.pause().await;
        }
    }

    /// Run the checks on finished work. Work that could not be checked safely
    /// has failed.
    async fn check_work(
        &self,
        issue: &Issue,
        workspace: &WorkspaceHandle,
        outcome: CompletedTurn,
    ) -> (CompletedTurn, WorkChecks) {
        if outcome.status != TurnStatus::Succeeded {
            return (outcome, WorkChecks::default());
        }
        let commands = configured_validation_commands(&self.config.validation_commands, issue);
        match WorkChecks::run(self.runner.as_ref(), workspace, &commands).await {
            Ok(checks) => (outcome, checks),
            Err(error) => {
                warn!(%error, "the work could not be checked safely");
                let failed = CompletedTurn {
                    status: TurnStatus::Failed,
                    summary: Some(error.to_string()),
                };
                (failed, WorkChecks::default())
            }
        }
    }

    fn build_success_handoff(
        &self,
        proof: &ProofRun,
        attempts: u32,
        outcome: &CompletedTurn,
        checks: WorkChecks,
    ) -> Handoff {
        let follow_ups = follow_ups_from_summary(outcome.summary.as_deref());
        let mut handoff = Handoff::new(format!(
            "runner '{}' succeeded after {attempts} attempt(s)",
            self.runner.name()
        ))
        .with_files_changed(checks.files_changed)
        .with_follow_ups(follow_ups)
        .with_proofs_dir(proof.relative_dir().to_owned());
        for result in checks.validation {
            handoff = handoff.with_validation(result);
        }
        handoff
    }

    /// Run the issue once. An error from the runner is a failed attempt: it
    /// concerns this issue, and the daemon has others to work on.
    async fn run_attempt(
        &self,
        claim: &Claim,
        guard: &mut HeldClaim<'_, T, R, W>,
        issue: &Issue,
        workspace_path: &std::path::Path,
        proof: &mut ProofRun,
    ) -> Result<AttemptOutcome> {
        let context = SessionContext::new(issue.clone(), workspace_path.to_path_buf());
        let session = match self.runner.start_session(context).await {
            Ok(session) => session,
            Err(_) if self.is_shutdown() => {
                return self.release_for_shutdown(claim, guard, proof).await;
            }
            Err(error) => return failed_attempt(issue, proof, &error.into()),
        };
        let event_writer = proof.spawn_event_writer(
            self.runner.stream_events(&session),
            workspace_path.to_path_buf(),
        );
        let prompt = Prompt::new(issue.description.clone());
        // The run-turn branch takes ownership; clone first so the shutdown
        // branch still owns a handle to stop the same runner-side session. A
        // second clone lets us clean up if the runner errors without returning
        // its session handle.
        let run_session = session.clone();
        let stop_on_error = session.clone();
        let selected = tokio::select! {
            biased;
            () = self.shutdown_signaled() => RunSelection::Shutdown(session),
            outcome = self.runner.run_turn_prompt(run_session, prompt) => {
                RunSelection::Turn(outcome)
            }
        };
        let outcome = match selected {
            RunSelection::Shutdown(session) => {
                let _ = self.stop_session(session).await;
                join_event_writer(event_writer).await?;
                return self.release_for_shutdown(claim, guard, proof).await;
            }
            RunSelection::Turn(Ok(outcome)) => outcome,
            RunSelection::Turn(Err(error)) => {
                let _ = self.stop_session(stop_on_error).await;
                join_event_writer(event_writer).await?;
                return failed_attempt(issue, proof, &error);
            }
        };
        let stopped = self.stop_session(outcome.session).await;
        join_event_writer(event_writer).await?;
        Ok(AttemptOutcome::Completed(match stopped {
            Ok(()) => CompletedTurn {
                status: outcome.status,
                summary: outcome.summary,
            },
            // Another try cannot help, but the owner has to know.
            Err(error) if outcome.status == TurnStatus::LimitReached => CompletedTurn {
                status: outcome.status,
                summary: Some(match outcome.summary {
                    Some(summary) => format!("{}. {error}", summary.trim_end_matches('.')),
                    None => error,
                }),
            },
            // Work that may still be going on has not succeeded.
            Err(error) => CompletedTurn {
                status: TurnStatus::Failed,
                summary: Some(error),
            },
        }))
    }

    async fn release_for_shutdown(
        &self,
        claim: &Claim,
        guard: &mut HeldClaim<'_, T, R, W>,
        proof: &ProofRun,
    ) -> Result<AttemptOutcome> {
        guard.cancel_heartbeat();
        self.tracker
            .release(
                claim,
                ReleaseReason::new(ReleaseReasonCode::Shutdown, "graceful shutdown"),
            )
            .await?;
        proof.finish(1, self.clock.now())?;
        Ok(AttemptOutcome::ShutdownReleased)
    }

    async fn stop_session(
        &self,
        session: x0x_symphony_core::SessionHandle,
    ) -> std::result::Result<(), String> {
        self.runner
            .stop_session(session)
            .await
            .map(drop)
            .map_err(|error| {
                warn!(%error, "runner did not stop cleanly");
                error.to_string()
            })
    }

    async fn block_if_hook_failed(
        &self,
        guard: &mut HeldClaim<'_, T, R, W>,
        claim: &Claim,
        handle: &WorkspaceHandle,
        phase: HookName,
        proof: &mut ProofRun,
    ) -> Result<bool> {
        let phase_name = phase.as_str();
        match self.run_hook_phase(claim, handle, phase).await {
            Ok(None) => Ok(false),
            Ok(Some(outcome)) if outcome.status.is_success() => {
                proof.record_hook(phase_name, hook_status_name(&outcome.status));
                Ok(false)
            }
            Ok(Some(outcome)) => {
                proof.record_hook(phase_name, hook_status_name(&outcome.status));
                self.block_for_hook_failure(
                    guard,
                    claim,
                    phase_name,
                    describe_hook_outcome(&outcome),
                )
                .await?;
                Ok(true)
            }
            Err(error) => {
                proof.record_hook(phase_name, "errored");
                self.block_for_hook_failure(guard, claim, phase_name, error.to_string())
                    .await?;
                Ok(true)
            }
        }
    }

    async fn block_for_hook_failure(
        &self,
        guard: &mut HeldClaim<'_, T, R, W>,
        claim: &Claim,
        phase_name: &str,
        detail: String,
    ) -> Result<()> {
        guard.cancel_heartbeat();
        let detail = format!("{phase_name} hook failed: {detail}");
        self.block(claim, ReleaseReasonCode::Other, detail).await
    }

    async fn warn_after_run_hook_failure(
        &self,
        claim: &Claim,
        handle: &WorkspaceHandle,
        proof: &mut ProofRun,
    ) {
        match self.run_hook_phase(claim, handle, HookName::AfterRun).await {
            Ok(None) => {}
            Ok(Some(outcome)) if outcome.status.is_success() => {
                proof.record_hook(
                    HookName::AfterRun.as_str(),
                    hook_status_name(&outcome.status),
                );
            }
            Ok(Some(outcome)) => {
                proof.record_hook(
                    HookName::AfterRun.as_str(),
                    hook_status_name(&outcome.status),
                );
                warn!(
                    issue_id = handle.issue_id.as_str(),
                    detail = %describe_hook_outcome(&outcome),
                    "after_run hook failed; preserving runner outcome"
                );
            }
            Err(error) => {
                proof.record_hook(HookName::AfterRun.as_str(), "errored");
                warn!(
                    issue_id = handle.issue_id.as_str(),
                    error = %error,
                    "after_run hook errored; preserving runner outcome"
                );
            }
        }
    }

    async fn cleanup_if_terminal(
        &self,
        claim: &Claim,
        handle: &WorkspaceHandle,
        state_name: &str,
        proof: &mut ProofRun,
    ) -> Result<()> {
        if !self
            .config
            .terminal_states
            .iter()
            .any(|state| state.as_str() == state_name)
        {
            return Ok(());
        }

        if self
            .before_remove_allows_cleanup(claim, handle, proof)
            .await
        {
            self.workspace.destroy(handle.clone()).await?;
        }
        Ok(())
    }

    async fn before_remove_allows_cleanup(
        &self,
        claim: &Claim,
        handle: &WorkspaceHandle,
        proof: &mut ProofRun,
    ) -> bool {
        match self
            .run_hook_phase(claim, handle, HookName::BeforeRemove)
            .await
        {
            Ok(None) => true,
            Ok(Some(outcome)) if outcome.status.is_success() => {
                proof.record_hook(
                    HookName::BeforeRemove.as_str(),
                    hook_status_name(&outcome.status),
                );
                true
            }
            Ok(Some(outcome)) => {
                proof.record_hook(
                    HookName::BeforeRemove.as_str(),
                    hook_status_name(&outcome.status),
                );
                warn!(
                    issue_id = handle.issue_id.as_str(),
                    detail = %describe_hook_outcome(&outcome),
                    "before_remove hook failed; preserving workspace"
                );
                false
            }
            Err(error) => {
                proof.record_hook(HookName::BeforeRemove.as_str(), "errored");
                warn!(
                    issue_id = handle.issue_id.as_str(),
                    error = %error,
                    "before_remove hook errored; preserving workspace"
                );
                false
            }
        }
    }

    async fn run_hook_phase(
        &self,
        claim: &Claim,
        handle: &WorkspaceHandle,
        phase: HookName,
    ) -> Result<Option<HookOutcome>> {
        let Some(hook) = self.config.hooks.hook(phase) else {
            return Ok(None);
        };
        let env = self.hook_env(claim, handle, hook.name.as_str());
        let outcome = self.workspace.run_hook_in(handle, &hook, &env).await?;
        Ok(Some(outcome))
    }

    fn hook_env(&self, claim: &Claim, handle: &WorkspaceHandle, phase_name: &str) -> HookEnv {
        HookEnv::new()
            .with_var("ISSUE_ID", handle.issue_id.as_str())
            .with_var("AGENT_ID", self.config.agent_id.as_str())
            .with_var("WORKSPACE_DIR", handle.path.to_string_lossy().into_owned())
            .with_var("CLAIM_ID", claim_env_id(claim))
            .with_var("HOOK_PHASE", phase_name)
    }

    /// Fetch the current issue record behind a claim.
    async fn fetch_claim_issue(&self, claim: &x0x_symphony_core::Claim) -> Result<Issue> {
        let id = claim.issue_id.clone().ok_or_else(|| Error::NotEligible {
            id: "(no issue)".to_owned(),
            reason: "claim carries no issue id".into(),
        })?;
        let issues = self.tracker.fetch_by_ids(std::slice::from_ref(&id)).await?;
        issues.into_iter().next().ok_or_else(|| Error::NotEligible {
            id: id.to_string(),
            reason: "issue behind claim not found".into(),
        })
    }

    /// Freshly claim a `todo` issue for this agent.
    pub(crate) async fn claim_issue(&self, id: &IssueId) -> Result<x0x_symphony_core::Claim> {
        self.tracker
            .claim(id, &self.config.agent_id)
            .await
            .map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::file_names;

    #[test]
    fn file_names_are_exact_and_a_cut_list_is_refused() {
        assert_eq!(file_names(""), Ok(Vec::new()));
        assert_eq!(
            file_names("b\0 a \0two\nlines\0b\0"),
            Ok([" a ", "b", "two\nlines"].map(str::to_owned).to_vec())
        );
        assert!(file_names("a\0b").is_err());
    }
}
