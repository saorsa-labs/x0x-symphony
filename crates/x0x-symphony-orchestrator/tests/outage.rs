//! What the daemon does when its tracker cannot be reached for a while.

#![cfg(test)]

use std::{
    error::Error,
    path::Path,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use async_trait::async_trait;
use futures_util::stream;
use tempfile::TempDir;
use x0x_symphony_core::{
    AgentId, Claim, EventStream, Handoff, Issue, IssueId, IssueState, PollContext, Prompt,
    ReleaseReason, Result as CoreResult, Runner, RunnerCapabilities, RunnerEvent, SessionContext,
    SessionHandle, SessionId, ShardRole, SymphonyError, Tracker, TurnOutcome, TurnStatus,
    UsageReport,
};
use x0x_symphony_orchestrator::{retry::RetryPolicy, Config, Orchestrator, SystemClock};
use x0x_symphony_workspace::{Config as WorkspaceConfig, Manager};

type TestResult = Result<(), Box<dyn Error>>;

const NOW: &str = "2026-12-26T12:00:00Z";
const AWAY: Duration = Duration::from_millis(300);

/// What goes wrong with the tracker.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Trouble {
    #[default]
    None,
    /// It cannot be reached.
    Away,
    /// It makes the next change, but its answer is lost.
    LosesReply,
    /// It goes away once it has accepted a claim.
    AwayAfterClaim,
    /// It answers, and refuses.
    Refuses,
}

#[derive(Default)]
struct State {
    trouble: Trouble,
    issues: Vec<Issue>,
    handoffs: usize,
}

#[derive(Default)]
struct ShakyTracker(Mutex<State>);

impl ShakyTracker {
    fn with(ids: &[&str]) -> Result<Arc<Self>, Box<dyn Error>> {
        let mut issues = Vec::new();
        for id in ids {
            let todo = IssueState::new("todo")?;
            issues.push(Issue::new(IssueId::new(*id)?, *id, "title", todo, NOW)?);
        }
        Ok(Arc::new(Self(Mutex::new(State {
            issues,
            ..State::default()
        }))))
    }

    fn set(&self, trouble: Trouble) {
        self.state().trouble = trouble;
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn state_of(&self, id: &str) -> String {
        let state = self.state();
        let issue = state.issues.iter().find(|issue| issue.id.as_str() == id);
        issue.map_or_else(String::new, |issue| issue.state.to_string())
    }

    fn read(&self) -> CoreResult<Vec<Issue>> {
        let state = self.state();
        match state.trouble {
            Trouble::Away => Err(SymphonyError::Unavailable("connection refused".into())),
            Trouble::Refuses => Err(SymphonyError::Tracker("401 Unauthorized".into())),
            Trouble::None | Trouble::LosesReply | Trouble::AwayAfterClaim => {
                Ok(state.issues.clone())
            }
        }
    }

    /// Change the issue `id`, which `by` must hold unless it is `None`.
    fn change(
        &self,
        id: &IssueId,
        by: Option<&AgentId>,
        to: &str,
        claim: Option<Claim>,
    ) -> CoreResult<()> {
        self.read()?;
        let mut state = self.state();
        let issue = state
            .issues
            .iter_mut()
            .find(|issue| &issue.id == id)
            .ok_or_else(|| SymphonyError::Tracker(format!("no {id}")))?;
        if issue.claim.as_ref().map(|claim| &claim.by) != by {
            return Err(SymphonyError::Tracker(format!("{id} is not yours")));
        }
        issue.state = IssueState::new(to)?;
        issue.claim = claim;
        if to == "review" {
            let by = by.map_or("", AgentId::as_str);
            issue.handoff = Some(Handoff::new("done").with_signer_agent_id(by));
            state.handoffs += 1;
        }
        if state.trouble == Trouble::AwayAfterClaim {
            state.trouble = Trouble::Away;
        }
        if state.trouble == Trouble::LosesReply {
            state.trouble = Trouble::None;
            return Err(SymphonyError::Unavailable("connection reset".into()));
        }
        Ok(())
    }

    fn end(&self, claim: &Claim, to: &str) -> CoreResult<()> {
        let id = claim.issue_id.as_ref();
        let id = id.ok_or_else(|| SymphonyError::Tracker("no issue id".into()))?;
        self.change(id, Some(&claim.by), to, None)
    }
}

#[async_trait]
impl Tracker for ShakyTracker {
    async fn fetch_candidates(&self, ctx: &PollContext) -> CoreResult<Vec<Issue>> {
        let mut issues = self.read()?;
        issues.retain(|issue| ctx.active_states.contains(&issue.state));
        Ok(issues)
    }
    async fn fetch_by_ids(&self, ids: &[IssueId]) -> CoreResult<Vec<Issue>> {
        let mut issues = self.read()?;
        issues.retain(|issue| ids.contains(&issue.id));
        Ok(issues)
    }
    async fn fetch_claimed(&self, _agent: Option<&AgentId>) -> CoreResult<Vec<Issue>> {
        let mut issues = self.read()?;
        issues.retain(|issue| issue.claim.is_some());
        Ok(issues)
    }
    async fn claim(&self, id: &IssueId, agent: &AgentId) -> CoreResult<Claim> {
        let now = chrono::Utc::now().to_rfc3339();
        let claim = Claim::new(Some(id.clone()), agent.clone(), now, ShardRole::ManualM1);
        self.change(id, None, "in_progress", Some(claim.clone()))?;
        Ok(claim)
    }
    async fn heartbeat(&self, _claim: &Claim) -> CoreResult<()> {
        self.read().map(drop)
    }
    async fn release(&self, claim: &Claim, _reason: ReleaseReason) -> CoreResult<()> {
        self.end(claim, "todo")
    }
    async fn handoff(&self, claim: &Claim, _handoff: Handoff) -> CoreResult<()> {
        self.end(claim, "review")
    }
    async fn block(&self, claim: &Claim, _reason: ReleaseReason) -> CoreResult<()> {
        self.end(claim, "blocked")
    }
}

/// During its first turn the tracker gets into `trouble`.
struct TroubledRunner {
    tracker: Arc<ShakyTracker>,
    trouble: Trouble,
    result: TurnStatus,
    /// While the tracker is away, this agent takes the issue over and brings it
    /// to this state.
    taken_over: Option<(AgentId, &'static str)>,
    turns: Mutex<Vec<String>>,
    /// Issues whose work was handed over.
    done: Mutex<Vec<String>>,
}

impl TroubledRunner {
    fn new(tracker: &Arc<ShakyTracker>, trouble: Trouble) -> Self {
        Self {
            tracker: Arc::clone(tracker),
            trouble,
            result: TurnStatus::Succeeded,
            taken_over: None,
            turns: Mutex::default(),
            done: Mutex::default(),
        }
    }

    fn done(&self) -> Vec<String> {
        self.done
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn turns(&self) -> Vec<String> {
        self.turns
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

#[async_trait]
impl Runner for TroubledRunner {
    fn name(&self) -> &'static str {
        "troubled"
    }
    fn capabilities(&self) -> &RunnerCapabilities {
        static CAPS: std::sync::OnceLock<RunnerCapabilities> = std::sync::OnceLock::new();
        CAPS.get_or_init(|| RunnerCapabilities::new("troubled"))
    }
    async fn start_session(&self, ctx: SessionContext) -> CoreResult<SessionHandle> {
        let id = SessionId::new(ctx.issue.id.to_string());
        Ok(SessionHandle::new(id, ctx.workspace_path, NOW))
    }
    async fn run_turn(&self, session: &mut SessionHandle, _: Prompt) -> CoreResult<TurnOutcome> {
        let first = {
            let mut turns = self.turns.lock().unwrap_or_else(PoisonError::into_inner);
            turns.push(session.id.as_str().to_owned());
            turns.len() == 1
        };
        std::fs::write(session.workspace_path.join("work.txt"), "done")?;
        if first {
            self.tracker.set(self.trouble);
            if self.trouble == Trouble::Away {
                let (tracker, taken_over) = (Arc::clone(&self.tracker), self.taken_over.clone());
                tokio::spawn(async move {
                    tokio::time::sleep(AWAY).await;
                    let mut state = tracker.state();
                    if let (Some((agent, to)), Some(issue)) = (taken_over, state.issues.first_mut())
                    {
                        issue.state = IssueState::new(to)?;
                        if to == "review" {
                            issue.claim = None;
                            issue.handoff =
                                Some(Handoff::new("done").with_signer_agent_id(agent.as_str()));
                        } else if let Some(claim) = &mut issue.claim {
                            claim.by = agent;
                        }
                    }
                    state.trouble = Trouble::None;
                    CoreResult::Ok(())
                });
            }
        }
        Ok(TurnOutcome::new(self.result.clone(), UsageReport::new()))
    }
    fn stream_events(&self, _: &SessionHandle) -> EventStream {
        Box::pin(stream::empty::<RunnerEvent>())
    }
    async fn stop_session(&self, _: SessionHandle) -> CoreResult<UsageReport> {
        Ok(UsageReport::new())
    }
    async fn job_done(&self, issue: &IssueId) {
        let mut done = self.done.lock().unwrap_or_else(PoisonError::into_inner);
        done.push(issue.to_string());
    }
}

type Daemon = Orchestrator<ShakyTracker, TroubledRunner, Manager>;

fn daemon(
    dir: &Path,
    tracker: &Arc<ShakyTracker>,
    runner: &Arc<TroubledRunner>,
) -> Result<Daemon, Box<dyn Error>> {
    let retry = RetryPolicy::new(Duration::from_millis(1), Duration::from_millis(1), 1);
    let config = Config::builder(AgentId::new("agent-a")?)
        .active_states(vec![IssueState::new("todo")?])
        // The workspace of a finished issue is deleted.
        .terminal_states(vec![IssueState::new("review")?])
        .polling_interval(Duration::from_millis(10))
        .retry(retry)
        .proofs_dir(dir.join("proofs"))
        .build();
    Ok(Orchestrator::new(
        Arc::clone(tracker),
        Arc::clone(runner),
        Arc::new(Manager::new(WorkspaceConfig::new(dir.join("work")))?),
        Arc::new(SystemClock),
        config,
    ))
}

/// Run `daemon` until `done`. The daemon must not end before that.
async fn run_until(daemon: &Daemon, done: impl Fn() -> bool) {
    let watch = async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::select! {
        ended = daemon.run() => panic!("the daemon's work ended: {ended:?}"),
        () = watch => {}
        () = tokio::time::sleep(Duration::from_secs(30)) => panic!("stuck"),
    }
}

#[tokio::test]
async fn work_that_has_not_started_waits_for_the_tracker() -> TestResult {
    for trouble in [Trouble::Away, Trouble::AwayAfterClaim, Trouble::LosesReply] {
        let dir = TempDir::new()?;
        let tracker = ShakyTracker::with(&["XSY-1"])?;
        tracker.set(trouble);
        let runner = Arc::new(TroubledRunner::new(&tracker, Trouble::None));
        let back = Arc::clone(&tracker);
        tokio::spawn(async move {
            tokio::time::sleep(AWAY).await;
            back.set(Trouble::None);
        });
        run_until(&daemon(dir.path(), &tracker, &runner)?, || {
            tracker.state_of("XSY-1") == "review"
        })
        .await;
        assert_eq!(runner.turns(), ["XSY-1"]);
    }
    Ok(())
}

#[tokio::test]
async fn an_old_claim_is_cleared_once_the_tracker_is_back() -> TestResult {
    let dir = TempDir::new()?;
    let tracker = ShakyTracker::with(&["XSY-1"])?;
    let id = IssueId::new("XSY-1")?;
    let me = AgentId::new("agent-a")?;
    let old = Claim::new(
        Some(id.clone()),
        me,
        "2020-01-01T00:00:00Z",
        ShardRole::ManualM1,
    );
    tracker.change(&id, None, "in_progress", Some(old))?;
    tracker.set(Trouble::Away);
    let runner = Arc::new(TroubledRunner::new(&tracker, Trouble::None));
    let back = Arc::clone(&tracker);
    tokio::spawn(async move {
        tokio::time::sleep(AWAY).await;
        back.set(Trouble::None);
    });
    run_until(&daemon(dir.path(), &tracker, &runner)?, || {
        tracker.state_of("XSY-1") == "review"
    })
    .await;
    Ok(())
}

#[tokio::test]
async fn finished_work_is_kept_until_the_tracker_is_back() -> TestResult {
    for (result, end) in [
        (TurnStatus::Succeeded, "review"),
        (TurnStatus::Failed, "blocked"),
    ] {
        let dir = TempDir::new()?;
        let tracker = ShakyTracker::with(&["XSY-1", "XSY-2"])?;
        let runner = Arc::new(TroubledRunner {
            result,
            ..TroubledRunner::new(&tracker, Trouble::Away)
        });
        run_until(&daemon(dir.path(), &tracker, &runner)?, || {
            tracker.state_of("XSY-2") == end
        })
        .await;
        assert_eq!(tracker.state_of("XSY-1"), end);
        assert_eq!(runner.turns(), ["XSY-1", "XSY-2"], "work was done twice");
    }
    Ok(())
}

#[tokio::test]
async fn a_change_whose_answer_was_lost_is_not_made_twice() -> TestResult {
    let dir = TempDir::new()?;
    let tracker = ShakyTracker::with(&["XSY-1", "XSY-2"])?;
    let runner = Arc::new(TroubledRunner::new(&tracker, Trouble::LosesReply));
    run_until(&daemon(dir.path(), &tracker, &runner)?, || {
        tracker.state_of("XSY-2") == "review"
    })
    .await;
    assert_eq!(tracker.state_of("XSY-1"), "review");
    assert_eq!(tracker.state().handoffs, 2);
    assert_eq!(runner.done()[0], "XSY-1");
    assert!(
        !dir.path().join("work/XSY-1").exists(),
        "it was handed over"
    );
    Ok(())
}

#[tokio::test]
async fn work_on_an_issue_that_someone_else_took_over_is_kept_here() -> TestResult {
    for to in ["in_progress", "review"] {
        let dir = TempDir::new()?;
        let tracker = ShakyTracker::with(&["XSY-1", "XSY-2"])?;
        let runner = Arc::new(TroubledRunner {
            taken_over: Some((AgentId::new("agent-b")?, to)),
            ..TroubledRunner::new(&tracker, Trouble::Away)
        });
        run_until(&daemon(dir.path(), &tracker, &runner)?, || {
            tracker.state_of("XSY-2") == "review"
        })
        .await;
        assert_eq!(tracker.state_of("XSY-1"), to);
        assert_eq!(tracker.state().handoffs, 1);
        assert!(!runner.done().contains(&"XSY-1".to_owned()));
        assert!(dir.path().join("work/XSY-1/work.txt").exists());
    }
    Ok(())
}

#[tokio::test]
async fn a_tracker_that_refuses_still_ends_the_daemon() -> TestResult {
    let dir = TempDir::new()?;
    let tracker = ShakyTracker::with(&["XSY-1"])?;
    let runner = Arc::new(TroubledRunner::new(&tracker, Trouble::Refuses));
    let daemon = daemon(dir.path(), &tracker, &runner)?;
    let ended = tokio::time::timeout(Duration::from_secs(30), daemon.run()).await?;
    assert!(ended.is_err_and(|error| error.to_string().contains("401")));
    Ok(())
}

#[tokio::test]
async fn shutdown_does_not_wait_for_the_tracker() -> TestResult {
    let dir = TempDir::new()?;
    let tracker = ShakyTracker::with(&["XSY-1"])?;
    tracker.set(Trouble::AwayAfterClaim);
    let runner = Arc::new(TroubledRunner::new(&tracker, Trouble::None));
    let daemon = daemon(dir.path(), &tracker, &runner)?;
    let stop = async {
        while tracker.state_of("XSY-1") != "in_progress" {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        daemon.shutdown().await;
    };
    let both = async { tokio::join!(daemon.run(), stop) };
    let (ended, ()) = tokio::time::timeout(Duration::from_secs(30), both).await?;
    ended?;
    Ok(())
}
