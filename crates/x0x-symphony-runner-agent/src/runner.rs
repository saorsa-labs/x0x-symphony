//! The [`Runner`] for agents.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, MutexGuard, PoisonError,
    },
    time::Instant,
};

use async_trait::async_trait;
use futures_util::stream;
use saorsa_sandbox::StopReport;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tokio::{
    sync::{mpsc, watch, Mutex as AsyncMutex},
    task::AbortHandle,
};
use x0x_symphony_core::{
    CheckOutcome, EventStream, IssueId, Prompt, Runner, RunnerCapabilities, RunnerEvent,
    RunnerEventKind, SessionContext, SessionHandle, SessionId, SymphonyError, TurnOutcome,
    TurnStatus, UsageReport,
};
use x0x_symphony_runner_shell::{
    events::{BoundedEventQueue, SharedReceiverStream},
    EventOverflowPolicy,
};

use crate::{
    borrowing::Borrowing,
    check,
    config::{AgentSpec, AgentsConfig},
    permission::{AllowedKinds, Decider},
    session::{check_ready, Record, Session},
    terms::{jobs_folder, Meter},
    Error, Result,
};

const EVENTS_KEPT: usize = 1024;
const EVENTS_WARNING: usize = 768;

/// Runs one configured agent, always in a strict sandbox.
pub struct AgentRunner {
    name: String,
    agent: Arc<AgentSpec>,
    tool_folders: Vec<PathBuf>,
    /// Where it is written down what each job has used.
    jobs: PathBuf,
    decider: Arc<dyn Decider>,
    borrowing: Option<Borrowing>,
    capabilities: RunnerCapabilities,
    sessions: Mutex<BTreeMap<SessionId, Arc<Entry>>>,
    next: AtomicU64,
}

type EventReceiver = Arc<Mutex<mpsc::Receiver<RunnerEvent>>>;

struct Entry {
    session: AsyncMutex<Option<Session>>,
    /// Ends a running turn, so that a stop never waits for one.
    cancel: watch::Sender<bool>,
    /// Cut the ways out at once, before the turn has noticed.
    cutters: Vec<AbortHandle>,
    record: Record,
    events: Mutex<Option<EventReceiver>>,
    usage: Mutex<UsageReport>,
}

impl AgentRunner {
    /// Runner for the agent that a workflow's `runner:` block names. What jobs
    /// use is counted in the owner's `data_dir`.
    ///
    /// # Errors
    ///
    /// Returns an error when the agent is unknown or the workflow asks for
    /// more than the owner allows.
    pub fn for_workflow(
        config: &AgentsConfig,
        runner: &serde_json::Value,
        data_dir: &Path,
    ) -> Result<Self> {
        let (name, agent) = config.for_workflow(runner)?;
        let tool_folders = config.tool_folders.clone();
        Ok(Self::new(name, agent, tool_folders, data_dir))
    }

    /// Runner for one agent.
    #[must_use]
    pub fn new(
        name: String,
        agent: AgentSpec,
        tool_folders: Vec<PathBuf>,
        data_dir: &Path,
    ) -> Self {
        let mut capabilities = RunnerCapabilities::new("agent")
            .with_label(name.clone())
            .with_preset(name.clone())
            .with_structured_events();
        capabilities.command = agent.programs.first().cloned();
        Self {
            name,
            decider: Arc::new(AllowedKinds(agent.permissions.clone())),
            agent: Arc::new(agent),
            borrowing: None,
            tool_folders,
            jobs: jobs_folder(data_dir),
            capabilities,
            sessions: Mutex::default(),
            next: AtomicU64::new(1),
        }
    }

    /// Let something else answer permission requests.
    #[must_use]
    pub fn with_decider(mut self, decider: Arc<dyn Decider>) -> Self {
        self.decider = decider;
        self
    }

    /// Let the agent use the models that friends lend. Without this, jobs that
    /// need one wait.
    #[must_use]
    pub fn with_borrowing(mut self, borrowing: Option<Borrowing>) -> Self {
        self.borrowing = borrowing;
        self
    }

    /// Passwords and keys that are not real, so that a borrowed model may see
    /// them.
    #[must_use]
    pub fn with_made_up_keys(mut self, keys: BTreeSet<String>) -> Self {
        if let Some(model) = &mut Arc::make_mut(&mut self.agent).model {
            model.made_up_keys = keys;
        }
        self
    }

    /// The name of the borrowed model that the agent uses, if it does.
    #[must_use]
    pub fn loan(&self) -> Option<&str> {
        self.agent.loan()
    }

    /// The passwords and keys that a borrowed model may see.
    #[must_use]
    pub fn made_up_keys(&self) -> Option<&BTreeSet<String>> {
        self.agent.model.as_ref().map(|model| &model.made_up_keys)
    }

    /// Check that a job could start: sandbox, model and program are there.
    ///
    /// # Errors
    ///
    /// Returns an error that says what is missing.
    pub fn check_ready(&self) -> Result<()> {
        check_ready(&self.name, &self.agent).map(drop)
    }

    /// Name of the agent this runner uses.
    #[must_use]
    pub fn agent_name(&self) -> &str {
        &self.name
    }

    /// Stop a session and say whether everything is really gone.
    ///
    /// # Errors
    ///
    /// Returns an error when there is no such session.
    pub async fn stop(&self, id: &SessionId) -> Result<StopReport> {
        Ok(self.remove(id)?.stop().await)
    }

    /// In one step, so that only one caller can stop a session and learn how
    /// it went.
    fn remove(&self, id: &SessionId) -> Result<Arc<Entry>> {
        lock(&self.sessions)
            .remove(id)
            .ok_or_else(|| Error::UnknownSession(id.as_str().to_owned()))
    }

    fn entry(&self, id: &SessionId) -> Result<Arc<Entry>> {
        lock(&self.sessions)
            .get(id)
            .cloned()
            .ok_or_else(|| Error::UnknownSession(id.as_str().to_owned()))
    }

    async fn turn(&self, id: &SessionId, prompt: &Prompt) -> Result<TurnOutcome> {
        let entry = self.entry(id)?;
        let started = Instant::now();
        let mut cancel = entry.cancel.subscribe();
        let end = {
            let mut session = entry.session.lock().await;
            let session = session
                .as_mut()
                .ok_or_else(|| Error::UnknownSession(id.as_str().to_owned()))?;
            session
                .turn(prompt.as_str(), &self.decider, &mut cancel)
                .await
        };
        let end = end.inspect_err(|error| {
            entry
                .record
                .event(RunnerEventKind::Error, error.to_string());
        })?;
        let mut usage = end.usage;
        usage.duration_ms = Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
        *lock(&entry.usage) = usage.clone();
        if matches!(
            end.status,
            TurnStatus::Failed | TurnStatus::TimedOut | TurnStatus::LimitReached
        ) {
            // Only errors are saved with the proof, and the owner needs the reason.
            entry
                .record
                .event(RunnerEventKind::Error, end.summary.clone());
        }
        entry
            .record
            .event(RunnerEventKind::TurnCompleted, end.summary.clone());
        Ok(TurnOutcome::new(end.status, usage).with_summary(end.summary))
    }
}

impl Entry {
    async fn stop(&self) -> StopReport {
        for cutter in &self.cutters {
            cutter.abort();
        }
        self.cancel.send_replace(true);
        let session = self.session.lock().await.take();
        match session {
            Some(session) => session.stop().await,
            None => StopReport::NotConfirmed {
                reason: "it was already being stopped".to_owned(),
            },
        }
    }
}

#[async_trait]
impl Runner for AgentRunner {
    fn name(&self) -> &'static str {
        "agent"
    }

    fn capabilities(&self) -> &RunnerCapabilities {
        &self.capabilities
    }

    async fn start_session(&self, ctx: SessionContext) -> x0x_symphony_core::Result<SessionHandle> {
        if !ctx.env_allowlist.is_empty() {
            return Err(
                Error::config("env", "an agent's environment is set in agents.yaml only").into(),
            );
        }
        let (queue, receiver) =
            BoundedEventQueue::new(EVENTS_KEPT, EVENTS_WARNING, EventOverflowPolicy::DropOldest);
        let record = Record(queue);
        let meter = Meter::open(&self.jobs, ctx.issue.id.as_str(), self.agent.job)
            .map_err(SymphonyError::from)?;
        let session = Session::start(
            &self.name,
            Arc::clone(&self.agent),
            &self.tool_folders,
            &ctx.workspace_path,
            record.clone(),
            meter,
            self.borrowing.as_ref(),
        )
        .await
        .map_err(SymphonyError::from)?;
        record.event(RunnerEventKind::SessionStarted, self.name.clone());
        let id = SessionId::new(format!(
            "agent-{}",
            self.next.fetch_add(1, Ordering::Relaxed)
        ));
        let cutters = session.cutters();
        let entry = Entry {
            cutters,
            session: AsyncMutex::new(Some(session)),
            cancel: watch::channel(false).0,
            record,
            events: Mutex::new(Some(receiver)),
            usage: Mutex::default(),
        };
        lock(&self.sessions).insert(id.clone(), Arc::new(entry));
        let now = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_default();
        Ok(SessionHandle::new(id, ctx.workspace_path, now))
    }

    async fn run_turn(
        &self,
        sess: &mut SessionHandle,
        prompt: Prompt,
    ) -> x0x_symphony_core::Result<TurnOutcome> {
        self.turn(&sess.id, &prompt)
            .await
            .map_err(SymphonyError::from)
    }

    fn stream_events(&self, sess: &SessionHandle) -> EventStream {
        let receiver = self
            .entry(&sess.id)
            .ok()
            .and_then(|entry| lock(&entry.events).take());
        match receiver {
            Some(receiver) => Box::pin(SharedReceiverStream::new(receiver)),
            None => Box::pin(stream::empty()),
        }
    }

    async fn run_check(
        &self,
        workspace: &Path,
        command: &[String],
        limit: std::time::Duration,
    ) -> x0x_symphony_core::Result<Option<CheckOutcome>> {
        let loans = self.borrowing.as_ref().map(Borrowing::file);
        let (agent, folders) = (&self.agent, &self.tool_folders);
        check::run(agent, folders, workspace, command, limit, loans.as_deref())
            .await
            .map(Some)
            .map_err(SymphonyError::from)
    }

    async fn job_done(&self, issue: &IssueId) {
        Meter::forget(&self.jobs, issue.as_str());
    }

    async fn stop_session(&self, sess: SessionHandle) -> x0x_symphony_core::Result<UsageReport> {
        let entry = self.remove(&sess.id).map_err(SymphonyError::from)?;
        let report = entry.stop().await;
        let usage = lock(&entry.usage).clone();
        match report {
            StopReport::Confirmed { .. } => Ok(usage),
            StopReport::NotConfirmed { reason } => Err(SymphonyError::Runner(format!(
                "stop not confirmed, something may still be running: {reason}"
            ))),
        }
    }
}

/// The data behind these locks is valid at every step, so a panic elsewhere
/// is no reason to leave an agent running.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
