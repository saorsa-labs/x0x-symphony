//! One agent, its sandbox and its two ways out.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::ExitStatus,
    sync::Arc,
    time::{Duration, Instant},
};

use saorsa_sandbox::{CommandPlan, ConfinedChild, StopReport, StrictPolicy};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::{ChildStderr, ChildStdin, ChildStdout},
    sync::watch,
    task::{AbortHandle, JoinHandle},
    time::{sleep, timeout},
};
use x0x_symphony_core::{RunnerEvent, RunnerEventKind, TurnStatus, UsageReport};
use x0x_symphony_runner_shell::events::BoundedEventQueue;

use crate::{
    acp::{short, Acp, TurnEnd},
    borrowing::{Borrowing, Route},
    config::{AgentSpec, Listen, Protocol},
    discover::{find_program, Program},
    egress::Egress,
    gateway::Gateway,
    output::{Format, Lines, OutputSpec, Tail},
    permission::Decider,
    terms::{Clock, Meter},
    Error, Result,
};

const START_LIMIT: Duration = Duration::from_mins(1);
const HELPER_INTERVAL: Duration = Duration::from_secs(2);
const EXIT_INTERVAL: Duration = Duration::from_millis(100);
/// Time to exit after closing its output.
const EXIT_LIMIT: Duration = Duration::from_secs(10);
/// Time to read what is left in the pipe after the agent has exited.
pub(crate) const LAST_WORDS: Duration = Duration::from_secs(1);
const SYSTEM_PATH: &[&str] = &["/usr/bin", "/bin", "/usr/sbin", "/sbin"];

/// Where a session writes down what happens.
#[derive(Clone)]
pub(crate) struct Record(pub(crate) BoundedEventQueue);

impl Record {
    pub(crate) fn text(&self, text: &str) {
        self.0
            .send(RunnerEvent::new(RunnerEventKind::Stdout).with_message(text));
    }

    pub(crate) fn activity(&self, what: &Value) {
        self.0
            .send(RunnerEvent::new(RunnerEventKind::Activity).with_message(what.to_string()));
    }

    pub(crate) fn event(&self, kind: RunnerEventKind, message: impl Into<String>) {
        self.0.send(RunnerEvent::new(kind).with_message(message));
    }
}

/// Everything needed to start the agent, and what is running now.
pub(crate) struct Session {
    agent: Arc<AgentSpec>,
    policy: StrictPolicy,
    plan: CommandPlan,
    /// What turns after one that went well add to the arguments.
    later_args: Vec<String>,
    home: PrivateHome,
    gateway: Option<Gateway>,
    /// The way to a borrowed model, open as long as this session.
    route: Option<Route>,
    egress: Option<Egress>,
    record: Record,
    meter: Arc<Meter>,
    /// Counts the job's time for as long as this session exists.
    _clock: Clock,
    running: Option<Running>,
    /// Why an earlier stop could not be confirmed. Later ones cannot either.
    doubt: Option<String>,
    /// Set when no further turn may start.
    /// The agent attacked its watcher. No other reason may hide that.
    tampered: bool,
    over: bool,
}

struct Running {
    child: ConfinedChild,
    /// Passes on what the agent writes to standard error.
    errors: JoinHandle<()>,
    talk: Option<Talk>,
}

/// The agent's streams, in the shape its protocol needs.
enum Talk {
    Acp(Box<Acp<ChildStdout, ChildStdin>>),
    Lines {
        output: ChildStdout,
        /// Taken and closed when the prompt has been written.
        input: Option<ChildStdin>,
    },
}

/// Why a turn ended before the agent finished it.
enum Interruption {
    Cancelled,
    TimedOut,
    SignIn(String),
    LimitReached(String),
    HelperGone,
}

impl Session {
    /// Prepare the sandbox, open the ways out and, for ACP, start the agent.
    pub(crate) async fn start(
        name: &str,
        agent: Arc<AgentSpec>,
        tool_folders: &[PathBuf],
        workspace: &Path,
        record: Record,
        meter: Arc<Meter>,
        borrowing: Option<&Borrowing>,
    ) -> Result<Self> {
        let program = check_ready(name, &agent)?;
        let (agent, route) = match agent.loan() {
            Some(loan) => {
                let route = borrow(loan, borrowing, &meter).await?;
                let mut agent = AgentSpec::clone(&agent);
                agent.model = agent.model.map(|wanted| route.model(wanted.made_up_keys));
                (Arc::new(agent), Some(route))
            }
            None => (agent, None),
        };
        let workspace =
            std::fs::canonicalize(workspace).map_err(|source| Error::io(workspace, source))?;
        let home = PrivateHome::create()?;
        let home_path = home.path().to_owned();

        let mut policy = sandbox_for(&agent, Some(&program), tool_folders, &workspace, &home_path)?;
        let gateway = open_gateway(&agent, &record, &meter).await?;
        let egress = open_egress(&agent, &record).await?;
        if let Some(borrowing) = borrowing {
            policy = policy.secret(&borrowing.file())?;
        }
        if agent.listen == Listen::Allow {
            policy = policy.listen();
        }
        if let Some(gateway) = &gateway {
            policy = policy.loopback_port(gateway.door.port());
        }
        if let Some(egress) = &egress {
            policy = policy.loopback_port(egress.door.port());
        }

        let mut fill = Fill(vec![
            ("{home}", home_path.display().to_string()),
            ("{workspace}", workspace.display().to_string()),
        ]);
        if let (Some(gateway), Some(model)) = (&gateway, &agent.model) {
            fill.0.extend([
                ("{gateway_url}", gateway.url()),
                ("{gateway_token}", gateway.token.clone()),
                ("{model_url}", model.url.clone()),
                ("{model_id}", model.id.clone()),
            ]);
        }
        fill.check()?;
        for (file, text) in &agent.home_files {
            write_private(&home_path.join(file), &fill.apply(text))?;
        }

        let mut env = environment(Some(&program), tool_folders, &home_path)?;
        if let Some(egress) = &egress {
            for key in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
                env.insert(key.to_owned(), egress.url.clone());
            }
        }
        for (key, value) in &agent.env {
            env.insert(key.clone(), fill.apply(value));
        }
        let fill_all = |args: &[String]| args.iter().map(|arg| fill.apply(arg)).collect();
        let args = fill_all(&agent.args);
        let later_args = fill_all(&agent.later_args);
        let plan = CommandPlan::new(program.path.display().to_string(), args, workspace, env);

        let mut terms = job_terms(&agent, &meter);
        if let Some(route) = &route {
            terms["lent_by"] = json!(route.lender());
        }
        record.activity(&terms);
        let mut session = Self {
            _clock: meter.start(),
            meter,
            agent,
            policy,
            plan,
            later_args,
            home,
            gateway,
            route,
            egress,
            record,
            running: None,
            doubt: None,
            tampered: false,
            over: false,
        };
        if session.agent.protocol == Protocol::Acp {
            session.launch().await?;
            if let Err(error) = session.connect().await {
                session.over = true;
                session.ask_lender().await;
                let reached = session.meter.reached.borrow().clone();
                let error = reached.map_or(error, Error::LimitReached);
                // What may still be running matters more than why.
                return Err(match session.stop().await {
                    StopReport::Confirmed { .. } => error,
                    StopReport::NotConfirmed { reason } => Error::Protocol(format!(
                        "{error}; stop not confirmed, something may still be running: {reason}"
                    )),
                });
            }
        }
        Ok(session)
    }

    async fn launch(&mut self) -> Result<()> {
        // A borrowed model can be given back before the agent has begun.
        if let Some(why) = self.meter.reached.borrow().clone() {
            return Err(Error::LimitReached(why));
        }
        let mut child = ConfinedChild::launch(&self.policy, &self.plan, self.home.path()).await?;
        let streams = child.child();
        let (Some(input), Some(output), Some(errors)) = (
            streams.stdin.take(),
            streams.stdout.take(),
            streams.stderr.take(),
        ) else {
            return Err(Error::Protocol("its streams are missing".to_owned()));
        };
        let errors = tokio::spawn(pass_on_errors(errors, self.record.clone()));
        self.running = Some(Running {
            child,
            errors,
            talk: Some(Talk::Lines {
                output,
                input: Some(input),
            }),
        });
        Ok(())
    }

    async fn connect(&mut self) -> Result<()> {
        let workspace = self.plan.cwd.display().to_string();
        let model = self.agent.model.as_ref().map(|model| model.id.as_str());
        let model = model.filter(|_| self.agent.choose_model);
        let Some(running) = &mut self.running else {
            return Err(Error::Protocol("it is not running".to_owned()));
        };
        if let Some(Talk::Lines {
            output,
            input: Some(input),
        }) = running.talk.take()
        {
            let mut reached = self.meter.reached.subscribe();
            let stopped = async { drop(reached.wait_for(Option::is_some).await) };
            let connecting = timeout(START_LIMIT, Acp::connect(output, input, &workspace, model));
            let acp = tokio::select! {
                biased;
                () = stopped => return Err(Error::Protocol("it was stopped".to_owned())),
                acp = connecting => acp.map_err(|_elapsed| {
                    Error::Protocol("it was not ready within a minute".to_owned())
                })??,
            };
            running.talk = Some(Talk::Acp(Box::new(acp)));
        }
        Ok(())
    }

    /// Run one turn. Anything but a normal end also stops the agent.
    pub(crate) async fn turn(
        &mut self,
        prompt: &str,
        decider: &Arc<dyn Decider>,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<TurnEnd> {
        if self.agent.protocol == Protocol::Lines && !self.over {
            // Still there if the last turn was dropped half way.
            self.stop_agent().await;
        }
        if self.over {
            return Err(Error::Protocol("it has already stopped".to_owned()));
        }
        if self.agent.protocol == Protocol::Lines {
            self.launch().await?;
        }
        if let Some(gateway) = &self.gateway {
            gateway.last_answer.send_replace(None);
        }
        let limit = self.agent.turn_timeout();
        let mut sign_in = self
            .gateway
            .as_ref()
            .map(|gateway| gateway.sign_in_problem.subscribe());
        let mut reached = self.meter.reached.subscribe();
        let Some(Running {
            child,
            talk: Some(talk),
            ..
        }) = &mut self.running
        else {
            return Err(Error::Protocol("it has already stopped".to_owned()));
        };
        let (exited, mut has_exited) = watch::channel(false);
        let work = async {
            match talk {
                Talk::Acp(acp) => acp.turn(prompt, decider, &self.record).await,
                Talk::Lines { output, input } => {
                    run_lines(
                        output,
                        input,
                        prompt,
                        &self.agent.output,
                        &self.record,
                        &mut has_exited,
                    )
                    .await
                }
            }
        };
        let ended = tokio::select! {
            biased;
            why = interrupted(child, cancel, sign_in.as_mut(), &mut reached, &exited, limit) => Err(why),
            result = work => Ok(result),
        };
        let end = match ended {
            Ok(end) => self.check_end(end).await,
            Err(why) => Ok(self.interrupt(why)),
        };
        let end = self.explain_missing_model(end);
        let went_wrong = end.as_ref().map_or(true, |end| {
            matches!(end.status, TurnStatus::Failed | TurnStatus::TimedOut)
        });
        if went_wrong {
            self.ask_lender().await;
        }
        let end = self.explain_limit(end);
        self.finish_turn(end).await
    }

    /// An agent that is refused more may give up by itself, for reasons of its
    /// own.
    fn explain_limit(&mut self, end: Result<TurnEnd>) -> Result<TurnEnd> {
        let Some(why) = self.meter.reached.borrow().clone() else {
            return end;
        };
        if end
            .as_ref()
            .is_ok_and(|end| end.status == TurnStatus::Succeeded)
        {
            return end;
        }
        if self.tampered {
            return end;
        }
        Ok(self.interrupt(Interruption::LimitReached(why)))
    }

    /// A lender's machine may go to sleep in the middle of a job. Then the job
    /// waits, and has not failed. Call it when something went wrong: the agent
    /// may have given up before its request was answered, so only the lender
    /// can tell.
    async fn ask_lender(&self) {
        let Some(route) = &self.route else {
            return;
        };
        if self.tampered || self.meter.reached.borrow().is_some() {
            return;
        }
        if self.over {
            // The agent may still run, and this can take a while.
            for way_out in self.cutters() {
                way_out.abort();
            }
        }
        let gateway = self.gateway.as_ref();
        let last = gateway.and_then(|gateway| *gateway.last_answer.borrow());
        let unanswered = last.filter(|status| {
            status.is_server_error() || *status == reqwest::StatusCode::TOO_MANY_REQUESTS
        });
        let why = route.problem().await.or_else(|| {
            let status = unanswered?;
            Some(format!(
                "the lender is there, but the borrowed model did not answer ({status})"
            ))
        });
        if let Some(why) = why {
            self.meter.wait(why);
        }
    }

    /// Agents rarely say why their model did not answer. The gateway may know.
    fn explain_missing_model(&self, end: Result<TurnEnd>) -> Result<TurnEnd> {
        // Taken, so that it cannot explain a later turn.
        let problem = self
            .gateway
            .as_ref()
            .and_then(|gateway| gateway.model_problem.send_replace(None));
        let Some(problem) = problem else {
            return end;
        };
        let mut end = end.unwrap_or_else(|error| TurnEnd {
            status: TurnStatus::Failed,
            summary: error.to_string(),
            usage: UsageReport::new(),
        });
        if matches!(end.status, TurnStatus::Failed | TurnStatus::TimedOut) {
            end.summary = format!("{problem}. The agent's turn ended with: {}", end.summary);
        }
        Ok(end)
    }

    /// Look again at a turn that the agent says has ended.
    async fn check_end(&mut self, end: Result<TurnEnd>) -> Result<TurnEnd> {
        let mut end = end?;
        let mut watched = true;
        if let Some(running) = &mut self.running {
            if self.agent.protocol == Protocol::Lines {
                let status = timeout(EXIT_LIMIT, running.child.child().wait()).await;
                end = with_exit(end, status.ok().and_then(std::result::Result::ok));
            } else {
                watched = running.child.helper_answers().await;
            }
        }
        // Some agents print the error and say that all went well.
        let failure = self
            .gateway
            .as_ref()
            .and_then(|gateway| *gateway.last_answer.borrow())
            .filter(|status| !status.is_success());
        if let (Some(status), TurnStatus::Succeeded) = (failure, &end.status) {
            end.status = TurnStatus::Failed;
            end.summary = format!(
                "the agent's last request to its model failed ({status}). {}",
                end.summary
            );
        }
        // The gateway may have learnt it only from this turn's last request.
        let sign_in = self
            .gateway
            .as_ref()
            .and_then(|gateway| gateway.sign_in_problem.borrow().clone());
        let why = match sign_in {
            _ if !watched => Interruption::HelperGone,
            Some(problem) if end.status == TurnStatus::Failed => Interruption::SignIn(problem),
            _ => return Ok(end),
        };
        Ok(self.interrupt(why))
    }

    fn interrupt(&mut self, why: Interruption) -> TurnEnd {
        self.over = true;
        self.tampered |= matches!(why, Interruption::HelperGone);
        explain(why, self.agent.turn_timeout())
    }

    /// Stop what has to stop after a turn. A turn whose agent may still be
    /// running has not succeeded, whatever the agent said.
    async fn finish_turn(&mut self, end: Result<TurnEnd>) -> Result<TurnEnd> {
        let succeeded = end
            .as_ref()
            .is_ok_and(|end| end.status == TurnStatus::Succeeded);
        if self.agent.protocol == Protocol::Acp {
            if succeeded {
                return end;
            }
            self.over = true;
        }
        if self.over {
            self.close_doors().await;
        }
        if succeeded {
            // Only now is there something to go on from. This empties the list,
            // so that they are added once.
            self.plan.args.append(&mut self.later_args);
        }
        match self.stop_agent().await {
            StopReport::NotConfirmed { reason } if succeeded => Ok(TurnEnd {
                status: TurnStatus::Failed,
                summary: format!("stop not confirmed, something may still be running: {reason}"),
                usage: UsageReport::new(),
            }),
            _ => end,
        }
    }

    /// Handles that cut the ways out without waiting for a running turn.
    pub(crate) fn cutters(&self) -> Vec<AbortHandle> {
        let gateway = self.gateway.as_ref().map(|gateway| gateway.door.cutter());
        let egress = self.egress.as_ref().map(|egress| egress.door.cutter());
        gateway.into_iter().chain(egress).collect()
    }

    async fn close_doors(&mut self) {
        if let Some(gateway) = self.gateway.take() {
            gateway.door.close().await;
            self.meter.settled().await;
        }
        if let Some(egress) = self.egress.take() {
            egress.door.close().await;
        }
        self.route = None;
    }

    /// Stop the agent and everything it started. The ways out close first, so
    /// it can do nothing useful in its last moments.
    pub(crate) async fn stop(mut self) -> StopReport {
        self.close_doors().await;
        let report = self.stop_agent().await;
        self.home.delete().await;
        let used = self.meter.used();
        self.record.activity(&json!({
            "type": "used",
            "running_ms": used.running_ms,
            "model_calls": used.model_calls,
            "tokens": used.tokens,
            "uncounted_answers": used.uncounted_answers,
        }));
        report
    }

    async fn stop_agent(&mut self) -> StopReport {
        // It stays in place while this waits, so that a stop that was dropped
        // half way can be finished by the next one.
        let Some(running) = &mut self.running else {
            return self.with_doubt(StopReport::Confirmed { swept: 0 });
        };
        let report = running.child.stop().await;
        // A survivor could hold the pipe open for ever.
        if timeout(LAST_WORDS, &mut running.errors).await.is_err() {
            running.errors.abort();
        }
        self.running = None;
        let message = match &report {
            StopReport::Confirmed { swept } => {
                json!({"confirmed": true, "background_processes": swept})
            }
            StopReport::NotConfirmed { reason } => {
                tracing::warn!(%reason, "an agent may still be running");
                self.doubt = Some(reason.clone());
                self.over = true;
                self.close_doors().await;
                json!({"confirmed": false, "reason": reason})
            }
        };
        self.record
            .event(RunnerEventKind::Stopped, message.to_string());
        self.with_doubt(report)
    }

    /// A stop that could not be confirmed once is never confirmed later.
    fn with_doubt(&self, report: StopReport) -> StopReport {
        match &self.doubt {
            Some(reason) => StopReport::NotConfirmed {
                reason: reason.clone(),
            },
            None => report,
        }
    }
}

async fn open_gateway(
    agent: &AgentSpec,
    record: &Record,
    meter: &Arc<Meter>,
) -> Result<Option<Gateway>> {
    let Some(model) = &agent.model else {
        return Ok(None);
    };
    let log = record.clone();
    let refused: crate::gateway::OnRefused = Arc::new(move |kind, name| {
        log.activity(&json!({"type": kind, kind: short(name), "allowed": false}));
    });
    let (allow, headers) = (&agent.allow, &agent.forward_headers);
    let gateway = Gateway::open(model, allow, headers, Arc::clone(meter), refused);
    gateway.await.map(Some)
}

async fn open_egress(agent: &AgentSpec, record: &Record) -> Result<Option<Egress>> {
    if agent.hosts.is_empty() {
        return Ok(None);
    }
    let log = record.clone();
    let report: crate::egress::Report = Arc::new(move |host, allowed| {
        log.activity(&json!({"type": "connection", "host": host, "allowed": allowed}));
    });
    Egress::open(&agent.hosts, report).await.map(Some)
}

/// Open the way to a borrowed model. If that is not possible now, the job waits.
async fn borrow(loan: &str, borrowing: Option<&Borrowing>, meter: &Arc<Meter>) -> Result<Route> {
    let opened = match borrowing {
        Some(borrowing) => borrowing.open(loan, meter).await,
        None => Err("this daemon cannot use borrowed models. Its log says why".to_owned()),
    };
    opened.map_err(|why| {
        meter.wait(why.clone());
        Error::LimitReached(why)
    })
}

/// What the job may do, for the proof.
fn job_terms(agent: &AgentSpec, meter: &Meter) -> Value {
    let models: Vec<&String> = agent
        .model
        .iter()
        .flat_map(|model| std::iter::once(&model.id).chain(&model.also))
        .collect();
    let used = meter.used();
    json!({
        "type": "terms",
        "minutes": agent.job.minutes,
        "model_calls": agent.job.model_calls,
        "tokens": agent.job.tokens,
        "models": models,
        "hosts": agent.hosts,
        "may_open_ports": agent.listen == Listen::Allow,
        "permissions": agent.permissions,
        "used_before": {
            "running_ms": used.running_ms,
            "model_calls": used.model_calls,
            "tokens": used.tokens,
        },
    })
}

/// Everything that can be known before a job arrives: is there a sandbox, a
/// model and a program?
pub(crate) fn check_ready(name: &str, agent: &AgentSpec) -> Result<Program> {
    StrictPolicy::require()?;
    if agent.needs_model() {
        return Err(Error::config(
            format!("agents.{name}.model"),
            "is not set. Run `x0x-symphony agents` to see the model servers on this machine, then add url and id to agents.yaml",
        ));
    }
    let program = find_program(name, agent)?;
    agent.check_allowed(name)?;
    Ok(program)
}

/// What the agent may touch: its workspace, its private home, its own program
/// and ordinary tools.
pub(crate) fn sandbox_for(
    agent: &AgentSpec,
    program: Option<&Program>,
    tool_folders: &[PathBuf],
    workspace: &Path,
    home: &Path,
) -> Result<StrictPolicy> {
    let mut policy = StrictPolicy::new().workspace(workspace)?.read_write(home)?;
    let program = program.into_iter().flat_map(|program| &program.reads);
    for path in program.chain(&agent.read_only) {
        policy = policy.read_only(path)?;
    }
    for folder in tool_folders.iter().filter(|folder| folder.is_dir()) {
        policy = policy.read_only(folder)?;
    }
    let sign_in = agent.model.as_ref().and_then(|model| model.sign_in.file());
    Ok(match sign_in {
        Some(file) => policy.secret(file)?,
        None => policy,
    })
}

/// The whole environment, apart from what the agent itself needs. Nothing is
/// inherited from the runner.
pub(crate) fn environment(
    program: Option<&Program>,
    tool_folders: &[PathBuf],
    home: &Path,
) -> Result<BTreeMap<String, String>> {
    let folders = program
        .into_iter()
        .flat_map(|program| &program.path_folders)
        .chain(tool_folders.iter().filter(|folder| folder.ends_with("bin")))
        .cloned()
        .chain(StrictPolicy::developer_folder().map(|folder| folder.join("usr/bin")))
        .chain(SYSTEM_PATH.iter().map(PathBuf::from));
    let path =
        std::env::join_paths(folders).map_err(|error| Error::config("PATH", error.to_string()))?;
    Ok([
        ("HOME", home.display().to_string()),
        ("TMPDIR", home.join("tmp").display().to_string()),
        ("PATH", path.to_string_lossy().into_owned()),
        ("LANG", "en_US.UTF-8".to_owned()),
        ("TERM", "dumb".to_owned()),
        ("SHELL", "/bin/sh".to_owned()),
        ("NO_PROXY", "127.0.0.1,localhost".to_owned()),
        ("no_proxy", "127.0.0.1,localhost".to_owned()),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect())
}

async fn interrupted(
    child: &mut ConfinedChild,
    cancel: &mut watch::Receiver<bool>,
    sign_in: Option<&mut watch::Receiver<Option<String>>>,
    reached: &mut watch::Receiver<Option<String>>,
    exited: &watch::Sender<bool>,
    limit: Duration,
) -> Interruption {
    let watch = async {
        let mut asked = Instant::now();
        loop {
            sleep(EXIT_INTERVAL).await;
            if matches!(child.child().try_wait(), Ok(Some(_status))) {
                exited.send_replace(true);
            }
            if asked.elapsed() >= HELPER_INTERVAL {
                if !child.helper_answers().await {
                    return;
                }
                asked = Instant::now();
            }
        }
    };
    let sign_in = async {
        match sign_in {
            Some(problem) => told(problem).await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        _ = cancel.wait_for(|cancelled| *cancelled) => Interruption::Cancelled,
        problem = sign_in => Interruption::SignIn(problem),
        why = told(reached) => Interruption::LimitReached(why),
        () = sleep(limit) => Interruption::TimedOut,
        () = watch => Interruption::HelperGone,
    }
}

/// Wait until there is something to say.
async fn told(news: &mut watch::Receiver<Option<String>>) -> String {
    if let Ok(text) = news.wait_for(Option::is_some).await {
        return text.clone().unwrap_or_default();
    }
    std::future::pending().await
}

fn explain(why: Interruption, limit: Duration) -> TurnEnd {
    let (status, summary) = match why {
        Interruption::Cancelled => (TurnStatus::Cancelled, "stopped on request".to_owned()),
        Interruption::TimedOut => (
            TurnStatus::TimedOut,
            format!("no result within {} seconds", limit.as_secs()),
        ),
        Interruption::SignIn(problem) => {
            let problem = problem.trim_start_matches("sign in again: ");
            (TurnStatus::Failed, format!("sign in again: {problem}"))
        }
        Interruption::LimitReached(why) => (TurnStatus::LimitReached, why),
        Interruption::HelperGone => (
            TurnStatus::Failed,
            "stopped: the agent interfered with the process that watches it".to_owned(),
        ),
    };
    TurnEnd {
        status,
        summary,
        usage: UsageReport::new(),
    }
}

async fn run_lines(
    output: &mut ChildStdout,
    input: &mut Option<ChildStdin>,
    prompt: &str,
    spec: &OutputSpec,
    record: &Record,
    exited: &mut watch::Receiver<bool>,
) -> Result<TurnEnd> {
    let write = async {
        if let Some(mut input) = input.take() {
            // An agent may answer without reading everything; that is its
            // choice. Dropping the pipe is what tells it that the prompt ends.
            let _ = input.write_all(prompt.as_bytes()).await;
        }
    };
    let read = async {
        let mut lines = Lines::new(output);
        let mut text = Tail::default();
        let mut problem = None;
        // Something it left in the background may hold the pipe open, so its
        // exit counts as the end too.
        let over = async {
            let _ = exited.wait_for(|exited| *exited).await;
            sleep(LAST_WORDS).await;
        };
        tokio::pin!(over);
        loop {
            let line = tokio::select! {
                biased;
                () = &mut over => None,
                line = lines.next() => line?,
            };
            let Some(line) = line else { break };
            if spec.format == Format::Text {
                let line = format!("{line}\n");
                text.push(&line);
                record.text(&line);
                continue;
            }
            let Ok(line) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            let pick = |pick: &Option<crate::output::Pick>| {
                pick.as_ref().and_then(|pick| pick.find(&line))
            };
            if let Some(chunk) = pick(&spec.text) {
                text.push(&chunk);
                record.text(&chunk);
                // It got past the error by itself.
                problem = None;
            }
            if let Some(tool) = pick(&spec.activity) {
                record.activity(&json!({"type": "tool_call", "title": short(&tool)}));
            }
            if let Some(failure) = pick(&spec.failed) {
                problem = Some(short(&failure));
            }
        }
        Ok::<_, Error>((text, problem))
    };
    tokio::pin!(read);
    // The end of the output ends the turn, even if nobody read the prompt.
    let (text, problem) = tokio::select! {
        read = &mut read => read,
        () = write => read.await,
    }?;
    let (status, summary) = match problem {
        None => (TurnStatus::Succeeded, text.text().to_owned()),
        Some(problem) => (
            TurnStatus::Failed,
            format!("the agent reported an error: {problem}"),
        ),
    };
    Ok(TurnEnd {
        status,
        summary,
        usage: UsageReport::new(),
    })
}

fn with_exit(mut end: TurnEnd, status: Option<ExitStatus>) -> TurnEnd {
    if !status.is_some_and(|status| status.success()) && end.status == TurnStatus::Succeeded {
        end.status = TurnStatus::Failed;
        let how = status.map_or_else(|| "it did not exit".to_owned(), |status| status.to_string());
        end.summary = format!("the agent failed ({how}). {}", end.summary);
    }
    end
}

async fn pass_on_errors(mut errors: ChildStderr, record: Record) {
    let mut part = vec![0; 8 * 1024];
    while let Ok(size @ 1..) = errors.read(&mut part).await {
        record.event(
            RunnerEventKind::Stderr,
            String::from_utf8_lossy(&part[..size]),
        );
    }
}

/// Fills `{name}` in recipe text.
struct Fill(Vec<(&'static str, String)>);

impl Fill {
    /// The values go into JSON, TOML and arguments. Refuse any that could end
    /// a quoted string in one of them.
    fn check(&self) -> Result<()> {
        for (name, value) in &self.0 {
            if value
                .chars()
                .any(|c| c == '"' || c == '\\' || c.is_control())
            {
                return Err(Error::config(
                    *name,
                    "must not contain quotes, backslashes or control characters",
                ));
            }
        }
        Ok(())
    }

    fn apply(&self, text: &str) -> String {
        self.0.iter().fold(text.to_owned(), |text, (name, value)| {
            text.replace(name, value)
        })
    }
}

fn write_private(path: &Path, text: &str) -> Result<()> {
    if let Some(folder) = path.parent() {
        std::fs::create_dir_all(folder).map_err(|source| Error::io(folder, source))?;
    }
    std::fs::write(path, text).map_err(|source| Error::io(path, source))
}

/// A home folder made for one session, which only this user can open.
pub(crate) struct PrivateHome {
    folder: tempfile::TempDir,
    path: PathBuf,
}

impl PrivateHome {
    pub(crate) fn create() -> Result<Self> {
        let mut folder = tempfile::Builder::new();
        folder.prefix("agent-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            folder.permissions(std::fs::Permissions::from_mode(0o700));
        }
        let folder = folder
            .tempdir()
            .map_err(|source| Error::io(std::env::temp_dir(), source))?;
        let path = std::fs::canonicalize(folder.path())
            .map_err(|source| Error::io(folder.path(), source))?;
        let temporary = path.join("tmp");
        std::fs::create_dir(&temporary).map_err(|source| Error::io(temporary, source))?;
        Ok(Self { folder, path })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Delete it. Tools such as package managers leave folders that even their
    /// owner cannot change, so open those and try again.
    pub(crate) async fn delete(self) {
        let path = self.folder.keep();
        let deleted = tokio::task::spawn_blocking(move || {
            std::fs::remove_dir_all(&path).or_else(|_error| {
                open_folders(&path);
                std::fs::remove_dir_all(&path)
            })
        })
        .await;
        if !matches!(deleted, Ok(Ok(()))) {
            tracing::warn!(?deleted, "could not delete an agent's private home");
        }
    }
}

fn open_folders(folder: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o700));
    }
    let Ok(entries) = std::fs::read_dir(folder) else {
        return;
    };
    for entry in entries.flatten() {
        // Links are not followed: `file_type` describes the link itself.
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            open_folders(&entry.path());
        }
    }
}
