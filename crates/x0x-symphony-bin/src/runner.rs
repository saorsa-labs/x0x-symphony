//! The runner a workflow asks for.

use std::{path::Path, time::Duration};

use async_trait::async_trait;
use serde_json::Value;
use x0x_symphony_core::{
    CheckOutcome, EventStream, IssueId, Prompt, Runner, RunnerCapabilities, SessionContext,
    SessionHandle, SymphonyError, TurnOutcome, UsageReport,
};
use x0x_symphony_runner_agent::{borrowing::Borrowing, AgentRunner, AgentsConfig};
use x0x_symphony_runner_shell::{RunnerSpec, ShellRunner};
use x0x_symphony_workspace::{Config, Manager, Project};

use crate::config::WorkspaceConfig;

/// Either runner, chosen by `runner.kind`. One never stands in for the other.
#[non_exhaustive]
pub enum ConfiguredRunner {
    /// `kind: shell`: the command written in the workflow.
    Shell(Box<ShellRunner>),
    /// `kind: agent`: an agent the owner defined, always in a strict sandbox.
    Agent(Box<AgentRunner>),
}

/// Whether a workflow's `runner:` block asks for an agent.
pub(crate) fn wants_agent(runner: &Value) -> bool {
    runner.get("kind").and_then(Value::as_str) == Some("agent")
}

/// Check a workflow's `runner:` block as far as possible without knowing the
/// owner's agents.
pub(crate) fn check_block(workflow: &Value) -> std::result::Result<(), String> {
    let runner = workflow.get("runner").unwrap_or(&Value::Null);
    if wants_agent(runner) {
        AgentsConfig::check_workflow_block(runner).map_err(|error| error.to_string())
    } else {
        RunnerSpec::from_workflow_config(workflow)
            .map(drop)
            .map_err(|error| error.to_string())
    }
}

/// Hooks run outside the sandbox, in a folder that the agent can change.
fn refuse_hooks(workflow: &Value) -> x0x_symphony_core::Result<()> {
    let hooks = workflow.get("hooks").and_then(Value::as_object);
    let script = hooks.into_iter().flatten().find(|(_, script)| {
        script
            .as_str()
            .is_some_and(|script| !script.trim().is_empty())
    });
    match script {
        Some((name, _)) => Err(SymphonyError::Runner(format!(
            "hooks.{name}: hooks run outside the agent's sandbox. Remove it, or set \
             `allow_workflow_hooks: true` in agents.yaml if you trust every workflow you run"
        ))),
        None => Ok(()),
    }
}

impl ConfiguredRunner {
    /// Build the runner that `workflow` asks for. Agents come from the owner's
    /// file in `data_dir`.
    ///
    /// # Errors
    ///
    /// Returns an error when the block is not valid, or when the agent cannot
    /// run on this machine.
    pub fn from_workflow(workflow: &Value, data_dir: &Path) -> x0x_symphony_core::Result<Self> {
        let runner = workflow.get("runner").unwrap_or(&Value::Null);
        if wants_agent(runner) {
            let agents = AgentsConfig::load(data_dir)?;
            if !agents.allow_workflow_hooks {
                refuse_hooks(workflow)?;
            }
            let mut runner = AgentRunner::for_workflow(&agents, runner, data_dir)?;
            if let Some(loan) = runner.loan() {
                let project = workflow.pointer("/workspace/project");
                let project = agents.check_loan(loan, project.and_then(Value::as_str))?;
                runner = runner.with_made_up_keys(project.made_up_keys.clone());
            }
            runner.check_ready()?;
            return Ok(Self::Agent(Box::new(runner)));
        }
        let spec = RunnerSpec::from_workflow_config(workflow)?;
        Ok(Self::Shell(Box::new(ShellRunner::new(spec)?)))
    }

    /// Let agents use the models that friends lend.
    #[must_use]
    pub fn with_borrowing(self, borrowing: Option<Borrowing>) -> Self {
        match self {
            Self::Agent(runner) => Self::Agent(Box::new(runner.with_borrowing(borrowing))),
            shell @ Self::Shell(_) => shell,
        }
    }

    /// The name of the borrowed model that jobs use, if they do.
    #[must_use]
    pub fn loan(&self) -> Option<&str> {
        match self {
            Self::Shell(_) => None,
            Self::Agent(runner) => runner.loan(),
        }
    }

    /// Capability labels to advertise.
    #[must_use]
    pub fn capability_labels(&self) -> Vec<String> {
        match self {
            Self::Shell(runner) => {
                let mut labels = vec!["shell".to_owned()];
                labels.extend(
                    runner
                        .spec()
                        .preset
                        .map(|preset| preset.as_str().to_owned()),
                );
                labels
            }
            Self::Agent(runner) => vec!["agent".to_owned(), runner.agent_name().to_owned()],
        }
    }

    /// Sandbox level to advertise.
    #[must_use]
    pub fn sandbox_level(&self) -> String {
        match self {
            Self::Shell(runner) => runner.spec().sandbox.as_ref().map_or_else(
                || "unsandboxed".to_owned(),
                |sandbox| sandbox.profile.as_kebab().to_owned(),
            ),
            Self::Agent(_) => "strict".to_owned(),
        }
    }

    /// Preset to advertise.
    #[must_use]
    pub fn preset(&self) -> String {
        match self {
            Self::Shell(runner) => runner
                .spec()
                .preset
                .map_or_else(|| "shell".to_owned(), |preset| preset.as_str().to_owned()),
            Self::Agent(runner) => runner.agent_name().to_owned(),
        }
    }

    fn inner(&self) -> &dyn Runner {
        match self {
            Self::Shell(runner) => runner.as_ref(),
            Self::Agent(runner) => runner.as_ref(),
        }
    }
}

/// Build the workspace manager. Like the agents, the project comes from the
/// owner's file in `data_dir`; a workflow only names it. A borrowed model never
/// gets the project's history, which can hold old secrets.
///
/// # Errors
///
/// Returns an error when the root cannot be used, when the owner has no such
/// project, or when it cannot be copied.
pub fn workspace_manager(
    workspace: &WorkspaceConfig,
    data_dir: &Path,
    runner: &ConfiguredRunner,
) -> x0x_symphony_core::Result<Manager> {
    let mut config = Config::new(&workspace.root);
    if let Some(name) = &workspace.project {
        let owner = AgentsConfig::load(data_dir)?;
        let project = owner.project(name)?;
        let mut copied = Project::new(&project.folder, project.history);
        if runner.loan().is_some() {
            copied = copied.without_history();
        }
        config = config
            .with_project(copied)
            .with_results(data_dir.join("results"));
    }
    Manager::new(config).map_err(|error| SymphonyError::Workspace(error.to_string()))
}

#[async_trait]
impl Runner for ConfiguredRunner {
    fn name(&self) -> &'static str {
        self.inner().name()
    }

    fn capabilities(&self) -> &RunnerCapabilities {
        self.inner().capabilities()
    }

    async fn start_session(&self, ctx: SessionContext) -> x0x_symphony_core::Result<SessionHandle> {
        self.inner().start_session(ctx).await
    }

    async fn run_turn(
        &self,
        sess: &mut SessionHandle,
        prompt: Prompt,
    ) -> x0x_symphony_core::Result<TurnOutcome> {
        self.inner().run_turn(sess, prompt).await
    }

    fn stream_events(&self, sess: &SessionHandle) -> EventStream {
        self.inner().stream_events(sess)
    }

    async fn run_check(
        &self,
        workspace: &Path,
        command: &[String],
        limit: Duration,
    ) -> x0x_symphony_core::Result<Option<CheckOutcome>> {
        self.inner().run_check(workspace, command, limit).await
    }

    async fn stop_session(&self, sess: SessionHandle) -> x0x_symphony_core::Result<UsageReport> {
        self.inner().stop_session(sess).await
    }

    async fn job_done(&self, issue: &IssueId) {
        self.inner().job_done(issue).await;
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_the_owner_says_where_a_project_is() {
        let dir = tempfile::tempdir().expect("tempdir");
        let app = dir.path().join("app");
        let made = std::process::Command::new("git")
            .args(["init", "--quiet"])
            .arg(&app)
            .status();
        assert!(made.expect("git").success());
        std::fs::write(
            dir.path().join("agents.yaml"),
            format!("projects: {{app: {{folder: {app:?}}}}}"),
        )
        .expect("owner file");
        let manager = |project: Option<&str>| {
            let workspace = WorkspaceConfig {
                root: dir.path().join("jobs"),
                project: project.map(str::to_owned),
            };
            let shell = json!({"runner": {"kind": "shell", "command": "/bin/echo"}});
            let runner = ConfiguredRunner::from_workflow(&shell, dir.path()).expect("runner");
            workspace_manager(&workspace, dir.path(), &runner)
        };
        let saves_work = |project| manager(project).expect("manager").results().is_some();
        assert!(!saves_work(None));
        assert!(saves_work(Some("app")));
        for unknown in ["other", "", app.to_str().expect("path")] {
            let error = manager(Some(unknown)).expect_err("not the owner's");
            assert!(error.to_string().contains("known: app"), "{error}");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_lender_sees_only_what_the_owner_allows() {
        let dir = tempfile::tempdir().expect("tempdir");
        let app = dir.path().join("app");
        std::fs::create_dir(&app).expect("folder");
        let git = |args: &[&str]| {
            let mut git = std::process::Command::new("git");
            git.args(["-c", "user.name=t", "-c", "user.email=t@localhost"]);
            assert!(git
                .current_dir(&app)
                .args(args)
                .status()
                .expect("git")
                .success());
        };
        git(&["init", "--quiet"]);
        for text in ["an old password", "nothing"] {
            std::fs::write(app.join("file"), text).expect("file");
            git(&["add", "."]);
            git(&["commit", "--quiet", "-m", text]);
        }
        let owner = |loans: &str| {
            let yaml = format!(
                "agents: {{test: {{programs: [/bin/sh], protocol: lines, \
                 allow: ['POST /chat/completions'], model: {{loan: kestrel}}}}}}\n\
                 projects: {{app: {{folder: {app:?}, loans: [{loans}]}}}}"
            );
            std::fs::write(dir.path().join("agents.yaml"), yaml).expect("owner file");
        };
        let agent = json!({"kind": "agent", "agent": "test"});
        let make = |workspace: Value| {
            let workflow = json!({"runner": agent, "workspace": workspace});
            ConfiguredRunner::from_workflow(&workflow, dir.path())
        };
        owner("");
        let refused = make(json!({"project": "app"})).err().expect("not allowed");
        assert!(refused.to_string().contains("projects.app.loans"));
        owner("kestrel");
        assert!(make(json!({})).is_err(), "no project, so nobody allowed it");
        // It is not borrowed yet. Then jobs wait, and the daemon starts.
        let runner = make(json!({"project": "app"})).expect("runner");
        let workspace = WorkspaceConfig {
            root: dir.path().join("jobs"),
            project: Some("app".to_owned()),
        };
        let manager = workspace_manager(&workspace, dir.path(), &runner).expect("manager");
        let todo = x0x_symphony_core::IssueState::new("todo").expect("state");
        let id = IssueId::new("XSY-1").expect("id");
        let issue = x0x_symphony_core::Issue::new(id, "XSY-1", "t", todo, "2026-12-26T12:00:00Z");
        let job = manager
            .create_for_issue(&issue.expect("issue"))
            .expect("job");
        let log = std::process::Command::new("git")
            .current_dir(&job.path)
            .args(["log", "--format=%s"])
            .output();
        assert_eq!(log.expect("git").stdout, b"Start of the job\n");
    }

    #[test]
    fn an_agent_block_is_never_run_as_a_shell_command() {
        let dir = tempfile::tempdir().expect("tempdir");
        for runner in [
            json!({"kind": "agent", "agent": "missing"}),
            json!({"kind": "agent", "command": "/bin/sh"}),
            json!({"kind": "agent", "agent": "grok", "command": "/bin/sh"}),
        ] {
            let workflow = json!({ "runner": runner });
            assert!(
                ConfiguredRunner::from_workflow(&workflow, dir.path()).is_err(),
                "{workflow}"
            );
        }
        assert!(check_block(&json!({"runner": {"kind": "agent", "agent": "grok"}})).is_ok());
        assert!(
            check_block(&json!({"runner": {"kind": "agent", "agent": "grok", "env": {}}})).is_err()
        );
    }

    #[test]
    fn hooks_need_the_owners_consent() {
        let hooks = |script: &str| json!({"hooks": {"timeout_ms": 1000, "after_run": script}});
        assert!(refuse_hooks(&hooks("just test")).is_err());
        assert!(refuse_hooks(&hooks(" ")).is_ok());
        assert!(refuse_hooks(&json!({})).is_ok());
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn an_agents_checks_reach_its_sandbox() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("agents.yaml");
        std::fs::write(
            &file,
            "agents: {test: {programs: [/bin/sh], protocol: lines}}",
        )
        .expect("agents");
        let make = |hooks: Value| {
            let workflow = json!({"runner": {"kind": "agent", "agent": "test"}, "hooks": hooks});
            ConfiguredRunner::from_workflow(&workflow, dir.path())
        };
        assert!(make(json!({"before_run": "true"})).is_err());
        let runner = make(json!({})).expect("runner");
        let work = tempfile::tempdir().expect("tempdir");
        let outcome = runner
            .run_check(work.path(), &["true".to_owned()], Duration::from_secs(20))
            .await
            .expect("check");
        assert_eq!(outcome.and_then(|outcome| outcome.exit_code), Some(0));
    }

    #[test]
    fn a_shell_block_still_makes_a_shell_runner() {
        let dir = tempfile::tempdir().expect("tempdir");
        let workflow = json!({"runner": {"kind": "shell", "command": "/bin/echo"}});
        let runner = ConfiguredRunner::from_workflow(&workflow, dir.path()).expect("runner");
        assert_eq!(runner.name(), "shell");
        assert_eq!(runner.capability_labels(), ["shell"]);
        assert_eq!(
            (runner.sandbox_level(), runner.preset()),
            ("unsandboxed".to_owned(), "shell".to_owned())
        );
    }
}
