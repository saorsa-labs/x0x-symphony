//! What a handoff says about work that started from a copy of a project.

#![cfg(all(test, unix))]

use std::{
    error::Error,
    fs,
    path::Path,
    process::Command,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use async_trait::async_trait;
use serde_json::json;
use tempfile::TempDir;
use x0x_symphony_bin::runner::ConfiguredRunner;
use x0x_symphony_core::{
    AgentId, Claim, Handoff, Issue, IssueId, IssueState, PollContext, ReleaseReason,
    Result as CoreResult, ShardRole, SymphonyError, Tracker,
};
use x0x_symphony_orchestrator::{retry::RetryPolicy, Config, Orchestrator, SystemClock};
use x0x_symphony_workspace::{Config as WorkspaceConfig, Manager, Project};

const NOW: &str = "2026-12-26T12:00:00Z";

fn failed(error: impl std::fmt::Display) -> SymphonyError {
    SymphonyError::Runner(error.to_string())
}

fn git(folder: &Path, args: &[&str]) -> CoreResult<()> {
    let output = Command::new("git")
        .arg("-C")
        .arg(folder)
        .args(["-c", "user.name=me", "-c", "user.email=me@localhost"])
        .args(["-c", "commit.gpgsign=false"])
        .args(args)
        .output()
        .map_err(failed)?;
    if output.status.success() {
        Ok(())
    } else {
        Err(failed(String::from_utf8_lossy(&output.stderr)))
    }
}

/// Changes files in ways that `git diff` does not show. An agent may not even
/// try the last one: its sandbox keeps `.git/info` read-only.
const WORK: &str = "for file in committed hidden ignored new; do echo changed > $file; done; \
    echo ignored > .gitignore; git add --force committed ignored && \
    git commit --quiet -m work && git update-index --assume-unchanged hidden && \
    git replace HEAD~1 HEAD && (mkdir -p .git/info && echo new > .git/info/exclude || true)";
const CHANGED: [&str; 5] = [".gitignore", "committed", "hidden", "ignored", "new"];

struct OneIssue {
    issue: Issue,
    handoff: Mutex<Option<Handoff>>,
}

#[async_trait]
impl Tracker for OneIssue {
    async fn fetch_candidates(&self, _: &PollContext) -> CoreResult<Vec<Issue>> {
        Ok(vec![self.issue.clone()])
    }
    async fn fetch_by_ids(&self, _: &[IssueId]) -> CoreResult<Vec<Issue>> {
        Ok(vec![self.issue.clone()])
    }
    async fn claim(&self, id: &IssueId, agent: &AgentId) -> CoreResult<Claim> {
        let id = Some(id.clone());
        Ok(Claim::new(id, agent.clone(), NOW, ShardRole::ManualM1))
    }
    async fn heartbeat(&self, _: &Claim) -> CoreResult<()> {
        Ok(())
    }
    async fn release(&self, _: &Claim, _: ReleaseReason) -> CoreResult<()> {
        Ok(())
    }
    async fn block(&self, _: &Claim, _: ReleaseReason) -> CoreResult<()> {
        Ok(())
    }
    async fn handoff(&self, _: &Claim, handoff: Handoff) -> CoreResult<()> {
        *self.handoff.lock().unwrap_or_else(PoisonError::into_inner) = Some(handoff);
        Ok(())
    }
}

async fn handed_off(
    owner: &str,
    runner: serde_json::Value,
) -> Result<Option<Handoff>, Box<dyn Error>> {
    let dir = TempDir::new()?;
    let project = dir.path().join("app");
    fs::create_dir(&project)?;
    git(&project, &["init", "--quiet"])?;
    for file in ["committed", "hidden", "same", "mine"] {
        fs::write(project.join(file), "before")?;
    }
    git(&project, &["add", "."])?;
    git(&project, &["commit", "--quiet", "-m", "first"])?;
    // The owner's own change is not the agent's.
    fs::write(project.join("mine"), "in progress")?;
    fs::write(dir.path().join("agents.yaml"), owner)?;

    let todo = IssueState::new("todo")?;
    let tracker = Arc::new(OneIssue {
        issue: Issue::new(IssueId::new("XSY-1")?, "XSY-1", "title", todo.clone(), NOW)?,
        handoff: Mutex::default(),
    });
    let jobs = WorkspaceConfig::new(dir.path().join("jobs"));
    let config = Config::builder(AgentId::new("agent-a")?)
        .active_states(vec![todo])
        .retry(RetryPolicy::new(Duration::ZERO, Duration::ZERO, 1))
        .proofs_dir(dir.path().join("proofs"))
        .build();
    let workflow = json!({ "runner": runner });
    let orchestrator = Orchestrator::new(
        Arc::clone(&tracker),
        Arc::new(ConfiguredRunner::from_workflow(&workflow, dir.path())?),
        Arc::new(Manager::new(jobs.with_project(Project::new(project, 50)))?),
        Arc::new(SystemClock),
        config,
    );
    orchestrator.run_once().await?;
    let mut handoff = tracker
        .handoff
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    Ok(handoff.take())
}

#[tokio::test]
async fn a_handoff_lists_everything_that_changed_since_the_start() -> Result<(), Box<dyn Error>> {
    let runner = json!({"kind": "shell", "command": "/bin/sh", "args": ["-c", WORK]});
    let handoff = handed_off("", runner).await?;
    assert_eq!(handoff.ok_or("no handoff")?.files_changed, CHANGED);
    Ok(())
}

#[tokio::test]
async fn work_that_cannot_be_listed_is_not_handed_over() -> Result<(), Box<dyn Error>> {
    let work = "echo changed > hidden; rm -rf .git/objects";
    let runner = json!({"kind": "shell", "command": "/bin/sh", "args": ["-c", work]});
    assert!(handed_off("", runner).await?.is_none());
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
fn a_borrowed_model_may_see_the_made_up_keys_of_its_project() -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt;
    let data = TempDir::new()?;
    let agents = json!({
        "agents": {"test": {
            "programs": ["/bin/sh"], "protocol": "lines", "model": {"loan": "kestrel"},
            "allow": ["POST /chat/completions"],
        }},
        "projects": {
            "app": {"folder": "/app", "loans": ["kestrel"], "made_up_keys": ["not-real"]},
            "other": {"folder": "/other", "loans": ["kestrel"], "made_up_keys": ["another"]},
        },
    });
    let file = data.path().join("agents.yaml");
    fs::write(&file, agents.to_string())?;
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600))?;
    let workflow = json!({
        "runner": {"kind": "agent", "agent": "test"}, "workspace": {"project": "app"},
    });
    let ConfiguredRunner::Agent(runner) = ConfiguredRunner::from_workflow(&workflow, data.path())?
    else {
        return Err("not an agent".into());
    };
    let keys: Vec<_> = runner.made_up_keys().into_iter().flatten().collect();
    assert_eq!(keys, ["not-real"]);
    Ok(())
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn an_agent_in_the_sandbox_cannot_hide_a_change() -> Result<(), Box<dyn Error>> {
    let owner = json!({"agents": {"test": {
        "programs": ["/bin/sh"], "args": ["-c", WORK], "protocol": "lines",
    }}});
    let runner = json!({"kind": "agent", "agent": "test"});
    let handoff = handed_off(&owner.to_string(), runner).await?;
    assert_eq!(handoff.ok_or("no handoff")?.files_changed, CHANGED);
    Ok(())
}
