//! Clap definitions and deterministic CLI command dispatch.

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use reqwest::StatusCode;
use thiserror::Error;
use x0x_symphony_core::{Issue, IssueDraft, WorkerCard};
use x0x_symphony_runner_agent::{
    discover::{installed_agents, local_model_servers, FoundAgent, FoundServer},
    AgentsConfig,
};
use x0x_symphony_workspace::{Kept, Review};

use crate::{client, config::WorkflowConfig};

mod borrow;
mod loans;

pub use borrow::BorrowArgs;
pub use loans::LendArgs;

/// Result alias for CLI dispatch.
pub type Result<T> = std::result::Result<T, Error>;

/// What an agent's longer text may contain besides printable characters.
const LAYOUT: &[char] = &['\n', '\t'];

/// Top-level `x0x-symphony` command line.
#[derive(Clone, Debug, Parser)]
#[command(name = "x0x-symphony")]
#[command(about = "Control a local x0x-symphony daemon")]
#[command(subcommand_required = true, arg_required_else_help = true)]
pub struct CommandLine {
    /// Server URL. Defaults to `http://127.0.0.1:<daemon.port>`.
    #[arg(long)]
    server: Option<String>,
    /// Daemon data directory containing `daemon.port` and `api-token`.
    #[arg(long)]
    data_dir: Option<PathBuf>,
    /// Bearer token. Defaults to reading `api-token`.
    #[arg(long)]
    token: Option<String>,
    /// Bearer token file. Defaults to `<data-dir>/api-token`.
    #[arg(long)]
    token_file: Option<PathBuf>,
    /// Command to execute.
    #[command(subcommand)]
    command: Commands,
}

/// Top-level CLI subcommands.
#[derive(Clone, Debug, Subcommand)]
pub enum Commands {
    /// List tasks, optionally filtered by state, or show one task by id.
    Tasks {
        /// State filter, such as `todo` or `review`.
        #[arg(long, conflicts_with = "id")]
        state: Option<String>,
        /// Show one task by id.
        #[arg(long)]
        id: Option<String>,
    },
    /// Claim a task by id.
    Claim {
        /// Issue id to claim.
        id: String,
    },
    /// Let a job that stopped at its limit use as much again, and go on.
    Resume {
        /// Issue id of the paused job.
        id: String,
    },
    /// Show the finished work of a job.
    Review {
        /// Issue id of the job.
        id: String,
    },
    /// Put the finished work of a job on a new branch of your project.
    Keep {
        /// Issue id of the job.
        id: String,
    },
    /// Throw the finished work of a job away.
    Discard {
        /// Issue id of the job.
        id: String,
    },
    /// List the models that friends offer you over x0x, or borrow one.
    Borrow(BorrowArgs),
    /// Give a borrowed model back. Jobs that use it stop.
    Return {
        /// Its name here, as `borrow` shows it.
        name: String,
    },
    /// Lend a model on this machine to a friend, over x0x.
    Lend(LendArgs),
    /// List the models you lend, and what was used of them today.
    Loans,
    /// Take a lent model back.
    Unlend {
        /// Id of the loan, as `loans` shows it.
        id: String,
    },
    /// Record a handoff for a claimed task.
    Handoff {
        /// Issue id to hand off.
        id: String,
        /// Handoff message.
        #[arg(long)]
        message: String,
        /// Optional changed file to record.
        #[arg(long)]
        file: Option<String>,
    },
    /// Show daemon status.
    Status,
    /// Show live worker-discovery cards.
    Workers,
    /// Inspect and act on network-sourced task approvals.
    Approvals {
        /// Approval subcommand.
        #[command(subcommand)]
        command: ApprovalsCommand,
    },
    /// Inspect proof artefacts.
    Proofs {
        /// Proof subcommand.
        #[command(subcommand)]
        command: ProofsCommand,
    },
    /// Create or inspect issues in the configured tracker.
    Issue {
        /// Issue subcommand.
        #[command(subcommand)]
        command: IssueCommand,
    },
    /// Inspect or validate workflow configuration.
    Config {
        /// Config subcommand.
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// List the agents and local model servers this machine can use.
    Agents,
    /// List daemon HTTP routes.
    Routes,
}

/// Approval-related subcommands.
#[derive(Clone, Debug, Subcommand)]
pub enum ApprovalsCommand {
    /// List network-sourced issues awaiting an approval decision.
    List,
    /// Approve a network-sourced issue for execution.
    Approve {
        /// Issue id to approve.
        id: String,
        /// Optional expected content hash; POST fails with 409 if it no longer matches (stale-UI protection).
        #[arg(long)]
        expected_hash: Option<String>,
        /// Optional expected network signer agent id; POST fails with 409 on mismatch.
        #[arg(long)]
        expected_signer: Option<String>,
    },
    /// Deny a network-sourced issue (terminal until payload changes).
    Deny {
        /// Issue id to deny.
        id: String,
        /// Optional expected content hash; POST fails with 409 if it no longer matches (stale-UI protection).
        #[arg(long)]
        expected_hash: Option<String>,
        /// Optional expected network signer agent id; POST fails with 409 on mismatch.
        #[arg(long)]
        expected_signer: Option<String>,
    },
}

/// Proof-related subcommands.
#[derive(Clone, Debug, Subcommand)]
pub enum ProofsCommand {
    /// List proof artefacts known to the daemon.
    List,
    /// Show one proof artefact.
    Show {
        /// Proof name relative to the daemon proofs root.
        name: String,
    },
}

/// Issue-related subcommands.
#[derive(Clone, Debug, Subcommand)]
pub enum IssueCommand {
    /// Create an issue through the daemon tracker.
    New {
        /// Deprecated; daemon workflow controls tracker and sharding settings.
        #[arg(long, default_value = "WORKFLOW.md")]
        config: PathBuf,
        /// Issue title.
        #[arg(long)]
        title: String,
        /// Markdown-capable issue description.
        #[arg(long, default_value = "")]
        description: String,
        /// Dispatch priority where lower values run earlier.
        #[arg(long)]
        priority: Option<u8>,
        /// Label to attach; may be supplied more than once.
        #[arg(long = "label")]
        labels: Vec<String>,
    },
}

/// Workflow configuration subcommands.
#[derive(Clone, Debug, Subcommand)]
pub enum ConfigCommand {
    /// Print parsed workflow frontmatter as deterministic JSON.
    Show {
        /// Workflow file path.
        #[arg(long)]
        config: PathBuf,
    },
    /// Validate workflow frontmatter.
    Check {
        /// Workflow file path.
        #[arg(long)]
        config: PathBuf,
    },
}

/// Deterministic command output plus process exit code.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Output {
    /// Text to write to stdout.
    pub stdout: String,
    /// Text to write to stderr.
    pub stderr: String,
    /// Process exit code.
    pub exit_code: u8,
}

/// Errors produced by CLI dispatch.
#[derive(Debug, Error)]
pub enum Error {
    /// HTTP client setup or request failed.
    #[error(transparent)]
    Client(#[from] client::Error),
    /// Workflow configuration loading failed.
    #[error(transparent)]
    Config(#[from] crate::config::Error),
}

impl Output {
    /// Build a successful output value.
    #[must_use]
    pub fn success(stdout: impl Into<String>) -> Self {
        Self {
            stdout: stdout.into(),
            stderr: String::new(),
            exit_code: 0,
        }
    }

    /// Build a failing output value.
    #[must_use]
    pub fn failure(stderr: impl Into<String>) -> Self {
        Self {
            stdout: String::new(),
            stderr: stderr.into(),
            exit_code: 1,
        }
    }
}

/// Dispatch one parsed CLI invocation.
///
/// # Errors
///
/// Returns [`enum@Error`] for daemon client errors and surprising config show errors.
pub async fn run(command_line: CommandLine) -> Result<Output> {
    match &command_line.command {
        Commands::Config { command } => run_config(command),
        Commands::Agents => run_agents(&command_line).await,
        command => run_daemon_command(&command_line, command).await,
    }
}

async fn run_daemon_command(command_line: &CommandLine, command: &Commands) -> Result<Output> {
    let client = client_options(command_line).into_client().await?;
    match command {
        Commands::Tasks { state, id } => {
            if let Some(id) = id {
                let task = client.task(id).await?;
                Ok(Output::success(format_task_detail(&task)))
            } else {
                let tasks = client.tasks(state.as_deref()).await?;
                Ok(Output::success(format_tasks(&tasks)))
            }
        }
        Commands::Claim { id } => {
            let claim = client.claim(id).await?;
            Ok(Output::success(format!(
                "claimed {} by {}\n",
                claim.id, claim.by
            )))
        }
        Commands::Resume { id } => {
            let resumed = client.resume(id).await?;
            Ok(Output::success(format!("{} goes on\n", resumed.id)))
        }
        Commands::Review { id } => {
            let review = client.review(id).await;
            daemon_output(review.map(|review| format_review(id, &review)))
        }
        Commands::Keep { id } => {
            let kept = client.keep(id, None).await;
            daemon_output(kept.map(|kept| format_kept(&kept)))
        }
        Commands::Discard { id } => {
            let discarded = client.discard(id).await;
            daemon_output(discarded.map(|_| "Thrown away.\n".to_owned()))
        }
        Commands::Borrow(args) => borrow::borrow(&client, args).await,
        Commands::Return { name } => borrow::give_back(&client, name).await,
        Commands::Lend(args) => loans::lend(&client, args).await,
        Commands::Loans => loans::loans(&client).await,
        Commands::Unlend { id } => loans::unlend(&client, id).await,
        Commands::Handoff { id, message, file } => {
            let response = client.handoff(id, message.clone(), file.clone()).await?;
            let line = if response.recorded {
                format!("handoff recorded for {}\n", response.id)
            } else {
                format!("handoff not recorded for {}\n", response.id)
            };
            Ok(Output::success(line))
        }
        Commands::Status => {
            let status = client.status().await?;
            Ok(Output::success(format_status(&status)))
        }
        Commands::Workers => {
            let workers = client.workers().await?;
            Ok(Output::success(format_workers(&workers)))
        }
        Commands::Approvals { command } => run_approvals(&client, command).await,
        Commands::Proofs { command } => match command {
            ProofsCommand::List => {
                let proofs = client.proofs().await?;
                Ok(Output::success(format_proofs(&proofs.proofs)))
            }
            ProofsCommand::Show { name } => {
                let proof = client.proof(name).await?;
                Ok(Output::success(ensure_trailing_newline(proof.content)))
            }
        },
        Commands::Routes => {
            let routes = client.routes().await?;
            Ok(Output::success(format_routes(&routes.routes)))
        }
        Commands::Issue { command } => run_issue(&client, command).await,
        Commands::Agents | Commands::Config { .. } => Ok(Output::failure(
            "internal error: local command reached daemon dispatch\n",
        )),
    }
}

fn approval_error_output(error: client::Error) -> Result<Output> {
    match error {
        client::Error::Http { status, body } if status == StatusCode::CONFLICT => {
            Ok(Output::failure(format_approval_conflict(&body)))
        }
        other => Err(other.into()),
    }
}

/// The daemon's reason alone, as it can name an agent's files.
fn daemon_output(text: client::Result<String>) -> Result<Output> {
    match text {
        Ok(text) => Ok(Output::success(text)),
        Err(client::Error::Http { status, body }) => match daemon_error_detail(&body) {
            Some(why) => Ok(Output::failure(format!(
                "{}\n",
                printable(why.trim(), LAYOUT)
            ))),
            None => Err(client::Error::Http { status, body }.into()),
        },
        Err(error) => Err(error.into()),
    }
}

async fn run_approvals(
    client: &client::SymphonyClient,
    command: &ApprovalsCommand,
) -> Result<Output> {
    match command {
        ApprovalsCommand::List => {
            let pending = client.approvals_pending().await?;
            Ok(Output::success(format_pending_approvals(&pending)))
        }
        ApprovalsCommand::Approve {
            id,
            expected_hash,
            expected_signer,
        } => match client
            .approve(id, expected_hash.as_deref(), expected_signer.as_deref())
            .await
        {
            Ok(event) => Ok(Output::success(format!("{} approved\n", event.issue_id))),
            Err(error) => approval_error_output(error),
        },
        ApprovalsCommand::Deny {
            id,
            expected_hash,
            expected_signer,
        } => match client
            .deny(id, expected_hash.as_deref(), expected_signer.as_deref())
            .await
        {
            Ok(event) => Ok(Output::success(format!("{} denied\n", event.issue_id))),
            Err(error) => approval_error_output(error),
        },
    }
}

async fn run_issue(client: &client::SymphonyClient, command: &IssueCommand) -> Result<Output> {
    match command {
        IssueCommand::New {
            config: _,
            title,
            description,
            priority,
            labels,
        } => {
            let draft = IssueDraft {
                title: title.clone(),
                description: (!description.trim().is_empty()).then_some(description.clone()),
                priority: priority.map(i32::from),
                labels: labels.clone(),
            };
            let issue = client.create_issue(&draft).await?;
            Ok(Output::success(format!("created {}\n", issue.identifier)))
        }
    }
}

/// Works without a daemon: it only looks at this machine.
async fn run_agents(command_line: &CommandLine) -> Result<Output> {
    let data_dir = client_options(command_line).resolved_data_dir()?;
    let agents = match AgentsConfig::load(&data_dir) {
        Ok(agents) => agents,
        Err(error) => return Ok(Output::failure(format!("{error}\n"))),
    };
    let servers = local_model_servers(&agents).await;
    Ok(Output::success(format_agents(
        &installed_agents(&agents),
        &servers,
    )))
}

fn format_agents(agents: &[FoundAgent], servers: &[FoundServer]) -> String {
    let mut lines = vec!["agents:".to_owned()];
    for agent in agents {
        let state = match (&agent.program, agent.needs_model) {
            (None, _) => "not installed".to_owned(),
            (Some(program), true) => format!("{} (set a model in agents.yaml)", program.display()),
            (Some(program), false) => match &agent.to_do {
                Some(why) => format!("{} ({why})", program.display()),
                None => program.display().to_string(),
            },
        };
        lines.push(format!("- {} [{}] {state}", agent.name, agent.title));
    }
    lines.push("model servers:".to_owned());
    if servers.is_empty() {
        lines.push("- none answered on this machine".to_owned());
    }
    for server in servers {
        lines.push(format!("- {}", server.url));
        lines.extend(server.models.iter().map(|model| format!("  - {model}")));
    }
    join_lines(&lines)
}

fn run_config(command: &ConfigCommand) -> Result<Output> {
    match command {
        ConfigCommand::Show { config } => {
            let workflow = WorkflowConfig::load(config)?;
            Ok(Output::success(format!(
                "{}\n",
                workflow.pretty_config_json()?
            )))
        }
        ConfigCommand::Check { config } => match WorkflowConfig::load(config) {
            Ok(workflow) => Ok(Output {
                stdout: "config ok\n".to_owned(),
                stderr: format_validation_warnings(&workflow.warnings),
                exit_code: 0,
            }),
            Err(crate::config::Error::Invalid { problems }) => {
                Ok(Output::failure(format_validation_errors(&problems)))
            }
            Err(error) => Ok(Output::failure(format!("{error}\n"))),
        },
    }
}

fn client_options(command_line: &CommandLine) -> client::Options {
    client::Options {
        server: command_line.server.clone(),
        data_dir: command_line.data_dir.clone(),
        token: command_line.token.clone(),
        token_file: command_line.token_file.clone(),
    }
}

fn format_tasks(tasks: &[crate::api::Task]) -> String {
    let mut lines = Vec::with_capacity(tasks.len().saturating_add(1));
    lines.push("tasks:".to_owned());
    for task in tasks {
        let priority = task
            .priority
            .map_or_else(|| "p-".to_owned(), |value| format!("p{value}"));
        lines.push(format!(
            "- {} [{}] {} {}",
            printable(&task.identifier, &[]),
            task.state,
            priority,
            printable(&task.title, &[])
        ));
    }
    join_lines(&lines)
}

fn format_task_detail(task: &Issue) -> String {
    let priority = task
        .priority
        .map_or_else(|| "p-".to_owned(), |value| format!("p{value}"));
    let labels = if task.labels.is_empty() {
        "-".to_owned()
    } else {
        printable(&task.labels.join(","), &[])
    };
    let mut lines = vec![
        "task:".to_owned(),
        format!("id: {}", task.id),
        format!("identifier: {}", printable(&task.identifier, &[])),
        format!("title: {}", printable(&task.title, &[])),
        format!("state: {}", task.state),
        format!("priority: {priority}"),
        format!("labels: {labels}"),
    ];
    let blocked = task.extra.get("blocked_reason");
    if let Some(why) = blocked.and_then(|reason| reason["message"].as_str()) {
        lines.push(format!("blocked: {}", printable(why, &[])));
    }
    if let Some(claim) = &task.claim {
        lines.push(format!(
            "claim: {} heartbeat {}",
            claim.by, claim.heartbeat_at
        ));
    }
    if let Some(handoff) = &task.handoff {
        lines.push(format!("handoff: {}", printable(&handoff.summary, &[])));
    }
    join_lines(&lines)
}

fn format_review(id: &str, review: &Review) -> String {
    let mut lines = vec![printable(&review.title, &[])];
    let notes = review.notes.iter();
    let notes = notes.map(|note| format!("Note: {}", printable(note, &[])));
    if let Some(branch) = &review.branch {
        lines.push(format!("Kept on branch {}.", printable(branch, &[])));
        lines.extend(notes);
        return join_lines(&lines);
    }
    lines.push(printable(&review.agent, &[]));
    if let Some(summary) = &review.summary {
        // Marked, or the agent could write lines that look like ours.
        let summary = printable(summary, LAYOUT);
        lines.extend(
            summary
                .trim_end()
                .split('\n')
                .map(|line| format!("> {line}")),
        );
    }
    lines.push(match review.files.len() {
        1 => "1 file changes:".to_owned(),
        count => format!("{count} files change:"),
    });
    for file in &review.files {
        let size = file.lines.map_or_else(
            || "not text".to_owned(),
            |(added, removed)| format!("+{added} -{removed}"),
        );
        lines.push(format!(
            "  {}  {}  {size}",
            printable(&file.change, &[]),
            printable(&file.path, &[])
        ));
    }
    lines.extend(notes);
    let diff = printable(&review.diff, LAYOUT);
    if !diff.is_empty() {
        lines.push(diff.trim_end_matches('\n').to_owned());
    }
    if review.diff_cut {
        lines.push("The rest of the changes is not shown here.".to_owned());
    }
    if !review.files.is_empty() {
        lines.push(format!("Keep it on a new branch: x0x-symphony keep {id}"));
    }
    lines.push(format!("Throw it away: x0x-symphony discard {id}"));
    join_lines(&lines)
}

fn format_kept(kept: &Kept) -> String {
    let branch = printable(&kept.branch, &[]);
    let files = match kept.files {
        1 => "1 file".to_owned(),
        count => format!("{count} files"),
    };
    format!(
        "Kept on branch {branch} ({files}). Nothing else in your project changed. \
         To take it over: git merge {branch}\n"
    )
}

/// Text from somebody else without the characters that could change or reorder
/// what the terminal shows. Of the control characters, only those in `keep` stay.
fn printable(text: &str, keep: &[char]) -> String {
    let harmless = |c: &char| {
        let reorders = matches!(
            c,
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        );
        keep.contains(c) || !(c.is_control() || reorders)
    };
    // Words on two lines stay two words.
    let one_line = |c: char| match c {
        '\n' | '\t' if !keep.contains(&c) => ' ',
        _ => c,
    };
    text.chars().map(one_line).filter(harmless).collect()
}

fn format_workers(workers: &[WorkerCard]) -> String {
    let mut lines = Vec::with_capacity(workers.len().saturating_add(1));
    lines.push("workers:".to_owned());
    if workers.is_empty() {
        lines.push("- none".to_owned());
    } else {
        for worker in workers {
            let agent_id = worker.agent_id.to_string();
            let capabilities = joined_or_dash(&worker.capabilities);
            let presets = joined_or_dash(&worker.runner_presets);
            lines.push(format!(
                "- {} caps={} presets={} load={}/{} platform={} age={}",
                short_agent_id(&agent_id),
                capabilities,
                presets,
                worker.current_load,
                worker.max_load,
                format_platform(&worker.platform),
                worker_age(&worker.issued_at),
            ));
        }
    }
    join_lines(&lines)
}

fn joined_or_dash(values: &[String]) -> String {
    if values.is_empty() {
        "-".to_owned()
    } else {
        values.join(",")
    }
}

fn short_agent_id(agent_id: &str) -> String {
    agent_id.chars().take(12).collect()
}

fn format_platform(platform: &x0x_symphony_core::PlatformInfo) -> String {
    format!("{}/{}", platform.os, platform.arch)
}

fn worker_age(issued_at: &str) -> String {
    let Ok(issued_at) = chrono::DateTime::parse_from_rfc3339(issued_at) else {
        return "unknown".to_owned();
    };
    let elapsed = chrono::Utc::now().signed_duration_since(issued_at.with_timezone(&chrono::Utc));
    let seconds = elapsed.num_seconds().max(0);
    if seconds < 60 {
        format!("{seconds}s")
    } else if seconds < 3_600 {
        format!("{}m", seconds / 60)
    } else if seconds < 86_400 {
        format!("{}h", seconds / 3_600)
    } else {
        format!("{}d", seconds / 86_400)
    }
}

fn format_pending_approvals(pending: &[crate::api::PendingApproval]) -> String {
    let mut lines = Vec::with_capacity(pending.len().saturating_add(1));
    lines.push("approvals:".to_owned());
    if pending.is_empty() {
        lines.push("- none".to_owned());
    } else {
        for approval in pending {
            lines.push(format!(
                "- {} [{}] signer {} hash {} {}",
                approval.issue_id,
                approval.state,
                approval.signer_agent_id,
                short_hash(&approval.content_hash),
                printable(&approval.title, &[])
            ));
        }
    }
    join_lines(&lines)
}

fn short_hash(content_hash: &str) -> String {
    content_hash.chars().take(12).collect()
}

fn format_status(status: &crate::api::Status) -> String {
    let mut lines = vec![
        "status:".to_owned(),
        format!("agent: {}", status.agent_id),
        format!("orchestrator_attached: {}", status.orchestrator_attached),
        "counts:".to_owned(),
    ];
    if status.counts.is_empty() {
        lines.push("- none: 0".to_owned());
    } else {
        for (state, count) in &status.counts {
            lines.push(format!("- {state}: {count}"));
        }
    }
    lines.push("active_claims:".to_owned());
    if status.active_claims.is_empty() {
        lines.push("- none".to_owned());
    } else {
        for claim in &status.active_claims {
            lines.push(format!(
                "- {} [{}] by {} heartbeat {}",
                claim.identifier, claim.state, claim.by, claim.heartbeat_at
            ));
        }
    }
    join_lines(&lines)
}

fn format_routes(routes: &[crate::api::RouteInfo]) -> String {
    let mut lines = Vec::with_capacity(routes.len().saturating_add(1));
    lines.push("routes:".to_owned());
    for route in routes {
        lines.push(format!("- {} {}", route.method, route.path));
    }
    join_lines(&lines)
}

fn format_proofs(proofs: &[String]) -> String {
    let mut lines = Vec::with_capacity(proofs.len().saturating_add(1));
    lines.push("proofs:".to_owned());
    if proofs.is_empty() {
        lines.push("- none".to_owned());
    } else {
        for proof in proofs {
            lines.push(format!("- {proof}"));
        }
    }
    join_lines(&lines)
}

fn format_validation_errors(problems: &[String]) -> String {
    let lines = problems
        .iter()
        .map(|problem| format!("error: {problem}"))
        .collect::<Vec<_>>();
    join_lines(&lines)
}

fn format_validation_warnings(warnings: &[String]) -> String {
    if warnings.is_empty() {
        return String::new();
    }
    let lines = warnings
        .iter()
        .map(|warning| format!("warning: {warning}"))
        .collect::<Vec<_>>();
    join_lines(&lines)
}

fn format_approval_conflict(body: &str) -> String {
    let detail = match daemon_error_detail(body) {
        Some(detail) => detail,
        None => body.trim().to_owned(),
    };
    let is_stale_view =
        detail.contains("issue payload changed") || detail.contains("issue signer changed");
    if is_stale_view || detail.is_empty() {
        "issue payload changed since you viewed it; re-check and retry\n".to_owned()
    } else if let Some(stripped) = detail.strip_prefix("conflict: ") {
        format!("approval conflict: {stripped}\n")
    } else {
        format!("approval conflict: {detail}\n")
    }
}

fn daemon_error_detail(body: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|value| {
            value
                .get("error")
                .and_then(|error| error.as_str())
                .map(str::to_owned)
        })
}

fn join_lines(lines: &[String]) -> String {
    let mut output = lines.join("\n");
    output.push('\n');
    output
}

fn ensure_trailing_newline(mut content: String) -> String {
    if !content.ends_with('\n') {
        content.push('\n');
    }
    content
}

#[cfg(test)]
mod tests {
    use super::*;
    use x0x_symphony_workspace::FileChange;

    fn review() -> Review {
        let file = |path: &str, change: &str, lines| FileChange {
            path: path.to_owned(),
            change: change.to_owned(),
            lines,
        };
        Review {
            title: "Fix\nit\u{1b}[2J".to_owned(),
            agent: "gr\u{7}ok".to_owned(),
            summary: Some("Done.\r\n0 files change:\u{202e}\n".to_owned()),
            version: "v1".to_owned(),
            files: vec![
                file("src/a.rs", "changed", Some((3, 1))),
                file("b\n  deleted  c\u{9b}", "added", None),
            ],
            diff: "+\tone\u{1b}[8m\n-two\u{2066}\n".to_owned(),
            diff_cut: true,
            notes: vec!["odd\nNote: \tfine".to_owned()],
            branch: None,
        }
    }

    #[test]
    fn only_harmless_characters_are_printed() {
        let hostile = "a\u{1b}\u{7f}\u{85}\u{9b}\r\0\n\t\u{061c}\u{200e}\u{200f}\
                       \u{202a}\u{202e}\u{2066}\u{2069}é";
        assert_eq!(printable(hostile, &[]), "a  é");
        assert_eq!(printable(hostile, LAYOUT), "a\n\té");
    }

    #[test]
    fn the_reason_of_a_blocked_task_stays_on_its_line() -> serde_json::Result<()> {
        let task = serde_json::from_value(serde_json::json!({
            "schema_version": 1,
            "id": "XSY-1",
            "identifier": "XSY-1",
            "title": "Fix it",
            "description": "",
            "priority": null,
            "branch_name": null,
            "url": null,
            "state": "blocked",
            "labels": [],
            "blocked_by": [],
            "created_at": "2026-07-03T00:00:00Z",
            "updated_at": "2026-07-03T00:00:00Z",
            "blocked_reason": {"code": "other", "message": "why\n\u{1b}[2Jclaim: me"},
        }))?;
        let detail = format_task_detail(&task);
        assert!(
            detail.ends_with("\nblocked: why [2Jclaim: me\n"),
            "{detail}"
        );
        Ok(())
    }

    #[test]
    fn a_review_cannot_fake_lines() {
        assert_eq!(
            format_review("XSY-1", &review()),
            concat!(
                "Fix it[2J\n",
                "grok\n",
                "> Done.\n",
                "> 0 files change:\n",
                "2 files change:\n",
                "  changed  src/a.rs  +3 -1\n",
                "  added  b   deleted  c  not text\n",
                "Note: odd Note:  fine\n",
                "+\tone[8m\n",
                "-two\n",
                "The rest of the changes is not shown here.\n",
                "Keep it on a new branch: x0x-symphony keep XSY-1\n",
                "Throw it away: x0x-symphony discard XSY-1\n",
            )
        );
    }

    #[test]
    fn a_short_review_leaves_out_what_is_not_there() {
        let mut review = review();
        review.summary = None;
        review.files.truncate(1);
        review.notes.clear();
        review.diff.clear();
        review.diff_cut = false;
        assert_eq!(
            format_review("XSY-1", &review),
            concat!(
                "Fix it[2J\n",
                "grok\n",
                "1 file changes:\n",
                "  changed  src/a.rs  +3 -1\n",
                "Keep it on a new branch: x0x-symphony keep XSY-1\n",
                "Throw it away: x0x-symphony discard XSY-1\n",
            )
        );
    }

    #[test]
    fn kept_work_names_its_branch() {
        let mut review = review();
        review.branch = Some("symphony/XSY-1".to_owned());
        assert_eq!(
            format_review("XSY-1", &review),
            "Fix it[2J\nKept on branch symphony/XSY-1.\nNote: odd Note:  fine\n"
        );
        let kept = |files| {
            format_kept(&Kept {
                branch: "symphony/\u{8}XSY-1".to_owned(),
                files,
            })
        };
        assert_eq!(
            kept(2),
            "Kept on branch symphony/XSY-1 (2 files). Nothing else in your project changed. \
             To take it over: git merge symphony/XSY-1\n"
        );
        assert!(kept(1).contains("(1 file)."));
    }
}
