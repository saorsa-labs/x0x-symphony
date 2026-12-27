use std::error::Error;

use axum::{
    extract::Path,
    http::{Method, StatusCode},
    routing::{delete, get, post},
    Json, Router,
};
use clap::{error::ErrorKind, Parser};
use serde_json::json;
use tokio::{net::TcpListener, task::JoinHandle};
use x0x_symphony_bin::cli::{self, CommandLine};

struct StubDaemon {
    server: String,
    task: JoinHandle<()>,
}

impl Drop for StubDaemon {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test]
async fn tasks_snapshot() -> Result<(), Box<dyn Error>> {
    let daemon = spawn_stub_daemon().await?;
    let stdout = run_cli(&[
        "x0x-symphony",
        "--server",
        &daemon.server,
        "--token",
        "stub-token",
        "tasks",
    ])
    .await?;
    assert_eq!(
        stdout,
        "tasks:\n- XSY-0001 [todo] p2 Write daemon\n- XSY-0002 [review] p- Review CLI\n"
    );
    Ok(())
}

#[tokio::test]
async fn task_detail_snapshot() -> Result<(), Box<dyn Error>> {
    let daemon = spawn_stub_daemon().await?;
    let stdout = run_cli(&[
        "x0x-symphony",
        "--server",
        &daemon.server,
        "--token",
        "stub-token",
        "tasks",
        "--id",
        "XSY-0001",
    ])
    .await?;
    assert_eq!(
        stdout,
        concat!(
            "task:\n",
            "id: XSY-0001\n",
            "identifier: XSY-0001\n",
            "title: Write daemon\n",
            "state: todo\n",
            "priority: p2\n",
            "labels: x0x-symphony\n",
        )
    );
    Ok(())
}

#[tokio::test]
async fn status_snapshot() -> Result<(), Box<dyn Error>> {
    let daemon = spawn_stub_daemon().await?;
    let stdout = run_cli(&[
        "x0x-symphony",
        "--server",
        &daemon.server,
        "--token",
        "stub-token",
        "status",
    ])
    .await?;
    assert_eq!(
        stdout,
        concat!(
            "status:\n",
            "agent: symphonyd\n",
            "orchestrator_attached: true\n",
            "counts:\n",
            "- review: 1\n",
            "- todo: 1\n",
            "active_claims:\n",
            "- XSY-0001 [in_progress] by worker-a heartbeat 2026-07-02T00:00:00Z\n",
        )
    );
    Ok(())
}

#[tokio::test]
async fn workers_snapshot() -> Result<(), Box<dyn Error>> {
    let daemon = spawn_stub_daemon().await?;
    let stdout = run_cli(&[
        "x0x-symphony",
        "--server",
        &daemon.server,
        "--token",
        "stub-token",
        "workers",
    ])
    .await?;
    assert!(stdout.starts_with(
        "workers:\n- worker-a caps=rust,tests presets=claude_code load=1/3 platform=linux/x86_64 age="
    ));
    Ok(())
}

#[tokio::test]
async fn routes_snapshot() -> Result<(), Box<dyn Error>> {
    let daemon = spawn_stub_daemon().await?;
    let stdout = run_cli(&[
        "x0x-symphony",
        "--server",
        &daemon.server,
        "--token",
        "stub-token",
        "routes",
    ])
    .await?;
    assert_eq!(
        stdout,
        "routes:\n- GET /health\n- GET /symphony/status\n- GET /symphony/tasks\n"
    );
    Ok(())
}

#[tokio::test]
async fn approvals_list_snapshot() -> Result<(), Box<dyn Error>> {
    let daemon = spawn_stub_daemon().await?;
    let stdout = run_cli(&[
        "x0x-symphony",
        "--server",
        &daemon.server,
        "--token",
        "stub-token",
        "approvals",
        "list",
    ])
    .await?;
    assert_eq!(
        stdout,
        "approvals:\n- XSY-0003 [todo] signer network-signer hash abcdef123456 Review network task\n"
    );
    Ok(())
}

#[tokio::test]
async fn approvals_approve_snapshot() -> Result<(), Box<dyn Error>> {
    let daemon = spawn_stub_daemon().await?;
    let stdout = run_cli(&[
        "x0x-symphony",
        "--server",
        &daemon.server,
        "--token",
        "stub-token",
        "approvals",
        "approve",
        "XSY-0003",
        "--expected-hash",
        "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
        "--expected-signer",
        "network-signer",
    ])
    .await?;
    assert_eq!(stdout, "XSY-0003 approved\n");
    Ok(())
}

#[tokio::test]
async fn approvals_deny_snapshot() -> Result<(), Box<dyn Error>> {
    let daemon = spawn_stub_daemon().await?;
    let stdout = run_cli(&[
        "x0x-symphony",
        "--server",
        &daemon.server,
        "--token",
        "stub-token",
        "approvals",
        "deny",
        "XSY-0003",
    ])
    .await?;
    assert_eq!(stdout, "XSY-0003 denied\n");
    Ok(())
}

#[tokio::test]
async fn approvals_conflict_is_operator_friendly() -> Result<(), Box<dyn Error>> {
    let daemon = spawn_stub_daemon().await?;
    let output = run_cli_output(&[
        "x0x-symphony",
        "--server",
        &daemon.server,
        "--token",
        "stub-token",
        "approvals",
        "approve",
        "XSY-CONFLICT",
        "--expected-hash",
        "stale",
    ])
    .await?;
    assert_eq!(output.exit_code, 1);
    assert_eq!(output.stdout, "");
    assert_eq!(
        output.stderr,
        "issue payload changed since you viewed it; re-check and retry\n"
    );
    Ok(())
}

#[tokio::test]
async fn finished_work_snapshots() -> Result<(), Box<dyn Error>> {
    let daemon = spawn_stub_daemon().await?;
    let ask = |args: &[&str]| {
        let mut all = vec!["x0x-symphony", "--server", &daemon.server];
        all.extend(["--token", "stub-token"]);
        all.extend(args);
        CommandLine::try_parse_from(all).map(cli::run)
    };
    let kept = "Kept on branch symphony/XSY-0001 (2 files). Nothing else in your project changed. \
                To take it over: git merge symphony/XSY-0001\n";
    for (args, stdout) in [
        (
            &["review", "XSY-0001"][..],
            "Write daemon\nKept on branch symphony/XSY-0001.\n",
        ),
        (&["keep", "XSY-0001"], kept),
        (&["discard", "XSY-0001"], "Thrown away.\n"),
    ] {
        assert_eq!(ask(args)?.await?, cli::Output::success(stdout));
    }
    let refused = ask(&["keep", "XSY-0002"])?.await?;
    assert_eq!(refused, cli::Output::failure("not reviewed\n"));
    Ok(())
}

#[tokio::test]
async fn lent_models() -> Result<(), Box<dyn Error>> {
    let stub = spawn_stub_daemon().await?;
    let ask = |args: &[&str]| {
        let mut all = vec!["x0x-symphony", "--server", &stub.server];
        all.extend(["--token", "stub-token"]);
        all.extend(args);
        CommandLine::try_parse_from(all).map(cli::run)
    };
    let wish = [
        "lend",
        "kestrel",
        "--to",
        "rowan",
        "--requests-per-day",
        "9",
    ];
    let unasked = ask(&wish)?.await?;
    assert_eq!(unasked.exit_code, 1, "no terminal, so nobody can say yes");
    assert!(unasked.stderr.contains("at most 9 requests a day"));
    assert!(unasked.stderr.contains("Nothing is lent yet"));

    let lent = "Lent kestrel to rowan until 2027-01-25. The loan's id is 1a2b3c4d.\n\
                Your friend also has to trust your agent once, on their machine:\n  \
                x0x trust set aa11 trusted\n";
    let listed = "- 1a2b3c4d kestrel to rowan until 2027-01-25, open\n  \
                  today: 3 of 9 requests, 42 tokens\n";
    let ended = "Taken back. Your friend cannot use it any more. x0x did not answer, so it \
                 will be told later.\n";
    let mut agreed = wish.to_vec();
    agreed.push("--yes");
    for (args, stdout) in [
        (&agreed[..], lent),
        (&["loans"], listed),
        (&["unlend", "1a2b3c4d"], ended),
    ] {
        assert_eq!(ask(args)?.await?, cli::Output::success(stdout));
    }
    Ok(())
}

#[tokio::test]
async fn borrowed_models() -> Result<(), Box<dyn Error>> {
    let stub = spawn_stub_daemon().await?;
    let ask = |args: &[&str]| {
        let mut all = vec!["x0x-symphony", "--server", &stub.server];
        all.extend(["--token", "stub-token"]);
        all.extend(args);
        CommandLine::try_parse_from(all).map(cli::run)
    };
    let listed = "borrowed:\n\
                  - osprey: Org/osprey from Rowan until 2027-01-25. it has ended\n\
                  on offer:\n\
                  - 1a2b3c4d from Rowan, until 2027-01-25\n\
                  - 5e6f7a8b from cc33, whom x0x does not trust yet, until 2027-01-25\n\
                  `x0x-symphony borrow ID` asks the lender what it is.\n";
    let borrowed = "Borrowed kestrel from Rowan until 2027-01-25. It is called k here.\n\
                    To use it, say so in agents.yaml, for an agent and for each project:\n  \
                    agents:\n    pi: {model: {loan: k}}\n  \
                    projects:\n    PROJECT: {folder: FOLDER, loans: [k]}\n\
                    Then restart x0x-symphonyd.\n";
    let returned = "Given back. Jobs that use it stop now. Its lender is not told.\n";
    for (args, stdout) in [
        (&["borrow"][..], listed),
        (&["borrow", "1a2b3c4d", "--as", "k", "--yes"], borrowed),
        (&["return", "k"], returned),
    ] {
        assert_eq!(ask(args)?.await?, cli::Output::success(stdout));
    }
    let unasked = ask(&["borrow", "1a2b3c4d"])?.await?;
    assert_eq!(unasked.exit_code, 1, "no terminal, so nobody can say yes");
    for part in [
        "Rowan lends you kestrel until 2027-01-25. Their agent is cc33.",
        "3 of 9 requests, 42 tokens",
        "Rowan can read everything",
        "Nothing is borrowed yet",
    ] {
        assert!(unasked.stderr.contains(part), "{}", unasked.stderr);
    }
    Ok(())
}

#[test]
fn workers_help_snapshot() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        render_help(&["workers"])?,
        concat!(
            "Show live worker-discovery cards\n\n",
            "Usage: x0x-symphony workers\n\n",
            "Options:\n",
            "  -h, --help  Print help\n",
        )
    );
    Ok(())
}

#[test]
fn approvals_help_snapshots() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        render_help(&["approvals"])?,
        concat!(
            "Inspect and act on network-sourced task approvals\n\n",
            "Usage: x0x-symphony approvals <COMMAND>\n\n",
            "Commands:\n",
            "  list     List network-sourced issues awaiting an approval decision\n",
            "  approve  Approve a network-sourced issue for execution\n",
            "  deny     Deny a network-sourced issue (terminal until payload changes)\n",
            "  help     Print this message or the help of the given subcommand(s)\n\n",
            "Options:\n",
            "  -h, --help  Print help\n",
        )
    );
    assert_eq!(
        render_help(&["approvals", "list"])?,
        concat!(
            "List network-sourced issues awaiting an approval decision\n\n",
            "Usage: x0x-symphony approvals list\n\n",
            "Options:\n",
            "  -h, --help  Print help\n",
        )
    );
    assert_eq!(
        render_help(&["approvals", "approve"])?,
        concat!(
            "Approve a network-sourced issue for execution\n\n",
            "Usage: x0x-symphony approvals approve [OPTIONS] <ID>\n\n",
            "Arguments:\n",
            "  <ID>  Issue id to approve\n\n",
            "Options:\n",
            "      --expected-hash <EXPECTED_HASH>\n",
            "          Optional expected content hash; POST fails with 409 if it no longer matches (stale-UI protection)\n",
            "      --expected-signer <EXPECTED_SIGNER>\n",
            "          Optional expected network signer agent id; POST fails with 409 on mismatch\n",
            "  -h, --help\n",
            "          Print help\n",
        )
    );
    assert_eq!(
        render_help(&["approvals", "deny"])?,
        concat!(
            "Deny a network-sourced issue (terminal until payload changes)\n\n",
            "Usage: x0x-symphony approvals deny [OPTIONS] <ID>\n\n",
            "Arguments:\n",
            "  <ID>  Issue id to deny\n\n",
            "Options:\n",
            "      --expected-hash <EXPECTED_HASH>\n",
            "          Optional expected content hash; POST fails with 409 if it no longer matches (stale-UI protection)\n",
            "      --expected-signer <EXPECTED_SIGNER>\n",
            "          Optional expected network signer agent id; POST fails with 409 on mismatch\n",
            "  -h, --help\n",
            "          Print help\n",
        )
    );
    Ok(())
}

#[tokio::test]
async fn proofs_list_snapshot() -> Result<(), Box<dyn Error>> {
    let daemon = spawn_stub_daemon().await?;
    let stdout = run_cli(&[
        "x0x-symphony",
        "--server",
        &daemon.server,
        "--token",
        "stub-token",
        "proofs",
        "list",
    ])
    .await?;
    assert_eq!(
        stdout,
        "proofs:\n- XSY-0001/run.txt\n- XSY-0002/report.txt\n"
    );
    Ok(())
}

#[tokio::test]
async fn issue_new_dispatches_to_daemon_create_issue() -> Result<(), Box<dyn Error>> {
    let daemon = spawn_stub_daemon().await?;
    let stdout = run_cli(&[
        "x0x-symphony",
        "--server",
        &daemon.server,
        "--token",
        "stub-token",
        "issue",
        "new",
        "--title",
        "Shard me",
        "--description",
        "body",
        "--priority",
        "2",
        "--label",
        "x0x-symphony",
    ])
    .await?;

    assert_eq!(stdout, "created TASK-NEW\n");
    Ok(())
}

#[test]
fn issue_new_help_renders() -> Result<(), Box<dyn Error>> {
    let help = render_help(&["issue", "new"])?;
    assert!(help.contains("Create an issue through the daemon tracker"));
    assert!(help.contains("--title <TITLE>"));
    Ok(())
}

#[tokio::test]
async fn config_show_snapshot() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let workflow_path = dir.path().join("WORKFLOW.md");
    std::fs::write(&workflow_path, valid_workflow("/tmp/xsy-workspaces"))?;
    let config_arg = workflow_path.to_string_lossy().into_owned();
    let stdout = run_cli(&["x0x-symphony", "config", "show", "--config", &config_arg]).await?;
    assert_eq!(
        stdout,
        concat!(
            "{\n",
            "  \"agent\": {\n",
            "    \"max_concurrent_agents\": 1,\n",
            "    \"max_concurrent_agents_by_state\": {\n",
            "      \"todo\": 1\n",
            "    },\n",
            "    \"max_retry_backoff_ms\": 1000,\n",
            "    \"max_turns\": 2\n",
            "  },\n",
            "  \"hooks\": {\n",
            "    \"after_create\": \"true\",\n",
            "    \"after_run\": \"true\",\n",
            "    \"before_remove\": \"true\",\n",
            "    \"before_run\": \"true\",\n",
            "    \"timeout_ms\": 1\n",
            "  },\n",
            "  \"polling\": {\n",
            "    \"interval_ms\": 1\n",
            "  },\n",
            "  \"runner\": {\n",
            "    \"command\": \"echo\",\n",
            "    \"kind\": \"shell\"\n",
            "  },\n",
            "  \"tracker\": {\n",
            "    \"kind\": \"x0x_crdt\",\n",
            "    \"list_id\": \"x0x-symphony\",\n",
            "    \"public\": true\n",
            "  },\n",
            "  \"workspace\": {\n",
            "    \"root\": \"/tmp/xsy-workspaces\"\n",
            "  }\n",
            "}\n",
        )
    );
    Ok(())
}

async fn spawn_stub_daemon() -> Result<StubDaemon, Box<dyn Error>> {
    let app = Router::new()
        .route("/symphony/tasks", get(stub_tasks))
        .route("/symphony/tasks/{id}", get(stub_task_detail))
        .route(
            "/symphony/tasks/{id}/work",
            get(stub_work).delete(stub_work),
        )
        .route("/symphony/tasks/{id}/keep", post(stub_keep))
        .route("/symphony/loans", get(stub_loans).post(stub_lend))
        .route("/symphony/loans/{id}", delete(stub_unlend))
        .route("/symphony/borrowed", get(stub_borrowed).post(stub_borrow))
        .route("/symphony/borrowed/{name}", delete(|| async { "null" }))
        .route("/symphony/offers/{id}", get(stub_offer))
        .route("/symphony/status", get(stub_status))
        .route("/symphony/workers", get(stub_workers))
        .route("/symphony/routes", get(stub_routes))
        .route("/symphony/approvals/pending", get(stub_pending_approvals))
        .route("/symphony/approvals/{id}", post(stub_submit_approval))
        .route("/symphony/issues", post(stub_create_issue))
        .route("/symphony/proofs", get(stub_proofs));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        let result = axum::serve(listener, app).await;
        if let Err(_error) = result {}
    });
    Ok(StubDaemon {
        server: format!("http://{addr}"),
        task,
    })
}

async fn run_cli(args: &[&str]) -> Result<String, Box<dyn Error>> {
    let output = run_cli_output(args).await?;
    assert_eq!(output.exit_code, 0);
    assert_eq!(output.stderr, "");
    Ok(output.stdout)
}

async fn run_cli_output(args: &[&str]) -> Result<cli::Output, Box<dyn Error>> {
    let command_line = CommandLine::try_parse_from(args)?;
    cli::run(command_line).await.map_err(Into::into)
}

fn render_help(path: &[&str]) -> Result<String, Box<dyn Error>> {
    let mut args = Vec::with_capacity(path.len().saturating_add(2));
    args.push("x0x-symphony");
    args.extend_from_slice(path);
    args.push("--help");
    match CommandLine::try_parse_from(args) {
        Ok(_) => Err(std::io::Error::other("help parse unexpectedly succeeded").into()),
        Err(error) if error.kind() == ErrorKind::DisplayHelp => Ok(error.to_string()),
        Err(error) => Err(error.into()),
    }
}

fn loan() -> serde_json::Value {
    json!({
        "id": "1a2b3c4d", "model": "kestrel", "to": "rowan", "agent": "bb22",
        "ends": 1_800_835_200_u64, "limits": {"requests": 9, "tokens": null},
        "today": {"date": "2026-12-26", "requests": 3, "tokens": 42},
        "open": true, "problem": null,
    })
}

fn offer(id: &str, trusted: bool) -> serde_json::Value {
    json!({
        "id": id, "lender": "cc33", "lender_name": trusted.then_some("Rowan"),
        "trusted": trusted, "ends": 1_800_835_200_u64,
    })
}

async fn stub_borrowed() -> Json<serde_json::Value> {
    let osprey = json!({
        "name": "osprey", "offer": "9a8b7c6d", "model": "Org/osprey", "lender": "cc33", "lender_name": "Rowan",
        "ends": 1_800_835_200_u64, "problem": "it has ended",
    });
    let offers = [offer("1a2b3c4d", true), offer("5e6f7a8b", false)];
    Json(json!({"offers": offers, "borrowed": [osprey], "problem": null}))
}

async fn stub_offer(Path(id): Path<String>) -> Json<serde_json::Value> {
    Json(json!({
        "offer": offer(&id, true), "model": "kestrel",
        "limits": {"requests": 9, "tokens": null},
        "today": {"date": "2026-12-26", "requests": 3, "tokens": 42},
    }))
}

async fn stub_borrow(Json(wish): Json<serde_json::Value>) -> Json<serde_json::Value> {
    assert_eq!(wish["model"], "kestrel");
    Json(json!({
        "name": wish["name"], "offer": "1a2b3c4d", "model": "kestrel", "lender": "cc33", "lender_name": "Rowan",
        "ends": 1_800_835_200_u64, "problem": null,
    }))
}

async fn stub_loans() -> Json<serde_json::Value> {
    Json(json!([loan()]))
}

async fn stub_lend(Json(wish): Json<serde_json::Value>) -> Json<serde_json::Value> {
    assert_eq!(wish["limits"]["requests"], 9);
    assert_eq!(wish["days"], 30);
    Json(json!({"loan": loan(), "lender": "aa11"}))
}

async fn stub_unlend(Path(id): Path<String>) -> Json<serde_json::Value> {
    Json(json!({"id": id, "ended": "here_first"}))
}

async fn stub_tasks() -> Json<serde_json::Value> {
    Json(json!([
        {
            "id": "XSY-0001",
            "identifier": "XSY-0001",
            "title": "Write daemon",
            "state": "todo",
            "priority": 2,
            "labels": ["x0x-symphony"]
        },
        {
            "id": "XSY-0002",
            "identifier": "XSY-0002",
            "title": "Review CLI",
            "state": "review",
            "labels": []
        }
    ]))
}

async fn stub_task_detail(Path(id): Path<String>) -> (StatusCode, Json<serde_json::Value>) {
    if id != "XSY-0001" {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": format!("task not found: {id}")})),
        );
    }
    (
        StatusCode::OK,
        Json(json!({
            "schema_version": 1,
            "id": "XSY-0001",
            "identifier": "XSY-0001",
            "title": "Write daemon",
            "description": "body",
            "priority": 2,
            "state": "todo",
            "branch_name": null,
            "url": null,
            "labels": ["x0x-symphony"],
            "blocked_by": [],
            "created_at": "2026-07-03T00:00:00Z",
            "updated_at": "2026-07-03T00:00:00Z",
            "approval_summary": {"events": 0, "consumed": 0, "has_deny": false}
        })),
    )
}

async fn stub_work(method: Method, Path(id): Path<String>) -> Json<serde_json::Value> {
    Json(if method == Method::DELETE {
        json!({ "id": id })
    } else {
        json!({
            "title": "Write daemon",
            "agent": "grok",
            "summary": null,
            "version": "",
            "files": [],
            "diff": "",
            "diff_cut": false,
            "notes": [],
            "branch": format!("symphony/{id}")
        })
    })
}

async fn stub_keep(Path(id): Path<String>) -> (StatusCode, Json<serde_json::Value>) {
    if id == "XSY-0001" {
        let kept = json!({ "branch": format!("symphony/{id}"), "files": 2 });
        (StatusCode::OK, Json(kept))
    } else {
        // Not every control character is escaped in JSON.
        let error = json!({ "error": "not\u{9b} reviewed\n" });
        (StatusCode::CONFLICT, Json(error))
    }
}

async fn stub_status() -> Json<serde_json::Value> {
    Json(json!({
        "agent_id": "symphonyd",
        "counts": {"review": 1, "todo": 1},
        "active_claims": [
            {
                "id": "XSY-0001",
                "identifier": "XSY-0001",
                "state": "in_progress",
                "by": "worker-a",
                "heartbeat_at": "2026-07-02T00:00:00Z"
            }
        ],
        "orchestrator_attached": true
    }))
}

async fn stub_workers() -> Json<serde_json::Value> {
    Json(json!({
        "workers": [
            {
                "schema_version": 1,
                "agent_id": "worker-a",
                "issued_at": "2026-07-03T00:00:00Z",
                "ttl_seconds": 60,
                "capabilities": ["rust", "tests"],
                "sandbox_levels": ["repo-write"],
                "runner_presets": ["claude_code"],
                "current_load": 1,
                "max_load": 3,
                "platform": {"os": "linux", "arch": "x86_64", "version": "0.1.0"}
            }
        ],
        "view_epoch": 7
    }))
}

async fn stub_routes() -> Json<serde_json::Value> {
    Json(json!({
        "routes": [
            {"method": "GET", "path": "/health"},
            {"method": "GET", "path": "/symphony/status"},
            {"method": "GET", "path": "/symphony/tasks"}
        ]
    }))
}

async fn stub_pending_approvals() -> Json<serde_json::Value> {
    Json(json!([
        {
            "issue_id": "XSY-0003",
            "title": "Review network task",
            "state": "todo",
            "content_hash": "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
            "signer_agent_id": "network-signer",
            "provenance": {"kind": "verified", "signer_agent_id": "network-signer"},
            "approval_summary": {"events": 0, "consumed": 0, "has_deny": false}
        }
    ]))
}

async fn stub_submit_approval(
    Path(id): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> (StatusCode, Json<serde_json::Value>) {
    if id == "XSY-CONFLICT" {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "error": "conflict: issue payload changed: expected content hash stale, current abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"
            })),
        );
    }
    let verdict = body
        .get("verdict")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("approve");
    (
        StatusCode::OK,
        Json(json!({
            "issue_id": id,
            "content_hash": "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
            "signer_agent_id": "network-signer",
            "verdict": verdict,
            "approved_at": "2026-07-03T00:00:00Z",
            "approver_agent_id": "operator"
        })),
    )
}

async fn stub_create_issue(Json(body): Json<serde_json::Value>) -> Json<serde_json::Value> {
    Json(json!({
        "schema_version": 1,
        "id": "TASK-NEW",
        "identifier": "TASK-NEW",
        "title": body.get("title").and_then(serde_json::Value::as_str).unwrap_or("Untitled"),
        "description": body.get("description").and_then(serde_json::Value::as_str).unwrap_or(""),
        "priority": body.get("priority").and_then(serde_json::Value::as_i64),
        "state": "todo",
        "branch_name": null,
        "url": null,
        "labels": body.get("labels").and_then(serde_json::Value::as_array).cloned().unwrap_or_default(),
        "blocked_by": [],
        "created_at": "2026-07-03T00:00:00Z",
        "updated_at": "2026-07-03T00:00:00Z"
    }))
}

async fn stub_proofs() -> Json<serde_json::Value> {
    Json(json!({"proofs": ["XSY-0001/run.txt", "XSY-0002/report.txt"]}))
}

fn valid_workflow(root: &str) -> String {
    format!(
        concat!(
            "---\n",
            "tracker:\n",
            "  kind: x0x_crdt\n",
            "  list_id: x0x-symphony\n",
            "  public: true\n",
            "polling:\n",
            "  interval_ms: 1\n",
            "workspace:\n",
            "  root: {}\n",
            "hooks:\n",
            "  timeout_ms: 1\n",
            "  after_create: \"true\"\n",
            "  before_run: \"true\"\n",
            "  after_run: \"true\"\n",
            "  before_remove: \"true\"\n",
            "agent:\n",
            "  max_concurrent_agents: 1\n",
            "  max_concurrent_agents_by_state:\n",
            "    todo: 1\n",
            "  max_turns: 2\n",
            "  max_retry_backoff_ms: 1000\n",
            "runner:\n",
            "  kind: shell\n",
            "  command: echo\n",
            "---\n",
            "Prompt\n",
        ),
        root
    )
}
