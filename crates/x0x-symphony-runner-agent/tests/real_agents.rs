//! The built-in agents with the real programs and a real model.
//!
//! These need a model server that speaks the `OpenAI` chat API, so they only run
//! when asked to:
//!
//! ```text
//! AGENT_TEST_MODEL_URL=http://127.0.0.1:8080/v1 AGENT_TEST_MODEL_ID=my-model \
//!   cargo nextest run -p x0x-symphony-runner-agent --test real_agents --run-ignored all
//! ```
//!
//! Set `AGENT_TEST_KEY_FILE` to a private JSON file `{"key": "..."}` if the
//! server wants a key. An agent that is not installed is skipped.
//!
//! The `names_a_missing_model` tests bring their own server.
//!
//! `grok_works_with_your_own_sign_in` is different: it uses the built-in recipe
//! as shipped, so it sends one short request to Grok with the sign-in of whoever
//! runs it. It does nothing without `AGENT_TEST_OWN_SIGN_IN=yes`.

#![cfg(target_os = "macos")]
#![allow(clippy::expect_used, clippy::panic, clippy::print_stderr)]

use serde_json::json;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};
use x0x_symphony_core::{
    Issue, IssueId, IssueState, Prompt, Runner, SessionContext, TurnOutcome, TurnStatus,
};
use x0x_symphony_runner_agent::{AgentRunner, AgentsConfig, Error};

fn setting(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

async fn makes_a_file_with_given_model(agent: &str) {
    let (Some(url), Some(id)) = (
        setting("AGENT_TEST_MODEL_URL"),
        setting("AGENT_TEST_MODEL_ID"),
    ) else {
        eprintln!("skipped: no model server given");
        return;
    };
    let sign_in = setting("AGENT_TEST_KEY_FILE").map_or_else(
        || json!({"from": "none"}),
        |path| json!({"from": "json_file", "path": path, "field": "key", "renew": "check the key file"}),
    );
    let yaml = json!({"agents": {agent: {"model": {"url": url, "id": id, "sign_in": sign_in}}}})
        .to_string();
    makes_a_file(
        agent,
        &AgentsConfig::from_owner_yaml(&yaml).expect("agents"),
    )
    .await;
}

async fn makes_a_file(agent: &str, config: &AgentsConfig) {
    let prompt = "Use your shell tool to run exactly this command: echo made-by-agent > result.txt\nThen reply with the single word DONE.";
    let Some((outcome, workspace)) = run(agent, config, prompt).await else {
        return;
    };
    assert_eq!(
        outcome.status,
        TurnStatus::Succeeded,
        "{:?}",
        outcome.summary
    );
    let made = std::fs::read_to_string(workspace.path().join("result.txt")).unwrap_or_default();
    assert_eq!(made.trim(), "made-by-agent");
}

/// One session with one turn, or nothing if the agent is not installed.
async fn run(
    agent: &str,
    config: &AgentsConfig,
    prompt: &str,
) -> Option<(TurnOutcome, tempfile::TempDir)> {
    let data = tempfile::tempdir().expect("data folder");
    let runner = AgentRunner::for_workflow(
        config,
        &json!({"kind": "agent", "agent": agent, "turn_timeout_ms": 240_000}),
        data.path(),
    )
    .expect("runner");
    match runner.check_ready() {
        Err(Error::NotInstalled { .. }) => {
            eprintln!("skipped: {agent} is not installed");
            return None;
        }
        ready => ready.expect("ready"),
    }

    let workspace = tempfile::tempdir().expect("tempdir");
    let issue = Issue::new(
        IssueId::new("ISSUE-1").expect("id"),
        "ISSUE-1",
        "Title",
        IssueState::new("todo").expect("state"),
        "now",
    )
    .expect("issue");
    let mut session = runner
        .start_session(SessionContext::new(issue, workspace.path().to_path_buf()))
        .await
        .expect("start");
    let mut events = runner.stream_events(&session);
    let log = tokio::spawn(async move {
        while let Some(event) = futures_util::StreamExt::next(&mut events).await {
            eprintln!("{:?} {}", event.kind, event.message.unwrap_or_default());
        }
    });
    let outcome = runner
        .run_turn(&mut session, Prompt::new(prompt))
        .await
        .expect("turn");
    let stopped = runner.stop(&session.id).await.expect("session");
    // The stream has to end with the session, or whoever records it waits.
    tokio::time::timeout(std::time::Duration::from_secs(5), log)
        .await
        .expect("events ended")
        .expect("log");
    assert!(stopped.is_confirmed(), "{stopped:?}");
    Some((outcome, workspace))
}

/// A model server without the model that is asked for.
async fn server_without_the_model() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listen");
    let url = format!("http://{}/v1", listener.local_addr().expect("address"));
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(answer_without_the_model(stream));
        }
    });
    url
}

async fn answer_without_the_model(stream: TcpStream) {
    let mut stream = BufReader::new(stream);
    let (mut first, mut length) = (String::new(), 0);
    stream.read_line(&mut first).await.expect("request");
    loop {
        let mut line = String::new();
        stream.read_line(&mut line).await.expect("header");
        if line.trim().is_empty() {
            break;
        }
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = value.trim().parse().expect("length");
        }
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await.expect("body");
    let (status, body) = if first.starts_with("GET /v1/models ") {
        ("200 OK", r#"{"data":[{"id":"small"},{"id":"large"}]}"#)
    } else {
        (
            "404 Not Found",
            r#"{"error":{"message":"no such model","code":"model_not_found"}}"#,
        )
    };
    let answer = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(answer.as_bytes()).await.expect("answer");
}

async fn names_a_missing_model(agent: &str) {
    let model =
        json!({"url": server_without_the_model().await, "id": "gone", "sign_in": {"from": "none"}});
    let yaml = json!({"agents": {agent: {"model": model}}}).to_string();
    let config = AgentsConfig::from_owner_yaml(&yaml).expect("agents");
    let Some((outcome, _workspace)) = run(agent, &config, "Say hello.").await else {
        return;
    };
    assert_eq!(outcome.status, TurnStatus::Failed);
    let summary = outcome.summary.expect("summary");
    eprintln!("SUMMARY {summary}");
    assert!(
        summary.contains(r#"no model "gone". It offers: small, large"#),
        "{summary}"
    );
}

#[tokio::test]
#[ignore = "needs the real program"]
async fn grok_names_a_missing_model() {
    names_a_missing_model("grok").await;
}

#[tokio::test]
#[ignore = "needs the real program"]
async fn pi_names_a_missing_model() {
    names_a_missing_model("pi").await;
}

#[tokio::test]
#[ignore = "needs a model server and the real program"]
async fn grok_makes_a_file() {
    makes_a_file_with_given_model("grok").await;
}

#[tokio::test]
#[ignore = "needs a model server and the real program"]
async fn pi_makes_a_file() {
    makes_a_file_with_given_model("pi").await;
}

#[tokio::test]
#[ignore = "uses your own Grok sign-in"]
async fn grok_works_with_your_own_sign_in() {
    if setting("AGENT_TEST_OWN_SIGN_IN").as_deref() != Some("yes") {
        eprintln!("skipped: AGENT_TEST_OWN_SIGN_IN is not yes");
        return;
    }
    let config = AgentsConfig::from_owner_yaml("{}").expect("agents");
    let file = std::path::Path::new(&setting("HOME").expect("home")).join(".grok/auth.json");
    assert!(file.is_file(), "no Grok sign-in here");

    // Says only whether the sign-in could be opened, never what is in it.
    let workspace = tempfile::tempdir().expect("tempdir");
    let workflow = json!({"kind": "agent", "agent": "grok"});
    let runner = AgentRunner::for_workflow(&config, &workflow, workspace.path()).expect("runner");
    let look = r#"if : < "$1"; then echo readable; else echo refused; fi 2>/dev/null > look.txt"#;
    let command = ["/bin/sh", "-c", look, "sh", file.to_str().expect("path")].map(str::to_owned);
    runner
        .run_check(
            workspace.path(),
            &command,
            std::time::Duration::from_secs(30),
        )
        .await
        .expect("check");
    let seen = std::fs::read_to_string(workspace.path().join("look.txt")).expect("look");
    assert_eq!(seen.trim(), "refused");

    makes_a_file("grok", &config).await;
}
