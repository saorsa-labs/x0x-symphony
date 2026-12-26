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
//! The `names_a_missing_model` tests bring their own server. So do those for
//! Claude and Antigravity, with a made-up key: they show that the real programs
//! work inside the sandbox, and cost nothing.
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
    let (mut outcomes, workspace) = run_turns(agent, config, &[prompt]).await?;
    Some((outcomes.remove(0), workspace))
}

async fn run_turns(
    agent: &str,
    config: &AgentsConfig,
    prompts: &[&str],
) -> Option<(Vec<TurnOutcome>, tempfile::TempDir)> {
    let (runner, workspace, _data) = ready(agent, config)?;
    let mut session = runner
        .start_session(context(workspace.path()))
        .await
        .expect("start");
    let mut events = runner.stream_events(&session);
    let log = tokio::spawn(async move {
        while let Some(event) = futures_util::StreamExt::next(&mut events).await {
            eprintln!("{:?} {}", event.kind, event.message.unwrap_or_default());
        }
    });
    let mut outcomes = Vec::new();
    for prompt in prompts {
        let turn = runner.run_turn(&mut session, Prompt::new(*prompt));
        outcomes.push(turn.await.expect("turn"));
    }
    let stopped = runner.stop(&session.id).await.expect("session");
    // The stream has to end with the session, or whoever records it waits.
    tokio::time::timeout(std::time::Duration::from_secs(5), log)
        .await
        .expect("events ended")
        .expect("log");
    assert!(stopped.is_confirmed(), "{stopped:?}");
    Some((outcomes, workspace))
}

/// A runner, a workspace and the runner's data folder, or nothing if the agent
/// is not installed.
fn ready(
    agent: &str,
    config: &AgentsConfig,
) -> Option<(AgentRunner, tempfile::TempDir, tempfile::TempDir)> {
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
    Some((runner, tempfile::tempdir().expect("tempdir"), data))
}

fn context(workspace: &std::path::Path) -> SessionContext {
    let issue = Issue::new(
        IssueId::new("ISSUE-1").expect("id"),
        "ISSUE-1",
        "Title",
        IssueState::new("todo").expect("state"),
        "now",
    )
    .expect("issue");
    SessionContext::new(issue, workspace.to_path_buf())
}

/// A model server without the model that is asked for.
async fn server_without_the_model() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listen");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(answer_without_the_model(stream));
        }
    });
    url
}

async fn answer_without_the_model(stream: TcpStream) {
    let (first, _body, stream) = read_request(stream).await;
    let (status, body) = if first.starts_with("GET /v1beta/models?") {
        (
            "200 OK",
            r#"{"models":[{"name":"models/small"},{"name":"models/large"}]}"#,
        )
    } else if first.starts_with("GET /v1/models") {
        ("200 OK", r#"{"data":[{"id":"small"},{"id":"large"}]}"#)
    } else {
        (
            "404 Not Found",
            r#"{"error":{"message":"no such model","code":"model_not_found"}}"#,
        )
    };
    reply(stream, status, "application/json", body).await;
}

async fn read_request(stream: TcpStream) -> (String, String, TcpStream) {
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
    let body = String::from_utf8(body).expect("text");
    (first, body, stream.into_inner())
}

async fn reply(mut stream: TcpStream, status: &str, kind: &str, body: &str) {
    let answer = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(answer.as_bytes()).await.expect("answer");
}

/// Antigravity does not start without a port of its own.
fn listen(agent: &str) -> &'static str {
    if agent == "agy" {
        "allow"
    } else {
        "never"
    }
}

const MAKE_FILE: &str = "echo made-by-agent > result.txt";

/// What a model server that wants a file made says to one request.
type Script = fn(&serde_json::Value) -> Vec<serde_json::Value>;

fn as_anthropic(ask: &serde_json::Value) -> Vec<serde_json::Value> {
    let done = ask["messages"].to_string().contains("tool_result");
    let (block, delta, why) = if done {
        (
            json!({"type": "text", "text": ""}),
            json!({"type": "text_delta", "text": "DONE"}),
            "end_turn",
        )
    } else {
        let input = json!({"command": MAKE_FILE, "description": "x"}).to_string();
        (
            json!({"type": "tool_use", "id": "toolu_1", "name": "Bash", "input": {}}),
            json!({"type": "input_json_delta", "partial_json": input}),
            "tool_use",
        )
    };
    vec![
        json!({"type": "message_start", "message": {"id": "msg_1", "type": "message", "role": "assistant", "model": ask["model"], "content": [], "usage": {"input_tokens": 10, "output_tokens": 1}}}),
        json!({"type": "content_block_start", "index": 0, "content_block": block}),
        json!({"type": "content_block_delta", "index": 0, "delta": delta}),
        json!({"type": "content_block_stop", "index": 0}),
        json!({"type": "message_delta", "delta": {"stop_reason": why}, "usage": {"output_tokens": 5}}),
        json!({"type": "message_stop"}),
    ]
}

fn as_gemini(ask: &serde_json::Value) -> Vec<serde_json::Value> {
    let declared = ask["tools"].as_array().into_iter().flatten();
    let shell = declared
        .flat_map(|tool| {
            tool["functionDeclarations"]
                .as_array()
                .into_iter()
                .flatten()
        })
        .find(|tool| tool["name"] == "run_command");
    let done = ask["contents"].to_string().contains("functionResponse");
    let part = match shell {
        Some(shell) if !done => {
            // Its arguments differ between versions, so give what it asks for.
            let needed = shell["parametersJsonSchema"]["required"].as_array();
            let args: serde_json::Map<_, _> = needed
                .into_iter()
                .flatten()
                .filter_map(serde_json::Value::as_str)
                .map(|name| {
                    let value = match name {
                        "CommandLine" => json!(MAKE_FILE),
                        "WaitMsBeforeAsync" => json!(5000),
                        _ => json!("x"),
                    };
                    (name.to_owned(), value)
                })
                .collect();
            json!({"functionCall": {"name": "run_command", "args": args}})
        }
        _ => json!({"text": "DONE"}),
    };
    vec![json!({
        "candidates": [{"content": {"role": "model", "parts": [part]}, "finishReason": "STOP", "index": 0}],
        "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 5, "totalTokenCount": 15},
    })]
}

/// Runs two turns of the built-in agent, as shipped but for the address and the
/// key. The limit on tokens shows that every answer was counted.
async fn works_against_a_stand_in(agent: &str, script: Script) {
    use std::os::unix::fs::PermissionsExt;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listen");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = std::sync::Arc::clone(&asked);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (first, body, stream) = read_request(stream).await;
            eprintln!("ASKED {} ({} bytes)", first.trim(), body.len());
            let ask = serde_json::from_str(&body).expect("JSON");
            let events: String = script(&ask)
                .iter()
                .map(|event| match event["type"].as_str() {
                    Some(name) => format!("event: {name}\ndata: {event}\n\n"),
                    None => format!("data: {event}\n\n"),
                })
                .collect();
            log.lock().expect("log").push(body);
            reply(stream, "200 OK", "text/event-stream", &events).await;
        }
    });
    let keys = tempfile::tempdir().expect("tempdir");
    let key = keys.path().join("key");
    std::fs::write(&key, "made-up-key\n").expect("key");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let yaml = json!({"agents": {agent: {
        "model": {"url": url, "sign_in": {"from": "file", "path": key}},
        "job": {"tokens": 100_000},
        "listen": listen(agent),
    }}})
    .to_string();
    let config = AgentsConfig::from_owner_yaml(&yaml).expect("agents");
    let prompts = ["Make the file, first-prompt.", "And now, second-prompt?"];
    let Some((outcomes, workspace)) = run_turns(agent, &config, &prompts).await else {
        return;
    };
    for outcome in outcomes {
        assert_eq!(
            outcome.status,
            TurnStatus::Succeeded,
            "{:?}",
            outcome.summary
        );
        assert_eq!(outcome.summary.as_deref().map(str::trim), Some("DONE"));
    }
    let made = std::fs::read_to_string(workspace.path().join("result.txt")).unwrap_or_default();
    assert_eq!(made.trim(), "made-by-agent");
    let asked = asked.lock().expect("log");
    let remembers = |ask: &String| ask.contains("first-prompt") && ask.contains("second-prompt");
    assert!(
        asked.iter().any(remembers),
        "the second turn forgot the first"
    );
}

async fn names_a_missing_model(agent: &str, base: &str, id: &str) {
    let url = server_without_the_model().await + base;
    let model = json!({"url": url, "id": id, "sign_in": {"from": "none"}});
    let yaml = json!({"agents": {agent: {"model": model, "listen": listen(agent)}}}).to_string();
    let config = AgentsConfig::from_owner_yaml(&yaml).expect("agents");
    let Some((outcome, _workspace)) = run(agent, &config, "Say hello.").await else {
        return;
    };
    assert_eq!(outcome.status, TurnStatus::Failed);
    let summary = outcome.summary.expect("summary");
    eprintln!("SUMMARY {summary}");
    let wanted = format!(r#"no model "{id}". It offers: small, large"#);
    assert!(summary.contains(&wanted), "{summary}");
}

#[tokio::test]
#[ignore = "needs the real program"]
async fn grok_names_a_missing_model() {
    names_a_missing_model("grok", "/v1", "gone").await;
}

#[tokio::test]
#[ignore = "needs the real program"]
async fn pi_names_a_missing_model() {
    names_a_missing_model("pi", "/v1", "gone").await;
}

#[tokio::test]
#[ignore = "needs the real program"]
async fn claude_names_a_missing_model() {
    names_a_missing_model("claude", "", "gone").await;
}

#[tokio::test]
#[ignore = "needs the real program"]
async fn agy_names_a_missing_model() {
    // It knows the names itself, so it does not get as far as asking a server.
    let model = json!({"id": "gone", "sign_in": {"from": "none"}});
    let yaml = json!({"agents": {"agy": {"model": model, "listen": "allow"}}}).to_string();
    let config = AgentsConfig::from_owner_yaml(&yaml).expect("agents");
    let Some((runner, workspace, _data)) = ready("agy", &config) else {
        return;
    };
    let error = runner.start_session(context(workspace.path())).await;
    let error = error.expect_err("unknown model").to_string();
    eprintln!("ERROR {error}");
    assert!(error.contains(r#"does not know the model "gone". It offers: "#));
}

#[tokio::test]
#[ignore = "needs the real program"]
async fn agy_that_gets_no_answer_has_failed() {
    // It says that all went well.
    names_a_missing_model("agy", "", "gemini-4-neon").await;
}

#[tokio::test]
#[ignore = "needs the real program"]
async fn claude_works_against_a_stand_in() {
    works_against_a_stand_in("claude", as_anthropic).await;
}

#[tokio::test]
#[ignore = "needs the real program"]
async fn agy_works_against_a_stand_in() {
    works_against_a_stand_in("agy", as_gemini).await;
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
