//! Whole sessions in the real sandbox, with made-up agents and model servers.

#![allow(clippy::expect_used, clippy::panic)]

use std::path::Path;

use serde_json::json;
use x0x_symphony_core::{Issue, IssueId, IssueState, Runner, SessionContext};
use x0x_symphony_runner_agent::{AgentRunner, AgentsConfig};

fn runner(yaml: &str, data: &Path) -> AgentRunner {
    let config = AgentsConfig::from_owner_yaml(yaml).expect("agents");
    let workflow = json!({"kind": "agent", "agent": "test"});
    AgentRunner::for_workflow(&config, &workflow, data).expect("runner")
}

fn context(workspace: &Path) -> SessionContext {
    let id = IssueId::new("ISSUE-1").expect("id");
    let state = IssueState::new("todo").expect("state");
    let issue = Issue::new(id, "ISSUE-1", "Title", state, "now").expect("issue");
    SessionContext::new(issue, workspace.to_path_buf())
}

#[cfg(not(target_os = "macos"))]
#[tokio::test]
async fn without_a_sandbox_nothing_runs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let runner = runner(
        "agents: {test: {programs: [sh], protocol: lines, args: [-c, 'touch ran']}}",
        dir.path(),
    );
    assert!(runner.start_session(context(dir.path())).await.is_err());
    assert!(!dir.path().join("ran").exists());
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use futures_util::StreamExt;
    use std::{
        path::PathBuf,
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    use x0x_symphony_core::{
        CheckOutcome, Prompt, RunnerEventKind, SessionHandle, SymphonyError, TurnOutcome,
        TurnStatus,
    };
    use x0x_symphony_runner_agent::StopReport;

    /// Answers the ACP start-up requests, then runs `TURN` for each prompt.
    const ACP: &str = r#"
say() { printf '%s\n' "$1"; }
text() { say '{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"'"$1"'"}}}}'; }
finish() { say '{"jsonrpc":"2.0","id":'"$id"',"result":{"stopReason":"'"$1"'"}}'; }
# ask KIND: request permission and wait for the answer
ask() {
  say '{"jsonrpc":"2.0","id":77,"method":"session/request_permission","params":{"toolCall":{"toolCallId":"c","kind":"'"$1"'","title":"try '"$1"'"},"options":[{"optionId":"always","kind":"allow_always"},{"optionId":"yes","kind":"allow_once"},{"optionId":"no","kind":"reject_once"}]}}'
  read -r answer
}
echo "a notice that is not JSON"
while read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  case "$line" in
    *'"initialize"'*) say '{"jsonrpc":"2.0","id":'"$id"',"result":{"protocolVersion":1}}' ;;
    *'"session/new"'*) say '{"jsonrpc":"2.0","id":'"$id"',"result":{"sessionId":"s1","configOptions":[{"id":"mode","category":"mode","options":[{"value":"plan"}]},{"id":"which","category":"model","options":[{"value":"m"},{"group":"more","options":[{"value":"n"}]}]}]}}' ;;
    *'"session/set_config_option"'*) printf '%s' "$line" > chosen; say '{"jsonrpc":"2.0","id":'"$id"',"result":{}}' ;;
    *'"session/prompt"'*) TURN ;;
  esac
done
"#;

    struct Rig {
        dir: tempfile::TempDir,
        data: tempfile::TempDir,
        runner: Arc<AgentRunner>,
        session: SessionHandle,
        events: Arc<Mutex<Vec<(RunnerEventKind, String)>>>,
    }

    impl Rig {
        /// Start an agent whose program is `script`; `extra` is more YAML.
        async fn start(protocol: &str, script: &str, extra: &str) -> Self {
            let dir = tempfile::tempdir().expect("tempdir");
            let program = dir.path().join("agent.sh");
            std::fs::write(&program, script).expect("script");
            let yaml = format!(
                "agents: {{test: {{programs: [/bin/sh], args: ['{{workspace}}/agent.sh'], protocol: {protocol}{extra}}}}}"
            );
            let data = tempfile::tempdir().expect("data folder");
            let runner = Arc::new(runner(&yaml, data.path()));
            let session = runner
                .start_session(context(dir.path()))
                .await
                .expect("start");
            let events = Arc::new(Mutex::new(Vec::new()));
            let mut stream = runner.stream_events(&session);
            let log = Arc::clone(&events);
            tokio::spawn(async move {
                while let Some(event) = stream.next().await {
                    log.lock()
                        .expect("log")
                        .push((event.kind, event.message.unwrap_or_default()));
                }
            });
            Self {
                dir,
                data,
                runner,
                session,
                events,
            }
        }

        async fn acp(turn: &str, extra: &str) -> Self {
            Self::start("acp", &ACP.replace("TURN", turn), extra).await
        }

        async fn turn(&mut self, prompt: &str) -> TurnOutcome {
            self.runner
                .run_turn(&mut self.session, Prompt::new(prompt))
                .await
                .expect("turn")
        }

        async fn stop(&self) -> StopReport {
            self.runner.stop(&self.session.id).await.expect("session")
        }

        fn file(&self, name: &str) -> String {
            std::fs::read_to_string(self.dir.path().join(name))
                .unwrap_or_default()
                .trim()
                .to_owned()
        }

        /// Everything logged as `kind`, once `wanted` shows up in it.
        async fn seen(&self, kind: RunnerEventKind, wanted: &str) -> String {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let all: Vec<String> = self
                    .events
                    .lock()
                    .expect("log")
                    .iter()
                    .filter(|(k, _)| *k == kind)
                    .map(|(_, message)| message.clone())
                    .collect();
                let all = all.join("\n");
                if all.contains(wanted) {
                    return all;
                }
                assert!(Instant::now() < deadline, "no {wanted:?} in {all}");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }

    fn alive(pid: &str) -> bool {
        std::process::Command::new("/bin/kill")
            .args(["-0", pid])
            .stderr(std::process::Stdio::null())
            .status()
            .expect("kill")
            .success()
    }

    /// A model server that gives everyone the same answer and keeps requests.
    async fn model_server(status: &str) -> (u16, Arc<Mutex<Vec<String>>>) {
        model_server_saying(status, "hello").await
    }

    async fn model_server_saying(status: &str, body: &str) -> (u16, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listen");
        let port = listener.local_addr().expect("address").port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let answer = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = vec![0; 8192];
                let size = stream.read(&mut request).await.unwrap_or(0);
                log.lock()
                    .expect("log")
                    .push(String::from_utf8_lossy(&request[..size]).into_owned());
                let _ = stream.write_all(answer.as_bytes()).await;
            }
        });
        (port, seen)
    }

    /// A sign-in file that only its owner can open.
    fn key_file(text: &str) -> (tempfile::TempDir, PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let key = dir.path().join("key.json");
        std::fs::write(&key, text).expect("key");
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        (dir, key)
    }

    #[tokio::test]
    async fn an_acp_agent_works_for_several_turns() {
        let mut rig = Rig::acp(r#"ask read; echo "$answer" > "$PWD/read"; ask delete; echo "$answer" > "$PWD/delete"; text done; finish end_turn"#, ", permissions: [read]").await;
        for _ in 0..2 {
            let outcome = rig.turn("go").await;
            assert_eq!(outcome.status, TurnStatus::Succeeded);
            assert_eq!(outcome.summary.as_deref(), Some("done"));
        }
        assert!(
            rig.file("read").contains(r#""optionId":"yes""#),
            "{}",
            rig.file("read")
        );
        assert!(
            rig.file("delete").contains(r#""optionId":"no""#),
            "{}",
            rig.file("delete")
        );
        let activity = rig
            .seen(RunnerEventKind::Activity, r#""kind":"delete""#)
            .await;
        assert!(activity.contains(r#""allowed":true"#) && activity.contains(r#""allowed":false"#));
        assert!(rig.stop().await.is_confirmed());
        rig.seen(RunnerEventKind::Stopped, r#""confirmed":true"#)
            .await;
    }

    #[tokio::test]
    async fn the_agent_gets_a_private_home_and_none_of_the_runners_environment() {
        let outside = tempfile::tempdir().expect("tempdir");
        let secret = outside.path().join("secret");
        std::fs::write(&secret, "private").expect("secret");
        let script = format!(
            "env > seen; echo \"$HOME\" > home; echo x > \"$HOME/x\"\ncat '{0}' > stolen; echo changed > '{0}'; true",
            secret.display()
        );
        let mut rig = Rig::start("lines", &script, "").await;
        rig.turn("go").await;
        let seen = rig.file("seen");
        // Cargo sets this for the test, so it stands in for any secret there.
        assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
        assert!(seen.contains("PATH=") && !seen.contains("CARGO"), "{seen}");
        assert_eq!(rig.file("stolen"), "");
        assert_eq!(std::fs::read_to_string(&secret).expect("secret"), "private");
        let home = PathBuf::from(rig.file("home"));
        assert!(home.join("x").exists());
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&home).expect("home").permissions(),
        );
        assert_eq!(mode & 0o777, 0o700);
        assert!(rig.stop().await.is_confirmed());
        assert!(!home.exists(), "the private home was left behind");
    }

    #[tokio::test]
    async fn the_model_is_reached_only_through_the_gateway() {
        let (port, requests) = model_server("200 OK").await;
        let sign_in = "made-up-sign-in";
        let (keys, key) = key_file(&format!(r#"{{"key": "{sign_in}"}}"#));
        std::fs::write(keys.path().join("readme"), "open").expect("readme");
        let script = format!(
            "curl -s -m 5 -X POST -H \"Authorization: Bearer $TOKEN\" -d '{{\"model\":\"m\"}}' \"$URL/chat/completions\" > through\n\
             curl -s -m 5 -X POST -H \"Authorization: Bearer $TOKEN\" -d hi \"$URL/admin\" > unlisted\n\
             curl -s -m 5 --noproxy '*' http://127.0.0.1:{port}/v1/chat/completions > around || echo blocked > around\n\
             env > seen; cat '{0}/readme' > readme; cat '{0}/key.json' > stolen; true",
            keys.path().display()
        );
        let extra = format!(
            ", model: {{url: 'http://127.0.0.1:{port}/v1', id: m, sign_in: {{from: json_file, path: '{}', field: key}}}}, \
             read_only: ['{}'], allow: ['POST /chat/completions'], env: {{URL: '{{gateway_url}}', TOKEN: '{{gateway_token}}'}}",
            key.display(),
            keys.path().display()
        );
        let mut rig = Rig::start("lines", &script, &extra).await;
        assert_eq!(rig.turn("go").await.status, TurnStatus::Succeeded);
        assert_eq!(rig.file("readme"), "open");
        assert_eq!(rig.file("stolen"), "", "the agent read the sign-in file");
        assert_eq!(rig.file("through"), "hello");
        assert!(rig.file("unlisted").contains("not on the agent's list"));
        assert_eq!(rig.file("around"), "blocked");
        let requests = requests.lock().expect("log").clone();
        assert_eq!(requests.len(), 1);
        assert!(
            requests[0].contains(&format!("Bearer {sign_in}"))
                || requests[0].contains(&format!("bearer {sign_in}"))
        );
        assert!(
            !rig.file("seen").contains(sign_in),
            "the agent saw the sign-in"
        );
        assert!(rig.stop().await.is_confirmed());
    }

    #[tokio::test]
    async fn other_hosts_are_refused_and_recorded() {
        let script = "curl -s -m 5 https://not-listed.example/ || echo refused > result; curl -s -m 5 --noproxy '*' http://1.1.1.1/ || echo refused >> result";
        let mut rig = Rig::start("lines", script, ", hosts: [listed.example]").await;
        rig.turn("go").await;
        assert_eq!(rig.file("result"), "refused\nrefused");
        let activity = rig
            .seen(RunnerEventKind::Activity, "not-listed.example")
            .await;
        assert!(activity.contains(r#""allowed":false"#));
        assert!(rig.stop().await.is_confirmed());
    }

    #[tokio::test]
    async fn a_rejected_sign_in_ends_the_turn() {
        let (port, _requests) = model_server("401 Unauthorized").await;
        let extra = format!(
            ", model: {{url: 'http://127.0.0.1:{port}/v1', id: m}}, allow: ['POST /x'], env: {{URL: '{{gateway_url}}', TOKEN: '{{gateway_token}}'}}"
        );
        // It would go on trying for a minute.
        let turn = r#"curl -s -m 5 -X POST -d '{"model":"m"}' -H "Authorization: Bearer $TOKEN" "$URL/x" > /dev/null; sleep 60"#;
        let mut rig = Rig::acp(turn, &extra).await;
        let started = Instant::now();
        let outcome = rig.turn("go").await;
        assert_eq!(outcome.status, TurnStatus::Failed);
        assert!(outcome
            .summary
            .expect("summary")
            .starts_with("sign in again: "));
        assert!(started.elapsed() < Duration::from_secs(20));
    }

    #[tokio::test]
    async fn nothing_from_one_turn_is_left_for_the_next() {
        let script = "read -r word\nif [ \"$word\" = first ]; then\n  (sleep 300 & echo $! > pid) &\n  sleep 0.3\nelse\n  kill -0 \"$(cat pid)\" 2>/dev/null && echo alive > second || echo gone > second\nfi\necho ok";
        let mut rig = Rig::start("lines", script, "").await;
        let started = Instant::now();
        assert_eq!(rig.turn("first\n").await.summary.as_deref(), Some("ok"));
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "waited for the background process"
        );
        assert!(
            !alive(&rig.file("pid")),
            "a background process outlived its turn"
        );
        assert_eq!(rig.turn("second\n").await.status, TurnStatus::Succeeded);
        assert_eq!(rig.file("second"), "gone");
        assert!(rig.stop().await.is_confirmed());
    }

    #[tokio::test]
    async fn later_turns_go_on_from_one_that_went_well() {
        let script = "echo \"[$*]\"; read -r word; [ \"$word\" != bad ]";
        let mut rig = Rig::start("lines", script, ", later_args: ['--continue', '{home}']").await;
        for (word, status, first) in [
            ("bad", TurnStatus::Failed, true),
            ("good", TurnStatus::Succeeded, true),
            ("bad", TurnStatus::Failed, false),
            ("good", TurnStatus::Succeeded, false),
        ] {
            let outcome = rig.turn(&format!("{word}\n")).await;
            let summary = outcome.summary.expect("summary");
            assert_eq!(outcome.status, status, "{summary}");
            assert_eq!(summary.contains("[]"), first, "{summary}");
            assert_eq!(
                summary.matches("--continue /").count(),
                usize::from(!first),
                "{summary}"
            );
        }
        assert!(rig.stop().await.is_confirmed());
    }

    #[tokio::test]
    async fn a_command_can_read_its_prompt_to_the_end() {
        let mut rig = Rig::start("lines", "cat", ", turn_timeout_ms: 10000").await;
        let prompt = "a long prompt\n".repeat(20_000);
        let outcome = rig.turn(&prompt).await;
        assert_eq!(outcome.status, TurnStatus::Succeeded);
        assert!(outcome.summary.expect("summary").ends_with("a long prompt"));
    }

    #[tokio::test]
    async fn a_noisy_background_process_cannot_hold_a_turn() {
        // It writes for ever and keeps the unread prompt's pipe open.
        let script = "exec 3<&0; (while :; do echo noise; done) <&3 & sleep 0.2; exit 0";
        let mut rig = Rig::start("lines", script, ", turn_timeout_ms: 20000").await;
        let outcome = rig.turn(&"x".repeat(1_000_000)).await;
        assert_eq!(outcome.status, TurnStatus::Succeeded);
        assert!(rig.stop().await.is_confirmed());
    }

    #[tokio::test]
    async fn a_sign_in_problem_ends_the_session() {
        let (_keys, key) = key_file("{}");
        let (port, requests) = model_server("200 OK").await;
        let extra = format!(
            ", model: {{url: 'http://127.0.0.1:{port}/v1', id: m, sign_in: {{from: json_file, path: '{}', field: key}}}}, \
             allow: ['POST /x'], env: {{URL: '{{gateway_url}}', TOKEN: '{{gateway_token}}'}}",
            key.display()
        );
        let script = "curl -s -f -m 5 -X POST -d '{\"model\":\"m\"}' -H \"Authorization: Bearer $TOKEN\" \"$URL/x\"";
        let mut rig = Rig::start("lines", script, &extra).await;
        assert_eq!(rig.turn("go").await.status, TurnStatus::Failed);
        let again = rig
            .runner
            .run_turn(&mut rig.session, Prompt::new("go"))
            .await;
        assert!(again.is_err(), "{again:?}");
        assert!(requests.lock().expect("log").is_empty());
        assert!(rig.stop().await.is_confirmed());
    }

    /// The answer is not a list of models, so only the name can be reported.
    #[tokio::test]
    async fn a_missing_model_explains_a_failed_turn_only() {
        let (port, _requests) = model_server("404 Not Found").await;
        let extra = format!(
            ", model: {{url: 'http://127.0.0.1:{port}/v1', id: gone}}, allow: ['POST /x'], env: {{URL: '{{gateway_url}}', TOKEN: '{{gateway_token}}'}}"
        );
        let ask = r#"curl -s -m 5 -X POST -d '{"model":"gone"}' -H "Authorization: Bearer $TOKEN" "$URL/x" > /dev/null"#;
        let vague = r#"say '{"jsonrpc":"2.0","id":'"$id"',"error":{"code":-32603,"message":"Internal error"}}'"#;
        let mut rig = Rig::acp(&format!("{ask}; {vague}"), &extra).await;
        let outcome = rig.turn("go").await;
        assert_eq!(outcome.status, TurnStatus::Failed);
        let summary = outcome.summary.expect("summary");
        assert!(summary.contains("the model \"gone\""), "{summary}");
        assert!(summary.contains("Internal error"), "{summary}");
        rig.seen(RunnerEventKind::Error, &summary).await;

        // Not every agent says that it has failed.
        let mut rig = Rig::acp(&format!("{ask}; text oops; finish end_turn"), &extra).await;
        let outcome = rig.turn("go").await;
        assert_eq!(outcome.status, TurnStatus::Failed);
        let summary = outcome.summary.expect("summary");
        assert!(summary.contains("the model \"gone\""), "{summary}");
        assert!(
            summary.contains("last request to its model failed (404 Not Found). oops"),
            "{summary}"
        );
    }

    #[tokio::test]
    async fn an_agent_can_be_asked_for_the_owners_model() {
        let with = |id: &str| {
            format!(", choose_model: true, model: {{url: 'http://127.0.0.1:9/v1', id: {id}}}, allow: ['POST /x']")
        };
        for id in ["m", "n"] {
            let mut rig = Rig::acp("finish end_turn", &with(id)).await;
            assert_eq!(rig.turn("go").await.status, TurnStatus::Succeeded);
            let chosen = rig.file("chosen");
            assert!(chosen.contains(r#""configId":"which""#), "{chosen}");
            assert!(chosen.contains(&format!(r#""value":"{id}""#)), "{chosen}");
        }

        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("agent.sh"), ACP).expect("script");
        let yaml = format!("agents: {{test: {{programs: [/bin/sh], args: ['{{workspace}}/agent.sh'], protocol: acp{}}}}}", with("other"));
        let data = tempfile::tempdir().expect("data folder");
        let error = runner(&yaml, data.path())
            .start_session(context(dir.path()))
            .await;
        let error = error.expect_err("unknown model").to_string();
        assert!(
            error.contains(r#"does not know the model "other". It offers: m, n"#),
            "{error}"
        );
    }

    /// YAML for an agent with a model at `port` and the job limits `job`.
    fn with_model(port: u16, job: &str) -> String {
        format!(
            ", job: {job}, model: {{url: 'http://127.0.0.1:{port}/v1', id: m}}, allow: ['POST /x'], env: {{URL: '{{gateway_url}}', TOKEN: '{{gateway_token}}'}}"
        )
    }

    const ASK: &str = r#"curl -s -m 5 -X POST -d '{"model":"m"}' -H "Authorization: Bearer $TOKEN" "$URL/x" >> answers; echo >> answers"#;

    #[tokio::test]
    async fn a_job_that_keeps_asking_is_stopped_for_good() {
        let (port, requests) =
            model_server_saying("200 OK", r#"{"usage":{"total_tokens":4}}"#).await;
        let extra = with_model(port, "{model_calls: 3}");
        let script = format!("sleep 300 & echo $! > pid; while true; do {ASK}; done");
        let mut rig = Rig::start("lines", &script, &extra).await;
        let outcome = rig.turn("go").await;
        assert_eq!(outcome.status, TurnStatus::LimitReached);
        let summary = outcome.summary.expect("summary");
        assert!(summary.contains("its 3 model calls"), "{summary}");
        assert_eq!(requests.lock().expect("log").len(), 3);
        assert!(!alive(&rig.file("pid")));
        assert!(rig.file("answers").contains("total_tokens"), "work is kept");
        rig.seen(RunnerEventKind::Activity, r#""type":"terms""#)
            .await;
        assert!(rig.stop().await.is_confirmed());
        let log = rig
            .seen(RunnerEventKind::Activity, r#""type":"used""#)
            .await;
        assert!(
            log.contains(r#""model_calls":3"#) && log.contains(r#""tokens":12"#),
            "{log}"
        );

        // Another attempt, or a daemon that has started again, goes on counting.
        let again = rig.runner.start_session(context(rig.dir.path())).await;
        assert!(matches!(again, Err(SymphonyError::LimitReached(why)) if why == summary));
        rig.runner
            .job_done(&IssueId::new("ISSUE-1").expect("id"))
            .await;
        let next = rig.runner.start_session(context(rig.dir.path())).await;
        assert!(next.is_ok(), "work that was handed over does not count");
        assert!(rig.data.path().join("jobs").is_dir());
    }

    #[tokio::test]
    async fn an_agent_that_gives_up_at_the_limit_has_not_failed() {
        let (port, _requests) = model_server_saying("200 OK", "{}").await;
        let turn = format!("{ASK}; {ASK}; finish refusal");
        let mut rig = Rig::acp(&turn, &with_model(port, "{model_calls: 1}")).await;
        assert_eq!(rig.turn("go").await.status, TurnStatus::LimitReached);
        assert!(rig.stop().await.is_confirmed());
        // Nor does one that is refused more and calls it done.
        let turn = format!("{ASK}; {ASK}; text oops; finish end_turn");
        let mut rig = Rig::acp(&turn, &with_model(port, "{model_calls: 1}")).await;
        assert_eq!(rig.turn("go").await.status, TurnStatus::LimitReached);
        // Finishing with the last call is fine.
        let turn = format!("{ASK}; text done; finish end_turn");
        let mut rig = Rig::acp(&turn, &with_model(port, "{model_calls: 1}")).await;
        assert_eq!(rig.turn("go").await.status, TurnStatus::Succeeded);
        // A server that states no tokens cannot serve a job with a token limit.
        let turn = format!("{ASK}; sleep 20; finish end_turn");
        let mut rig = Rig::acp(&turn, &with_model(port, "{tokens: 1000}")).await;
        let outcome = rig.turn("go").await;
        assert_eq!(outcome.status, TurnStatus::LimitReached);
        assert!(outcome.summary.expect("summary").contains("without saying"));
    }

    #[tokio::test]
    async fn an_agent_that_recovers_from_an_error_has_succeeded() {
        let output = ", output: {format: json, text: {where: {/t: text}, value: /v}, failed: {where: {/t: error}, value: /v}}";
        let error = r#"echo '{"t":"error","v":"busy"}'"#;
        let text = r#"echo '{"t":"text","v":"fine"}'"#;
        let mut rig = Rig::start("lines", &format!("{error}; {text}"), output).await;
        assert_eq!(rig.turn("go").await.status, TurnStatus::Succeeded);
        let mut rig = Rig::start("lines", &format!("{text}; {error}"), output).await;
        assert_eq!(rig.turn("go").await.status, TurnStatus::Failed);
    }

    #[tokio::test]
    async fn a_home_with_locked_folders_is_still_deleted() {
        let script = "mkdir -p \"$HOME/a/b\"; echo x > \"$HOME/a/b/c\"; chmod 500 \"$HOME/a/b\" \"$HOME/a\"; echo \"$HOME\" > home";
        let mut rig = Rig::start("lines", script, "").await;
        rig.turn("go").await;
        let home = PathBuf::from(rig.file("home"));
        assert!(home.join("a/b/c").exists());
        assert!(rig.stop().await.is_confirmed());
        assert!(!home.exists());
    }

    #[tokio::test]
    async fn checks_run_with_the_agents_limits() {
        let dir = tempfile::tempdir().expect("tempdir");
        let outside = tempfile::tempdir().expect("tempdir");
        let secret = outside.path().join("secret");
        std::fs::write(&secret, "private").expect("secret");
        let data = tempfile::tempdir().expect("data folder");
        let yaml = "agents: {test: {programs: [/bin/sh], protocol: lines}}";
        let runner = runner(yaml, data.path());
        let check = |script: String| {
            let (runner, dir) = (&runner, dir.path());
            async move {
                let command = ["sh".to_owned(), "-c".to_owned(), script];
                let outcome = runner
                    .run_check(dir, &command, Duration::from_secs(10))
                    .await
                    .expect("check");
                outcome.expect("an agent's workspace is never checked outside")
            }
        };
        let outcome = check("echo hello; echo x > made; exit 3".to_owned()).await;
        assert_eq!(
            (outcome.exit_code, outcome.stdout.as_str()),
            (Some(3), "hello\n")
        );
        assert!(dir.path().join("made").exists());
        let outcome = check(format!("cat '{0}'; echo x > '{0}'", secret.display())).await;
        assert_ne!(outcome.exit_code, Some(0));
        assert_eq!(outcome.stdout, "");
        assert_eq!(std::fs::read_to_string(&secret).expect("secret"), "private");
        let command = ["sleep".to_owned(), "60".to_owned()];
        let slow = runner.run_check(dir.path(), &command, Duration::from_millis(300));
        assert_eq!(slow.await.expect("check"), Some(CheckOutcome::default()));
        // Nothing it started stays behind, and it does not wait for it.
        let started = Instant::now();
        check("sleep 300 & echo $! > pid".to_owned()).await;
        assert!(started.elapsed() < Duration::from_secs(20));
        let pid = std::fs::read_to_string(dir.path().join("pid")).expect("pid");
        assert!(!alive(pid.trim()));
    }

    #[tokio::test]
    async fn a_failing_command_is_a_failed_turn() {
        let mut rig = Rig::start("lines", "echo partial; echo broken >&2; exit 3", "").await;
        let outcome = rig.turn("go").await;
        assert_eq!(outcome.status, TurnStatus::Failed);
        let summary = outcome.summary.expect("summary");
        assert!(
            summary.contains('3') && summary.contains("partial"),
            "{summary}"
        );
        rig.seen(RunnerEventKind::Stderr, "broken").await;
    }

    #[tokio::test]
    async fn stop_does_not_wait_for_a_running_turn() {
        let rig = Rig::acp("sleep 300 & echo $! > pid; wait", "").await;
        let (runner, mut session) = (Arc::clone(&rig.runner), rig.session.clone());
        let turn =
            tokio::spawn(async move { runner.run_turn(&mut session, Prompt::new("go")).await });
        while rig.file("pid").is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let started = Instant::now();
        assert!(rig.stop().await.is_confirmed());
        assert!(started.elapsed() < Duration::from_secs(20));
        assert_eq!(
            turn.await.expect("join").expect("turn").status,
            TurnStatus::Cancelled
        );
        assert!(!alive(&rig.file("pid")));
    }

    #[tokio::test]
    async fn an_agent_that_attacks_its_watcher_is_stopped() {
        let turn = "p=$(($$ - 100)); while [ $p -lt $(($$ + 400)) ]; do [ $p = $$ ] || kill -9 $p 2>/dev/null; p=$((p + 1)); done; sleep 60";
        let mut rig = Rig::acp(turn, "").await;
        let started = Instant::now();
        let outcome = rig.turn("go").await;
        assert_eq!(outcome.status, TurnStatus::Failed);
        assert!(outcome.summary.expect("summary").contains("interfered"));
        assert!(started.elapsed() < Duration::from_secs(20));
        // Nobody is left inside to look around, so this must not claim success.
        rig.seen(RunnerEventKind::Stopped, r#""confirmed":false"#)
            .await;
        assert!(!rig.stop().await.is_confirmed(), "the doubt was forgotten");
    }

    #[tokio::test]
    async fn a_turn_has_a_time_limit() {
        let mut rig = Rig::acp("echo $$ > pid; sleep 300", ", turn_timeout_ms: 1500").await;
        assert_eq!(rig.turn("go").await.status, TurnStatus::TimedOut);
        assert!(!alive(&rig.file("pid")));
    }

    #[tokio::test]
    async fn endless_requests_for_permission_end_the_turn() {
        // Never does as it is told.
        let turn = "while ask delete; do echo x >> asked; done";
        let mut rig = Rig::acp(turn, "").await;
        assert_eq!(rig.turn("go").await.status, TurnStatus::Cancelled);
        assert!((20..=27).contains(&rig.file("asked").lines().count()));
        rig.seen(RunnerEventKind::Activity, "too_many_refusals")
            .await;
    }

    #[tokio::test]
    async fn an_agent_that_never_answers_or_quits_is_reported() {
        let dir = tempfile::tempdir().expect("tempdir");
        let runner = runner(
            "agents: {test: {programs: [/bin/sh], args: [-c, 'exit 0'], protocol: acp}}",
            dir.path(),
        );
        let error = runner
            .start_session(context(dir.path()))
            .await
            .expect_err("no agent there");
        assert!(
            error.to_string().contains("without finishing")
                || error.to_string().contains("agent input"),
            "{error}"
        );
    }
}
