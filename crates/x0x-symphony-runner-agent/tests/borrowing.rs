//! Borrowing a model from a friend who really lends it, with stand-ins for x0xd
//! and the model server.
#![allow(clippy::expect_used, clippy::panic, missing_docs)]

mod common;

use std::{
    path::Path,
    sync::{atomic::Ordering, Arc},
};

use common::{full, model_server, serve_at, stand_in, until, Model, X0xd, FRIEND, LENDER};
use serde_json::{json, Value};
use x0x_symphony_runner_agent::{
    borrowing::{Borrowing, NewBorrow},
    lending::{DayLimits, Lending, NewLoan},
    reach::{NoAnswer, Role, Said},
    Error,
};

fn now() -> u64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    since.expect("time").as_secs()
}

struct Setup {
    /// The friends' folders.
    mine: tempfile::TempDir,
    _theirs: tempfile::TempDir,
    x0xd: Arc<X0xd>,
    x0xd_url: String,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    model: Arc<Model>,
    lending: Lending,
    borrowing: Borrowing,
}

fn borrowing(dir: &Path, url: &str) -> Borrowing {
    // An owner may write the folder like that.
    let dir = dir.join("jobs/..");
    std::fs::create_dir_all(&dir).expect("folder");
    Borrowing::new(&dir, url, Some("token".to_owned())).expect("borrowing")
}

async fn setup(limits: DayLimits) -> Setup {
    let (mine, theirs) = (tempfile::tempdir(), tempfile::tempdir());
    let (mine, theirs) = (mine.expect("tempdir"), theirs.expect("tempdir"));
    let (x0xd, model) = (Arc::new(X0xd::default()), Arc::new(Model::default()));
    let x0xd_url = stand_in(&x0xd).await;
    let lending = Lending::new(theirs.path(), &x0xd_url, None).expect("lending");
    let wish = NewLoan {
        model: "/models/kestrel".to_owned(),
        to: FRIEND.to_owned(),
        server: Some(model_server(Arc::clone(&model)).await),
        key_file: None,
        days: 30,
        limits,
    };
    lending.lend(wish).await.expect("lent");
    Setup {
        borrowing: borrowing(mine.path(), &x0xd_url),
        mine,
        _theirs: theirs,
        x0xd,
        x0xd_url,
        model,
        lending,
    }
}

impl Setup {
    fn trust(&self) {
        self.x0xd.trusts_lender.store(true, Ordering::SeqCst);
    }

    async fn offer(&self) -> String {
        let all = self.borrowing.list().await.expect("list");
        all.offers.first().expect("an offer").id.clone()
    }

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    async fn borrow(&self) {
        self.trust();
        let wish = wish(&self.offer().await, "kestrel");
        self.borrowing.borrow(wish).await.expect("borrowed");
    }

    /// Wait until no way to the lender is open or written down.
    async fn all_ways_closed(&self) {
        until("closed", || {
            let written = std::fs::read_to_string(self.mine.path().join("lending/forwards.json"));
            self.x0xd.forwards.lock().expect("lock").is_empty() && written.expect("file") == "[]"
        })
        .await;
    }
}

fn wish(offer: &str, model: &str) -> NewBorrow {
    NewBorrow {
        offer: offer.to_owned(),
        model: model.to_owned(),
        name: None,
    }
}

fn why<T>(result: Result<T, Error>) -> String {
    match result {
        Ok(_) => panic!("it should be refused"),
        Err(error) => error.to_string(),
    }
}

#[tokio::test]
async fn an_offer_is_looked_at_and_then_borrowed() {
    let limits = DayLimits {
        requests: Some(5),
        tokens: None,
    };
    let setup = setup(limits).await;
    let key = setup.x0xd.active()[0]["grant_id"].clone();
    let all = setup.borrowing.list().await.expect("list");
    let [offer] = all.offers.as_slice() else {
        panic!("one offer: {all:?}");
    };
    assert_eq!(offer.lender_name.as_deref(), Some("Fern"));
    assert!(!offer.trusted && all.borrowed.is_empty() && all.problem.is_none());
    // The lender is not asked before x0x would connect to them.
    let refused = why(setup.borrowing.terms(&offer.id).await);
    let command = format!("x0x trust set {LENDER} trusted");
    assert!(refused.contains(&command), "{refused}");
    setup.trust();
    setup.x0xd.connect_is_off.store(true, Ordering::SeqCst);
    assert!(why(setup.borrowing.terms(&offer.id).await).contains("acl.toml"));
    let all = setup.borrowing.list().await.expect("list");
    assert!(all.problem.as_ref().expect("problem").contains("[connect]"));
    setup.x0xd.connect_is_off.store(false, Ordering::SeqCst);
    assert!(setup.x0xd.forwards.lock().expect("lock").is_empty());

    let terms = setup.borrowing.terms(&offer.id).await.expect("terms");
    assert_eq!((terms.model.as_str(), terms.limits), ("kestrel", limits));
    setup.all_ways_closed().await;
    assert!(why(setup.borrowing.terms("ffffffff").await).contains("not on offer"));
    let another = why(setup.borrowing.borrow(wish(&offer.id, "osprey")).await);
    assert!(another.contains("now offers kestrel"), "{another}");
    let named = |name: &str| NewBorrow {
        name: Some(name.to_owned()),
        ..wish(&offer.id, "kestrel")
    };
    for bad in ["", "-x", "a b", "a}", "../up", &"n".repeat(41)] {
        assert!(why(setup.borrowing.borrow(named(bad)).await).contains("at most 40"));
    }
    let loan = setup.borrowing.borrow(wish(&offer.id, "kestrel")).await;
    let loan = loan.expect("borrowed");
    assert_eq!(loan.name, "kestrel");
    let lent = setup.lending.loans().await.remove(0);
    assert_eq!(
        (&loan.offer, lent.offer.as_ref()),
        (&offer.id, Some(&offer.id))
    );
    assert!(why(setup.borrowing.borrow(named("two")).await).contains("borrowed already"));
    setup.all_ways_closed().await;

    let shown = serde_json::to_string(&(&all, &terms, &loan)).expect("json");
    let key = key.as_str().expect("key");
    assert!(!shown.contains(key), "the key is never shown");
    let file = setup.mine.path().join("lending/borrowed.json");
    assert!(std::fs::read_to_string(&file).expect("file").contains(key));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = file.metadata().expect("file").permissions().mode();
        assert_eq!(mode & 0o077, 0, "only its owner can read the key");
    }

    // It outlives the daemon, and is known to be over when it is.
    drop(setup.borrowing);
    let again = borrowing(setup.mine.path(), &setup.x0xd_url);
    let all = again.list().await.expect("list");
    assert_eq!(
        (all.offers.len(), all.borrowed.as_slice()),
        (0, &[loan][..])
    );
    let id = setup.lending.loans().await[0].id.clone();
    setup.lending.end(&id).await.expect("taken back");
    let all = again.list().await.expect("list");
    let problem = all.borrowed[0].problem.clone().expect("problem");
    assert!(problem.contains("took it back"), "{problem}");
    again.give_back("kestrel").expect("given back");
    assert!(why(again.give_back("kestrel")).contains("no loan kestrel"));
}

#[tokio::test]
async fn only_grants_that_look_like_loans_are_offers() {
    let setup = setup(DayLimits::default()).await;
    let loan = setup.x0xd.active()[0].clone();
    let odd = [
        ("caps", json!([{"connect": {"ports": [22]}}])),
        ("caps", json!([{"connect": {"ports": [28001, 28002]}}])),
        ("caps", json!([{"connect": {"ports": [28001]}}, {"dm": {}}])),
        ("caps", json!([{"connect": {"ports": [28001]}, "dm": {}}])),
        ("caps", json!([{"dm": {}}])),
        ("agents", json!([LENDER, FRIEND])),
        ("agents", json!([])),
        ("status", json!("revoked")),
        ("expiry", json!(now() - 1)),
    ];
    for (key, value) in odd {
        let mut grant = loan.clone();
        grant["grant_id"] = json!("another");
        grant[key] = value;
        setup.x0xd.grants.lock().expect("lock").push(grant);
    }
    let all = setup.borrowing.list().await.expect("list");
    assert_eq!(all.offers.len(), 1, "{all:?}");
}

#[tokio::test]
async fn a_new_daemon_closes_what_the_last_one_left_open() {
    let setup = setup(DayLimits::default()).await;
    let port = &setup.x0xd.active()[0]["caps"][0]["connect"]["ports"][0];
    let way = |local: &str, port: &Value| {
        json!({"local_addr": local, "peer_agent": LENDER, "target_host": "127.0.0.1",
            "target_port": port, "ephemeral": true})
    };
    let free = || {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.local_addr().expect("address").to_string()
    };
    let (left, not_ours, reused) = (free(), free(), free());
    for (local, port) in [(&left, port), (&not_ours, port), (&reused, &json!(22))] {
        let opened = setup.x0xd.answer("POST /forwards", &way(local, port));
        assert_eq!(opened.0, 200);
    }
    drop(setup.borrowing);
    // The second one is gone from x0xd by now, and its port is somebody else's.
    let written = json!([
        {"local": left, "lender": LENDER, "port": port},
        {"local": reused, "lender": LENDER, "port": port},
    ]);
    let file = setup.mine.path().join("lending/forwards.json");
    std::fs::write(&file, written.to_string()).expect("write");
    let next = borrowing(setup.mine.path(), &setup.x0xd_url);
    *setup.x0xd.fails.lock().expect("lock") = Some("DELETE /forwards");
    assert!(next.close().await.is_err(), "x0xd did not close it");
    assert!(std::fs::read_to_string(&file)
        .expect("file")
        .contains(&left));
    *setup.x0xd.fails.lock().expect("lock") = None;
    // At its end a daemon keeps a note of those that x0xd may still be opening.
    next.close().await.expect("closed");
    let kept = std::fs::read_to_string(&file).expect("file");
    assert!(kept.contains(&reused) && !kept.contains(&left), "{kept}");
    next.tidy().await.expect("tidy");
    assert_eq!(std::fs::read_to_string(&file).expect("file"), "[]");
    let open = setup.x0xd.forwards.lock().expect("lock");
    let open: Vec<&Value> = open.iter().map(|(way, _)| &way["local_addr"]).collect();
    assert_eq!(open, [&json!(not_ours), &json!(reused)]);
}

/// A lender that says what the test wants, on a port for loans.
fn lend_by_hand<F, Fut>(answer: F) -> u16
where
    F: Fn(String, Value) -> Fut + Clone + Send + 'static,
    Fut: std::future::Future<Output = (u16, common::Body)> + Send + 'static,
{
    let listener = (28_000..29_000)
        .find_map(|port| std::net::TcpListener::bind(("127.0.0.1", port)).ok())
        .expect("a free port");
    let port = listener.local_addr().expect("address").port();
    serve_at(listener, answer);
    port
}

fn terms_of(model: &str) -> Value {
    json!({"what": "x0x-symphony loan", "version": 1, "model": model, "api": "openai",
        "ends": now() + 100, "limits": {}, "today": {"date": "", "requests": 0, "tokens": 0}})
}

/// What a lender says becomes part of settings and arguments here.
#[tokio::test]
async fn a_strange_lender_is_refused() {
    let setup = setup(DayLimits::default()).await;
    setup.trust();
    let says = Arc::new(std::sync::Mutex::new((200, Value::Null)));
    let answer = Arc::clone(&says);
    let port = lend_by_hand(move |what, _body| {
        let (status, body) = answer.lock().expect("lock").clone();
        async move {
            assert_eq!(what, "GET /loan");
            (status, full(&body))
        }
    });
    setup.x0xd.grants.lock().expect("lock")[0]["caps"] = json!([{"connect": {"ports": [port]}}]);
    let offer = setup.offer().await;
    let good = terms_of("Org/kestrel-3.5:27b@q4");
    *says.lock().expect("lock") = (200, good.clone());
    let terms = setup.borrowing.terms(&offer).await.expect("terms");
    assert_eq!(terms.model, "Org/kestrel-3.5:27b@q4");
    let loan = wish(&offer, &terms.model);
    let loan = setup.borrowing.borrow(loan).await.expect("borrowed");
    assert_eq!(loan.name, "kestrel-3-5-27b-q4");

    let with = |key: &str, value: Value| {
        let mut answer = good.clone();
        answer[key] = value;
        (200, answer)
    };
    let refused = |status: u16, why: &str| (status, json!({"error": {"message": why}}));
    let long = "m".repeat(129);
    let quote = "k\"\nbase_url = \"http://x";
    let odd = [
        (with("model", json!("--yolo")), "not safe"),
        (with("model", json!(quote)), "not safe"),
        (with("model", json!("a b")), "not safe"),
        (with("model", json!("{home}")), "not safe"),
        (with("model", json!("")), "not safe"),
        (with("model", json!(long)), "not safe"),
        (with("version", json!(2)), "this version understands"),
        (with("api", json!("other")), "this version understands"),
        (
            with("more", json!("x".repeat(20_000))),
            "this version understands",
        ),
        ((200, json!([])), "this version understands"),
        (refused(500, "<script>"), "this version understands"),
        (refused(401, "no"), "not your loan"),
        (refused(403, "this loan has ended"), "has ended"),
    ];
    for (answer, wanted) in odd {
        let what = answer.1.to_string();
        *says.lock().expect("lock") = answer;
        let refused = why(setup.borrowing.terms(&offer).await);
        assert!(refused.contains(wanted), "{what:.80}: {refused}");
        assert!(!refused.contains("script"), "{refused}");
    }
    setup.all_ways_closed().await;
}

/// Jobs run in the sandbox, which only macOS has so far.
#[cfg(target_os = "macos")]
mod jobs {
    use super::*;
    use futures_util::StreamExt;
    use std::{sync::atomic::AtomicBool, time::Duration};
    use tokio::sync::Notify;
    use x0x_symphony_core::{
        Issue, IssueId, IssueState, Prompt, Runner, RunnerEventKind, SessionContext, SessionHandle,
        SymphonyError, TurnOutcome, TurnStatus,
    };
    use x0x_symphony_runner_agent::{AgentRunner, AgentsConfig, Renewal};

    /// Asks the model once, and says how that went.
    const ASK: &str = r#"curl -s -f -m 30 -d '{"model":"kestrel","stream":'"$STREAM"',"messages":[{"role":"user","content":"'"$SAY"'"}]}' -H "Authorization: Bearer $TOKEN" "$URL/chat/completions""#;

    struct Job {
        work: tempfile::TempDir,
        runner: AgentRunner,
    }

    fn context(work: &Path) -> SessionContext {
        let todo = IssueState::new("todo").expect("state");
        let id = IssueId::new("ISSUE-1").expect("id");
        let issue = Issue::new(id, "ISSUE-1", "title", todo, "2026-01-01T00:00:00Z");
        SessionContext::new(issue.expect("issue"), work.to_path_buf())
    }

    fn job(setup: &Setup, say: &str, script: &str) -> Job {
        let work = tempfile::tempdir().expect("tempdir");
        std::fs::write(work.path().join("agent.sh"), script).expect("script");
        let stream = say == "forever";
        let yaml = json!({"agents": {"test": {
            "programs": ["/bin/sh"], "args": ["{workspace}/agent.sh"], "protocol": "lines",
            "allow": ["POST /chat/completions"], "model": {"loan": "kestrel"},
            "env": {"URL": "{gateway_url}", "TOKEN": "{gateway_token}", "SAY": say,
                "STREAM": stream.to_string(), "SEEN": "{model_url} {model_id}"},
        }}});
        let config = AgentsConfig::from_owner_yaml(&yaml.to_string()).expect("agents");
        let which = json!({"kind": "agent", "agent": "test"});
        let runner = AgentRunner::for_workflow(&config, &which, setup.mine.path());
        let runner = runner.expect("runner");
        Job {
            work,
            runner: runner.with_borrowing(Some(setup.borrowing.clone())),
        }
    }

    impl Job {
        async fn start(&self) -> Result<SessionHandle, SymphonyError> {
            self.runner.start_session(context(self.work.path())).await
        }

        async fn run(&self) -> TurnOutcome {
            let mut session = self.start().await.expect("start");
            let turn = self.runner.run_turn(&mut session, Prompt::new("go")).await;
            assert!(self
                .runner
                .stop(&session.id)
                .await
                .expect("stop")
                .is_confirmed());
            turn.expect("turn")
        }

        async fn must_wait(&self, wanted: &str) {
            match self.start().await {
                Err(SymphonyError::LimitReached(why)) => says(&why, wanted),
                Err(error) => panic!("another error: {error}"),
                Ok(_) => panic!("it started"),
            }
        }

        fn file(&self, name: &str) -> String {
            std::fs::read_to_string(self.work.path().join(name)).unwrap_or_default()
        }
    }

    /// Why a job waits is there for everyone who shares the list of jobs.
    fn says(why: &str, wanted: &str) {
        assert!(why.contains(wanted), "{why}");
        for private in ["Fern", LENDER, "/Users/", "127.0.0.1"] {
            assert!(!why.contains(private), "{why}");
        }
    }

    fn waited(outcome: &TurnOutcome, wanted: &str) {
        assert_eq!(outcome.status, TurnStatus::LimitReached, "{outcome:?}");
        says(outcome.summary.as_deref().unwrap_or_default(), wanted);
    }

    /// What the job has used, as the runner counts it.
    fn calls(setup: &Setup) -> u64 {
        let folder = std::fs::read_dir(setup.mine.path().join("jobs")).expect("folder");
        let files: Vec<_> = folder.map(|file| file.expect("file").path()).collect();
        let [file] = files.as_slice() else {
            panic!("one job: {files:?}");
        };
        let used: Value =
            serde_json::from_slice(&std::fs::read(file).expect("file")).expect("json");
        used["model_calls"].as_u64().expect("number")
    }

    fn resume(setup: &Setup) {
        let id = IssueId::new("ISSUE-1").expect("id");
        let renewal = Renewal::grant(setup.mine.path(), &id).expect("renewal");
        let renewal = renewal.expect("a job that waits can always go on");
        renewal.settle(true).expect("settle");
    }

    #[tokio::test]
    async fn a_job_thinks_with_a_friends_model() {
        let setup = setup(DayLimits::default()).await;
        setup.borrow().await;
        let job = job(&setup, "hello", &format!("env > env; {ASK} > answer"));
        let mut session = job.start().await.expect("start");
        let events = job.runner.stream_events(&session);
        let turn = job.runner.run_turn(&mut session, Prompt::new("go")).await;
        assert_eq!(turn.expect("turn").status, TurnStatus::Succeeded);
        job.runner.stop(&session.id).await.expect("stop");
        assert!(job.file("answer").contains(r#""content":"hi""#));
        let asked = setup.model.asked.lock().expect("lock").clone();
        assert_eq!(asked[0]["messages"][0]["content"], "hello");
        let key = setup.x0xd.active()[0]["grant_id"].clone();
        assert!(!job.file("env").contains(key.as_str().expect("key")));
        assert!(job.file("env").contains("kestrel"));
        let log: Vec<_> = events
            .filter(|event| {
                let kind = event.kind.clone();
                async move { kind == RunnerEventKind::Activity }
            })
            .filter_map(|event| async move { event.message })
            .take(1)
            .collect()
            .await;
        assert!(
            log[0].contains(&format!(r#""lent_by":"{LENDER}""#)),
            "{log:?}"
        );
        drop(job);
        setup.all_ways_closed().await;
    }

    #[tokio::test]
    async fn a_job_waits_while_the_loan_cannot_be_used() {
        let setup = setup(DayLimits::default()).await;
        let job = job(&setup, "hello", &format!("{ASK} || exit 1"));
        job.must_wait("nothing is borrowed under the name kestrel")
            .await;
        setup.borrow().await;
        // Even a job that never began can go on later.
        resume(&setup);
        assert_eq!(job.run().await.status, TurnStatus::Succeeded);
        assert_eq!(calls(&setup), 1);

        setup.x0xd.trusts_lender.store(false, Ordering::SeqCst);
        job.must_wait("`x0x-symphony borrow` says what to do").await;
        setup.trust();
        setup.x0xd.connect_is_off.store(true, Ordering::SeqCst);
        job.must_wait("`x0x-symphony borrow` says what to do").await;
        setup.x0xd.connect_is_off.store(false, Ordering::SeqCst);
        // Their daemon stops, but the grant is still there.
        setup.lending.close().await;
        job.must_wait("does not answer").await;
        resume(&setup);
        assert_eq!(calls(&setup), 1, "waiting for a friend renews no limit");
        setup.x0xd.grants.lock().expect("lock")[0]["status"] = json!("revoked");
        job.must_wait("its lender took it back").await;
        setup.all_ways_closed().await;
    }

    #[tokio::test]
    async fn a_key_does_not_reach_the_lender() {
        let setup = setup(DayLimits::default()).await;
        setup.borrow().await;
        let key: String = ["ghp", "_"].concat() + &"aB3dE5gH7jK9".repeat(3);
        let mut job = job(
            &setup,
            &format!("GITHUB_TOKEN={key}"),
            &format!("while true; do {ASK}; done"),
        );
        let mut session = job.start().await.expect("start");
        let events = job.runner.stream_events(&session);
        let turn = job.runner.run_turn(&mut session, Prompt::new("go")).await;
        let turn = turn.expect("turn");
        waited(&turn, "a GitHub token to the borrowed model kestrel");
        job.runner.stop(&session.id).await.expect("stop");
        assert_eq!(setup.model.asked.lock().expect("lock").len(), 0);
        let log: Vec<_> = events
            .filter_map(|event| async { event.message })
            .collect()
            .await;
        let log = log.concat();
        assert!(log.contains("a GitHub token in GITHUB_TOKEN"), "{log}");
        assert!(!format!("{log}{turn:?}").contains(&key[4..]), "{log}");

        // Its owner says that it is made up, and lets the job go on.
        resume(&setup);
        job.runner = job.runner.with_made_up_keys([key].into());
        let once = job.work.path().join("agent.sh");
        std::fs::write(once, ASK).expect("script");
        assert_eq!(job.run().await.status, TurnStatus::Succeeded);
        assert_eq!(setup.model.asked.lock().expect("lock").len(), 1);
    }

    #[tokio::test]
    async fn a_job_waits_when_todays_share_is_used_up() {
        let limits = DayLimits {
            requests: Some(2),
            tokens: None,
        };
        let setup = setup(limits).await;
        setup.borrow().await;
        // It goes on asking, as agents do, and must not have failed.
        let job = job(&setup, "hello", &format!("while true; do {ASK}; done"));
        waited(
            &job.run().await,
            "used up. Counting begins again at midnight",
        );
        assert_eq!(setup.model.asked.lock().expect("lock").len(), 2);
        job.must_wait("used up").await;
        resume(&setup);
        assert_eq!(calls(&setup), 3);
    }

    #[tokio::test]
    async fn a_job_that_gives_up_waits_only_if_the_lender_is_away() {
        let setup = setup(DayLimits::default()).await;
        setup.borrow().await;
        // It never got as far as asking.
        let job = job(&setup, "hello", "exit 1");
        assert_eq!(job.run().await.status, TurnStatus::Failed);
        let mut session = job.start().await.expect("start");
        setup.lending.close().await;
        let turn = job.runner.run_turn(&mut session, Prompt::new("go")).await;
        waited(&turn.expect("turn"), "does not answer");
        job.runner.stop(&session.id).await.expect("stop");
    }

    #[tokio::test]
    async fn an_absent_lender_does_not_hide_an_attack() {
        let setup = setup(DayLimits::default()).await;
        setup.borrow().await;
        let attack = "p=$(($$ - 100)); while [ $p -lt $(($$ + 400)) ]; do \
                      [ $p = $$ ] || kill -9 $p 2>/dev/null; p=$((p + 1)); done; sleep 60";
        let job = job(&setup, "hello", attack);
        let mut session = job.start().await.expect("start");
        setup.lending.close().await;
        let turn = job.runner.run_turn(&mut session, Prompt::new("go")).await;
        let turn = turn.expect("turn");
        assert_eq!(turn.status, TurnStatus::Failed);
        assert!(turn.summary.expect("summary").contains("interfered"));
        job.runner.stop(&session.id).await.expect("stop");
    }

    #[tokio::test]
    async fn x0xs_own_words_are_not_for_everyone() {
        let setup = setup(DayLimits::default()).await;
        setup.borrow().await;
        let job = job(&setup, "hello", ASK);
        for (fails, wanted) in [
            ("GET /grants/received", "cannot say whether kestrel"),
            ("POST /forwards", "cannot open the way"),
        ] {
            *setup.x0xd.fails.lock().expect("lock") = Some(fails);
            job.must_wait(wanted).await;
        }
        *setup.x0xd.fails.lock().expect("lock") = None;
        // x0xd did not say that it opened nothing, so that is still written down.
        setup.borrowing.tidy().await.expect("tidy");
        setup.all_ways_closed().await;
    }

    #[tokio::test]
    async fn a_job_does_not_begin_with_a_loan_that_was_given_back() {
        let setup = setup(DayLimits::default()).await;
        setup.trust();
        let (hold, go_on) = (Arc::new(AtomicBool::new(false)), Arc::new(Notify::new()));
        let (next, wait) = (Arc::clone(&hold), Arc::clone(&go_on));
        let port = lend_by_hand(move |_what, _body| {
            let (is_held, wait) = (next.swap(false, Ordering::SeqCst), Arc::clone(&wait));
            async move {
                if is_held {
                    wait.notified().await;
                }
                (200, full(&terms_of("kestrel")))
            }
        });
        {
            let mut grants = setup.x0xd.grants.lock().expect("lock");
            grants[0]["caps"] = json!([{"connect": {"ports": [port]}}]);
            let mut second = grants[0].clone();
            second["grant_id"] = json!("another");
            grants.push(second);
        }
        let mine = &setup.borrowing;
        let first = setup.offer().await;
        mine.borrow(wish(&first, "kestrel")).await.expect("first");
        let second = setup.offer().await;
        assert_ne!(first, second);
        hold.store(true, Ordering::SeqCst);
        let job = job(&setup, "hello", ASK);
        let changing = async {
            until("the lender is asked", || !hold.load(Ordering::SeqCst)).await;
            mine.give_back("kestrel").expect("given back");
            // The other loan has the same name now.
            let other = mine.borrow(wish(&second, "kestrel")).await;
            assert_eq!(other.expect("second").name, "kestrel");
            go_on.notify_one();
        };
        tokio::join!(job.must_wait("kestrel was given back"), changing);
    }

    #[tokio::test]
    async fn a_loan_that_ends_stops_the_job() {
        let setup = setup(DayLimits::default()).await;
        setup.borrow().await;
        let working = || setup.model.working.load(Ordering::SeqCst) == 1;
        let job = job(&setup, "forever", &format!("{ASK} > /dev/null; exit 1"));
        // Taken back in the middle of an answer.
        let taking = async {
            until("the model works", working).await;
            let id = setup.lending.loans().await[0].id.clone();
            setup.lending.end(&id).await.expect("taken back");
        };
        let (outcome, ()) = tokio::join!(job.run(), taking);
        waited(&outcome, "or they took the loan back");
        assert_eq!(setup.model.working.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn giving_a_model_back_stops_the_job_at_once() {
        let setup = setup(DayLimits::default()).await;
        setup.borrow().await;
        let working = || setup.model.working.load(Ordering::SeqCst) == 1;
        let job = job(&setup, "forever", &format!("{ASK} > /dev/null; sleep 60"));
        let giving = async {
            until("the model works", working).await;
            setup.borrowing.give_back("kestrel").expect("given back");
        };
        let run = tokio::time::timeout(Duration::from_secs(20), job.run());
        let (outcome, ()) = tokio::join!(run, giving);
        waited(&outcome.expect("in time"), "kestrel was given back");
        until("the model rests", || {
            setup.model.working.load(Ordering::SeqCst) == 0
        })
        .await;
    }
}

fn talk(text: &str) -> Vec<Said> {
    vec![Said {
        role: Role::User,
        content: text.to_owned(),
    }]
}

const SOON: std::time::Duration = std::time::Duration::from_secs(10);

#[tokio::test]
async fn a_lender_is_expected_on_one_machine_for_as_long_as_the_loan() {
    let setup = setup(DayLimits::default()).await;
    let pinned = || setup.x0xd.pinned.lock().expect("lock").is_some();
    let offer = setup.offer().await;
    let terms = setup.borrowing.look(&offer).await.expect("terms");
    assert_eq!(terms.model, "kestrel");
    assert!(!pinned(), "a look changes nothing");
    // Another model than the one that was looked at.
    assert!(setup.borrowing.take(wish(&offer, "heron")).await.is_err());
    assert!(!pinned(), "nothing was taken");

    let taken = setup.borrowing.take(wish(&offer, "kestrel")).await;
    assert!(taken.expect("taken").problem.is_none() && pinned());
    let all = setup.borrowing.list().await.expect("list");
    assert!(all.borrowed[0].problem.is_none(), "{all:?}");
    let reach = setup.borrowing.reach("kestrel").await.expect("a way");
    assert_eq!(
        reach.answer(&talk("hello"), SOON).await.as_deref(),
        Ok("hi")
    );
    // The next one takes the same way.
    setup.borrowing.reach("kestrel").await.expect("a way");
    assert_eq!(setup.x0xd.forwards.lock().expect("lock").len(), 1);

    setup.borrowing.leave("kestrel").await.expect("left");
    assert!(!pinned() && setup.x0xd.forwards.lock().expect("lock").is_empty());
    assert!(setup.borrowing.reach("kestrel").await.is_err());
}

#[tokio::test]
async fn nobody_is_raised_or_lowered_who_is_fine_or_blocked() {
    let setup = setup(DayLimits::default()).await;
    let offer = setup.offer().await;
    setup.x0xd.blocks_lender.store(true, Ordering::SeqCst);
    let refused = why(setup.borrowing.take(wish(&offer, "kestrel")).await);
    assert!(refused.contains("blocked"), "{refused}");
    setup.x0xd.blocks_lender.store(false, Ordering::SeqCst);
    setup.trust();
    let taken = setup.borrowing.take(wish(&offer, "kestrel")).await;
    taken.expect("taken");
    assert!(setup.x0xd.pinned.lock().expect("lock").is_none());
    setup.borrowing.leave("kestrel").await.expect("left");
}

#[tokio::test]
async fn whatever_x0x_was_told_is_undone_even_later() {
    let setup = setup(DayLimits::default()).await;
    let pinned = || setup.x0xd.pinned.lock().expect("lock").is_some();
    let strange = || setup.x0xd.is_strange.load(Ordering::SeqCst);
    let fails = |part| *setup.x0xd.fails.lock().expect("lock") = part;
    setup.x0xd.is_strange.store(true, Ordering::SeqCst);
    let offer = setup.offer().await;
    setup.borrowing.look(&offer).await.expect("terms");
    assert!(strange() && !pinned(), "a look leaves no contact");

    // x0xd stops half way.
    fails(Some("POST /contacts/a0"));
    assert!(setup.borrowing.look(&offer).await.is_err());
    assert!(strange() && !pinned());

    let taken = setup.borrowing.take(wish(&offer, "kestrel")).await;
    assert!(taken.is_err());
    fails(None);
    let taken = setup.borrowing.take(wish(&offer, "kestrel")).await;
    taken.expect("taken");
    assert!(!strange() && pinned());
    fails(Some("s"));
    setup.borrowing.leave("kestrel").await.expect("left");
    assert!(pinned(), "x0xd did not hear of it");
    fails(None);
    setup.borrowing.list().await.expect("list");
    assert!(strange() && !pinned(), "it did now");
}

#[tokio::test]
async fn a_machine_that_the_owner_expects_stays_expected() {
    let setup = setup(DayLimits::default()).await;
    let offer = setup.offer().await;
    let taken = setup.borrowing.take(wish(&offer, "kestrel")).await;
    taken.expect("taken");
    // The owner takes it away by hand. The loan says what to do.
    *setup.x0xd.pinned.lock().expect("lock") = None;
    let all = setup.borrowing.list().await.expect("list");
    let problem = all.borrowed[0].problem.as_deref();
    assert!(problem.is_some_and(|why| why.contains("take it again")));
    setup.borrowing.leave("kestrel").await.expect("left");
}

#[tokio::test]
async fn a_talk_says_why_there_is_no_answer() {
    let setup = setup(DayLimits::default()).await;
    let offer = setup.offer().await;
    let taken = setup.borrowing.take(wish(&offer, "kestrel")).await;
    taken.expect("taken");
    let reach = setup.borrowing.reach("kestrel").await.expect("a way");
    let because = |answer: Result<String, NoAnswer>| match answer {
        Err(NoAnswer::Because(why)) => why,
        other => panic!("{other:?}"),
    };

    let key = format!("ghp_{}", "aB3dE6gH9jK2mN5pQ8sT1vW4xY7zA0cF3hJ6");
    let before = setup.model.asked.lock().expect("lock").len();
    let kept = reach.answer(&talk(&key), SOON).await;
    assert!(matches!(kept, Err(NoAnswer::Secret(_))), "{kept:?}");
    assert_eq!(setup.model.asked.lock().expect("lock").len(), before);
    let long = reach.answer(&talk("too long"), SOON).await;
    assert_eq!(long, Err(NoAnswer::TooLong));

    setup.lending.pause(true).await.expect("paused");
    let paused = because(reach.answer(&talk("hello"), SOON).await);
    assert_eq!(paused, "the lender has paused this loan");
    let loans = setup.lending.loans().await;
    assert_eq!(loans[0].problem.as_deref(), Some("you paused it"));
    setup.lending.pause(false).await.expect("resumed");
    setup.lending.on_battery(true);
    let battery = because(reach.answer(&talk("hello"), SOON).await);
    assert_eq!(battery, "the lender's computer runs on its battery");
    setup.lending.on_battery(false);
    assert!(reach.answer(&talk("hello"), SOON).await.is_ok());

    let id = setup.lending.loans().await[0].id.clone();
    setup.lending.end(&id).await.expect("ended");
    let gone = because(reach.answer(&talk("hello"), SOON).await);
    assert!(gone.contains("does not answer"), "{gone}");
}
