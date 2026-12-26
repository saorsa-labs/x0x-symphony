//! Lending a model, with stand-ins for x0xd and the model server.
#![allow(clippy::expect_used, clippy::panic, missing_docs)]

use std::{
    convert::Infallible,
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use bytes::Bytes;
use futures_util::StreamExt;
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Full, StreamBody};
use hyper::{
    body::{Frame, Incoming},
    service::service_fn,
    Request, Response,
};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use tokio::{net::TcpListener, time::sleep};
use x0x_symphony_runner_agent::lending::{DayLimits, Ended, Lending, NewLoan};

const FRIEND: &str = "f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1";
type Body = UnsyncBoxBody<Bytes, Infallible>;

async fn serve<F, Fut>(answer: F) -> String
where
    F: Fn(String, Value) -> Fut + Clone + Send + 'static,
    Fut: std::future::Future<Output = (u16, Body)> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let answer = answer.clone();
            let service = service_fn(move |request: Request<Incoming>| {
                let answer = answer.clone();
                async move {
                    let what = format!("{} {}", request.method(), request.uri().path());
                    let body = request
                        .into_body()
                        .collect()
                        .await
                        .expect("body")
                        .to_bytes();
                    let body = serde_json::from_slice(&body).unwrap_or_default();
                    let (status, body) = answer(what, body).await;
                    let response = Response::builder().status(status).body(body);
                    Ok::<_, Infallible>(response.expect("response"))
                }
            });
            tokio::spawn(
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service),
            );
        }
    });
    url
}

fn full(value: &Value) -> Body {
    Full::new(Bytes::from(value.to_string())).boxed_unsync()
}

/// The parts of x0xd that lending uses.
#[derive(Default)]
struct X0xd {
    grants: Mutex<Vec<Value>>,
    entries: Mutex<Vec<Value>>,
    made: AtomicUsize,
    connect_is_off: AtomicBool,
    fails: Mutex<Option<&'static str>>,
    /// x0xd says "fine", with an answer that makes no sense.
    odd: AtomicBool,
    other_agent: AtomicBool,
    /// How long each answer takes.
    slow: Mutex<Duration>,
}

impl X0xd {
    fn answer(&self, what: &str, body: &Value) -> (u16, Value) {
        if self
            .fails
            .lock()
            .expect("lock")
            .is_some_and(|part| what.contains(part))
        {
            return (503, json!({"error": "not now"}));
        }
        if self.odd.load(Ordering::SeqCst) && what == "GET /grants" {
            return (200, json!({"grants": [{"id": "new kind"}]}));
        }
        let number = self.made.fetch_add(1, Ordering::SeqCst);
        let mut grants = self.grants.lock().expect("lock");
        let mut entries = self.entries.lock().expect("lock");
        let last = what.rsplit('/').next().unwrap_or_default();
        match what {
            "GET /agent" => {
                let other = self.other_agent.load(Ordering::SeqCst);
                (
                    200,
                    json!({"agent_id": if other { "cc" } else { "aa" }, "user_id": "bb"}),
                )
            }
            "GET /diagnostics/connect" => {
                let on = !self.connect_is_off.load(Ordering::SeqCst);
                (
                    200,
                    json!({"acl_summary": {"enabled": on, "loaded_from": "~/acl.toml"}}),
                )
            }
            "GET /contacts" => (
                200,
                json!({"contacts": [
                    {"agent_id": FRIEND, "label": "Rowan"},
                    {"agent_id": "1", "label": "Sam"}, {"agent_id": "2", "label": "sam"},
                ]}),
            ),
            "GET /grants" => (200, json!({"grants": *grants, "store_error": null})),
            "POST /grants" => {
                let grant = json!({
                    "grant_id": format!("{number:064}"), "status": "active", "caps": body["caps"],
                    "grantee": {"agent": body["grantee_agent"]}, "expiry": body["expiry"],
                });
                grants.push(grant.clone());
                (200, json!({"grant": grant}))
            }
            "GET /acl/connect" => (200, json!({"entries": *entries})),
            "POST /acl/connect" => {
                entries
                    .push(json!({"id": format!("api-{number}"), "origin": "api", "entry": body}));
                (200, json!({"ok": true}))
            }
            _ if what.starts_with("DELETE /grants/") => {
                for grant in grants.iter_mut().filter(|grant| grant["grant_id"] == last) {
                    grant["status"] = json!("revoked");
                }
                (200, json!({"ok": true}))
            }
            _ if what.starts_with("DELETE /acl/connect/") => {
                let before = entries.len();
                entries.retain(|entry| entry["id"] != last);
                (if entries.len() < before { 200 } else { 404 }, json!({}))
            }
            _ => panic!("lending has no business with {what}"),
        }
    }

    fn active(&self) -> Vec<Value> {
        let grants = self.grants.lock().expect("lock");
        let active = grants.iter().filter(|grant| grant["status"] == "active");
        active.cloned().collect()
    }

    fn ports(&self) -> Vec<String> {
        let entries = self.entries.lock().expect("lock");
        let targets = entries.iter().map(|entry| &entry["entry"]["targets"][0]);
        targets
            .map(|target| target.as_str().expect("target").to_owned())
            .collect()
    }
}

/// How the model server saw things.
#[derive(Default)]
struct Model {
    asked: Mutex<Vec<Value>>,
    working: AtomicUsize,
    most: AtomicUsize,
}

struct Working(Arc<Model>);

impl Working {
    fn start(model: &Arc<Model>) -> Self {
        let now = model.working.fetch_add(1, Ordering::SeqCst) + 1;
        model.most.fetch_max(now, Ordering::SeqCst);
        Self(Arc::clone(model))
    }
}

impl Drop for Working {
    fn drop(&mut self) {
        self.0.working.fetch_sub(1, Ordering::SeqCst);
    }
}

async fn model_server(model: Arc<Model>) -> String {
    let url = serve(move |what, body| {
        let model = Arc::clone(&model);
        async move {
            if what == "GET /v1/models" {
                return (
                    200,
                    full(&json!({"data": [{"id": "/models/kestrel"}, {"id": "x-cloud"}]})),
                );
            }
            model.asked.lock().expect("lock").push(body.clone());
            let work = Working::start(&model);
            let prompt = body["messages"][0]["content"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            if prompt == "too long" {
                return (
                    400,
                    full(&json!({"error": "/models/kestrel has 10 tokens"})),
                );
            }
            if body["stream"] == false {
                sleep(Duration::from_millis(100)).await;
                drop(work);
                return (
                    200,
                    full(&json!({
                        "model": "/models/kestrel", "choices": [{"message": {"content": "hi"}}],
                        "usage": {"total_tokens": 12},
                    })),
                );
            }
            let pieces = if prompt == "forever" { 100_000 } else { 3 };
            let parts = futures_util::stream::unfold((0, work), move |(at, work)| async move {
                let line = match at {
                    _ if at < pieces => {
                        r#"{"model":"/models/kestrel","choices":[{"delta":{"content":"w"}}]}"#
                    }
                    _ if at == pieces => r#"{"choices":[],"usage":{"total_tokens":30}}"#,
                    _ if at == pieces + 1 => "[DONE]",
                    _ => return None,
                };
                sleep(Duration::from_millis(5)).await;
                let frame = Frame::data(Bytes::from(format!("data: {line}\n\n")));
                Some((Ok::<_, Infallible>(frame), (at + 1, work)))
            });
            (200, StreamBody::new(parts).boxed_unsync())
        }
    })
    .await;
    format!("{url}/v1")
}

struct Setup {
    dir: tempfile::TempDir,
    x0xd: Arc<X0xd>,
    x0xd_url: String,
    model: Arc<Model>,
    server: String,
    lending: Lending,
}

fn lending(dir: &Path, url: &str) -> Lending {
    Lending::new(dir, url, Some("token".to_owned())).expect("lending")
}

async fn setup() -> Setup {
    let dir = tempfile::tempdir().expect("tempdir");
    let (x0xd, model) = (Arc::new(X0xd::default()), Arc::new(Model::default()));
    let stand_in = Arc::clone(&x0xd);
    let x0xd_url = serve(move |what, body| {
        let stand_in = Arc::clone(&stand_in);
        async move {
            let slow = *stand_in.slow.lock().expect("lock");
            sleep(slow).await;
            let (status, answer) = stand_in.answer(&what, &body);
            (status, full(&answer))
        }
    })
    .await;
    Setup {
        server: model_server(Arc::clone(&model)).await,
        lending: lending(dir.path(), &x0xd_url),
        dir,
        x0xd,
        x0xd_url,
        model,
    }
}

impl Setup {
    /// The daemon is gone, and a new one starts.
    async fn restarted(self) -> Self {
        let Self { lending: old, .. } = self;
        drop(old);
        sleep(Duration::from_millis(50)).await;
        Self {
            lending: lending(self.dir.path(), &self.x0xd_url),
            dir: self.dir,
            x0xd: self.x0xd,
            x0xd_url: self.x0xd_url,
            model: self.model,
            server: self.server,
        }
    }

    fn wish(&self) -> NewLoan {
        NewLoan {
            model: "/models/kestrel".to_owned(),
            to: "rowan".to_owned(),
            server: Some(self.server.clone()),
            key_file: None,
            days: 30,
            limits: DayLimits::default(),
        }
    }

    /// What x0x would tell the friend, and carry to the port.
    fn friend(&self) -> Friend {
        let grants = self.x0xd.active();
        let [grant] = grants.as_slice() else {
            panic!("one grant: {grants:?}");
        };
        assert_eq!(grant["grantee"]["agent"], FRIEND);
        Friend {
            url: format!(
                "http://127.0.0.1:{}",
                grant["caps"][0]["connect"]["ports"][0]
            ),
            key: grant["grant_id"].as_str().expect("id").to_owned(),
        }
    }
}

struct Friend {
    url: String,
    key: String,
}

impl Friend {
    async fn ask(&self, prompt: &str, stream: bool) -> reqwest::Result<reqwest::Response> {
        let body = json!({
            "model": "kestrel", "stream": stream, "keep_alive": -1,
            "messages": [{"role": "user", "content": prompt}],
        });
        client()
            .post(format!("{}/v1/chat/completions", self.url))
            .bearer_auth(&self.key)
            .body(body.to_string())
            .send()
            .await
    }

    async fn get(&self, path: &str) -> (u16, Value) {
        let request = client()
            .get(format!("{}{path}", self.url))
            .bearer_auth(&self.key);
        let answer = request.send().await.expect("answer");
        (answer.status().as_u16(), answer.json().await.expect("json"))
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client")
}

async fn until(what: &str, done: impl Fn() -> bool) {
    for _ in 0..200 {
        if done() {
            return;
        }
        sleep(Duration::from_millis(20)).await;
    }
    panic!("never: {what}");
}

#[tokio::test]
async fn a_friend_gets_one_model_and_nothing_else() {
    let setup = setup().await;
    let loan = setup.lending.lend(setup.wish()).await.expect("lent");
    assert_eq!(
        (loan.model.as_str(), loan.agent.as_str(), loan.open),
        ("kestrel", FRIEND, true)
    );
    let friend = setup.friend();
    assert_eq!(
        setup.x0xd.ports(),
        [friend.url.trim_start_matches("http://")]
    );

    let (_, terms) = friend.get("/loan").await;
    assert_eq!(
        (&terms["model"], &terms["today"]["requests"]),
        (&json!("kestrel"), &json!(0))
    );
    let (_, models) = friend.get("/v1/models").await;
    assert_eq!(models["data"].as_array().map(Vec::len), Some(1));
    for path in [
        "/",
        "/api/tags",
        "/v1/completions",
        "/v1/models/kestrel",
        "/v1/../api/tags",
    ] {
        assert_eq!(friend.get(path).await.0, 404, "{path}");
    }

    let text = friend
        .ask("hello", true)
        .await
        .expect("answer")
        .text()
        .await
        .expect("text");
    assert_eq!(text.matches(r#""content":"w""#).count(), 3, "{text}");
    assert!(
        text.ends_with("data: [DONE]\n\n") && !text.contains("/models"),
        "{text}"
    );
    let whole = friend
        .ask("hello", false)
        .await
        .expect("answer")
        .text()
        .await
        .expect("text");
    assert!(
        whole.contains(r#""content":"hi""#) && !whole.contains("/models"),
        "{whole}"
    );
    let long = friend.ask("too long", true).await.expect("answer");
    assert_eq!(long.status(), 400);
    let why = long.text().await.expect("text");
    assert!(
        why.contains("too long") && !why.contains("/models"),
        "{why}"
    );
    let asked = setup.model.asked.lock().expect("lock").clone();
    assert!(asked
        .iter()
        .all(|asked| asked["model"] == "/models/kestrel" && asked["keep_alive"].is_null()));

    let today = &setup.lending.loans().await[0].today;
    assert_eq!((today.requests, today.tokens), (3, 42));

    for key in ["", "wrong", &loan.id] {
        let stranger = Friend {
            url: friend.url.clone(),
            key: key.to_owned(),
        };
        assert_eq!(stranger.get("/loan").await.0, 401);
        assert_eq!(
            stranger.ask("hello", true).await.expect("answer").status(),
            401
        );
    }
}

#[tokio::test]
async fn taking_a_loan_back_cuts_the_friend_off_at_once() {
    let setup = setup().await;
    let loan = setup.lending.lend(setup.wish()).await.expect("lent");
    let friend = setup.friend();
    let mut words = friend
        .ask("forever", true)
        .await
        .expect("answer")
        .bytes_stream();
    words.next().await.expect("a word").expect("a word");
    *setup.x0xd.fails.lock().expect("lock") = Some("/");
    assert!(
        setup.lending.end(&loan.id).await.expect("a loan") == Ended::HereFirst,
        "x0xd is away"
    );
    while let Some(Ok(_)) = words.next().await {}
    until("the model stops", || {
        setup.model.working.load(Ordering::SeqCst) == 0
    })
    .await;
    assert!(friend.ask("hello", true).await.is_err(), "nothing listens");
    let loans = setup.lending.loans().await;
    assert!(!loans[0].open && loans[0].problem.is_some());

    // Also by the next start of the daemon.
    *setup.x0xd.fails.lock().expect("lock") = None;
    let setup = setup.restarted().await;
    setup.lending.look().await;
    assert!(setup.x0xd.active().is_empty() && setup.x0xd.ports().is_empty());
    let left = std::fs::read_dir(setup.dir.path().join("lending"))
        .expect("folder")
        .count();
    assert_eq!(left, 2, "only the list and the lock");
    assert!(setup.lending.end("none").await.is_err());
}

#[tokio::test]
async fn a_loan_outlives_the_daemon_but_not_its_grant() {
    let setup = setup().await;
    setup.lending.lend(setup.wish()).await.expect("lent");
    let friend = setup.friend();
    let foreign = json!({"id": "api-x", "origin": "api", "entry": {"targets": ["127.0.0.1:22"], "description": "mine"}});
    setup.x0xd.entries.lock().expect("lock").push(foreign);
    setup.lending.close().await;
    assert_eq!(
        setup.x0xd.ports(),
        ["127.0.0.1:22"],
        "nobody can get to the port"
    );
    assert!(friend.ask("hello", true).await.is_err());

    let taken = TcpListener::bind(friend.url.trim_start_matches("http://"))
        .await
        .expect("bind");
    let setup = setup.restarted().await;
    let again = &setup.lending;
    again.look().await;
    assert!(again.loans().await[0]
        .problem
        .as_ref()
        .is_some_and(|why| why.contains("another program")));
    assert_eq!(setup.x0xd.ports().len(), 1, "still nobody");
    drop(taken);
    again.look().await;
    assert!(again.loans().await[0].open);
    assert_eq!(setup.x0xd.ports().len(), 2);
    assert_eq!(
        friend.ask("hello", false).await.expect("answer").status(),
        200
    );
    again.look().await;
    assert_eq!(setup.x0xd.ports().len(), 2, "not twice");

    setup.x0xd.grants.lock().expect("lock")[0]["status"] = json!("revoked");
    again.look().await;
    assert!(again.loans().await.is_empty());
    assert_eq!(setup.x0xd.ports(), ["127.0.0.1:22"]);
}

#[tokio::test]
async fn friends_take_turns_and_have_a_share() {
    let setup = setup().await;
    let limits = DayLimits {
        requests: Some(5),
        tokens: None,
    };
    setup
        .lending
        .lend(NewLoan {
            limits,
            ..setup.wish()
        })
        .await
        .expect("lent");
    let friend = setup.friend();
    let gone = friend.ask("forever", true).await.expect("answer");
    until("the model works", || {
        setup.model.working.load(Ordering::SeqCst) == 1
    })
    .await;
    let hangs_up = tokio::time::timeout(Duration::from_millis(100), friend.ask("hello", false));
    assert!(hangs_up.await.is_err(), "it waits for its turn");
    drop(gone);
    let all = futures_util::future::join_all((0..6).map(|_| friend.ask("hello", false))).await;
    let mut statuses: Vec<u16> = all
        .into_iter()
        .map(|a| a.expect("answer").status().as_u16())
        .collect();
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 200, 200, 200, 429, 429]);
    assert_eq!(setup.model.most.load(Ordering::SeqCst), 1, "one at a time");
    let large = friend.ask(&"x".repeat(3_000_000), false).await;
    let large = large.expect("a refusal, not a broken connection");
    assert_eq!(large.status(), 429);
    let none_left = friend.ask("hello", false).await.expect("answer");
    assert_eq!(none_left.status(), 429);
    assert!(
        none_left.headers()["retry-after"]
            .to_str()
            .expect("text")
            .parse::<u64>()
            .expect("seconds")
            >= 1
    );
    assert!(
        setup.lending.loans().await[0].today.tokens > 10_000,
        "hanging up is not free"
    );
}

#[tokio::test]
async fn nothing_is_left_of_a_loan_that_could_not_be_made() {
    let setup = setup().await;
    let why = |wish: NewLoan| async {
        setup
            .lending
            .lend(wish)
            .await
            .expect_err("not possible")
            .to_string()
    };
    let wish = || setup.wish();
    for (wish, part) in [
        (NewLoan { days: 91, ..wish() }, "between 1 and 90"),
        (
            NewLoan {
                model: "gone".into(),
                ..wish()
            },
            "It offers: /models/kestrel",
        ),
        (
            NewLoan {
                model: "x-cloud".into(),
                ..wish()
            },
            "cloud",
        ),
        (
            NewLoan {
                server: Some("https://api.example.com/v1".into()),
                ..wish()
            },
            "on this machine",
        ),
        (
            NewLoan {
                to: "Sam".into(),
                ..wish()
            },
            "several contacts",
        ),
        (
            NewLoan {
                to: "Nobody".into(),
                ..wish()
            },
            "contacts list",
        ),
    ] {
        let why = why(wish).await;
        assert!(why.contains(part), "{why}");
    }
    let none = DayLimits {
        requests: Some(0),
        tokens: None,
    };
    let useless = NewLoan {
        limits: none,
        ..wish()
    };
    assert!(why(useless).await.contains("more than nothing"));
    setup.x0xd.connect_is_off.store(true, Ordering::SeqCst);
    assert!(why(wish()).await.contains("~/acl.toml"));
    setup.x0xd.connect_is_off.store(false, Ordering::SeqCst);
    assert!(setup.lending.loans().await.is_empty());

    *setup.x0xd.fails.lock().expect("lock") = Some("/acl/connect");
    assert!(why(wish()).await.contains("not now"));
    assert!(setup.x0xd.active().is_empty(), "the grant is gone already");
    *setup.x0xd.fails.lock().expect("lock") = None;
    setup.lending.look().await;
    assert!(setup.lending.loans().await.is_empty() && setup.x0xd.ports().is_empty());
}

#[tokio::test]
async fn a_strange_x0xd_does_not_end_loans() {
    let setup = setup().await;
    let loan = setup.lending.lend(setup.wish()).await.expect("lent");
    let friend = setup.friend();
    for strange in [&setup.x0xd.odd, &setup.x0xd.other_agent] {
        strange.store(true, Ordering::SeqCst);
        setup.lending.look().await;
        let loans = setup.lending.loans().await;
        assert!(loans[0].open && loans[0].problem.is_some(), "{loans:?}");
        strange.store(false, Ordering::SeqCst);
    }
    setup.lending.look().await;
    assert_eq!(setup.lending.loans().await[0].problem, None);
    let answer = friend.ask("hello", false).await.expect("answer");
    assert_eq!(answer.status(), 200);

    let second = Lending::new(setup.dir.path(), &setup.x0xd_url, None);
    let why = second.err().map(|error| error.to_string());
    assert!(why.is_some_and(|why| why.contains("another daemon")));

    // The other agent is here to stay, so the owner gives these loans up.
    setup.x0xd.other_agent.store(true, Ordering::SeqCst);
    assert!(setup.lending.lend(setup.wish()).await.is_err());
    let ended = setup.lending.end(&loan.id).await.expect("a loan");
    assert_eq!(ended, Ended::OnlyHere);
    setup.lending.lend(setup.wish()).await.expect("lent");
}

#[tokio::test]
async fn a_slow_x0xd_does_not_keep_a_loan_open() {
    let setup = setup().await;
    let loan = setup.lending.lend(setup.wish()).await.expect("lent");
    let friend = setup.friend();
    *setup.x0xd.slow.lock().expect("lock") = Duration::from_millis(500);
    let cut = async {
        sleep(Duration::from_millis(100)).await;
        let ended = setup.lending.end(&loan.id);
        let tried = async {
            sleep(Duration::from_millis(100)).await;
            friend.ask("hello", true).await.is_err()
        };
        tokio::join!(ended, tried)
    };
    let ((), (ended, refused)) = tokio::join!(setup.lending.look(), cut);
    assert!(refused, "x0xd has not even answered yet");
    assert_eq!(ended.expect("a loan"), Ended::Everywhere);
    assert!(setup.x0xd.active().is_empty() && setup.x0xd.ports().is_empty());
}

#[tokio::test]
async fn taking_back_wins_over_whatever_opens_the_loan() {
    let setup = setup().await;
    let loan = setup.lending.lend(setup.wish()).await.expect("lent");
    let friend = setup.friend();
    let setup = setup.restarted().await;
    let slow = |time| *setup.x0xd.slow.lock().expect("lock") = Duration::from_millis(time);
    slow(100);
    // It is not open yet, and `look` is about to open it.
    let end = async {
        sleep(Duration::from_millis(50)).await;
        setup.lending.end(&loan.id).await.expect("a loan")
    };
    let ((), ended) = tokio::join!(setup.lending.look(), end);
    assert_eq!(ended, Ended::Everywhere);
    assert!(friend.ask("hello", true).await.is_err());
    assert!(setup.x0xd.active().is_empty() && setup.x0xd.ports().is_empty());

    // x0xd is still making the grant.
    let end = async {
        let id = loop {
            sleep(Duration::from_millis(10)).await;
            if let Some(loan) = setup.lending.loans().await.first() {
                break loan.id.clone();
            }
        };
        let ended = setup.lending.end(&id).await.expect("a loan");
        setup.lending.look().await;
        ended
    };
    let (lent, ended) = tokio::join!(setup.lending.lend(setup.wish()), end);
    assert_eq!(ended, Ended::HereFirst);
    assert!(lent
        .expect_err("taken back")
        .to_string()
        .contains("meanwhile"));
    slow(0);
    setup.lending.look().await;
    assert!(setup.lending.loans().await.is_empty());
    assert!(setup.x0xd.active().is_empty() && setup.x0xd.ports().is_empty());
}
