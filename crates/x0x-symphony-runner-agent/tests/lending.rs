//! Lending a model, with stand-ins for x0xd and the model server.
#![allow(clippy::expect_used, clippy::panic, missing_docs)]

mod common;

use std::{
    path::Path,
    sync::{atomic::Ordering, Arc},
    time::Duration,
};

use common::{client, model_server, stand_in, until, Model, X0xd, FRIEND};
use futures_util::StreamExt;
use serde_json::{json, Value};
use tokio::{net::TcpListener, time::sleep};
use x0x_symphony_runner_agent::lending::{DayLimits, Ended, Lending, NewLoan};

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
    let x0xd_url = stand_in(&x0xd).await;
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
        why.contains("exceeds the context window") && !why.contains("/models"),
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

#[tokio::test]
async fn whoever_waits_for_a_turn_is_paused_too() {
    let setup = setup().await;
    setup.lending.lend(setup.wish()).await.expect("lent");
    let friend = setup.friend();
    let first = friend.ask("forever", true).await.expect("answer");
    until("the model works", || {
        setup.model.working.load(Ordering::SeqCst) == 1
    })
    .await;
    let pause = async {
        sleep(Duration::from_millis(200)).await;
        setup.lending.pause(true).await.expect("paused");
        drop(first);
    };
    let (waited, ()) = tokio::join!(friend.ask("hello", false), pause);
    let waited = waited.expect("answer");
    assert_eq!(waited.status(), 429);
    let why = waited.text().await.expect("text");
    assert!(why.contains("paused"), "{why}");
    assert_eq!(setup.model.asked.lock().expect("lock").len(), 1);
}

/// The door for the owner's other machines, once it is open.
async fn open_home(setup: &Setup) -> String {
    let servers = format!("model_servers: [\"{}\"]\n", setup.server);
    std::fs::write(setup.dir.path().join("agents.yaml"), servers).expect("agents.yaml");
    setup.lending.open_home(0).await.expect("open");
    let entries = setup.x0xd.entries.lock().expect("lock");
    let home = entries
        .iter()
        .find(|entry| entry["entry"]["principal"] == "owner");
    let target = &home.expect("an entry for the owner")["entry"]["targets"][0];
    format!("http://{}", target.as_str().expect("target"))
}

fn ask_home(home: &str, model: &str, prompt: &str, stream: bool) -> reqwest::RequestBuilder {
    let body = json!({
        "model": model, "stream": stream, "messages": [{"role": "user", "content": prompt}],
    });
    client()
        .post(format!("{home}/v1/chat/completions"))
        .body(body.to_string())
}

#[tokio::test]
async fn my_other_machines_use_every_model_that_chats_here() {
    let setup = setup().await;
    let home = open_home(&setup).await;
    let list = client().get(format!("{home}/v1/models")).send().await;
    let list: Value = list.expect("answer").json().await.expect("json");
    let names: Vec<_> = list["data"].as_array().expect("list").iter().collect();
    assert_eq!(names.len(), 1, "a model in a cloud is not here: {names:?}");
    assert_eq!(names[0]["id"], "/models/kestrel");
    assert!(setup.model.asked.lock().expect("lock").is_empty());

    // Pausing is for friends.
    setup.lending.pause(true).await.expect("paused");
    setup.lending.on_battery(true);
    for stream in [false, true] {
        let answer = ask_home(&home, "/models/kestrel", "hello", stream).send();
        let answer = answer.await.expect("answer");
        assert_eq!(answer.status(), 200);
        let text = answer.text().await.expect("text");
        assert!(text.contains("/models/kestrel"), "{text}");
    }

    for model in ["x-cloud", "heron"] {
        let answer = ask_home(&home, model, "hello", false).send().await;
        assert_eq!(answer.expect("answer").status(), 404, "{model}");
    }
    let page = ask_home(&home, "/models/kestrel", "hello", false)
        .header("origin", "https://example.com")
        .send();
    assert_eq!(page.await.expect("answer").status(), 403);
    for path in ["/", "/loan", "/api/tags", "/v1/models/../../metrics"] {
        let answer = client().get(format!("{home}{path}")).send().await;
        assert_eq!(answer.expect("answer").status(), 404, "{path}");
    }
    assert_eq!(setup.model.asked.lock().expect("lock").len(), 2);
}

#[tokio::test]
async fn my_other_machines_are_cut_off_when_i_say_so() {
    let setup = setup().await;
    let home = open_home(&setup).await;
    setup.lending.open_home(0).await.expect("open already");
    assert_eq!(setup.x0xd.ports().len(), 1);
    let answer = ask_home(&home, "/models/kestrel", "forever", true).send();
    let mut parts = answer.await.expect("answer").bytes_stream();
    parts.next().await.expect("part").expect("part");

    // x0xd forgets its list.
    setup.x0xd.entries.lock().expect("lock").clear();
    setup.lending.look().await;
    assert_eq!(
        setup.x0xd.ports(),
        [home.trim_start_matches("http://").to_owned()]
    );

    *setup.x0xd.fails.lock().expect("lock") = Some("acl");
    setup
        .lending
        .close_home()
        .await
        .expect_err("x0xd does not hear");
    while let Some(part) = parts.next().await {
        if part.is_err() {
            break;
        }
    }
    assert!(!setup.lending.home_is_open());
    assert!(client().get(&home).send().await.is_err());
    // It hears later, without being asked to.
    *setup.x0xd.fails.lock().expect("lock") = None;
    assert_eq!(setup.x0xd.ports().len(), 1);
    setup.lending.look().await;
    assert!(setup.x0xd.ports().is_empty());

    // It ends with the daemon too.
    let home = open_home(&setup).await;
    setup.lending.close().await;
    assert!(client().get(&home).send().await.is_err());
    assert!(setup.x0xd.ports().is_empty());
    setup.lending.open_home(0).await.expect_err("stopping");
}

#[tokio::test]
async fn my_other_machines_wait_for_no_queue_of_friends() {
    let setup = setup().await;
    setup.lending.lend(setup.wish()).await.expect("lent");
    let friend = setup.friend();
    let home = open_home(&setup).await;
    let first = friend.ask("forever", true).await.expect("answer");
    until("the model works", || {
        setup.model.working.load(Ordering::SeqCst) == 1
    })
    .await;
    let later = async {
        sleep(Duration::from_millis(100)).await;
        ask_home(&home, "/models/kestrel", "mine", false)
            .send()
            .await
    };
    let end = async {
        sleep(Duration::from_millis(300)).await;
        drop(first);
    };
    let (theirs, mine, ()) = tokio::join!(friend.ask("theirs", false), later, end);
    assert_eq!(theirs.expect("answer").status(), 200);
    assert_eq!(mine.expect("answer").status(), 200);
    let asked = setup.model.asked.lock().expect("lock");
    let order: Vec<_> = asked
        .iter()
        .map(|body| body["messages"][0]["content"].as_str().unwrap_or_default())
        .collect();
    assert_eq!(order, ["forever", "mine", "theirs"]);
    assert_eq!(setup.model.most.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn no_friend_gets_in_through_the_door_for_my_machines() {
    let setup = setup().await;
    let free = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = free.local_addr().expect("address").port();
    let taken = setup.lending.open_home(port).await.expect_err("taken");
    assert!(taken.to_string().contains("another program"), "{taken}");
    drop(free);

    let grant = json!({
        "grant_id": "old", "status": "active", "grantee": {"agent": FRIEND},
        "caps": [{"connect": {"ports": [port]}}],
    });
    setup.x0xd.grants.lock().expect("lock").push(grant);
    let refused = setup.lending.open_home(port).await.expect_err("a friend");
    assert!(refused.to_string().contains("friend"), "{refused}");
    assert!(!setup.lending.home_is_open() && setup.x0xd.ports().is_empty());

    setup.x0xd.grants.lock().expect("lock").clear();
    for part in ["acl", "diagnostics"] {
        *setup.x0xd.fails.lock().expect("lock") = Some(part);
        setup.lending.open_home(port).await.expect_err(part);
        assert!(!setup.lending.home_is_open(), "{part}");
    }
    *setup.x0xd.fails.lock().expect("lock") = None;
    setup.lending.open_home(port).await.expect("open");

    // Somebody is let in later.
    setup.lending.look().await;
    assert!(setup.lending.home_is_open());
    let grant = json!({
        "grant_id": "new", "status": "active", "grantee": {"agent": FRIEND},
        "caps": [{"connect": {"ports": [22, port]}}],
    });
    setup.x0xd.grants.lock().expect("lock").push(grant);
    setup.lending.look().await;
    assert!(!setup.lending.home_is_open() && setup.x0xd.ports().is_empty());
}

#[tokio::test]
async fn what_a_crash_left_open_for_my_machines_is_closed() {
    let setup = setup().await;
    let home = open_home(&setup).await;
    let setup = setup.restarted().await;
    assert!(client().get(&home).send().await.is_err());
    assert_eq!(setup.x0xd.ports().len(), 1);
    setup.lending.look().await;
    assert!(setup.x0xd.ports().is_empty());

    // It need not ask again.
    *setup.x0xd.fails.lock().expect("lock") = Some("");
    let asked = setup.x0xd.made.load(Ordering::SeqCst);
    setup.lending.look().await;
    assert_eq!(setup.x0xd.made.load(Ordering::SeqCst), asked);
}
