//! Stand-ins for x0xd and for a model server.
#![allow(dead_code, clippy::expect_used, clippy::panic, missing_docs)]

use std::{
    convert::Infallible,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use bytes::Bytes;
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Full, StreamBody};
use hyper::{
    body::{Frame, Incoming},
    service::service_fn,
    Request, Response,
};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use tokio::{net::TcpListener, task::AbortHandle, time::sleep};

pub const LENDER: &str = "a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0";
pub const FRIEND: &str = "f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1";
const MACHINE: &str = "3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c";
pub type Body = UnsyncBoxBody<Bytes, Infallible>;

#[allow(clippy::unused_async)]
pub async fn serve<F, Fut>(answer: F) -> String
where
    F: Fn(String, Value) -> Fut + Clone + Send + 'static,
    Fut: std::future::Future<Output = (u16, Body)> + Send + 'static,
{
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    serve_at(listener, answer);
    url
}

pub fn serve_at<F, Fut>(listener: std::net::TcpListener, answer: F)
where
    F: Fn(String, Value) -> Fut + Clone + Send + 'static,
    Fut: std::future::Future<Output = (u16, Body)> + Send + 'static,
{
    listener.set_nonblocking(true).expect("nonblocking");
    let listener = TcpListener::from_std(listener).expect("listener");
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
}

pub fn full(value: &Value) -> Body {
    Full::new(Bytes::from(value.to_string())).boxed_unsync()
}

/// The parts of x0xd that lending and borrowing use. One of them plays both
/// friends' machines.
#[derive(Default)]
pub struct X0xd {
    /// Local ends of the ways to others, and what they lead to.
    pub forwards: Mutex<Vec<(Value, AbortHandle)>>,
    pub trusts_lender: AtomicBool,
    /// The lender's machine, when only that one is expected.
    pub pinned: Mutex<Option<String>>,
    pub blocks_lender: AtomicBool,
    /// The lender is no contact.
    pub is_strange: AtomicBool,
    pub was_strange: AtomicBool,
    pub grants: Mutex<Vec<Value>>,
    pub entries: Mutex<Vec<Value>>,
    pub made: AtomicUsize,
    pub connect_is_off: AtomicBool,
    pub fails: Mutex<Option<&'static str>>,
    /// x0xd says "fine", with an answer that makes no sense.
    pub odd: AtomicBool,
    pub other_agent: AtomicBool,
    /// How long each answer takes.
    pub slow: Mutex<Duration>,
}

impl X0xd {
    pub fn answer(&self, what: &str, body: &Value) -> (u16, Value) {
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
                    json!({"agent_id": if other { "cc" } else { LENDER }, "user_id": "bb"}),
                )
            }
            "GET /diagnostics/connect" => {
                let on = !self.connect_is_off.load(Ordering::SeqCst);
                (
                    200,
                    json!({"acl_summary": {"enabled": on, "loaded_from": "~/acl.toml"}}),
                )
            }
            "GET /contacts" => (200, self.contacts()),
            "GET /grants" => (200, json!({"grants": *grants, "store_error": null})),
            "POST /grants" => {
                let grant = json!({
                    "grant_id": format!("{number:064}"), "status": "active", "caps": body["caps"],
                    "grantee": {"agent": body["grantee_agent"]}, "expiry": body["expiry"],
                    "agents": body["agents"],
                });
                grants.push(grant.clone());
                (200, json!({"grant": grant}))
            }
            "GET /grants/received" => (200, json!({"grants": *grants})),
            "GET /forwards" => {
                let forwards = self.forwards.lock().expect("lock");
                let forwards: Vec<&Value> = forwards.iter().map(|(forward, _)| forward).collect();
                (200, json!({"forwards": forwards, "store_error": null}))
            }
            "POST /forwards" => {
                drop((grants, entries));
                self.forward(body)
            }
            _ if what.starts_with("DELETE /forwards/") => {
                let mut forwards = self.forwards.lock().expect("lock");
                let at = forwards
                    .iter()
                    .position(|(way, _)| way["local_addr"] == last);
                at.map_or((404, json!({})), |at| {
                    forwards.remove(at).1.abort();
                    (200, json!({}))
                })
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
            _ => self.about_lender(what, body),
        }
    }

    fn about_lender(&self, what: &str, body: &Value) -> (u16, Value) {
        match what {
            "POST /contacts/trust" => {
                assert!(self.is_strange.swap(false, Ordering::SeqCst));
                self.was_strange.store(true, Ordering::SeqCst);
                assert_eq!(*body, json!({"agent_id": LENDER, "level": "known"}));
                (200, json!({"ok": true}))
            }
            _ if what == format!("DELETE /contacts/{LENDER}") => {
                assert!(self.was_strange.load(Ordering::SeqCst));
                self.is_strange.store(true, Ordering::SeqCst);
                (200, json!({"ok": true}))
            }
            _ if what == format!("GET /contacts/{LENDER}/machines") => {
                let pinned = self.pinned.lock().expect("lock").is_some();
                let machine = json!({"machine_id": MACHINE, "pinned": pinned});
                (200, json!({"machines": [machine]}))
            }
            _ if what == format!("GET /agents/discovered/{LENDER}") => {
                (200, json!({"agent": {"machine_id": MACHINE}}))
            }
            _ if what == format!("POST /contacts/{LENDER}/machines") => {
                assert_eq!(*body, json!({"machine_id": MACHINE, "pinned": true}));
                (200, json!({"ok": true}))
            }
            _ if what == format!("POST /contacts/{LENDER}/machines/{MACHINE}/pin") => {
                *self.pinned.lock().expect("lock") = Some(MACHINE.to_owned());
                (200, json!({"ok": true}))
            }
            _ if what == format!("DELETE /contacts/{LENDER}/machines/{MACHINE}/pin") => {
                *self.pinned.lock().expect("lock") = None;
                (200, json!({"ok": true}))
            }
            _ => panic!("nobody has any business with {what}"),
        }
    }

    fn contacts(&self) -> Value {
        let mut contacts = vec![
            json!({"agent_id": FRIEND, "label": "Rowan"}),
            json!({"agent_id": "1", "label": "Sam"}),
            json!({"agent_id": "2", "label": "sam"}),
        ];
        if !self.is_strange.load(Ordering::SeqCst) {
            let was_strange = self.was_strange.load(Ordering::SeqCst);
            let standing = match self.level() {
                "known" if self.pinned.lock().expect("lock").is_some() => "trusted",
                "known" => "stranger",
                level => level,
            };
            contacts.push(json!({
                "agent_id": LENDER, "label": (!was_strange).then_some("Fern"),
                "trust_level": self.level(), "dm_standing": standing,
            }));
        }
        json!({"contacts": contacts})
    }

    fn level(&self) -> &'static str {
        if self.blocks_lender.load(Ordering::SeqCst) {
            "blocked"
        } else if self.trusts_lender.load(Ordering::SeqCst) {
            "trusted"
        } else {
            "known"
        }
    }

    /// Lead a local port to the lender's, which is on this machine too.
    fn forward(&self, wish: &Value) -> (u16, Value) {
        assert_eq!(wish["peer_agent"], LENDER);
        assert_eq!(wish["ephemeral"], true);
        let local = wish["local_addr"].as_str().expect("address").to_owned();
        let to = format!("127.0.0.1:{}", wish["target_port"]);
        let listener = std::net::TcpListener::bind(&local).expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let listener = TcpListener::from_std(listener).expect("listener");
        let task = tokio::spawn(async move {
            let mut open = tokio::task::JoinSet::new();
            while let Ok((mut here, _)) = listener.accept().await {
                let to = to.clone();
                open.spawn(async move {
                    if let Ok(mut there) = tokio::net::TcpStream::connect(to).await {
                        let _ = tokio::io::copy_bidirectional(&mut here, &mut there).await;
                    }
                });
            }
        });
        let mut way = wish.clone();
        way["persistent"] = json!(false);
        let mut forwards = self.forwards.lock().expect("lock");
        forwards.push((way, task.abort_handle()));
        (200, json!({"ok": true, "local_addr": local}))
    }

    pub fn active(&self) -> Vec<Value> {
        let grants = self.grants.lock().expect("lock");
        let active = grants.iter().filter(|grant| grant["status"] == "active");
        active.cloned().collect()
    }

    pub fn ports(&self) -> Vec<String> {
        let entries = self.entries.lock().expect("lock");
        let targets = entries.iter().map(|entry| &entry["entry"]["targets"][0]);
        targets
            .map(|target| target.as_str().expect("target").to_owned())
            .collect()
    }
}

/// How the model server saw things.
#[derive(Default)]
pub struct Model {
    pub asked: Mutex<Vec<Value>>,
    pub working: AtomicUsize,
    pub most: AtomicUsize,
}

pub struct Working(Arc<Model>);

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

pub async fn model_server(model: Arc<Model>) -> String {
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
                    full(&json!({"error": "/models/kestrel: 25 tokens exceed the context size of 10"})),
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

pub fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client")
}

pub async fn until(what: &str, done: impl Fn() -> bool) {
    for _ in 0..200 {
        if done() {
            return;
        }
        sleep(Duration::from_millis(20)).await;
    }
    panic!("never: {what}");
}

/// Something that answers as x0xd.
pub async fn stand_in(x0xd: &Arc<X0xd>) -> String {
    let stand_in = Arc::clone(x0xd);
    serve(move |what, body| {
        let stand_in = Arc::clone(&stand_in);
        async move {
            let slow = *stand_in.slow.lock().expect("lock");
            sleep(slow).await;
            let (status, answer) = stand_in.answer(&what, &body);
            (status, full(&answer))
        }
    })
    .await
}
