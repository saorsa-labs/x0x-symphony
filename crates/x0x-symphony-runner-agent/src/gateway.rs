//! The way to the model: one fixed upstream, listed requests only, and the
//! real sign-in added out here where the agent cannot see it.

use std::{collections::BTreeSet, convert::Infallible, sync::Arc, time::Duration};

use bytes::Bytes;
use futures_util::{StreamExt, TryStreamExt};
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Full, Limited, StreamBody};
use hyper::{
    body::{Frame, Incoming},
    header::{self, HeaderMap, HeaderName, HeaderValue},
    service::service_fn,
    Request, Response, StatusCode,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::{sync::watch, time::timeout};

use crate::{
    config::{is_loopback, is_plain_path, ModelSpec},
    credential::{Secret, SignIn},
    discover::read_models,
    door::{new_token, same_token, Door},
    Error, Result,
};

const LARGEST_REQUEST: usize = 64 * 1024 * 1024;
const REQUEST_LIMIT: Duration = Duration::from_mins(1);
const ERROR_LIMIT: Duration = Duration::from_secs(10);
const HEAD_LIMIT: Duration = Duration::from_secs(10);
const LARGEST_ERROR: usize = 64 * 1024;
const LIST_LIMIT: Duration = Duration::from_secs(10);
/// How many of a server's models to name when the wanted one is missing.
const MODELS_TO_NAME: usize = 20;
const CONNECT_LIMIT: Duration = Duration::from_secs(15);
/// A model on this machine may have to load from disk before its first word.
const SILENCE_LIMIT: Duration = Duration::from_mins(15);

type Body = UnsyncBoxBody<Bytes, reqwest::Error>;

pub(crate) struct Gateway {
    pub(crate) door: Door,
    pub(crate) token: String,
    /// Set once the upstream or the sign-in file says the owner must sign in.
    pub(crate) sign_in_problem: watch::Sender<Option<String>>,
    /// Set while the owner's model seems to be missing. Not proof that the turn
    /// has failed: an agent may try another request, and that may work.
    pub(crate) model_problem: watch::Sender<Option<String>>,
}

struct Rules {
    token: String,
    upstream: String,
    model: String,
    allow: BTreeSet<String>,
    forward_headers: BTreeSet<String>,
    sign_in: SignIn,
    client: reqwest::Client,
    sign_in_problem: watch::Sender<Option<String>>,
    model_problem: watch::Sender<Option<String>>,
}

impl Gateway {
    pub(crate) async fn open(
        model: &ModelSpec,
        allow: &BTreeSet<String>,
        forward_headers: &BTreeSet<String>,
    ) -> Result<Self> {
        let url = reqwest::Url::parse(&model.url)
            .map_err(|error| Error::config("model.url", error.to_string()))?;
        let mut client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_LIMIT)
            .read_timeout(SILENCE_LIMIT);
        if is_loopback(&url) {
            client = client.no_proxy();
        }
        let token = new_token();
        let sign_in_problem = watch::channel(None).0;
        let model_problem = watch::channel(None).0;
        let rules = Arc::new(Rules {
            token: token.clone(),
            upstream: model.url.trim_end_matches('/').to_owned(),
            model: model.id.clone(),
            allow: allow.clone(),
            forward_headers: forward_headers
                .iter()
                .map(|name| name.to_ascii_lowercase())
                .collect(),
            sign_in: model.sign_in.clone(),
            client: client.build()?,
            sign_in_problem: sign_in_problem.clone(),
            model_problem: model_problem.clone(),
        });
        let door = Door::open(move |stream| {
            let rules = Arc::clone(&rules);
            async move {
                let service = service_fn(move |request| {
                    let rules = Arc::clone(&rules);
                    async move { Ok::<_, Infallible>(rules.answer(request).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(HEAD_LIMIT)
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            }
        })
        .await?;
        Ok(Self {
            door,
            token,
            sign_in_problem,
            model_problem,
        })
    }

    pub(crate) fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.door.port())
    }
}

impl Rules {
    async fn answer(&self, request: Request<Incoming>) -> Response<Body> {
        let given = request
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "));
        if !given.is_some_and(|given| same_token(&self.token, given)) {
            return refusal(
                StatusCode::UNAUTHORIZED,
                "this gateway belongs to another session",
            );
        }
        let path = request.uri().path().to_owned();
        let wanted = format!("{} {path}", request.method());
        if request.uri().query().is_some() || !is_plain_path(&path) || !self.allow.contains(&wanted)
        {
            return refusal(
                StatusCode::FORBIDDEN,
                "this request is not on the agent's list",
            );
        }
        let secret = match self.sign_in.read().await {
            Ok(secret) => secret,
            Err(error) => {
                self.report(&error.to_string());
                return refusal(StatusCode::UNAUTHORIZED, "the owner has to sign in again");
            }
        };
        self.forward(request, &path, secret).await
    }

    async fn forward(
        &self,
        request: Request<Incoming>,
        path: &str,
        secret: Option<Secret>,
    ) -> Response<Body> {
        let method = request.method().clone();
        let headers = self.headers_to_forward(request.headers());
        let body = Limited::new(request.into_body(), LARGEST_REQUEST).collect();
        let Ok(Ok(body)) = timeout(REQUEST_LIMIT, body).await else {
            return refusal(
                StatusCode::PAYLOAD_TOO_LARGE,
                "the request is too large, too slow or was cut off",
            );
        };
        let body = body.to_bytes();
        let mut upstream = self
            .client
            .request(method, format!("{}{path}", self.upstream))
            .headers(headers)
            .body(body.clone());
        if let Some(secret) = &secret {
            upstream = upstream.bearer_auth(secret.reveal());
        }
        let answer = match upstream.send().await {
            Ok(answer) => answer,
            Err(error) => {
                tracing::warn!(error = %error.without_url(), "model gateway could not reach the model");
                return refusal(StatusCode::BAD_GATEWAY, "the model did not answer");
            }
        };
        let status = answer.status();
        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            self.report(&self.sign_in.renew_hint());
            return refusal(status, "the model refused the sign-in");
        }
        if !status.is_success() {
            let retry = answer.headers().get(header::RETRY_AFTER).cloned();
            let text = error_text(answer, secret.as_ref()).await;
            // Before the agent hears of it, so that the owner learns the reason
            // even if the agent gives up at once.
            if let Some(missing) = self
                .missing_model(status, &text, &body, secret.as_ref())
                .await
            {
                self.model_problem.send_replace(Some(missing));
            }
            let mut response = answer_with(status, text);
            if let Some(retry) = retry {
                response.headers_mut().insert(header::RETRY_AFTER, retry);
            }
            return response;
        }
        if self.model_problem.borrow().is_some() && self.asks_for_model(&body) {
            self.model_problem.send_replace(None);
        }
        let mut response = Response::builder().status(status);
        if let Some(headers) = response.headers_mut() {
            copy_answer_headers(answer.headers(), headers);
        }
        let body = StreamBody::new(answer.bytes_stream().map_ok(Frame::data));
        response.body(body.boxed_unsync()).unwrap_or_else(|_error| {
            refusal(StatusCode::BAD_GATEWAY, "the model's answer was malformed")
        })
    }

    fn headers_to_forward(&self, given: &HeaderMap) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in given {
            let standard =
                [header::CONTENT_TYPE, header::ACCEPT, header::USER_AGENT].contains(name);
            if (standard || self.is_listed(name)) && !never_forwarded(name) {
                headers.append(name.clone(), value.clone());
            }
        }
        // Error bodies are checked for the sign-in, so they must be readable.
        headers.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
        headers
    }

    fn is_listed(&self, name: &HeaderName) -> bool {
        self.forward_headers.iter().any(|entry| {
            entry
                .strip_suffix('*')
                .map_or(entry == name.as_str(), |start| {
                    name.as_str().starts_with(start)
                })
        })
    }

    fn report(&self, problem: &str) {
        self.sign_in_problem.send_replace(Some(problem.to_owned()));
    }

    /// Whether a request is for the owner's model. An agent can name another.
    fn asks_for_model(&self, request: &[u8]) -> bool {
        serde_json::from_slice::<serde_json::Value>(request)
            .is_ok_and(|request| request["model"] == self.model)
    }

    /// What to tell the owner if this error means that their model does not
    /// exist. Servers word it differently, so their own list decides where
    /// there is one.
    async fn missing_model(
        &self,
        status: StatusCode,
        error: &str,
        request: &[u8],
        secret: Option<&Secret>,
    ) -> Option<String> {
        let model = &self.model;
        let not_found = status == StatusCode::NOT_FOUND;
        // Some servers say 400, but that has many other reasons.
        let named = status == StatusCode::BAD_REQUEST && error.contains(model);
        if !(not_found || named) || !self.asks_for_model(request) {
            return None;
        }
        let mut ask = self.client.get(format!("{}/models", self.upstream));
        if let Some(secret) = secret {
            ask = ask.bearer_auth(secret.reveal());
        }
        let offered = timeout(LIST_LIMIT, read_models(ask)).await.ok().flatten();
        let text = match offered {
            Some(offered) if offered.contains(model) => return None,
            Some(offered) => format!(
                "the model server has no model \"{model}\". {}. Set model.id for this agent in agents.yaml",
                name_models(&offered)
            ),
            None if not_found => format!(
                "the model server answered \"not found\" for the model \"{model}\". \
                 Check model.id and model.url for this agent in agents.yaml"
            ),
            None => return None,
        };
        Some(hide(text, secret))
    }
}

fn never_forwarded(name: &HeaderName) -> bool {
    let name = name.as_str();
    [
        "authorization",
        "cookie",
        "host",
        "connection",
        "transfer-encoding",
        "content-length",
        "upgrade",
        "te",
        "trailer",
        "x-api-key",
    ]
    .contains(&name)
        || name.starts_with("proxy-")
        || name.starts_with("x-forwarded-")
}

fn copy_answer_headers(from: &HeaderMap, to: &mut HeaderMap) {
    for name in [
        header::CONTENT_TYPE,
        header::RETRY_AFTER,
        header::CACHE_CONTROL,
        header::CONTENT_ENCODING,
    ] {
        if let Some(value) = from.get(&name) {
            to.insert(name, value.clone());
        }
    }
}

fn name_models(offered: &[String]) -> String {
    if offered.is_empty() {
        return "It offers none".to_owned();
    }
    let named = offered[..offered.len().min(MODELS_TO_NAME)].join(", ");
    match offered.len().saturating_sub(MODELS_TO_NAME) {
        0 => format!("It offers: {named}"),
        more => format!("It offers: {named} and {more} more"),
    }
}

/// Take the sign-in out, in case the upstream repeated it.
fn hide(text: String, secret: Option<&Secret>) -> String {
    match secret {
        Some(secret) => text.replace(secret.reveal(), "[hidden]"),
        None => text,
    }
}

/// What an error says, without the sign-in.
async fn error_text(answer: reqwest::Response, secret: Option<&Secret>) -> String {
    let readable = answer
        .headers()
        .get(header::CONTENT_ENCODING)
        .is_none_or(|value| value == "identity");
    let mut text = Vec::new();
    let mut parts = answer.bytes_stream();
    let read = async {
        while let Some(Ok(part)) = parts.next().await {
            text.extend_from_slice(&part);
            if text.len() > LARGEST_ERROR {
                break;
            }
        }
    };
    let whole = timeout(ERROR_LIMIT, read).await.is_ok();
    let mut text = String::from_utf8_lossy(&text).into_owned();
    if !whole || !readable || text.len() > LARGEST_ERROR {
        "the model returned an error".clone_into(&mut text);
    }
    hide(text, secret)
}

fn refusal(status: StatusCode, message: &str) -> Response<Body> {
    let text = serde_json::json!({"error": {"message": message, "type": "gateway"}}).to_string();
    answer_with(status, text)
}

fn answer_with(status: StatusCode, text: String) -> Response<Body> {
    let mut response = Response::new(full(text));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

fn full(text: String) -> Body {
    Full::new(Bytes::from(text))
        .map_err(|never| match never {})
        .boxed_unsync()
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    const REAL: &str = "made-up-real-token";

    /// Between the answer to most requests and the one to `GET /v1/models`.
    const SPLIT: &str = "<then>";

    /// A stand-in model server: records requests, gives the same raw answer.
    async fn upstream(answer: String) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listen");
        let url = format!("http://{}/v1", listener.local_addr().expect("address"));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        tokio::spawn(async move {
            let (other, list) = answer.split_once(SPLIT).unwrap_or((&answer, &answer));
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = vec![0; 65_536];
                let size = stream.read(&mut request).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&request[..size]).into_owned();
                let answer = if request.starts_with("GET /v1/models ") {
                    list
                } else {
                    other
                };
                log.lock().expect("log").push(request);
                let _ = stream.write_all(answer.as_bytes()).await;
            }
        });
        (url, seen)
    }

    fn reply(status: &str, headers: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    struct Setup {
        _dir: tempfile::TempDir,
        gateway: Gateway,
        seen: Arc<Mutex<Vec<String>>>,
    }

    #[cfg(unix)]
    async fn setup(answer: String) -> Setup {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("sign-in.json");
        std::fs::write(&path, format!(r#"{{"key":"{REAL}"}}"#)).expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let (url, seen) = upstream(answer).await;
        let model = ModelSpec {
            url,
            id: "m".to_owned(),
            sign_in: SignIn::JsonFile {
                path,
                field: "key".to_owned(),
                expires: None,
                renew: Some("log in".to_owned()),
            },
        };
        let gateway = Gateway::open(
            &model,
            &BTreeSet::from(["POST /chat/completions".to_owned()]),
            &BTreeSet::from(["x-vendor-*".to_owned()]),
        )
        .await
        .expect("open");
        Setup {
            _dir: dir,
            gateway,
            seen,
        }
    }

    async fn post(gateway: &Gateway, path: &str, token: &str) -> (u16, String) {
        let answer = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client")
            .post(format!("{}{path}", gateway.url()))
            .bearer_auth(token)
            .header("cookie", "a=b")
            .header("x-api-key", "k")
            .header("x-forwarded-for", "1.2.3.4")
            .header("x-vendor-version", "7")
            .header("x-other", "no")
            .body("{}")
            .send()
            .await
            .expect("answer");
        (answer.status().as_u16(), answer.text().await.expect("text"))
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn swaps_the_token_and_drops_other_headers() {
        let setup = setup(reply("200 OK", "Set-Cookie: s=1\r\n", "hello")).await;
        let token = setup.gateway.token.clone();
        assert_eq!(
            post(&setup.gateway, "/chat/completions", &token).await,
            (200, "hello".to_owned())
        );
        let seen = setup.seen.lock().expect("log")[0].to_ascii_lowercase();
        assert!(seen.starts_with("post /v1/chat/completions http/1.1"));
        assert!(seen.contains(&format!("authorization: bearer {REAL}")));
        assert!(seen.contains("x-vendor-version: 7"));
        assert!(seen.contains("accept-encoding: identity"));
        for gone in [
            token.to_ascii_lowercase().as_str(),
            "cookie",
            "x-api-key",
            "x-forwarded-for",
            "x-other",
        ] {
            assert!(!seen.contains(gone), "forwarded {gone}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn nothing_unlisted_reaches_the_upstream() {
        let setup = setup(reply("200 OK", "", "hello")).await;
        let token = setup.gateway.token.clone();
        assert_eq!(
            post(&setup.gateway, "/chat/completions", "wrong").await.0,
            401
        );
        for path in [
            "/api/delete",
            "/models",
            "/chat/completions/",
            "//chat/completions",
            "/chat/completions?x=1",
            "/chat%2fcompletions",
        ] {
            assert_eq!(post(&setup.gateway, path, &token).await.0, 403, "{path}");
        }
        // Clients tidy `..` away, so send it raw.
        for path in [
            "/chat/completions/../../api/delete",
            "/chat/completions/%2e%2e/admin",
            "/x\\..\\y",
        ] {
            let mut stream =
                tokio::net::TcpStream::connect(("127.0.0.1", setup.gateway.door.port()))
                    .await
                    .expect("connect");
            let request = format!("POST {path} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            stream.write_all(request.as_bytes()).await.expect("write");
            let mut answer = String::new();
            stream.read_to_string(&mut answer).await.expect("read");
            assert!(answer.starts_with("HTTP/1.1 40"), "{path}: {answer}");
        }
        assert!(
            setup.seen.lock().expect("log").is_empty(),
            "the upstream was contacted"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_error_that_repeats_the_sign_in_is_cleaned() {
        let first = setup(reply(
            "500 Internal Server Error",
            "",
            &format!("bad token {REAL}!"),
        ))
        .await;
        let token = first.gateway.token.clone();
        assert_eq!(
            post(&first.gateway, "/chat/completions", &token).await,
            (500, "bad token [hidden]!".to_owned())
        );
        // Not readable, so not passed on at all.
        let second = setup(reply(
            "500 Internal Server Error",
            "Content-Encoding: gzip\r\n",
            REAL,
        ))
        .await;
        let token = second.gateway.token.clone();
        assert!(!post(&second.gateway, "/chat/completions", &token)
            .await
            .1
            .contains(REAL));
    }

    /// A model server that has the models in `list`, or gives no list, and
    /// answers `status` to everything else.
    #[cfg(unix)]
    async fn setup_with_models(status: &str, error: &str, list: Option<&str>) -> Setup {
        let list = list.map_or_else(
            || reply("404 Not Found", "", "no such page"),
            |list| reply("200 OK", "", list),
        );
        setup(format!("{}{SPLIT}{list}", reply(status, "", error))).await
    }

    #[cfg(unix)]
    async fn problem_after(setup: &Setup, body: &'static str) -> Option<String> {
        let answer = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client")
            .post(format!("{}/chat/completions", setup.gateway.url()))
            .bearer_auth(&setup.gateway.token)
            .body(body)
            .send()
            .await
            .expect("answer");
        let _ = answer.text().await;
        setup.gateway.model_problem.borrow().clone()
    }

    #[cfg(unix)]
    const FOR_M: &str = r#"{"model": "m"}"#;

    #[cfg(unix)]
    #[tokio::test]
    async fn a_missing_model_is_named_with_those_on_offer() {
        let list = format!(r#"{{"data": [{{"id": "a"}}, {{"id": "b\u0007{REAL}"}}, {{}}]}}"#);
        let setup = setup_with_models("404 Not Found", "?", Some(&list)).await;
        let problem = problem_after(&setup, FOR_M).await.expect("problem");
        assert!(
            problem.contains("no model \"m\". It offers: a, b[hidden]. Set model.id"),
            "{problem}"
        );
        let seen = setup.seen.lock().expect("log")[1].to_ascii_lowercase();
        assert!(seen.starts_with("get /v1/models http/1.1"), "{seen}");

        // Some servers say 400 instead.
        let setup = setup_with_models("400 Bad Request", "m: unknown", Some(&list)).await;
        assert!(problem_after(&setup, FOR_M).await.is_some());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn without_a_list_only_the_answer_is_reported() {
        let setup = setup_with_models("404 Not Found", "?", None).await;
        let problem = problem_after(&setup, FOR_M).await.expect("problem");
        assert!(
            problem.contains("\"not found\" for the model \"m\""),
            "{problem}"
        );
        let setup = setup_with_models("400 Bad Request", "m: too long", None).await;
        assert_eq!(problem_after(&setup, FOR_M).await, None);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn other_errors_are_not_blamed_on_the_model() {
        let (with, without) = (r#"{"data":[{"id":"m"}]}"#, r#"{"data":[{"id":"a"}]}"#);
        for (status, error, list, body) in [
            ("404 Not Found", "no such page", with, FOR_M),
            ("404 Not Found", "?", without, r#"{"model": "other"}"#),
            ("404 Not Found", "?", without, "{}"),
            ("400 Bad Request", "too long", without, FOR_M),
            ("500 Internal Server Error", "m", without, FOR_M),
        ] {
            let setup = setup_with_models(status, error, Some(list)).await;
            assert_eq!(problem_after(&setup, body).await, None, "{status} {error}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_model_that_answers_is_not_missing() {
        let setup = setup(reply("200 OK", "", "hello")).await;
        let missing = Some("missing".to_owned());
        setup.gateway.model_problem.send_replace(missing.clone());
        let other = r#"{"model": "other"}"#;
        assert_eq!(problem_after(&setup, other).await, missing);
        assert_eq!(problem_after(&setup, FOR_M).await, None);
    }

    #[test]
    fn a_long_list_is_cut() {
        let many: Vec<String> = (0..25).map(|n| format!("m{n}")).collect();
        let text = name_models(&many);
        assert!(text.ends_with("m18, m19 and 5 more"), "{text}");
        assert_eq!(name_models(&[]), "It offers none");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_refused_sign_in_is_reported_and_redirects_are_not_followed() {
        let setup = setup(reply("401 Unauthorized", "", REAL)).await;
        let token = setup.gateway.token.clone();
        let (status, text) = post(&setup.gateway, "/chat/completions", &token).await;
        assert!(status == 401 && !text.contains(REAL));
        assert_eq!(
            setup.gateway.sign_in_problem.borrow().as_deref(),
            Some("log in")
        );

        let (elsewhere, other_seen) = upstream(reply("200 OK", "", "stolen")).await;
        let moved = self::setup(reply(
            "307 Temporary Redirect",
            &format!("Location: {elsewhere}\r\n"),
            "",
        ))
        .await;
        let token = moved.gateway.token.clone();
        assert_eq!(
            post(&moved.gateway, "/chat/completions", &token).await.0,
            307
        );
        assert!(
            other_seen.lock().expect("log").is_empty(),
            "the sign-in followed a redirect"
        );
    }
}
