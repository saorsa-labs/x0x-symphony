//! The way to the model: one fixed upstream, listed requests only, and the
//! real sign-in added out here where the agent cannot see it.

use std::{
    collections::BTreeSet,
    convert::Infallible,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use bytes::Bytes;
use futures_util::{stream, Stream, StreamExt, TryStreamExt};
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Full, Limited, StreamBody};
use hyper::{
    body::{Frame, Incoming},
    header::{self, HeaderMap, HeaderName, HeaderValue},
    service::service_fn,
    Method, Request, Response, StatusCode,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::{
    sync::{watch, OwnedSemaphorePermit},
    time::timeout,
};

use crate::{
    acp::short,
    api::Api,
    borrowing::over,
    config::{is_loopback, is_plain_path, ModelSpec, MODEL_IN_PATH},
    credential::{Secret, SignIn},
    discover::read_models,
    door::{new_token, same_token, Door},
    hosted::asked_of_provider,
    secrets::{secret_in, Found},
    terms::Meter,
    usage::{ask_for_usage, asked_model, UsageScan},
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

/// Told what the agent asked for and may not have: `model` or `hosted_tool`,
/// and which one.
pub(crate) type OnRefused = Arc<dyn Fn(&'static str, &str) + Send + Sync>;

pub(crate) struct Gateway {
    pub(crate) door: Door,
    pub(crate) token: String,
    /// Set once the upstream or the sign-in file says the owner must sign in.
    pub(crate) sign_in_problem: watch::Sender<Option<String>>,
    /// Set while the owner's model seems to be missing. Not proof that the turn
    /// has failed: an agent may try another request, and that may work.
    pub(crate) model_problem: watch::Sender<Option<String>>,
    /// How the last request of this turn to the owner's model was answered. An
    /// agent that asks only for other models has the first refusal here.
    pub(crate) last_answer: watch::Sender<Option<StatusCode>>,
}

struct Rules {
    token: String,
    upstream: String,
    api: Api,
    hosted_tools: bool,
    /// Whether a friend lends the model.
    borrowed: bool,
    made_up_keys: BTreeSet<String>,
    model: String,
    allow: BTreeSet<String>,
    forward_headers: BTreeSet<String>,
    also: BTreeSet<String>,
    sign_in: SignIn,
    client: reqwest::Client,
    sign_in_problem: watch::Sender<Option<String>>,
    model_problem: watch::Sender<Option<String>>,
    last_answer: watch::Sender<Option<StatusCode>>,
    /// How many requests there were for the owner's model.
    asked: Arc<AtomicU64>,
    meter: Arc<Meter>,
    refused: OnRefused,
}

/// Where a request on the agent's list names its model.
enum Named {
    InBody,
    InPath(String),
}

/// A request that has passed the checks.
struct Ask {
    method: Method,
    headers: HeaderMap,
    body: Bytes,
    /// `None` for one that only reads a list.
    count: Option<Count>,
}

/// Counts the tokens of one request, however it ends. An agent can hang up at
/// any time, also before the answer begins.
struct Count {
    meter: Arc<Meter>,
    scan: Option<UsageScan>,
    /// Whether the model may have worked on it.
    sent: bool,
    _permit: OwnedSemaphorePermit,
}

impl Drop for Count {
    fn drop(&mut self) {
        if self.sent {
            let tokens = self.scan.as_ref().and_then(UsageScan::total);
            self.meter.answered(tokens);
        }
    }
}

impl Gateway {
    pub(crate) async fn open(
        model: &ModelSpec,
        allow: &BTreeSet<String>,
        forward_headers: &BTreeSet<String>,
        meter: Arc<Meter>,
        refused: OnRefused,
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
        let last_answer = watch::channel(None).0;
        let rules = Arc::new(Rules {
            token: token.clone(),
            upstream: model.url.trim_end_matches('/').to_owned(),
            api: model.api,
            hosted_tools: model.hosted_tools,
            borrowed: model.loan.is_some(),
            made_up_keys: model.made_up_keys.clone(),
            model: model.id.clone(),
            also: model.also.clone(),
            allow: allow.clone(),
            forward_headers: forward_headers
                .iter()
                .map(|name| name.to_ascii_lowercase())
                .collect(),
            sign_in: model.sign_in.clone(),
            client: client.build()?,
            sign_in_problem: sign_in_problem.clone(),
            model_problem: model_problem.clone(),
            last_answer: last_answer.clone(),
            asked: Arc::default(),
            meter,
            refused,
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
            last_answer,
        })
    }

    pub(crate) fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.door.port())
    }
}

impl Rules {
    async fn answer(&self, request: Request<Incoming>) -> Response<Body> {
        let given = |name| request.headers().get(name)?.to_str().ok();
        let bearer = given(header::AUTHORIZATION).and_then(|value| value.strip_prefix("Bearer "));
        let key = self.api.key_header().and_then(given);
        let known = [bearer, key]
            .into_iter()
            .flatten()
            .any(|given| same_token(&self.token, given));
        if !known {
            return refusal(
                StatusCode::UNAUTHORIZED,
                "this gateway belongs to another session",
            );
        }
        let path = request.uri().path();
        let target = match request.uri().query() {
            Some(query) => format!("{path}?{query}"),
            None => path.to_owned(),
        };
        let listed = self.find(&format!("{} {target}", request.method()));
        let asks = request.method() != Method::GET;
        let Some(named) = listed.filter(|_| is_plain_path(path)) else {
            if asks {
                self.note(StatusCode::FORBIDDEN, false);
            }
            return refusal(
                StatusCode::FORBIDDEN,
                "this request is not on the agent's list",
            );
        };
        let secret = match self.sign_in.read().await {
            Ok(secret) => secret,
            Err(error) => {
                self.report(&error.to_string());
                return refusal(StatusCode::UNAUTHORIZED, "the owner has to sign in again");
            }
        };
        let mut for_other_model = false;
        let answer = match self
            .receive(request, &target, named, &mut for_other_model)
            .await
        {
            Ok(ask) => {
                let for_owners_model = asks && !for_other_model;
                self.send(ask, &target, secret, for_owners_model).await
            }
            Err(refused) => refused,
        };
        if asks {
            self.note(answer.status(), !for_other_model);
        }
        answer
    }

    /// Remember how a request was answered.
    fn note(&self, status: StatusCode, for_owners_model: bool) {
        self.last_answer.send_if_modified(|last| {
            let tells = for_owners_model || (last.is_none() && !status.is_success());
            if tells {
                *last = Some(status);
            }
            tells
        });
    }

    /// Look a request up in the agent's list.
    fn find(&self, wanted: &str) -> Option<Named> {
        if self.allow.contains(wanted) {
            return Some(Named::InBody);
        }
        self.allow.iter().find_map(|entry| {
            let (before, after) = entry.split_once(MODEL_IN_PATH)?;
            let model = wanted.strip_prefix(before)?.strip_suffix(after)?;
            Some(Named::InPath(model.to_owned()))
        })
    }

    /// Read a request and hold it to the owner's rules.
    async fn receive(
        &self,
        request: Request<Incoming>,
        target: &str,
        named: Named,
        for_other_model: &mut bool,
    ) -> std::result::Result<Ask, Response<Body>> {
        let method = request.method().clone();
        // Reading a list costs nothing and names no model. Anything else is
        // counted before its body is read, so that refused requests count too
        // and few of them are in memory at once.
        let mut count = None;
        if method != Method::GET {
            count = match self.meter.ask().await {
                Ok(permit) => Some(Count {
                    meter: Arc::clone(&self.meter),
                    scan: None,
                    sent: false,
                    _permit: permit,
                }),
                Err(why) => return Err(refusal(StatusCode::TOO_MANY_REQUESTS, &why)),
            };
        }
        let headers = self.headers_to_forward(request.headers());
        let body = Limited::new(request.into_body(), LARGEST_REQUEST).collect();
        let Ok(Ok(body)) = timeout(REQUEST_LIMIT, body).await else {
            return Err(refusal(
                StatusCode::PAYLOAD_TOO_LARGE,
                "the request is too large, too slow or was cut off",
            ));
        };
        let mut body = body.to_bytes();
        if let (None, Named::InPath(model)) = (&count, &named) {
            self.check_model(model)?;
        }
        if let Some(count) = &mut count {
            self.check_body(&body, named, for_other_model)?;
            self.check_secrets(&body)?;
            // Other APIs always say what an answer used, or refuse this field.
            if self.meter.needs_tokens() && path_of(target).ends_with("/completions") {
                body = ask_for_usage(&body).map_or(body, Bytes::from);
            }
            count.sent = true;
        }
        Ok(Ask {
            method,
            headers,
            body,
            count,
        })
    }

    async fn send(
        &self,
        ask: Ask,
        target: &str,
        secret: Option<Secret>,
        for_owners_model: bool,
    ) -> Response<Body> {
        let Ask {
            method,
            headers,
            body,
            mut count,
        } = ask;
        let number = for_owners_model.then(|| self.asked.fetch_add(1, Ordering::SeqCst) + 1);
        let mut upstream = self
            .client
            .request(method, format!("{}{target}", self.upstream))
            .headers(headers)
            .body(body);
        if let Some(secret) = &secret {
            upstream = self.api.sign(upstream, secret.reveal());
        }
        let answer = match upstream.send().await {
            Ok(answer) => answer,
            Err(error) => {
                // Any other failure can come after the model has begun.
                if error.is_connect() {
                    not_answered(&mut count);
                }
                tracing::warn!(error = %error.without_url(), "model gateway could not reach the model");
                return refusal(StatusCode::BAD_GATEWAY, "the model did not answer");
            }
        };
        let status = answer.status();
        if !status.is_success() {
            not_answered(&mut count);
            let retry = answer.headers().get(header::RETRY_AFTER).cloned();
            let text = error_text(answer, secret.as_ref()).await;
            if let Some(why) = self.borrowed.then(|| over(status, &text)).flatten() {
                let why = format!("the borrowed model {}: {why}", self.model);
                self.meter.wait(why);
                return refusal(StatusCode::SERVICE_UNAVAILABLE, "the loan is over for now");
            }
            if self.refuses_sign_in(status, &text) {
                let hint = self.sign_in.renew_hint();
                // It can also be an account without credit, or a country.
                self.report(&match said(&text) {
                    Some(said) => format!("{hint}. The model server said: {said}"),
                    None => hint,
                });
                return refusal(StatusCode::UNAUTHORIZED, "the model refused the sign-in");
            }
            // Before the agent hears of it, so that the owner learns the reason
            // even if the agent gives up at once.
            if let Some(missing) = self
                .missing_model(status, &text, for_owners_model, secret.as_ref())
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
        if self.model_problem.borrow().is_some() && for_owners_model {
            self.model_problem.send_replace(None);
        }
        let mut response = Response::builder().status(status);
        if let Some(headers) = response.headers_mut() {
            copy_answer_headers(answer.headers(), headers);
        }
        let streamed = answer
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|kind| kind.to_str().ok())
            .is_some_and(|kind| kind.to_ascii_lowercase().starts_with("text/event-stream"));
        if let Some(count) = &mut count {
            count.scan = Some(UsageScan::new(streamed));
        }
        let last_answer = self.last_answer.clone();
        let asked = Arc::clone(&self.asked);
        let parts = answer.bytes_stream().inspect_err(move |_error| {
            // An agent may have asked again since.
            if number.is_some_and(|number| number == asked.load(Ordering::SeqCst)) {
                last_answer.send_replace(Some(StatusCode::BAD_GATEWAY));
            }
        });
        let body = StreamBody::new(counted(parts, count).map_ok(Frame::data));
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

    fn refuses_sign_in(&self, status: StatusCode, error: &str) -> bool {
        // A lender refuses single requests that way.
        if self.borrowed {
            return false;
        }
        // Google says 400 to a wrong key. Its message can repeat the agent's
        // words, so only the reason counts.
        let wrong_key = || {
            let error: serde_json::Value = serde_json::from_str(error).ok()?;
            let details = error.pointer("/error/details")?.as_array()?;
            Some(details.iter().any(|detail| {
                detail
                    .get("reason")
                    .is_some_and(|why| why == "API_KEY_INVALID")
            }))
        };
        status == StatusCode::UNAUTHORIZED
            || status == StatusCode::FORBIDDEN
            || (self.api == Api::Gemini
                && status == StatusCode::BAD_REQUEST
                && wrong_key() == Some(true))
    }

    fn report(&self, problem: &str) {
        self.sign_in_problem.send_replace(Some(problem.to_owned()));
    }

    /// Hold the agent to the models that the owner allows.
    // The refusal is what the caller needs, and it is not kept.
    #[allow(clippy::result_large_err)]
    fn check_model(&self, model: &str) -> std::result::Result<(), Response<Body>> {
        if model == self.model || self.also.contains(model) {
            return Ok(());
        }
        (self.refused)("model", model);
        Err(refusal(
            StatusCode::FORBIDDEN,
            &format!("the owner allows only the model \"{}\"", self.model),
        ))
    }

    /// Hold the agent to its models, and them to thinking. Also says whether it
    /// asks for another model than the owner's main one.
    // The refusal is what the caller needs, and it is not kept.
    #[allow(clippy::result_large_err)]
    fn check_body(
        &self,
        request: &[u8],
        named: Named,
        for_other_model: &mut bool,
    ) -> std::result::Result<(), Response<Body>> {
        let unclear = || {
            refusal(
                StatusCode::BAD_REQUEST,
                "the request has to be JSON and name one model, once",
            )
        };
        let in_path = match named {
            Named::InPath(model) => Some(model),
            Named::InBody => None,
        };
        let model = asked_model(request, in_path).ok_or_else(unclear)?;
        *for_other_model = model != self.model;
        self.check_model(&model)?;
        if self.hosted_tools {
            return Ok(());
        }
        match asked_of_provider(self.api, request) {
            Err(()) => Err(unclear()),
            Ok(None) => Ok(()),
            Ok(Some(what)) => {
                (self.refused)("hosted_tool", &what);
                Err(refusal(
                    StatusCode::FORBIDDEN,
                    &format!(
                        "the request asks the model's provider to do more than think: {what}. \
                         The owner allows that with model.hosted_tools in agents.yaml"
                    ),
                ))
            }
        }
    }

    /// Stop the job before a friend's machine sees a password or a key.
    // The refusal is what the caller needs, and it is not kept.
    #[allow(clippy::result_large_err)]
    fn check_secrets(&self, request: &[u8]) -> std::result::Result<(), Response<Body>> {
        if !self.borrowed {
            return Ok(());
        }
        let found = secret_in(request, &self.made_up_keys)
            .map_err(|()| refusal(StatusCode::BAD_REQUEST, "the request is not JSON"))?;
        let Some(Found { kind, after }) = found else {
            return Ok(());
        };
        // Where it was is only for the owner's own proof.
        let place = if after.is_empty() {
            kind.to_owned()
        } else {
            format!("{kind} in {after}")
        };
        (self.refused)("secret", &place);
        self.meter.wait(format!(
            "the job was about to send what looks like {kind} to the borrowed model {}. The \
             request was not sent. If it is made up, the project's owner can list it in \
             made_up_keys in agents.yaml",
            self.model
        ));
        Err(refusal(
            StatusCode::SERVICE_UNAVAILABLE,
            "the request has a password or a key in it",
        ))
    }

    /// What to tell the owner if this error means that their model does not
    /// exist. Servers word it differently, so their own list decides where
    /// there is one.
    async fn missing_model(
        &self,
        status: StatusCode,
        error: &str,
        for_owners_model: bool,
        secret: Option<&Secret>,
    ) -> Option<String> {
        let model = &self.model;
        let not_found = status == StatusCode::NOT_FOUND;
        // Some servers say 400, but that has many other reasons.
        let named = status == StatusCode::BAD_REQUEST && error.contains(model);
        // A lender has one model, which the owner cannot change in agents.yaml.
        if !(not_found || named) || !for_owners_model || self.borrowed {
            return None;
        }
        let mut ask = self.api.list_models(&self.client, &self.upstream);
        if let Some(secret) = secret {
            ask = self.api.sign(ask, secret.reveal());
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

fn path_of(target: &str) -> &str {
    target.split('?').next().unwrap_or(target)
}

/// The message in an error, short enough to show.
pub(crate) fn said(error: &str) -> Option<String> {
    let error: serde_json::Value = serde_json::from_str(error).ok()?;
    error.pointer("/error/message")?.as_str().map(short)
}

/// The model refused the request or was never reached, so it used nothing.
fn not_answered(count: &mut Option<Count>) {
    if let Some(count) = count {
        count.sent = false;
    }
}

/// Pass an answer on unchanged. The count ends before the agent sees the end.
fn counted<E>(
    answer: impl Stream<Item = std::result::Result<Bytes, E>> + Unpin,
    count: Option<Count>,
) -> impl Stream<Item = std::result::Result<Bytes, E>> {
    stream::unfold((answer, count), |(mut answer, mut count)| async move {
        let part = answer.next().await?;
        let scan = count.as_mut().and_then(|count| count.scan.as_mut());
        if let (Some(scan), Ok(part)) = (scan, &part) {
            scan.push(part);
        }
        Some((part, (answer, count)))
    })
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
        "x-goog-api-key",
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

pub(crate) fn name_models(offered: &[String]) -> String {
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
pub(crate) async fn error_text(answer: reqwest::Response, secret: Option<&Secret>) -> String {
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
    use crate::config::JobLimits;
    use std::sync::Mutex;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    const REAL: &str = "made-up-real-token";

    /// Between the answer to most requests and the one to a list of models.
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
                let answer = if request.starts_with("GET ") {
                    list
                } else {
                    other
                };
                log.lock().expect("log").push(request);
                let _ = stream.write_all(answer.as_bytes()).await;
                if answer.is_empty() || answer.contains("Length: 999") {
                    // Still working on it.
                    tokio::spawn(async move {
                        let _ = stream.read_u8().await;
                    });
                }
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
        meter: Arc<Meter>,
        refused: Arc<Mutex<Vec<String>>>,
    }

    #[cfg(unix)]
    async fn setup(answer: String) -> Setup {
        setup_with_limits(answer, JobLimits::default()).await
    }

    #[cfg(unix)]
    async fn setup_with_limits(answer: String, limits: JobLimits) -> Setup {
        setup_for(Api::Openai, false, answer, limits).await
    }

    #[cfg(unix)]
    async fn setup_for(api: Api, hosted_tools: bool, answer: String, limits: JobLimits) -> Setup {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("sign-in.json");
        std::fs::write(&path, format!(r#"{{"key":"{REAL}"}}"#)).expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let (url, seen) = upstream(answer).await;
        let model = ModelSpec {
            loan: None,
            made_up_keys: BTreeSet::new(),
            url,
            api,
            hosted_tools,
            id: "m".to_owned(),
            also: BTreeSet::from(["small".to_owned()]),
            sign_in: SignIn::JsonFile {
                path,
                field: "key".to_owned(),
                expires: None,
                renew: Some("log in".to_owned()),
            },
        };
        let meter = Meter::open(dir.path(), "job", limits).expect("meter");
        let refused = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&refused);
        let gateway = Gateway::open(
            &model,
            &BTreeSet::from([
                "POST /chat/completions".to_owned(),
                "POST /messages?beta=true".to_owned(),
                "POST /models/{model}:stream?alt=sse".to_owned(),
            ]),
            &BTreeSet::from(["x-vendor-*".to_owned()]),
            Arc::clone(&meter),
            Arc::new(move |kind, name| log.lock().expect("log").push(format!("{kind} {name}"))),
        )
        .await
        .expect("open");
        Setup {
            _dir: dir,
            gateway,
            seen,
            meter,
            refused,
        }
    }

    async fn post(gateway: &Gateway, path: &str, token: &str) -> (u16, String) {
        post_body(gateway, path, token, FOR_M).await
    }

    async fn post_body(
        gateway: &Gateway,
        path: &str,
        token: &str,
        body: &'static str,
    ) -> (u16, String) {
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
            .body(body)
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

    /// Send with the token where that API has its key.
    #[cfg(unix)]
    async fn post_with_key(setup: &Setup, api: Api, target: &str, body: &'static str) -> u16 {
        let name = api.key_header().expect("a header");
        let request = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client");
        let request = request
            .post(format!("{}{target}", setup.gateway.url()))
            .header(name, &setup.gateway.token)
            .body(body);
        let answer = request.send().await.expect("answer");
        answer.status().as_u16()
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_key_goes_where_the_api_wants_it() {
        for (api, target, body, header) in [
            (Api::Anthropic, "/messages?beta=true", FOR_M, "x-api-key"),
            (
                Api::Gemini,
                "/models/m:stream?alt=sse",
                "{}",
                "x-goog-api-key",
            ),
        ] {
            let limits = JobLimits::default();
            let setup = setup_for(api, false, reply("200 OK", "", "hello"), limits).await;
            assert_eq!(post_with_key(&setup, api, target, body).await, 200);
            // In the other place it is fine too, but does not go on from there.
            let token = setup.gateway.token.clone();
            assert_eq!(post_body(&setup.gateway, target, &token, body).await.0, 200);
            for seen in setup.seen.lock().expect("log").iter() {
                let seen = seen.to_ascii_lowercase();
                assert!(
                    seen.starts_with(&format!("post /v1{target} http/1.1")),
                    "{seen}"
                );
                assert!(seen.contains(&format!("{header}: {REAL}\r\n")), "{seen}");
                assert_eq!(seen.matches("api-key").count(), 1, "{seen}");
                assert!(
                    !seen.contains("authorization") && !seen.contains(&token.to_ascii_lowercase())
                );
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_model_in_the_path_is_held_to_the_list() {
        let setup = setup_for(
            Api::Gemini,
            false,
            reply("200 OK", "", "hello"),
            JobLimits::default(),
        )
        .await;
        for (target, body, status) in [
            ("/models/small:stream?alt=sse", "{}", 200),
            ("/models/dear:stream?alt=sse", "{}", 403),
            ("/models/m/../dear:stream?alt=sse", "{}", 403),
            ("/models/m%2f:stream?alt=sse", "{}", 403),
            ("/models/m:stream", "{}", 403),
            ("/models/m:stream?alt=sse&key=x", "{}", 403),
            ("/models/m:other?alt=sse", "{}", 403),
            ("/models/m:stream?alt=sse", r#"{"model":"dear"}"#, 400),
            ("/models/m:stream?alt=sse", "[]", 400),
        ] {
            let answer = post_with_key(&setup, Api::Gemini, target, body).await;
            assert_eq!(answer, status, "{target} {body}");
        }
        assert_eq!(setup.seen.lock().expect("log").len(), 1);
        assert!(setup
            .refused
            .lock()
            .expect("log")
            .contains(&"model dear".to_owned()));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_provider_only_thinks_unless_the_owner_says_so() {
        let ask = r#"{"model":"m","tools":[{"type":"web_search_1"}]}"#;
        for (allowed, status) in [(false, 403), (true, 200)] {
            let setup = setup_for(
                Api::Anthropic,
                allowed,
                reply("200 OK", "", "hello"),
                JobLimits::default(),
            )
            .await;
            let answer = post_with_key(&setup, Api::Anthropic, "/messages?beta=true", ask).await;
            assert_eq!(answer, status);
            assert_eq!(setup.seen.lock().expect("log").len(), usize::from(allowed));
            assert_eq!(
                setup.refused.lock().expect("log").len(),
                usize::from(!allowed)
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_owner_hears_why_a_key_is_refused() {
        for (api, status, error) in [
            (
                Api::Gemini,
                "400 Bad Request",
                r#"{"error":{"message":"API key not valid.","details":[{"reason":"API_KEY_INVALID"}]}}"#,
            ),
            (
                Api::Openai,
                "403 Forbidden",
                r#"{"error":{"message":"API key not valid."}}"#,
            ),
        ] {
            let setup = setup_for(api, false, reply(status, "", error), JobLimits::default()).await;
            let token = setup.gateway.token.clone();
            assert_eq!(
                post(&setup.gateway, "/chat/completions", &token).await.0,
                401
            );
            assert_eq!(
                setup.gateway.sign_in_problem.borrow().as_deref(),
                Some("log in. The model server said: API key not valid.")
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_last_answer_is_that_of_the_owners_model() {
        let last = |setup: &Setup| setup.gateway.last_answer.borrow().map(|s| s.as_u16());
        let good = setup(reply("200 OK", "", "hello")).await;
        let bad = setup(reply("500 Internal Server Error", "", "?")).await;
        let small = r#"{"model": "small"}"#;
        let token = bad.gateway.token.clone();
        for (body, status) in [(FOR_M, 500), (small, 500)] {
            post_body(&bad.gateway, "/chat/completions", &token, body).await;
            assert_eq!(last(&bad), Some(status), "{body}");
        }
        let token = good.gateway.token.clone();
        let dear = r#"{"model": "dear"}"#;
        for (body, status) in [
            (small, None),
            (dear, Some(403)),
            (FOR_M, Some(200)),
            (dear, Some(200)),
            ("{}", Some(400)),
        ] {
            post_body(&good.gateway, "/chat/completions", &token, body).await;
            assert_eq!(last(&good), status, "{body}");
        }
        let none = setup(reply("200 OK", "", "{}")).await;
        post(&none.gateway, "/not-on-the-list", &none.gateway.token).await;
        assert_eq!(last(&none), Some(403), "it asked for nothing else");
        let cut = setup(
            "HTTP/1.1 200 OK\r\nContent-Length: 50\r\nConnection: close\r\n\r\nhalf".to_owned(),
        )
        .await;
        let answer = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client")
            .post(format!("{}/chat/completions", cut.gateway.url()))
            .bearer_auth(&cut.gateway.token)
            .body(FOR_M)
            .send()
            .await
            .expect("answer");
        assert!(answer.status().is_success() && answer.bytes().await.is_err());
        assert_eq!(last(&cut), Some(502), "it broke off");
    }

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
            ("404 Not Found", "?", without, r#"{"model": "small"}"#),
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
        let other = r#"{"model": "small"}"#;
        assert_eq!(problem_after(&setup, other).await, missing);
        assert_eq!(problem_after(&setup, FOR_M).await, None);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn only_the_owners_models_can_be_asked() {
        let setup = setup(reply("200 OK", "", r#"{"usage":{"total_tokens":7}}"#)).await;
        let token = setup.gateway.token.clone();
        for (body, status) in [
            (r#"{"model":"dear"}"#, 403),
            (r#"{"model":"m","model":"dear"}"#, 400),
            (r#"{"model":"m","MODEL":"dear"}"#, 400),
            ("{}", 400),
            ("model=m", 400),
        ] {
            let answer = post_body(&setup.gateway, "/chat/completions", &token, body).await;
            assert_eq!(answer.0, status, "{body}");
        }
        assert!(setup.seen.lock().expect("log").is_empty());
        assert_eq!(*setup.refused.lock().expect("log"), ["model dear"]);
        assert_eq!(setup.meter.used().model_calls, 5, "refused ones count");
        for body in [FOR_M, r#"{"model":"small"}"#] {
            let answer = post_body(&setup.gateway, "/chat/completions", &token, body).await;
            assert_eq!(answer.0, 200, "{body}");
        }
        assert_eq!(setup.meter.used().model_calls, 7);
        assert_eq!(setup.meter.used().tokens, 14);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_streamed_answer_is_counted_and_not_changed() {
        let text = "data: {\"choices\":[]}\n\ndata: {\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":6}}\n\ndata: [DONE]\n\n";
        let limits = JobLimits {
            tokens: Some(11),
            ..JobLimits::default()
        };
        let answer = reply("200 OK", "Content-Type: text/event-stream\r\n", text);
        let setup = setup_with_limits(answer, limits).await;
        let token = setup.gateway.token.clone();
        let ask = r#"{"model":"m","stream":true}"#;
        let answer = post_body(&setup.gateway, "/chat/completions", &token, ask).await;
        assert_eq!(answer, (200, text.to_owned()));
        assert!(setup.seen.lock().expect("log")[0].contains(r#""include_usage":true"#));
        assert_eq!(setup.meter.used().tokens, 11);
        assert!(
            setup.meter.reached.borrow().is_none(),
            "it may still finish"
        );
        let (status, text) = post(&setup.gateway, "/chat/completions", &token).await;
        assert!(status == 429 && text.contains("its limit is 11"), "{text}");
        assert_eq!(setup.seen.lock().expect("log").len(), 1);
    }

    /// Hang up after `answer` has begun, or before it when it is empty.
    #[cfg(unix)]
    async fn hang_up_on(answer: &str) -> Setup {
        let limits = JobLimits {
            tokens: Some(100),
            ..JobLimits::default()
        };
        let setup = setup_with_limits(answer.to_owned(), limits).await;
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", setup.gateway.door.port()))
            .await
            .expect("connect");
        let request = format!(
            "POST /chat/completions HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {}\r\nContent-Length: {}\r\n\r\n{FOR_M}",
            setup.gateway.token,
            FOR_M.len()
        );
        stream.write_all(request.as_bytes()).await.expect("write");
        if answer.is_empty() {
            while setup.seen.lock().expect("log").is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        } else {
            stream.read_u8().await.expect("the answer begins");
        }
        setup
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_agent_that_hangs_up_cannot_hide_tokens() {
        let begun = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 999\r\n\r\ndata: {}\n\n";
        for answer in [begun, ""] {
            let setup = hang_up_on(answer).await;
            let mut reached = setup.meter.reached.subscribe();
            let why = timeout(Duration::from_secs(5), reached.wait_for(Option::is_some));
            why.await.expect("in time").expect("open");
            assert_eq!(setup.meter.used().uncounted_answers, 1);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_model_that_breaks_off_may_have_used_tokens() {
        let limits = JobLimits {
            tokens: Some(100),
            ..JobLimits::default()
        };
        let setup = setup_with_limits("nonsense\r\n\r\n".to_owned(), limits).await;
        let token = setup.gateway.token.clone();
        assert_eq!(
            post(&setup.gateway, "/chat/completions", &token).await.0,
            502
        );
        assert_eq!(setup.meter.used().uncounted_answers, 1);
        assert!(setup.meter.reached.borrow().is_some());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_request_that_the_model_refuses_uses_no_tokens() {
        let limits = JobLimits {
            tokens: Some(100),
            ..JobLimits::default()
        };
        let setup = setup_with_limits(reply("429 Too Many Requests", "", "later"), limits).await;
        let token = setup.gateway.token.clone();
        assert_eq!(
            post(&setup.gateway, "/chat/completions", &token).await.0,
            429
        );
        assert!(setup.meter.reached.borrow().is_none());
        assert_eq!(setup.meter.used().uncounted_answers, 0);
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
