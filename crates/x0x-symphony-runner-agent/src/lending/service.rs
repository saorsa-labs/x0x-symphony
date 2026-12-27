//! What a friend finds behind the port of their loan: one model, and nothing
//! else of the server or the machine. Passing a request on to a model is here
//! too, for them and for the owner's other machines.

use std::{
    convert::Infallible,
    future::Future,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

use bytes::Bytes;
use futures_util::{stream, StreamExt};
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Full, Limited, StreamBody};
use hyper::{
    body::{Frame, Incoming},
    header::{self, HeaderValue},
    service::service_fn,
    Method, Request, Response, StatusCode,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::json;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{watch, OwnedSemaphorePermit, Semaphore},
    time::{sleep_until, timeout, Instant},
};

use super::{
    answer::{rebuild as rebuild_answer, Lines},
    ask::{rebuild as rebuild_request, Asked, Refusal},
    now,
    turns::Turns,
    used::{until_tomorrow, Charge, Used, USED_UP},
};
use crate::{
    credential::SignIn,
    door::{same_token, Door},
    gateway::error_text,
    usage::UsageScan,
    Error, Result,
};

/// Pictures make a request large; text alone never does.
const LARGEST_REQUEST: usize = 16 * 1024 * 1024;
const LARGEST_ANSWER: usize = 16 * 1024 * 1024;
const REQUEST_LIMIT: Duration = Duration::from_mins(1);
const HEAD_LIMIT: Duration = Duration::from_secs(10);
const CONNECT_LIMIT: Duration = Duration::from_secs(15);
/// The whole of one answer, from the moment the model starts on it.
const ANSWER_LIMIT: Duration = Duration::from_mins(10);
/// How long a friend may leave an answer unread. Others wait for the model.
const UNREAD_LIMIT: Duration = if cfg!(test) {
    Duration::from_millis(300)
} else {
    Duration::from_mins(1)
};
/// How long a request waits for its turn.
pub(super) const WAIT_LIMIT: Duration = Duration::from_mins(2);
/// Requests at one door that may wait or be answered.
pub(super) const MOST_WAITING: usize = 4;

/// What a friend is told when the time of the loan is over.
pub(crate) const ENDED: &str = "this loan has ended";

/// What a friend is told while nothing is answered.
pub(crate) const PAUSED: &str = "the lender has paused this loan";
pub(crate) const ON_BATTERY: &str = "the lender's computer runs on its battery";
pub(crate) const RESTS: [&str; 2] = [PAUSED, ON_BATTERY];

/// Why the machine takes no new requests, for all loans at once. What is being
/// answered goes on.
#[derive(Default)]
pub(super) struct Rest {
    pub(super) paused: AtomicBool,
    pub(super) on_battery: AtomicBool,
}

impl Rest {
    pub(super) fn why(&self) -> Option<&'static str> {
        if self.paused.load(Ordering::Relaxed) {
            return Some(PAUSED);
        }
        self.on_battery
            .load(Ordering::Relaxed)
            .then_some(ON_BATTERY)
    }
}

/// In the words of `OpenAI`, which agents know.
const TOO_LONG: &str = "the request is too long: it exceeds the context window of the model";

pub(super) type Body = UnsyncBoxBody<Bytes, Infallible>;

/// A model on this machine.
pub(super) struct Model {
    /// What those who ask call it.
    pub(super) name: String,
    /// What its server calls it.
    pub(super) id: String,
    pub(super) server: String,
    pub(super) sign_in: SignIn,
}

/// The model, and what a friend may do with it.
pub(super) struct Lent {
    /// The id of the grant. x0x gives it to this friend only. x0x itself makes
    /// sure who connects; this keeps out other programs on both machines.
    pub(super) key: String,
    pub(super) model: Model,
    pub(super) ends: u64,
    /// What `GET /loan` says besides what is used today.
    pub(super) terms: serde_json::Value,
    pub(super) used: Arc<Used>,
    pub(super) turns: Arc<Turns>,
    pub(super) rest: Arc<Rest>,
}

/// When the connection ends, whatever is still going on. Not before the model
/// has started.
pub(super) type End = watch::Sender<Option<Instant>>;

struct Service {
    lent: Lent,
    client: reqwest::Client,
    waiting: Arc<Semaphore>,
}

/// Held while the model works on a request.
pub(super) struct Work {
    /// The owner's own requests are not counted.
    charge: Option<Charge>,
    _turn: OwnedSemaphorePermit,
    _place: OwnedSemaphorePermit,
}

impl Work {
    pub(super) const fn own(turn: OwnedSemaphorePermit, place: OwnedSemaphorePermit) -> Self {
        Self {
            charge: None,
            _turn: turn,
            _place: place,
        }
    }

    /// What it took, if the server said so.
    const fn took(&mut self, tokens: Option<u64>) {
        if let Some(charge) = &mut self.charge {
            charge.tokens = tokens;
        }
    }
}

pub(crate) fn client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(CONNECT_LIMIT)
        .read_timeout(ANSWER_LIMIT)
        .build()?)
}

pub(super) fn open(listener: TcpListener, lent: Lent) -> Result<Door> {
    let service = Arc::new(Service {
        lent,
        client: client()?,
        waiting: Arc::new(Semaphore::new(MOST_WAITING)),
    });
    Door::on(listener, move |stream| {
        let service = Arc::clone(&service);
        serve(stream, move |request, end| {
            let service = Arc::clone(&service);
            async move { service.answer(request, &end).await }
        })
    })
}

/// Answer one connection, and end it when its time is over.
pub(super) async fn serve<F, Fut>(stream: TcpStream, answer: F)
where
    F: Fn(Request<Incoming>, Arc<End>) -> Fut,
    Fut: Future<Output = Response<Body>>,
{
    let (end, mut ends) = watch::channel(None);
    let end: Arc<End> = Arc::new(end);
    let answer = service_fn(move |request| {
        let answer = answer(request, Arc::clone(&end));
        async move { Ok::<_, Infallible>(answer.await) }
    });
    let connection = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEAD_LIMIT)
        .keep_alive(false)
        .serve_connection(TokioIo::new(stream), answer);
    let too_long = async {
        loop {
            let until = *ends.borrow_and_update();
            let over = async {
                match until {
                    Some(until) => sleep_until(until).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = over => return,
                Ok(()) = ends.changed() => {}
            }
        }
    };
    tokio::select! {
        _ended = connection => {}
        () = too_long => {}
    }
}

impl Service {
    async fn answer(&self, request: Request<Incoming>, end: &Arc<End>) -> Response<Body> {
        let key = request
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok()?.strip_prefix("Bearer "));
        if !key.is_some_and(|key| same_token(&self.lent.key, key)) {
            return refusal(StatusCode::UNAUTHORIZED, "this is not your loan");
        }
        if self.lent.ends <= now() {
            return refusal(StatusCode::FORBIDDEN, ENDED);
        }
        match (request.method(), request.uri().path()) {
            (&Method::GET, "/loan") => {
                let mut terms = self.lent.terms.clone();
                terms["today"] = json!(self.lent.used.today());
                terms["rest"] = json!(self.lent.rest.why());
                reply(StatusCode::OK, terms.to_string())
            }
            (&Method::GET, "/v1/models") => {
                let model = json!({"id": self.lent.model.name, "object": "model", "created": 0, "owned_by": "lender"});
                let list = json!({"object": "list", "data": [model]});
                reply(StatusCode::OK, list.to_string())
            }
            (&Method::POST, "/v1/chat/completions") => self
                .think(request, end)
                .await
                .unwrap_or_else(|(status, why)| refusal(status, &why)),
            _ => refusal(StatusCode::NOT_FOUND, "a lent model does not offer this"),
        }
    }

    async fn think(
        &self,
        request: Request<Incoming>,
        end: &Arc<End>,
    ) -> std::result::Result<Response<Body>, Refusal> {
        if let Some(why) = self.lent.rest.why() {
            skip(request.into_body()).await;
            return Err(busy(why));
        }
        if !self.lent.used.has_room() {
            skip(request.into_body()).await;
            return Err(busy(USED_UP));
        }
        let Ok(place) = Arc::clone(&self.waiting).try_acquire_owned() else {
            skip(request.into_body()).await;
            return Err(busy("you have too many requests waiting"));
        };
        let body = read_body(request.into_body()).await?;
        let model = &self.lent.model;
        let asked = rebuild_request(&body, &model.name, &model.id)?;
        let Ok(Some(turn)) = timeout(WAIT_LIMIT, self.lent.turns.friend()).await else {
            return Err(busy("the lent model is busy. Try again soon"));
        };
        // Much can happen while somebody waits.
        if self.lent.ends <= now() {
            return Err((StatusCode::FORBIDDEN, ENDED.to_owned()));
        }
        if let Some(why) = self.lent.rest.why() {
            return Err(busy(why));
        }
        let charge = self
            .lent
            .used
            .start(asked.tokens)
            .map_err(|why| busy(&why))?;
        let work = Work {
            charge: Some(charge),
            _turn: turn,
            _place: place,
        };
        model.answer(&self.client, asked, work, end).await
    }
}

impl Model {
    /// Pass a request on, and its answer back.
    pub(super) async fn answer(
        &self,
        client: &reqwest::Client,
        asked: Asked,
        mut work: Work,
        end: &Arc<End>,
    ) -> std::result::Result<Response<Body>, Refusal> {
        end.send_replace(Some(Instant::now() + ANSWER_LIMIT));
        let mut request = client
            .post(format!("{}/chat/completions", self.server))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT_ENCODING, "identity")
            .body(asked.body);
        let key = self.sign_in.read().await.map_err(|error| {
            work.took(Some(0));
            tracing::warn!(%error, "the model's own key");
            no_answer()
        })?;
        if let Some(key) = &key {
            request = request.bearer_auth(key.reveal());
        }
        let answer = match request.send().await {
            Ok(answer) if answer.status().is_success() => answer,
            Ok(answer) => {
                // Its text can hold paths, so the friend gets our own.
                // An agent that reads that its request is too long can shorten
                // it and try again.
                let status = answer.status();
                tracing::warn!(%status, "a model's server refused a request");
                work.took(Some(0));
                let why = match status {
                    StatusCode::PAYLOAD_TOO_LARGE => TOO_LONG,
                    StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => {
                        if is_too_long(&error_text(answer, None).await) {
                            TOO_LONG
                        } else {
                            "the model does not accept this request"
                        }
                    }
                    _ => return Err(no_answer()),
                };
                return Err((StatusCode::BAD_REQUEST, why.to_owned()));
            }
            Err(error) => {
                if error.is_connect() {
                    work.took(Some(0));
                }
                return Err(no_answer());
            }
        };
        if asked.streamed {
            return Ok(self.streamed(answer, work, Arc::clone(end)));
        }
        self.whole(answer, work).await.ok_or_else(no_answer)
    }

    async fn whole(&self, answer: reqwest::Response, mut work: Work) -> Option<Response<Body>> {
        let mut parts = answer.bytes_stream();
        let mut scan = UsageScan::new(false);
        let mut text = Vec::new();
        while let Some(part) = parts.next().await {
            let part = part.ok()?;
            scan.push(&part);
            text.extend_from_slice(&part);
            if text.len() > LARGEST_ANSWER {
                return None;
            }
        }
        work.took(scan.total());
        let text = rebuild_answer(&text, &self.name)?;
        Some(with_body(StatusCode::OK, "application/json", full(text)))
    }

    fn streamed(&self, answer: reqwest::Response, work: Work, end: Arc<End>) -> Response<Body> {
        let last = *end.borrow();
        let state = (
            answer.bytes_stream(),
            Lines::new(self.name.clone()),
            UsageScan::new(true),
            Some(work),
        );
        let body = stream::unfold(state, move |(mut parts, mut lines, mut scan, mut work)| {
            let end = Arc::clone(&end);
            async move {
                work.as_ref()?;
                end.send_replace(last);
                let out = match parts.next().await {
                    Some(Ok(part)) => {
                        scan.push(&part);
                        lines.push(&part)
                    }
                    Some(Err(_)) | None => lines.finish(),
                };
                if lines.is_over() {
                    if let Some(mut work) = work.take() {
                        work.took(scan.total());
                    }
                }
                // We are asked for the next part once this one is on its way.
                end.send_replace(last.min(Some(Instant::now() + UNREAD_LIMIT)));
                let frame = Ok::<_, Infallible>(Frame::data(Bytes::from(out)));
                Some((frame, (parts, lines, scan, work)))
            }
        });
        let body = StreamBody::new(body).boxed_unsync();
        with_body(StatusCode::OK, "text/event-stream", body)
    }
}

pub(super) fn busy(why: &str) -> Refusal {
    (StatusCode::TOO_MANY_REQUESTS, why.to_owned())
}

fn no_answer() -> Refusal {
    let why = "the model does not answer on its machine";
    (StatusCode::BAD_GATEWAY, why.to_owned())
}

pub(super) async fn read_body(body: Incoming) -> std::result::Result<Bytes, Refusal> {
    let body = Limited::new(body, LARGEST_REQUEST).collect();
    let Ok(Ok(body)) = timeout(REQUEST_LIMIT, body).await else {
        let why = "the request is too large, too slow or was cut off";
        return Err((StatusCode::PAYLOAD_TOO_LARGE, why.to_owned()));
    };
    Ok(body.to_bytes())
}

/// Read a request that is refused anyway. Otherwise the connection breaks, and
/// the friend never sees why.
pub(super) async fn skip(body: Incoming) {
    let mut body = Limited::new(body, LARGEST_REQUEST);
    let _ = timeout(REQUEST_LIMIT, async {
        while let Some(Ok(_)) = body.frame().await {}
    })
    .await;
}

/// Whether a model server says that a request does not fit. Each one has its own
/// words for it.
fn is_too_long(error: &str) -> bool {
    let error = error.to_lowercase();
    let words = [
        "context size",
        "context length",
        "context_length",
        "context_size",
        "context window",
        "input is too long",
        "input too long",
        "prompt is too long",
        "prompt too long",
        "request too long",
        "maximum number of tokens",
        "too many tokens",
    ];
    words.iter().any(|phrase| error.contains(phrase))
}

pub(super) fn refusal(status: StatusCode, why: &str) -> Response<Body> {
    let error = json!({"error": {"message": why, "type": "lender"}});
    let mut response = reply(status, error.to_string());
    if status == StatusCode::TOO_MANY_REQUESTS {
        let wait = if why == USED_UP { until_tomorrow() } else { 10 };
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(wait));
    }
    response
}

pub(super) fn reply(status: StatusCode, text: String) -> Response<Body> {
    with_body(status, "application/json", full(text.into_bytes()))
}

fn full(text: Vec<u8>) -> Body {
    Full::new(Bytes::from(text)).boxed_unsync()
}

fn with_body(status: StatusCode, kind: &'static str, body: Body) -> Response<Body> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
    response
}

/// Hold `port`, for as long as the listener lives.
pub(super) async fn hold(port: u16) -> Result<TcpListener> {
    TcpListener::bind(("127.0.0.1", port))
        .await
        .map_err(|source| Error::io(format!("127.0.0.1:{port}"), source))
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::lending::DayLimits;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn servers_say_in_many_ways_that_a_request_is_too_long() {
        for error in [
            "request (25301 tokens) exceeds the available context size (8192 tokens)",
            "This model's maximum context length is 8192 tokens",
            "tokens to keep from the initial prompt is greater than the context length",
            r#"{"error":{"code":"context_length_exceeded"}}"#,
            r#"{"error":{"type":"exceed_context_size_error"}}"#,
            "The input token count (9) exceeds the maximum number of tokens allowed (5)",
            "Prompt too long; exceeded max context length by 5 tokens",
        ] {
            assert!(is_too_long(error), "{error}");
        }
        for error in [
            "",
            "tools[0].name: string too long",
            "Unexpected token at 5",
        ] {
            assert!(!is_too_long(error), "{error}");
        }
    }

    /// A model that never stops, and says a lot.
    async fn endless() -> String {
        let listener = hold(0).await.expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut asked = [0; 4096];
                    let _ = stream.read(&mut asked).await;
                    let head = b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n";
                    let _ = stream.write_all(head).await;
                    let word = "x".repeat(50_000);
                    let line = format!("data: {{\"choices\":[\"{word}\"]}}\n\n");
                    while stream.write_all(line.as_bytes()).await.is_ok() {}
                });
            }
        });
        format!("http://{address}")
    }

    #[tokio::test]
    async fn a_friend_who_stops_reading_does_not_hold_the_model() {
        let dir = tempfile::tempdir().expect("tempdir");
        let turns = Arc::new(Turns::default());
        let listener = hold(0).await.expect("bind");
        let address = listener.local_addr().expect("address");
        let used = Used::open(dir.path().join("used.json"), DayLimits::default());
        let lent = Lent {
            key: "key".to_owned(),
            model: Model {
                name: "kestrel".to_owned(),
                id: "kestrel".to_owned(),
                server: endless().await,
                sign_in: SignIn::None,
            },
            ends: u64::MAX,
            terms: json!({}),
            used: used.expect("used"),
            turns: Arc::clone(&turns),
            rest: Arc::default(),
        };
        let _door = open(listener, lent).expect("open");
        let body = r#"{"model":"kestrel","stream":true,"messages":[]}"#;
        let request = format!(
            "POST /v1/chat/completions HTTP/1.1\r\nhost: x\r\nauthorization: Bearer key\r\n\
             content-length: {}\r\n\r\n{body}",
            body.len()
        );
        let mut friend = TcpStream::connect(address).await.expect("connect");
        friend.write_all(request.as_bytes()).await.expect("ask");

        // As long as they read, it goes on for longer than the limit.
        let reading = Instant::now();
        let mut part = vec![0; 100_000];
        while reading.elapsed() < UNREAD_LIMIT * 2 {
            assert!(friend.read(&mut part).await.expect("read") > 0);
        }
        assert!(!turns.is_free(), "the model is busy");
        let free = timeout(UNREAD_LIMIT * 10, turns.friend()).await;
        assert!(
            free.is_ok_and(|turn| turn.is_some()),
            "others get their turn"
        );
    }
}
