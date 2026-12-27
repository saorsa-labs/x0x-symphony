//! What the owner's other machines find on this one: its models, by the names
//! that their servers use.
//!
//! x0x lets in only machines of the same owner, so there is no key. Programs on
//! this machine reach the models without us. Web pages must not: a browser says
//! that a page asks, or under which name it found us.

use std::{collections::BTreeMap, path::PathBuf, sync::Arc};

use hyper::{
    body::Incoming,
    header::{HOST, ORIGIN},
    http::uri::Authority,
    HeaderMap, Method, Request, Response, StatusCode,
};
use serde_json::json;
use tokio::{
    net::TcpListener,
    sync::{Mutex, Semaphore},
    time::timeout,
};

use super::{
    ask::{rebuild, Refusal},
    in_a_cloud,
    service::{
        busy, client, read_body, refusal, reply, serve, skip, Body, End, Model, Work, MOST_WAITING,
        WAIT_LIMIT,
    },
    turns::Turns,
};
use crate::{
    config::is_loopback, credential::SignIn, discover::local_model_servers, door::Door,
    usage::asked_model, AgentsConfig, Result,
};

/// Parts of names of models that do not chat. Servers do not say it.
const NO_CHAT: [&str; 4] = ["embed", "rerank", "whisper", "bge-"];

struct Home {
    data_dir: PathBuf,
    port: u16,
    client: reqwest::Client,
    turns: Arc<Turns>,
    waiting: Arc<Semaphore>,
    /// Which server has which model, as last heard. One that works on an answer
    /// may be slow to say it again.
    servers: Mutex<BTreeMap<String, String>>,
}

pub(super) fn open(listener: TcpListener, data_dir: PathBuf, turns: Arc<Turns>) -> Result<Door> {
    let port = listener.local_addr().map_or(0, |address| address.port());
    let home = Arc::new(Home {
        data_dir,
        port,
        client: client()?,
        turns,
        waiting: Arc::new(Semaphore::new(MOST_WAITING)),
        servers: Mutex::default(),
    });
    Door::on(listener, move |stream| {
        let home = Arc::clone(&home);
        serve(stream, move |request, end| {
            let home = Arc::clone(&home);
            async move { home.answer(request, &end).await }
        })
    })
}

impl Home {
    async fn answer(&self, request: Request<Incoming>, end: &Arc<End>) -> Response<Body> {
        if !is_from_a_program(request.headers()) {
            return refusal(StatusCode::FORBIDDEN, "this is not for web pages");
        }
        match (request.method(), request.uri().path()) {
            (&Method::GET, "/v1/models") => {
                let models = self.look().await.into_keys();
                let model =
                    |id| json!({"id": id, "object": "model", "created": 0, "owned_by": "owner"});
                let data: Vec<_> = models.map(model).collect();
                let list = json!({"object": "list", "data": data});
                reply(StatusCode::OK, list.to_string())
            }
            (&Method::POST, "/v1/chat/completions") => self
                .think(request, end)
                .await
                .unwrap_or_else(|(status, why)| refusal(status, &why)),
            _ => refusal(StatusCode::NOT_FOUND, "only models are here"),
        }
    }

    /// Ask the servers for their models. If two have the same one, the first in
    /// the owner's list is used.
    async fn look(&self) -> BTreeMap<String, String> {
        let mut found = BTreeMap::new();
        if let Ok(mut config) = AgentsConfig::load(&self.data_dir) {
            // We must not ask ourselves.
            config.model_servers.retain(|url| {
                let url = reqwest::Url::parse(url).ok();
                !url.is_some_and(|url| is_loopback(&url) && url.port() == Some(self.port))
            });
            for server in local_model_servers(&config).await {
                for model in server.models.into_iter().filter(|model| chats(model)) {
                    found.entry(model).or_insert_with(|| server.url.clone());
                }
            }
        }
        self.servers.lock().await.extend(found.clone());
        found
    }

    async fn server_of(&self, model: &str) -> Option<String> {
        let known = self.servers.lock().await.get(model).cloned();
        match known {
            Some(server) => Some(server),
            None => self.look().await.remove(model),
        }
    }

    async fn think(
        &self,
        request: Request<Incoming>,
        end: &Arc<End>,
    ) -> std::result::Result<Response<Body>, Refusal> {
        let Ok(place) = Arc::clone(&self.waiting).try_acquire_owned() else {
            skip(request.into_body()).await;
            return Err(busy("too many requests wait already"));
        };
        let body = read_body(request.into_body()).await?;
        let name = asked_model(&body, None).ok_or_else(|| {
            let why = "the request has to name one model";
            (StatusCode::BAD_REQUEST, why.to_owned())
        })?;
        let asked = rebuild(&body, &name, &name)?;
        let server = self.server_of(&name).await.ok_or_else(|| {
            let why = format!("the model {name:?} is not on this machine now");
            (StatusCode::NOT_FOUND, why)
        })?;
        let turn = timeout(WAIT_LIMIT, self.turns.owner()).await;
        let Ok(Some(turn)) = turn else {
            return Err(busy("the model is busy. Try again soon"));
        };
        let model = Model {
            name: name.clone(),
            id: name,
            server,
            sign_in: SignIn::None,
        };
        let answer = model
            .answer(&self.client, asked, Work::own(turn, place), end)
            .await;
        if matches!(answer, Err((StatusCode::BAD_GATEWAY, _))) {
            // It may have moved to another server.
            self.servers.lock().await.clear();
        }
        answer
    }
}

fn chats(model: &str) -> bool {
    let name = model.to_lowercase();
    !in_a_cloud(model) && !NO_CHAT.iter().any(|part| name.contains(part))
}

/// Whoever comes through x0x used a loopback address on their side.
fn is_from_a_program(headers: &HeaderMap) -> bool {
    let host = headers.get(HOST).and_then(|host| host.to_str().ok());
    let host = host.and_then(|host| host.parse::<Authority>().ok());
    let here = host.is_some_and(|host| {
        matches!(host.host(), "127.0.0.1" | "localhost" | "[::1]") && !host.as_str().contains('@')
    });
    here && !headers.contains_key(ORIGIN)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn web_pages_are_told_from_programs() {
        let from = |host: &str, origin: Option<&str>| {
            let mut headers = HeaderMap::new();
            headers.insert(HOST, host.parse().expect("host"));
            if let Some(origin) = origin {
                headers.insert(ORIGIN, origin.parse().expect("origin"));
            }
            is_from_a_program(&headers)
        };
        for host in ["127.0.0.1:28000", "127.0.0.1:50123", "localhost", "[::1]:1"] {
            assert!(from(host, None), "{host}");
            assert!(!from(host, Some("https://example.com")), "{host}");
            assert!(!from(host, Some("null")), "{host}");
        }
        for host in [
            "example.com:28000",
            "127.0.0.1.example.com",
            "",
            "[::1",
            "192.168.0.7:28000",
            "example.com@127.0.0.1",
        ] {
            assert!(!from(host, None), "{host}");
        }
        assert!(!is_from_a_program(&HeaderMap::new()));
    }

    #[test]
    fn only_models_that_chat_here_are_offered() {
        for model in ["kestrel", "/models/Kestrel-8B.gguf", "cloudy"] {
            assert!(chats(model), "{model}");
        }
        for model in [
            "nomic-embed-text",
            "Rerank-1",
            "bge-m3",
            "big:cloud",
            "big-cloud",
        ] {
            assert!(!chats(model), "{model}");
        }
    }
}
