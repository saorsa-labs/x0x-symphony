//! What lending asks of the local x0xd: who we are, who may connect to which
//! port, and nothing else.

use std::time::Duration;

use reqwest::StatusCode;
use serde_json::{json, Value};

use crate::{Error, Result};

const LIMIT: Duration = Duration::from_secs(10);
/// x0xd answers only after it tried to tell the friend, who may be away.
const GRANT_LIMIT: Duration = Duration::from_secs(45);

pub(super) struct X0xd {
    url: String,
    token: Option<String>,
    client: reqwest::Client,
}

/// A share grant that this machine's owner gave.
pub(super) struct Grant {
    pub(super) id: String,
    pub(super) active: bool,
    pub(super) to: Option<String>,
    pub(super) ports: Vec<u64>,
}

/// A line of the list of who may connect to what.
pub(super) struct Entry {
    pub(super) id: String,
    pub(super) note: String,
}

fn text(value: &Value, key: &str) -> Option<String> {
    value.get(key)?.as_str().map(str::to_owned)
}

/// Every item has to be one that we understand. An odd answer must not look as
/// if a loan were gone.
fn all<T>(value: &Value, key: &str, read: impl Fn(&Value) -> Option<T>) -> Result<Vec<T>> {
    let list = value.get(key).and_then(Value::as_array);
    let items = list.and_then(|list| list.iter().map(read).collect());
    items.ok_or_else(|| odd(key))
}

fn each<'a>(value: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    let list = value.get(key).and_then(Value::as_array);
    list.into_iter().flatten()
}

fn odd(what: &str) -> Error {
    Error::X0x(format!("x0xd's answer has no proper {what}"))
}

pub(super) fn is_agent_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

impl X0xd {
    pub(super) fn new(url: &str, token: Option<String>) -> Result<Self> {
        Ok(Self {
            url: url.trim_end_matches('/').to_owned(),
            token,
            client: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(LIMIT)
                .build()?,
        })
    }

    async fn ask(&self, request: reqwest::RequestBuilder) -> Result<(StatusCode, Value)> {
        let request = match &self.token {
            Some(token) => request.bearer_auth(token),
            None => request,
        };
        let gone = |error: reqwest::Error| {
            Error::X0x(format!("x0xd did not answer: {}", error.without_url()))
        };
        let answer = request.send().await.map_err(gone)?;
        let status = answer.status();
        let body = answer.bytes().await.map_err(gone)?;
        match serde_json::from_slice(&body) {
            Ok(body) => Ok((status, body)),
            Err(_) if status.is_success() => Err(odd("JSON")),
            Err(_) => Ok((status, Value::Null)),
        }
    }

    async fn call(&self, request: reqwest::RequestBuilder) -> Result<Value> {
        let (status, body) = self.ask(request).await?;
        if status.is_success() {
            return Ok(body);
        }
        Err(refused(status, &body))
    }

    async fn get(&self, path: &str) -> Result<Value> {
        self.call(self.client.get(format!("{}{path}", self.url)))
            .await
    }

    /// What is gone already is fine.
    async fn delete(&self, path: &str) -> Result<()> {
        let request = self.client.delete(format!("{}{path}", self.url));
        let (status, body) = self.ask(request).await?;
        if status.is_success() || status == StatusCode::NOT_FOUND {
            return Ok(());
        }
        Err(refused(status, &body))
    }

    /// Our agent id.
    pub(super) async fn agent(&self) -> Result<String> {
        let me = self.get("/agent").await?;
        text(&me, "agent_id").ok_or_else(|| odd("agent id"))
    }

    /// Our agent id, once x0x is set up so that others can be let in.
    pub(super) async fn check_ready(&self) -> Result<String> {
        let (me, connect) =
            tokio::try_join!(self.get("/agent"), self.get("/diagnostics/connect"),)?;
        let id = text(&me, "agent_id").ok_or_else(|| odd("agent id"))?;
        if text(&me, "user_id").is_none() {
            return Err(Error::X0x(
                "x0x does not know who owns this machine, so nothing can be lent. Run \
                 `x0x user-id create`, then restart x0xd"
                    .to_owned(),
            ));
        }
        let list = connect.get("acl_summary").unwrap_or(&Value::Null);
        if list.get("enabled") != Some(&Value::Bool(true)) {
            let file =
                text(list, "loaded_from").unwrap_or_else(|| "x0xd's connect-acl.toml".to_owned());
            return Err(Error::X0x(format!(
                "x0x lets nobody connect to this machine yet. In {file}, put `[connect]` on one \
                 line and `enabled = true` on the next, then restart x0xd. This lets nobody in \
                 by itself: each loan opens one port for one friend"
            )));
        }
        Ok(id)
    }

    /// The agent id behind a contact's name.
    pub(super) async fn find_contact(&self, name: &str) -> Result<String> {
        let contacts = self.get("/contacts").await?;
        let mut found = each(&contacts, "contacts")
            .filter(|contact| {
                text(contact, "label").is_some_and(|label| label.eq_ignore_ascii_case(name))
            })
            .filter_map(|contact| text(contact, "agent_id"));
        match (found.next(), found.next()) {
            (Some(id), None) => Ok(id),
            (Some(_), Some(_)) => Err(Error::config(
                name,
                "is the name of several contacts. Use the agent id",
            )),
            (None, _) => Err(Error::config(
                name,
                "is neither an agent id nor the name of a contact. `x0x contacts list` shows both",
            )),
        }
    }

    pub(super) async fn grants(&self) -> Result<Vec<Grant>> {
        let grants = self.get("/grants").await?;
        if grants
            .get("store_error")
            .is_some_and(|error| !error.is_null())
        {
            return Err(Error::X0x("x0xd cannot read its grants".to_owned()));
        }
        all(&grants, "grants", |grant| {
            Some(Grant {
                id: text(grant, "grant_id")?,
                active: text(grant, "status")? == "active",
                to: grant.get("grantee").and_then(|to| text(to, "agent")),
                ports: each(grant, "caps")
                    .filter_map(|cap| cap.get("connect"))
                    .flat_map(|connect| each(connect, "ports"))
                    .filter_map(Value::as_u64)
                    .collect(),
            })
        })
    }

    /// Let `friend` connect to `port` of ours, and only to that. x0x tells them.
    pub(super) async fn grant(
        &self,
        me: &str,
        friend: &str,
        port: u16,
        ends: u64,
    ) -> Result<String> {
        let wish = json!({
            "grantee_agent": friend, "agents": [me], "expiry": ends,
            "caps": [{"connect": {"ports": [port]}}],
        });
        let request = self.client.post(format!("{}/grants", self.url));
        let made = self.call(request.timeout(GRANT_LIMIT).json(&wish)).await?;
        made.get("grant")
            .and_then(|grant| text(grant, "grant_id"))
            .ok_or_else(|| odd("grant"))
    }

    /// Also cuts what is open.
    pub(super) async fn revoke(&self, grant: &str) -> Result<()> {
        self.delete(&format!("/grants/{grant}")).await
    }

    /// The lines that programs, not people, put in x0xd's list.
    pub(super) async fn entries(&self) -> Result<Vec<Entry>> {
        let list = self.get("/acl/connect").await?;
        let entries = all(&list, "entries", |entry| {
            if text(entry, "origin")? != "api" {
                return Some(None);
            }
            Some(Some(Entry {
                id: text(entry, "id")?,
                note: text(entry.get("entry")?, "description").unwrap_or_default(),
            }))
        })?;
        Ok(entries.into_iter().flatten().collect())
    }

    /// Let those with a grant for it reach `port`.
    pub(super) async fn add_entry(&self, port: u16, note: &str) -> Result<()> {
        let entry = json!({
            "principal": "grant", "targets": [format!("127.0.0.1:{port}")], "description": note,
        });
        let request = self.client.post(format!("{}/acl/connect", self.url));
        self.call(request.json(&entry)).await.map(drop)
    }

    pub(super) async fn remove_entry(&self, id: &str) -> Result<()> {
        self.delete(&format!("/acl/connect/{id}")).await
    }
}

fn refused(status: StatusCode, body: &Value) -> Error {
    let why = text(body, "error").unwrap_or_default();
    Error::X0x(format!("x0xd says {status}: {why}"))
}
