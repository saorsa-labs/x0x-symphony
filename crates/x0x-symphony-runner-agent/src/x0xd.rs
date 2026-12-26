//! What lending and borrowing ask of the local x0xd: who we are, who may connect
//! to which port, how to reach a friend's port, and nothing else.

use std::time::Duration;

use reqwest::StatusCode;
use serde_json::{json, Value};

use crate::{Error, Result};

/// Where a loan listens on its lender's machine.
const HERE: &str = "127.0.0.1";
const LIMIT: Duration = Duration::from_secs(10);
/// x0xd answers only after it tried to tell the friend, who may be away.
const GRANT_LIMIT: Duration = Duration::from_secs(45);

pub(crate) struct X0xd {
    url: String,
    token: Option<String>,
    client: reqwest::Client,
}

/// A share grant that this machine's owner gave.
pub(crate) struct Grant {
    pub(crate) id: String,
    pub(crate) active: bool,
    pub(crate) to: Option<String>,
    pub(crate) ports: Vec<u64>,
}

/// A share grant that somebody gave us.
pub(crate) struct Received {
    pub(crate) id: String,
    /// The agents it leads to.
    pub(crate) agents: Vec<String>,
    /// What it allows. A loan allows one connection and nothing else.
    pub(crate) caps: Vec<Value>,
    pub(crate) ends: u64,
}

/// Somebody that x0x knows.
pub(crate) struct Contact {
    pub(crate) agent: String,
    pub(crate) name: Option<String>,
    pub(crate) trusted: bool,
}

/// A line of the list of who may connect to what.
pub(crate) struct Entry {
    pub(crate) id: String,
    pub(crate) note: String,
}

fn text(value: &Value, key: &str) -> Option<String> {
    value.get(key)?.as_str().map(str::to_owned)
}

/// The ports that a cap lets somebody connect to.
pub(crate) fn ports(cap: &Value) -> impl Iterator<Item = u64> + '_ {
    let connect = cap.get("connect").unwrap_or(&Value::Null);
    each(connect, "ports").filter_map(Value::as_u64)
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

pub(crate) fn is_agent_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

impl X0xd {
    pub(crate) fn new(url: &str, token: Option<String>) -> Result<Self> {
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
    pub(crate) async fn agent(&self) -> Result<String> {
        let me = self.get("/agent").await?;
        text(&me, "agent_id").ok_or_else(|| odd("agent id"))
    }

    /// Our agent id, once x0x is set up so that others can be let in.
    pub(crate) async fn check_ready(&self) -> Result<String> {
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
        connect_is_on(&connect)?;
        Ok(id)
    }

    /// Whether x0x is set up so that we can connect to others.
    pub(crate) async fn check_connect(&self) -> Result<()> {
        connect_is_on(&self.get("/diagnostics/connect").await?)
    }

    pub(crate) async fn contacts(&self) -> Result<Vec<Contact>> {
        let contacts = self.get("/contacts").await?;
        all(&contacts, "contacts", |contact| {
            Some(Contact {
                agent: text(contact, "agent_id")?,
                name: text(contact, "label").filter(|name| !name.trim().is_empty()),
                trusted: text(contact, "trust_level")
                    .is_some_and(|level| level.eq_ignore_ascii_case("trusted")),
            })
        })
    }

    /// The agent id behind a contact's name.
    pub(crate) async fn find_contact(&self, name: &str) -> Result<String> {
        let contacts = self.contacts().await?;
        let mut found = contacts
            .into_iter()
            .filter(|contact| {
                let known = contact.name.as_ref();
                known.is_some_and(|known| known.eq_ignore_ascii_case(name))
            })
            .map(|contact| contact.agent);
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

    /// Without its store x0xd answers with an empty list.
    async fn stored_grants(&self, path: &str) -> Result<Value> {
        let grants = self.get(path).await?;
        match grants.get("store_error") {
            None | Some(Value::Null) => Ok(grants),
            Some(_) => Err(Error::X0x("x0xd cannot read its grants".to_owned())),
        }
    }

    pub(crate) async fn grants(&self) -> Result<Vec<Grant>> {
        let grants = self.stored_grants("/grants").await?;
        all(&grants, "grants", |grant| {
            Some(Grant {
                id: text(grant, "grant_id")?,
                active: text(grant, "status")? == "active",
                to: grant.get("grantee").and_then(|to| text(to, "agent")),
                ports: each(grant, "caps").flat_map(ports).collect(),
            })
        })
    }

    /// The grants that lead from us to others and are good now.
    pub(crate) async fn received(&self) -> Result<Vec<Received>> {
        let grants = self.stored_grants("/grants/received").await?;
        let grants = all(&grants, "grants", |grant| {
            if text(grant, "status")? != "active" {
                return Some(None);
            }
            Some(Some(Received {
                id: text(grant, "grant_id")?,
                agents: each(grant, "agents")
                    .filter_map(|agent| agent.as_str().map(str::to_owned))
                    .collect(),
                caps: each(grant, "caps").cloned().collect(),
                ends: grant.get("expiry")?.as_u64()?,
            }))
        })?;
        Ok(grants.into_iter().flatten().collect())
    }

    /// Have `local` lead to `port` of `agent`, until x0xd restarts.
    pub(crate) async fn forward(&self, local: &str, agent: &str, port: u16) -> Result<()> {
        let wish = json!({
            "local_addr": local, "peer_agent": agent,
            "target_host": HERE, "target_port": port, "ephemeral": true,
        });
        let request = self.client.post(format!("{}/forwards", self.url));
        self.call(request.json(&wish)).await.map(drop)
    }

    /// The local ends of forwards to `port` of `agent` that end with x0xd.
    pub(crate) async fn forwards_to(&self, agent: &str, port: u16) -> Result<Vec<String>> {
        let list = self.get("/forwards").await?;
        let ours = all(&list, "forwards", |forward| {
            let local = text(forward, "local_addr")?;
            let ours = text(forward, "peer_agent")?.eq_ignore_ascii_case(agent)
                && text(forward, "target_host").as_deref() == Some(HERE)
                && forward.get("target_port").and_then(Value::as_u64) == Some(u64::from(port))
                && forward.get("persistent") == Some(&Value::Bool(false));
            Some(ours.then_some(local))
        })?;
        Ok(ours.into_iter().flatten().collect())
    }

    pub(crate) async fn remove_forward(&self, local: &str) -> Result<()> {
        self.delete(&format!("/forwards/{local}")).await
    }

    /// Let `friend` connect to `port` of ours, and only to that. x0x tells them.
    pub(crate) async fn grant(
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
    pub(crate) async fn revoke(&self, grant: &str) -> Result<()> {
        self.delete(&format!("/grants/{grant}")).await
    }

    /// The lines that programs, not people, put in x0xd's list.
    pub(crate) async fn entries(&self) -> Result<Vec<Entry>> {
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
    pub(crate) async fn add_entry(&self, port: u16, note: &str) -> Result<()> {
        let entry = json!({
            "principal": "grant", "targets": [format!("{HERE}:{port}")], "description": note,
        });
        let request = self.client.post(format!("{}/acl/connect", self.url));
        self.call(request.json(&entry)).await.map(drop)
    }

    pub(crate) async fn remove_entry(&self, id: &str) -> Result<()> {
        self.delete(&format!("/acl/connect/{id}")).await
    }
}

fn connect_is_on(connect: &Value) -> Result<()> {
    let list = connect.get("acl_summary").unwrap_or(&Value::Null);
    if list.get("enabled") == Some(&Value::Bool(true)) {
        return Ok(());
    }
    let file = text(list, "loaded_from").unwrap_or_else(|| "x0xd's connect-acl.toml".to_owned());
    Err(Error::X0x(format!(
        "x0x does not connect this machine with others yet. In {file}, put `[connect]` on one line \
         and `enabled = true` on the next, then restart x0xd. This lets nobody in by itself: each \
         loan that you give opens one port for one friend"
    )))
}

fn refused(status: StatusCode, body: &Value) -> Error {
    let why = text(body, "error").unwrap_or_default();
    Error::X0x(format!("x0xd says {status}: {why}"))
}
