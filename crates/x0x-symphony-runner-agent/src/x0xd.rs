//! What lending and borrowing ask of the local x0xd: who we are, who may connect
//! to which port, how to reach a friend's port, and nothing else.

use std::time::Duration;

use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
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
    /// Whether x0x connects us with them.
    pub(crate) trusted: bool,
    /// How far the owner trusts them.
    pub(crate) level: String,
    /// They were blocked, or are not where their owner or ours said they are.
    pub(crate) refused: bool,
    /// x0x cannot say now.
    unsure: bool,
}

/// The contact with this agent id.
pub(crate) fn contact<'a>(contacts: &'a [Contact], agent: &str) -> Option<&'a Contact> {
    contacts
        .iter()
        .find(|contact| contact.agent.eq_ignore_ascii_case(agent))
}

/// What has to change in x0xd so that it connects us with an agent: it knows
/// them, and expects them on this one machine. That is less than trust, which
/// would also let them start the owner's agents.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LetIn {
    machine: String,
    /// Whether the owner expects them there already.
    expected: bool,
    /// How far they were trusted before, if they were a contact.
    before: Option<String>,
}

impl LetIn {
    /// The same, for somebody of whom we know how it was at first.
    pub(crate) fn since(self, first: &Self) -> Self {
        Self {
            expected: self.machine == first.machine && first.expected,
            before: first.before.clone(),
            ..self
        }
    }

    /// Only these are raised. Nobody is lowered.
    fn raises(&self) -> bool {
        matches!(self.before.as_deref(), None | Some("" | "unknown"))
    }
}

/// Whom a line of that list lets in.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum LetsIn {
    /// Those with a grant for the port.
    Grant,
    /// The owner's other machines.
    Owner,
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
                "x0x does not know who owns this machine, so it lets nobody in. Run \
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
            let level = text(contact, "trust_level").unwrap_or_default();
            // An older x0xd does not say what comes of all it knows.
            let standing = text(contact, "dm_standing").unwrap_or_else(|| level.clone());
            Some(Contact {
                agent: text(contact, "agent_id")?,
                name: text(contact, "label").filter(|name| !name.trim().is_empty()),
                trusted: ["trusted", "same_owner"]
                    .iter()
                    .any(|fine| standing.eq_ignore_ascii_case(fine)),
                refused: ["blocked", "revoked", "machine_mismatch"]
                    .iter()
                    .any(|bad| standing.eq_ignore_ascii_case(bad)),
                unsure: standing.eq_ignore_ascii_case("evidence_busy"),
                level: level.to_ascii_lowercase(),
            })
        })
    }

    /// What has to change before x0xd connects us with an agent, if anything.
    pub(crate) async fn way_in(&self, agent: &str) -> Result<Option<LetIn>> {
        let contacts = self.contacts().await?;
        let contact = contact(&contacts, agent);
        if contact.is_some_and(|contact| contact.trusted) {
            return Ok(None);
        }
        let refused = || {
            Error::X0x(
                "x0x refuses this lender: they are blocked, or on another machine than the one \
                 you expect them on"
                    .to_owned(),
            )
        };
        if contact.is_some_and(|contact| contact.refused) {
            return Err(refused());
        }
        if contact.is_some_and(|contact| contact.unsure) {
            return Err(Error::X0x("x0x is busy. Try again in a moment".to_owned()));
        }
        let path = format!("{}/agents/discovered/{agent}", self.url);
        let (status, found) = self.ask(self.client.get(path)).await?;
        let machine = found.get("agent").and_then(|it| text(it, "machine_id"));
        let Some(machine) = machine.filter(|id| status.is_success() && is_agent_id(id)) else {
            return Err(Error::X0x(
                "x0x has not heard of the lender's machine yet. It may be off".to_owned(),
            ));
        };
        let mut expected = false;
        if contact.is_some() {
            let machines = self.get(&format!("/contacts/{agent}/machines")).await?;
            let pinned = all(&machines, "machines", |it| {
                let pinned = it.get("pinned").and_then(Value::as_bool)?;
                Some((text(it, "machine_id")?, pinned))
            })?;
            let mut pinned = pinned.into_iter().filter(|(_, pinned)| *pinned).peekable();
            let any = pinned.peek().is_some();
            expected = pinned.any(|(id, _)| id.eq_ignore_ascii_case(&machine));
            if any && !expected {
                return Err(refused());
            }
        }
        Ok(Some(LetIn {
            machine,
            expected,
            before: contact.map(|contact| contact.level.clone()),
        }))
    }

    /// Make that change. If it fails, a part of it may be made.
    pub(crate) async fn let_in(&self, agent: &str, change: &LetIn) -> Result<()> {
        if change.raises() {
            self.set_level(agent, "known").await?;
        }
        let machines = format!("{}/contacts/{agent}/machines", self.url);
        let wish = json!({"machine_id": change.machine, "pinned": true});
        self.call(self.client.post(&machines).json(&wish)).await?;
        let pin = format!("{machines}/{}/pin", change.machine);
        let pin = self.client.post(pin).json(&json!({}));
        self.call(pin).await.map(drop)
    }

    /// Undo it, as far as the owner has not changed it since.
    pub(crate) async fn let_out(&self, agent: &str, change: &LetIn) -> Result<()> {
        let place = format!("/contacts/{agent}");
        if !change.expected {
            self.delete(&format!("{place}/machines/{}/pin", change.machine))
                .await?;
        }
        let contacts = self.contacts().await?;
        let now = contact(&contacts, agent).filter(|now| now.level == "known");
        match (now, &change.before) {
            (Some(_), Some(before)) if change.raises() => {
                let before = if before.is_empty() { "unknown" } else { before };
                self.set_level(agent, before).await
            }
            // They have a name now, so the owner wants to keep them.
            (Some(now), None) if now.name.is_none() => self.delete(&place).await,
            _ => Ok(()),
        }
    }

    async fn set_level(&self, agent: &str, level: &str) -> Result<()> {
        let request = self.client.post(format!("{}/contacts/trust", self.url));
        let wish = json!({"agent_id": agent, "level": level});
        self.call(request.json(&wish)).await.map(drop)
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

    /// Let `who` reach `port`.
    pub(crate) async fn add_entry(&self, who: LetsIn, port: u16, note: &str) -> Result<()> {
        let entry = json!({
            "principal": who, "targets": [format!("{HERE}:{port}")], "description": note,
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
         loan that you give opens one port for one friend. If you have more than one machine, \
         add the entry for them that the README of x0x-lend shows, or x0x 0.69 stops keeping \
         them in step"
    )))
}

fn refused(status: StatusCode, body: &Value) -> Error {
    let why = text(body, "error").unwrap_or_default();
    Error::X0x(format!("x0xd says {status}: {why}"))
}
