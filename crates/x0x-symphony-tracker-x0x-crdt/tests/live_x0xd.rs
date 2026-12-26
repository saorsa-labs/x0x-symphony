use std::{
    env,
    error::Error,
    future::Future,
    io,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use futures_util::StreamExt;
use serde_json::json;
use x0x_symphony_core::{AgentId, Handoff, IssueId, IssueState, Tracker};
use x0x_symphony_signing::{SigningClient, X0xdClient as SigningX0xdClient};
use x0x_symphony_tracker_x0x_crdt::{
    client::{AddTaskDraft, X0xdApi, X0xdClient},
    mapping::store_id_for_list,
    TrackerError, X0xCrdtTracker,
};

type TestResult<T = ()> = std::result::Result<T, Box<dyn Error>>;

fn unique_suffix() -> TestResult<u128> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|source| io::Error::other(format!("system clock before epoch: {source}")))?
        .as_millis())
}

/// One of the daemons, from `X0XD_URL_<name>` and `X0XD_TOKEN_<name>`.
struct Node {
    url: String,
    token: Option<String>,
    client: Arc<X0xdClient>,
    agent: AgentId,
}

impl Node {
    async fn from_env(name: &str) -> TestResult<Self> {
        let variable = format!("X0XD_URL_{name}");
        let url = env::var(&variable).map_err(|_| format!("{variable} is required"))?;
        let token = env::var(format!("X0XD_TOKEN_{name}")).ok();
        let signing = SigningX0xdClient::with_token(&url, token.clone())?;
        Ok(Self {
            client: Arc::new(X0xdClient::with_token(&url, token.clone())?),
            agent: AgentId::new(signing.agent_identity().await?.agent_id)?,
            url,
            token,
        })
    }

    async fn post(&self, path: &str, body: serde_json::Value) -> TestResult<serde_json::Value> {
        let mut request = reqwest::Client::new()
            .post(format!("{}{path}", self.url))
            .json(&body);
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }
        let response = request.send().await?;
        let status = response.status();
        let body = response.text().await?;
        if !status.is_success() {
            return Err(format!("POST {path}: HTTP {status}: {body}").into());
        }
        Ok(serde_json::from_str(&body)?)
    }

    async fn create_group(&self, preset: &str) -> TestResult<String> {
        let body = json!({"name": format!("live-{}", unique_suffix()?), "preset": preset});
        text(&self.post("/groups", body).await?, "group_id")
    }

    fn tracker(&self, list_id: &str, group: &str) -> TestResult<X0xCrdtTracker> {
        Ok(
            X0xCrdtTracker::builder(&self.url, list_id, self.agent.clone())
                .client(self.client.clone())
                .group(group)
                .build()?,
        )
    }
}

fn text(value: &serde_json::Value, field: &str) -> TestResult<String> {
    let text = value.get(field).and_then(serde_json::Value::as_str);
    Ok(text.ok_or(format!("no {field} in {value}"))?.to_owned())
}

/// Everything a daemon is sent on the topics it subscribed to, decoded.
#[derive(Clone, Default)]
struct Overheard(Arc<Mutex<Vec<Message>>>);

/// A topic and what was sent on it.
type Message = (String, Vec<u8>);

impl Overheard {
    async fn listen(node: &Node, topics: &[&str]) -> TestResult<Self> {
        for topic in topics {
            node.post("/subscribe", json!({"topic": topic})).await?;
        }
        let overheard = Self::default();
        let (all, mut events) = (overheard.clone(), node.client.subscribe_events().await?);
        tokio::spawn(async move {
            let mut pending = String::new();
            while let Some(Ok(event)) = events.next().await {
                pending.push_str(&event.data);
                while let Some(end) = pending.find('\n') {
                    let line: String = pending.drain(..=end).collect();
                    all.note(line.trim());
                }
            }
        });
        Ok(overheard)
    }

    fn note(&self, line: &str) {
        let event = line.strip_prefix("data:").unwrap_or_default();
        let event: serde_json::Value = serde_json::from_str(event).unwrap_or_default();
        let event = event.get("data").unwrap_or(&event);
        if let (Ok(topic), Ok(payload)) = (text(event, "topic"), text(event, "payload")) {
            let payload = BASE64.decode(payload).unwrap_or_default();
            let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            all.push((topic, payload));
        }
    }

    /// How many messages there were on `topic`, and how many hold `marker`.
    fn count(&self, topic: &str, marker: &str) -> (usize, usize) {
        let all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let on_topic: Vec<_> = all.iter().filter(|(on, _)| on == topic).collect();
        let holds = |payload: &[u8]| {
            payload
                .windows(marker.len())
                .any(|part| part == marker.as_bytes())
        };
        let telling = on_topic
            .iter()
            .filter(|(_, payload)| holds(payload))
            .count();
        (on_topic.len(), telling)
    }
}

/// Ask again until there is an answer, for up to a minute.
async fn eventually<T, F, Fut>(what: &str, ask: F) -> TestResult<T>
where
    F: Fn() -> Fut,
    Fut: Future<Output = TestResult<Option<T>>>,
{
    let mut last = String::new();
    for _ in 0..60 {
        match ask().await {
            Ok(Some(answer)) => return Ok(answer),
            Ok(None) => {}
            Err(error) => last = error.to_string(),
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    Err(format!("{what} did not happen in time {last}").into())
}

/// Needs three daemons that can reach each other and know no others: an owner,
/// a member and an outsider.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires three x0xd daemons: X0XD_URL_ and X0XD_TOKEN_ for OWNER, MEMBER, OUTSIDER"]
async fn live_a_shared_project_is_private_to_its_group() -> TestResult {
    const LIST: &str = "live-private";
    const TITLE: &str = "marker-title-4711";
    const SUMMARY: &str = "marker-summary-4711";
    let owner = Node::from_env("OWNER").await?;
    let member = Node::from_env("MEMBER").await?;
    let outsider = Node::from_env("OUTSIDER").await?;

    let group = owner.create_group("private_secure").await?;
    let at_owner = owner.tracker(LIST, &group)?;
    at_owner.ensure_surfaces().await?;
    let invite = owner
        .post(&format!("/groups/{group}/invite"), json!({}))
        .await?;
    let at_member = member.tracker(LIST, &text(&invite, "invite_link")?)?;
    at_member.ensure_surfaces().await?;

    // The outsider knows all the names, and listens.
    let list = format!("x0x.group.{group}.symphony.{LIST}");
    let store = owner
        .client
        .open_group_store(&group, &store_id_for_list(LIST))
        .await?
        .id;
    let plain = format!("live-plain-{}", unique_suffix()?);
    let plain_store = store_id_for_list(&plain);
    let overheard = Overheard::listen(&outsider, &[&list, &store, &plain, &plain_store]).await?;

    let handoff = Handoff::new(SUMMARY).with_file("src/marker-file-4711.rs");
    let do_a_job = |tracker: X0xCrdtTracker, list: String| {
        let (owner, handoff) = (&owner, handoff.clone());
        async move {
            let task = AddTaskDraft::new(TITLE).with_description(TITLE);
            let id = IssueId::new(owner.client.add_task(&list, task).await?)?;
            let claim = tracker.claim(&id, &owner.agent).await?;
            tracker.heartbeat(&claim).await?;
            tracker.handoff(&claim, handoff).await?;
            TestResult::Ok(id)
        }
    };
    let id = do_a_job(at_owner, list.clone()).await?;

    // The member sees all of it.
    let seen = eventually("seeing the handoff", || async {
        let issues = at_member.fetch_by_ids(std::slice::from_ref(&id)).await?;
        Ok(issues.into_iter().find(|issue| issue.handoff.is_some()))
    })
    .await?;
    assert_eq!(seen.title, TITLE);
    let seen = seen.handoff.ok_or("no handoff")?;
    assert_eq!(seen.summary, SUMMARY);
    assert_eq!(seen.files_changed, handoff.files_changed);

    // A public project shows what the outsider hears without encryption.
    let in_public = X0xCrdtTracker::builder(&owner.url, &plain, owner.agent.clone())
        .client(owner.client.clone())
        .public(true)
        .build()?;
    in_public.ensure_surfaces().await?;
    do_a_job(in_public, plain.clone()).await?;
    eventually("overhearing a public project", || async {
        let title = overheard.count(&plain, TITLE).1;
        let summary = overheard.count(&plain_store, SUMMARY).1;
        Ok((title > 0 && summary > 0).then_some(()))
    })
    .await?;
    for topic in [&list, &store] {
        for marker in [TITLE, SUMMARY, "marker-file"] {
            let (messages, telling) = overheard.count(topic, marker);
            assert!(messages > 0, "nothing heard on {topic}");
            assert_eq!(telling, 0, "{topic} tells {marker}");
        }
    }

    // Asking does not help the outsider either, nor does a public group.
    assert!(outsider
        .tracker(LIST, &group)?
        .ensure_surfaces()
        .await
        .is_err());
    let public = owner.create_group("public_open").await?;
    let refused = owner.tracker(LIST, &public)?.ensure_surfaces().await;
    assert!(
        matches!(refused, Err(TrackerError::GroupNotPrivate { .. })),
        "{refused:?}"
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires a running x0xd and X0XD_URL"]
async fn live_create_claim_heartbeat_handoff_against_x0xd() -> TestResult {
    let base_url = env::var("X0XD_URL").map_err(|source| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("X0XD_URL is required for the ignored live test: {source}"),
        )
    })?;
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|source| io::Error::other(format!("system clock before epoch: {source}")))?
        .as_millis();
    let list_id = format!("symphony-live-{suffix}");
    let store_id = store_id_for_list(&list_id);

    let client = Arc::new(X0xdClient::new(&base_url)?);
    let signing_client = SigningX0xdClient::new(&base_url)?;
    let agent = AgentId::new(signing_client.agent_identity().await?.agent_id)?;

    client.create_task_list(&list_id, &list_id).await?;
    client.create_kv_store(&store_id, &store_id).await?;
    let task_id = client
        .add_task(
            &list_id,
            AddTaskDraft::new("x0x-symphony live CRDT adapter test")
                .with_description("create -> claim -> heartbeat -> handoff"),
        )
        .await?;

    let tracker = X0xCrdtTracker::from_client(&base_url, &list_id, agent.clone(), client);
    let issue_id = IssueId::new(task_id)?;
    let claim = tracker.claim(&issue_id, &agent).await?;
    tracker.heartbeat(&claim).await?;
    tracker
        .handoff(
            &claim,
            Handoff::new("live x0xd CRDT adapter round trip completed")
                .with_file("crates/x0x-symphony-tracker-x0x-crdt/src/lib.rs"),
        )
        .await?;

    let fetched = tracker.fetch_by_ids(&[issue_id]).await?;
    let issue = fetched
        .first()
        .ok_or_else(|| io::Error::other("live issue disappeared after handoff"))?;
    assert_eq!(issue.state, IssueState::new("review")?);
    assert!(issue.handoff.is_some());
    Ok(())
}
