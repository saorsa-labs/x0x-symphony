use std::{error::Error, sync::Arc};

use async_trait::async_trait;
use reqwest::{Method, StatusCode};
use serde_json::{json, Value};
use tokio::{net::TcpListener, task::JoinHandle};
use x0x_symphony_bin::api::{build_router, AppState};
use x0x_symphony_core::{
    AgentId, Claim, Handoff, Issue, IssueDraft, IssueId, IssueState, PollContext, ReleaseReason,
    Result as CoreResult, Tracker,
};
use x0x_symphony_runner_agent::lending::Lending;

struct TestServer {
    base_url: String,
    task: JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Clone)]
struct StaticTracker {
    issues: Vec<Issue>,
}

#[async_trait]
impl Tracker for StaticTracker {
    async fn list_issues(&self) -> CoreResult<Vec<Issue>> {
        Ok(self.issues.clone())
    }

    async fn fetch_candidates(&self, _ctx: &PollContext) -> CoreResult<Vec<Issue>> {
        Ok(self.issues.clone())
    }

    async fn fetch_by_ids(&self, ids: &[IssueId]) -> CoreResult<Vec<Issue>> {
        Ok(self
            .issues
            .iter()
            .filter(|issue| ids.iter().any(|id| id == &issue.id))
            .cloned()
            .collect())
    }

    async fn claim(&self, _id: &IssueId, _agent_id: &AgentId) -> CoreResult<Claim> {
        Err(x0x_symphony_core::SymphonyError::Tracker(
            "static tracker cannot claim".to_owned(),
        ))
    }

    async fn heartbeat(&self, _claim: &Claim) -> CoreResult<()> {
        Ok(())
    }

    async fn release(&self, _claim: &Claim, _reason: ReleaseReason) -> CoreResult<()> {
        Ok(())
    }

    async fn handoff(&self, _claim: &Claim, _handoff: Handoff) -> CoreResult<()> {
        Ok(())
    }
}

#[derive(Default)]
struct CreateTracker;

#[async_trait]
impl Tracker for CreateTracker {
    async fn list_issues(&self) -> CoreResult<Vec<Issue>> {
        Ok(Vec::new())
    }

    async fn create_issue(&self, draft: IssueDraft) -> CoreResult<Issue> {
        let mut issue = Issue::new(
            IssueId::new("TASK-1")?,
            "TASK-1",
            draft.title,
            IssueState::new("todo")?,
            "2026-07-03T00:00:00Z",
        )?;
        issue.description = draft.description.unwrap_or_default();
        issue.labels = draft.labels;
        Ok(issue)
    }

    async fn fetch_candidates(&self, _ctx: &PollContext) -> CoreResult<Vec<Issue>> {
        Ok(Vec::new())
    }

    async fn fetch_by_ids(&self, _ids: &[IssueId]) -> CoreResult<Vec<Issue>> {
        Ok(Vec::new())
    }

    async fn claim(&self, _id: &IssueId, _agent_id: &AgentId) -> CoreResult<Claim> {
        Err(x0x_symphony_core::SymphonyError::Tracker(
            "create tracker cannot claim".to_owned(),
        ))
    }

    async fn heartbeat(&self, _claim: &Claim) -> CoreResult<()> {
        Ok(())
    }

    async fn release(&self, _claim: &Claim, _reason: ReleaseReason) -> CoreResult<()> {
        Ok(())
    }

    async fn handoff(&self, _claim: &Claim, _handoff: Handoff) -> CoreResult<()> {
        Ok(())
    }
}

#[tokio::test]
async fn symphony_routes_require_bearer_token() -> Result<(), Box<dyn Error>> {
    let issue = Issue::new(
        IssueId::new("XSY-0001")?,
        "XSY-0001",
        "Auth test",
        IssueState::new("todo")?,
        "2026-07-02T00:00:00Z",
    )?;

    let tracker: Arc<dyn Tracker> = Arc::new(StaticTracker {
        issues: vec![issue],
    });
    let state = AppState::new(
        tracker,
        AgentId::new("symphonyd")?,
        "secret-token".to_owned(),
        None,
    );
    let server = spawn_server(state).await?;
    let client = reqwest::Client::new();

    let missing = client
        .get(format!("{}/symphony/status", server.base_url))
        .send()
        .await?;
    assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
    let body = missing.json::<Value>().await?;
    assert_eq!(
        body,
        serde_json::json!({"error": "missing or invalid Authorization: Bearer token"})
    );

    let ok = client
        .get(format!("{}/symphony/status", server.base_url))
        .bearer_auth("secret-token")
        .send()
        .await?;
    assert_eq!(ok.status(), StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn invalid_bearer_and_query_tokens_are_rejected() -> Result<(), Box<dyn Error>> {
    let tracker: Arc<dyn Tracker> = Arc::new(StaticTracker { issues: vec![] });
    let state = AppState::new(
        tracker,
        AgentId::new("symphonyd")?,
        "secret-token".to_owned(),
        None,
    );
    let server = spawn_server(state).await?;
    // Timeout guards against the SSE `/symphony/events` stream holding the test open.
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()?;

    // A wrong bearer token is rejected (constant_time_eq returns false).
    let wrong = client
        .get(format!("{}/symphony/status", server.base_url))
        .bearer_auth("wrong-token")
        .send()
        .await?;
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

    // A near-miss token sharing a long prefix is still rejected — no early exit
    // on the matching prefix.
    let near_miss = client
        .get(format!("{}/symphony/status", server.base_url))
        .bearer_auth("secret-tokem")
        .send()
        .await?;
    assert_eq!(near_miss.status(), StatusCode::UNAUTHORIZED);

    // The `/symphony/events` SSE route authenticates via the `?token=` query param.
    let query_ok = client
        .get(format!(
            "{}/symphony/events?token=secret-token",
            server.base_url
        ))
        .send()
        .await?;
    assert_eq!(query_ok.status(), StatusCode::OK);

    let query_wrong = client
        .get(format!(
            "{}/symphony/events?token=wrong-token",
            server.base_url
        ))
        .send()
        .await?;
    assert_eq!(query_wrong.status(), StatusCode::UNAUTHORIZED);
    Ok(())
}

#[tokio::test]
async fn post_symphony_issues_calls_tracker_create_issue() -> Result<(), Box<dyn Error>> {
    let tracker: Arc<dyn Tracker> = Arc::new(CreateTracker);
    let state = AppState::new(
        tracker,
        AgentId::new("symphonyd")?,
        "secret-token".to_owned(),
        None,
    );
    let server = spawn_server(state).await?;
    let client = reqwest::Client::new();

    let response = client
        .post(format!("{}/symphony/issues", server.base_url))
        .bearer_auth("secret-token")
        .json(&serde_json::json!({
            "title": "Created through API",
            "description": "body",
            "labels": ["x0x-symphony"]
        }))
        .send()
        .await?;

    assert_eq!(response.status(), StatusCode::OK);
    let body = response.json::<Value>().await?;
    assert_eq!(body["id"], "TASK-1");
    assert_eq!(body["title"], "Created through API");
    assert_eq!(body["description"], "body");
    Ok(())
}

async fn spawn_server(state: AppState) -> Result<TestServer, Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let app = build_router(state);
    let task = tokio::spawn(async move {
        let result = axum::serve(listener, app).await;
        if let Err(_error) = result {}
    });
    Ok(TestServer {
        base_url: format!("http://{addr}"),
        task,
    })
}

#[tokio::test]
async fn loans_say_what_is_wrong() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let tracker: Arc<dyn Tracker> = Arc::new(StaticTracker { issues: vec![] });
    let state = AppState::new(tracker, AgentId::new("a")?, "secret-token".to_owned(), None);
    // Nothing answers there, and nothing needs to.
    let lending = Lending::new(dir.path(), "http://127.0.0.1:9", None)?;
    let lender = spawn_server(state.clone().with_lending(Some(Arc::new(lending)))).await?;
    let without = spawn_server(state).await?;
    let ask = |method: Method, server: &TestServer, path: &str, body: Value| {
        reqwest::Client::new()
            .request(method, format!("{}/symphony/loans{path}", server.base_url))
            .bearer_auth("secret-token")
            .json(&body)
            .send()
    };
    let wish = json!({"model": "kestrel", "to": "rowan", "days": 91});
    for (method, server, path, status) in [
        (Method::GET, &lender, "", StatusCode::OK),
        (Method::POST, &lender, "", StatusCode::BAD_REQUEST),
        (Method::DELETE, &lender, "/none", StatusCode::NOT_FOUND),
        (Method::GET, &without, "", StatusCode::SERVICE_UNAVAILABLE),
    ] {
        let answer = ask(method.clone(), server, path, wish.clone()).await?;
        assert_eq!(answer.status(), status, "{method} {path}");
    }
    Ok(())
}
