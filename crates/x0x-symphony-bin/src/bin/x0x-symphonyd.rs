#![forbid(unsafe_code)]

use std::{
    collections::BTreeSet,
    env,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::Context;
use clap::Parser;
use serde_json::json;
use tokio::{net::TcpListener, sync::broadcast};
use tracing::{error, info, warn};
use x0x_symphony_bin::{
    api, auth, config,
    runner::{workspace_manager, ConfiguredRunner},
    workers,
};
use x0x_symphony_core::{AgentId, IssueId};
use x0x_symphony_orchestrator::{
    reap_old_proofs, Clock, DispatchEvent, Orchestrator, SystemClock, TrustClient, X0xdTrustClient,
    DISPATCH_EVENT_CHANNEL_CAPACITY,
};
use x0x_symphony_runner_agent::{borrowing::Borrowing, lending::Lending};
use x0x_symphony_signing::{SigningClient, SigningPolicy, TrustedKeyResolver, X0xdClient};
use x0x_symphony_tracker_x0x_crdt::{WorkerViewProvider, X0xCrdtTracker};
use x0x_symphony_workspace::Manager;

/// How long x0xd has to hear, when we stop, that the loans are closed.
const CLOSE_LIMIT: Duration = Duration::from_secs(5);

#[derive(Debug, Parser)]
#[command(name = "x0x-symphonyd")]
#[command(about = "Run the local x0x-symphony daemon")]
struct Args {
    #[arg(long)]
    config: PathBuf,
    #[arg(long, default_value = "~/.x0x-symphony")]
    data_dir: String,
    #[arg(long, default_value = "127.0.0.1:0")]
    bind: String,
    #[arg(long, default_value = "symphonyd")]
    agent_id: String,
}

fn main() -> anyhow::Result<()> {
    init_tracing();
    #[cfg(target_os = "linux")]
    {
        let argv = env::args_os().collect::<Vec<_>>();
        if saorsa_sandbox::linux::is_launcher_invocation(&argv) {
            return saorsa_sandbox::linux::launcher_main(argv).map_err(anyhow::Error::from);
        }
    }
    // Before the runtime starts its threads.
    #[cfg(unix)]
    x0x_symphony_bin::secrets::hide().context("could not hide the daemon's secrets")?;
    let args = Args::parse();
    tokio::runtime::Runtime::new()?.block_on(run(args))
}

async fn run(args: Args) -> anyhow::Result<()> {
    let bind_addr = api::validate_loopback_bind(&args.bind)?;
    let data_dir = config::expand_tilde_path(&args.data_dir, "data-dir")?;
    let workflow = load_workflow_logging_warnings(&args.config)?;
    let workflow_root = workflow_root(&args.config);
    let proofs_dir = workflow_root.join("proofs");
    if args.agent_id != "symphonyd" {
        info!(
            requested_agent_id = %args.agent_id,
            "--agent-id is ignored by the M3 x0x_crdt tracker; using x0xd /agent identity"
        );
    }
    let api_token = auth::load_or_generate_api_token(&data_dir).await?;
    let (agent_id, signing_client) = build_signing_identity(&workflow).await?;
    let borrowing = open_borrowing(&data_dir, &workflow.signing.x0xd_url).await;
    let runner = Arc::new(
        ConfiguredRunner::from_workflow(&workflow.definition.config, &data_dir)
            .context("runner configuration did not resolve")?
            .with_borrowing(borrowing.clone()),
    );
    let local_worker_card = local_worker_card_template(&workflow, &runner, agent_id.clone());
    let worker_discovery = build_worker_discovery(
        &workflow,
        agent_id.clone(),
        signing_client.clone(),
        local_worker_card,
    )?;
    let tracker = build_tracker(
        &workflow,
        agent_id.clone(),
        signing_client.clone(),
        worker_discovery.clone(),
    )?;
    let workspace = Arc::new(
        workspace_manager(&workflow.workspace, &data_dir, &runner)
            .context("failed to initialize workspace manager")?,
    );
    let orchestrator_config = workflow
        .to_orchestrator_config(agent_id.clone())?
        .with_proofs_dir(proofs_dir.clone());
    let trust_client: Arc<dyn TrustClient> = Arc::new(
        X0xdTrustClient::new(&workflow.signing.x0xd_url)
            .context("failed to configure x0xd trust client")?,
    );
    let api_signing_client: Arc<dyn SigningClient> = signing_client.clone();
    let approval_key_resolver: Arc<dyn TrustedKeyResolver> = signing_client;
    let (dispatch_events_tx, _) = broadcast::channel(DISPATCH_EVENT_CHANNEL_CAPACITY);
    let orchestrator = Arc::new(
        Orchestrator::new_with_signing(
            tracker.clone(),
            runner,
            workspace.clone(),
            Arc::new(SystemClock),
            orchestrator_config,
            trust_client,
            Some(api_signing_client.clone()),
            Some(approval_key_resolver),
        )
        .with_event_tx(dispatch_events_tx),
    );
    spawn_worker_load_updater(worker_discovery.clone(), orchestrator.clone());
    spawn_proof_reaper(tracker.clone(), orchestrator.clone(), proofs_dir.clone());
    let _worker_discovery_handle = worker_discovery.clone().run().await;

    run_startup_maintenance(&tracker, &orchestrator).await?;

    let bound = bind_http(bind_addr, &data_dir).await?;
    let lending = open_loans(&data_dir, &workflow.signing.x0xd_url);
    let app = build_app(AppComponents {
        tracker,
        orchestrator: orchestrator.clone(),
        agent_id,
        api_token,
        proofs_dir,
        signing_client: api_signing_client,
        worker_discovery,
        approval_ttl: workflow.security.approval_ttl,
        data_dir: data_dir.clone(),
        workspace,
        lending: lending.clone(),
        borrowing: borrowing.clone(),
    });
    info!(
        bind = %bound.actual_addr,
        port_file = %bound.port_file.display(),
        tracker_kind = %workflow.tracker.kind,
        task_list = %workflow.tracker.list_id,
        x0xd_url = %workflow.signing.x0xd_url,
        "x0x-symphonyd started"
    );

    serve(orchestrator, bound.listener, app, lending, borrowing).await
}

/// Read what friends lend us. Only jobs that use it depend on it, so the daemon
/// goes on if this fails.
async fn open_borrowing(data_dir: &Path, x0xd_url: &str) -> Option<Borrowing> {
    let borrowing = Borrowing::new(data_dir, x0xd_url, x0xd_api_token())
        .inspect_err(|error| warn!(%error, "this daemon borrows no models"))
        .ok()?;
    if let Err(error) = borrowing.tidy().await {
        warn!(%error, "ways to lenders that an earlier daemon opened may still be open");
    }
    Some(borrowing)
}

/// Open the models lent to friends, and look after them from now on. Jobs do
/// not depend on it, so the daemon goes on if this fails.
fn open_loans(data_dir: &Path, x0xd_url: &str) -> Option<Arc<Lending>> {
    let lending = Lending::new(data_dir, x0xd_url, x0xd_api_token())
        .inspect_err(|error| warn!(%error, "this daemon lends no models"));
    let lending = Arc::new(lending.ok()?);
    tokio::spawn({
        let lending = lending.clone();
        async move { lending.keep().await }
    });
    Some(lending)
}

/// Run until somebody stops the daemon, or a part of it fails.
async fn serve(
    orchestrator: Arc<Orchestrator<X0xCrdtTracker, ConfiguredRunner, Manager>>,
    listener: TcpListener,
    app: axum::Router,
    lending: Option<Arc<Lending>>,
    borrowing: Option<Borrowing>,
) -> anyhow::Result<()> {
    let shutdown_orchestrator = orchestrator.clone();
    let shutdown = async move {
        wait_for_shutdown_signal().await;
        let signaled = shutdown_orchestrator.shutdown().await;
        info!(signaled, "orchestrator shutdown requested");
    };
    let server = axum::serve(listener, app).with_graceful_shutdown(shutdown);

    let result = tokio::select! {
        result = orchestrator.run() => result.map(drop).context("orchestrator failed"),
        result = server => result.context("HTTP server failed"),
    };
    let closing = async {
        let lent = async {
            if let Some(lending) = lending {
                lending.close().await;
            }
        };
        let borrowed = async {
            if let Some(borrowing) = borrowing {
                if let Err(error) = borrowing.close().await {
                    warn!(%error, "a way to a lender stays open until the next start");
                }
            }
        };
        tokio::join!(lent, borrowed)
    };
    // x0xd may be gone too, and must not hold us up.
    if tokio::time::timeout(CLOSE_LIMIT, closing).await.is_err() {
        warn!("x0xd was not told in time that the loans are closed");
    }
    result
}

struct BoundHttp {
    listener: TcpListener,
    actual_addr: std::net::SocketAddr,
    port_file: PathBuf,
}

async fn bind_http(bind_addr: std::net::SocketAddr, data_dir: &Path) -> anyhow::Result<BoundHttp> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("failed to bind {bind_addr}"))?;
    let actual_addr = listener.local_addr().context("failed to read local addr")?;
    let port_file = data_dir.join("daemon.port");
    tokio::fs::write(&port_file, format!("{}\n", actual_addr.port()))
        .await
        .with_context(|| format!("failed to write {}", port_file.display()))?;
    Ok(BoundHttp {
        listener,
        actual_addr,
        port_file,
    })
}

struct AppComponents {
    tracker: Arc<X0xCrdtTracker>,
    orchestrator: Arc<Orchestrator<X0xCrdtTracker, ConfiguredRunner, Manager>>,
    agent_id: AgentId,
    api_token: String,
    proofs_dir: PathBuf,
    signing_client: Arc<dyn SigningClient>,
    worker_discovery: Arc<workers::WorkerDiscovery>,
    approval_ttl: Duration,
    data_dir: PathBuf,
    workspace: Arc<Manager>,
    lending: Option<Arc<Lending>>,
    borrowing: Option<Borrowing>,
}

fn build_app(components: AppComponents) -> axum::Router {
    let concrete_orchestrator: Arc<Orchestrator<X0xCrdtTracker, ConfiguredRunner, Manager>> =
        components.orchestrator.clone();
    let orchestrator_handle: Arc<dyn api::OrchestratorHandle> = concrete_orchestrator;
    let api_tracker: Arc<dyn x0x_symphony_core::Tracker> = components.tracker;
    let api_worker_discovery: Arc<dyn WorkerViewProvider> = components.worker_discovery;
    let app_state = api::AppState::new(
        api_tracker,
        components.agent_id,
        components.api_token,
        Some(orchestrator_handle),
    )
    .with_proofs_dir(components.proofs_dir)
    .with_data_dir(components.data_dir)
    .with_results(components.workspace.results())
    .with_lending(components.lending)
    .with_borrowing(components.borrowing)
    .with_signing_client(Some(components.signing_client))
    .with_worker_discovery(Some(api_worker_discovery))
    .with_approval_ttl(components.approval_ttl);
    if let Some(dispatch_events_rx) = components.orchestrator.subscribe() {
        spawn_dispatch_event_forwarder(dispatch_events_rx, app_state.events_sender());
    }
    api::build_router(app_state)
}

/// Resolve the x0xd signing client and local agent identity.
async fn build_signing_identity(
    workflow: &config::WorkflowConfig,
) -> anyhow::Result<(AgentId, Arc<X0xdClient>)> {
    let signing_client = Arc::new(
        X0xdClient::new(&workflow.signing.x0xd_url)
            .context("failed to configure x0xd signing client")?,
    );
    let identity = signing_client
        .agent_identity()
        .await
        .context("failed to read x0xd agent identity")?;
    let agent_id = AgentId::new(identity.agent_id)?;
    Ok((agent_id, signing_client))
}

fn build_tracker(
    workflow: &config::WorkflowConfig,
    agent_id: AgentId,
    signing_client: Arc<X0xdClient>,
    worker_view: Arc<dyn WorkerViewProvider>,
) -> anyhow::Result<Arc<X0xCrdtTracker>> {
    // Tracker-integrity v2 routing (design r2 Q5 + WP-B2): a `symphony2:`
    // list id builds the v2 engine inside `X0xCrdtTracker`; every trait
    // call delegates to the fold-backed v2 path. A v2-prefixed reference
    // that fails to parse, or a v2 list without required signing, is
    // REFUSED at build time — never silently treated as a v1 TaskList.
    let is_v2 =
        x0x_symphony_tracker_x0x_crdt::v2::V2ListRef::is_v2_namespace(&workflow.tracker.list_id);
    if is_v2 && workflow.signing.policy != SigningPolicy::Required {
        anyhow::bail!(
            "tracker.list_id {} addresses the tracker-integrity v2 namespace, which \
             requires signing.policy = \"required\" (every v2 mutation is an \
             ML-DSA-signed chained event)",
            workflow.tracker.list_id
        );
    }
    let mut tracker_builder = X0xCrdtTracker::builder(
        &workflow.signing.x0xd_url,
        &workflow.tracker.list_id,
        agent_id,
    )
    .worker_view(worker_view)
    .replication_factor(workflow.sharding.replication_factor)
    .public(workflow.tracker.public);
    if let Some(group) = &workflow.tracker.group {
        tracker_builder = tracker_builder.group(group.clone());
    }
    if is_v2 {
        let mode = match workflow.tracker.v2_store_policy.as_deref() {
            None => x0x_symphony_tracker_x0x_crdt::v2::StorePolicyMode::default(),
            Some(value) => {
                x0x_symphony_tracker_x0x_crdt::v2::StorePolicyMode::from_config_value(value)
                    .ok_or_else(|| {
                        anyhow::anyhow!("tracker.v2_store_policy `{value}` is not a known mode")
                    })?
            }
        };
        tracker_builder = tracker_builder.v2_store_policy(mode);
    }
    if workflow.signing.policy == SigningPolicy::Required {
        let signing: Arc<dyn SigningClient> = signing_client.clone();
        let resolver: Arc<dyn TrustedKeyResolver> = signing_client;
        tracker_builder = tracker_builder.required_signing(signing, resolver);
    }
    let tracker = tracker_builder
        .build()
        .context("failed to configure x0x CRDT tracker")?;
    Ok(Arc::new(tracker))
}
async fn run_startup_maintenance(
    tracker: &Arc<X0xCrdtTracker>,
    orchestrator: &Orchestrator<X0xCrdtTracker, ConfiguredRunner, Manager>,
) -> anyhow::Result<()> {
    tracker
        .ensure_surfaces()
        .await
        .context("failed to ensure x0xd tracker surfaces")?;
    let _ = orchestrator.reconcile().await;
    let sweep = orchestrator
        .sweep_orphans()
        .await
        .context("orphan workspace sweep failed")?;
    info!(
        preserved = sweep.preserved_count(),
        quarantined = sweep.quarantined_count(),
        refused = sweep.refused_count(),
        "orphan workspace sweep finished before poll loop"
    );
    Ok(())
}

fn build_worker_discovery(
    workflow: &config::WorkflowConfig,
    agent_id: AgentId,
    signing_client: Arc<X0xdClient>,
    local_worker_card: x0x_symphony_core::WorkerCard,
) -> anyhow::Result<Arc<workers::WorkerDiscovery>> {
    let worker_signing_client: Arc<dyn SigningClient> = signing_client.clone();
    let worker_key_resolver: Arc<dyn TrustedKeyResolver> = signing_client;
    let worker_discovery = Arc::new(
        workers::WorkerDiscovery::new(
            agent_id,
            worker_signing_client,
            worker_key_resolver,
            workflow.signing.x0xd_url.clone(),
            x0xd_api_token(),
            local_worker_card,
            workflow.workers.publish_enabled,
        )
        .context("failed to configure worker gossip discovery")?,
    );
    Ok(worker_discovery)
}

fn spawn_worker_load_updater(
    worker_discovery: Arc<workers::WorkerDiscovery>,
    orchestrator: Arc<Orchestrator<X0xCrdtTracker, ConfiguredRunner, Manager>>,
) {
    let _load_updater = tokio::spawn(async move {
        loop {
            worker_discovery.set_current_load(orchestrator.current_load());
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
}

fn spawn_proof_reaper(
    tracker: Arc<X0xCrdtTracker>,
    orchestrator: Arc<Orchestrator<X0xCrdtTracker, ConfiguredRunner, Manager>>,
    proofs_dir: PathBuf,
) {
    let retention = orchestrator.retention_policy();
    let _proof_reaper = tokio::spawn(async move {
        loop {
            run_proof_reaper_scan(&tracker, &orchestrator, &proofs_dir).await;
            tokio::time::sleep(retention.reap_interval).await;
        }
    });
}

async fn run_proof_reaper_scan(
    tracker: &X0xCrdtTracker,
    orchestrator: &Orchestrator<X0xCrdtTracker, ConfiguredRunner, Manager>,
    proofs_dir: &Path,
) {
    let retention = orchestrator.retention_policy();
    let active_issue_ids = match proof_reaper_active_issue_ids(tracker, orchestrator).await {
        Ok(active_issue_ids) => active_issue_ids,
        Err(source) => {
            warn!(%source, "skipping proof reaper scan; active issue set unavailable");
            return;
        }
    };
    let clock = SystemClock;
    let report = reap_old_proofs(
        proofs_dir,
        clock.now(),
        retention.proofs_days,
        &active_issue_ids,
    )
    .await;
    info!(
        scanned = report.scanned,
        reaped = report.reaped,
        skipped_active = report.skipped_active,
        errors = report.errors,
        "proof reaper scan completed"
    );
}

async fn proof_reaper_active_issue_ids(
    tracker: &X0xCrdtTracker,
    orchestrator: &Orchestrator<X0xCrdtTracker, ConfiguredRunner, Manager>,
) -> anyhow::Result<BTreeSet<IssueId>> {
    let issues = tracker
        .list_issues()
        .await
        .context("failed to list issues for proof reaper active set")?;
    // Tracker state protects every visible in-progress issue, while the local
    // in-flight set closes the race between a local claim and tracker visibility.
    let mut active = orchestrator.in_flight_issue_ids();
    active.extend(
        issues
            .into_iter()
            .filter(|issue| issue.state.as_str() == "in_progress")
            .map(|issue| issue.id),
    );
    Ok(active)
}

fn local_worker_card_template(
    workflow: &config::WorkflowConfig,
    runner: &ConfiguredRunner,
    agent_id: AgentId,
) -> x0x_symphony_core::WorkerCard {
    let capabilities = configured_or_default_capabilities(workflow, runner);
    let sandbox_levels = configured_or_default_sandbox_levels(workflow, runner);
    let runner_presets = configured_or_default_runner_presets(workflow, runner);
    let max_load = u32::try_from(workflow.agent.max_concurrent_agents).unwrap_or(u32::MAX);
    workers::local_worker_card_template(
        agent_id,
        workflow.workers.ttl_seconds,
        capabilities,
        sandbox_levels,
        runner_presets,
        max_load,
    )
}

fn configured_or_default_capabilities(
    workflow: &config::WorkflowConfig,
    runner: &ConfiguredRunner,
) -> Vec<String> {
    if !workflow.workers.capabilities.is_empty() {
        return workflow.workers.capabilities.clone();
    }
    runner.capability_labels()
}

fn configured_or_default_sandbox_levels(
    workflow: &config::WorkflowConfig,
    runner: &ConfiguredRunner,
) -> Vec<String> {
    if !workflow.workers.sandbox_levels.is_empty() {
        return workflow.workers.sandbox_levels.clone();
    }
    vec![runner.sandbox_level()]
}

fn configured_or_default_runner_presets(
    workflow: &config::WorkflowConfig,
    runner: &ConfiguredRunner,
) -> Vec<String> {
    if !workflow.workers.runner_presets.is_empty() {
        return workflow.workers.runner_presets.clone();
    }
    vec![runner.preset()]
}

fn x0xd_api_token() -> Option<String> {
    env::var("X0X_API_TOKEN")
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn workflow_root(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

/// Load the workflow config and surface its non-fatal validation warnings
/// (e.g. `network_dispatch=off` without required signing) loudly at startup.
fn load_workflow_logging_warnings(config_path: &Path) -> anyhow::Result<config::WorkflowConfig> {
    let workflow = config::WorkflowConfig::load(config_path)?;
    for warning in &workflow.warnings {
        warn!(%warning, "workflow configuration warning");
    }
    Ok(workflow)
}

fn spawn_dispatch_event_forwarder(
    mut dispatch_events_rx: broadcast::Receiver<DispatchEvent>,
    events_tx: broadcast::Sender<api::EventNotice>,
) {
    let _forwarder = tokio::spawn(async move {
        loop {
            match dispatch_events_rx.recv().await {
                Ok(event) => {
                    let notice = dispatch_event_notice(event);
                    let _send_result = events_tx.send(notice);
                }
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    warn!(skipped, "dispatch event forwarder lagged");
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    });
}

fn dispatch_event_notice(event: DispatchEvent) -> api::EventNotice {
    match event {
        DispatchEvent::ApprovalRequested {
            issue_id,
            signer_agent_id,
        } => api::EventNotice::new(
            "approval_requested",
            json!({
                "issue_id": issue_id.as_str(),
                "signer_agent_id": signer_agent_id.as_str(),
            })
            .to_string(),
        ),
        DispatchEvent::ApprovalExpired { issue_id } => api::EventNotice::new(
            "approval_expired",
            json!({ "issue_id": issue_id.as_str() }).to_string(),
        ),
    }
}

fn init_tracing() {
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .finish();
    let _set_result = tracing::subscriber::set_global_default(subscriber);
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        let ctrl_c = async {
            if let Err(source) = tokio::signal::ctrl_c().await {
                error!(%source, "failed to install ctrl-c handler");
            }
        };
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! {
                    () = ctrl_c => {}
                    _ = terminate.recv() => {}
                }
            }
            Err(source) => {
                error!(%source, "failed to install SIGTERM handler; waiting for ctrl-c only");
                ctrl_c.await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        if let Err(source) = tokio::signal::ctrl_c().await {
            error!(%source, "failed to install ctrl-c handler");
        }
    }
}
