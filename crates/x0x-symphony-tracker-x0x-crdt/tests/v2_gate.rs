//! WP-B gate tests: consume-then-execute over an in-memory daemon double
//! (the v2 analogue of v0.1.3's mock-crypto orchestrator gate tests).
//!
//! The double honors the append-only contract (PUT to an existing key →
//! 409) and supports staging "concurrently arriving" peer records that
//! become visible only after the local consume is written — the live
//! partition-heal race, deterministically reproduced.

use std::{collections::BTreeMap, error::Error, sync::Arc};

use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use reqwest::StatusCode;
use saorsa_pqc::{MlDsa65, MlDsaOperations, MlDsaSecretKey};
use tokio::sync::{Mutex, Notify};
use x0x_symphony_core::sha256_hex;
use x0x_symphony_signing::{AgentInfo, SignResponse, SigningClient, SigningError, VerifyOutcome};
use x0x_symphony_tracker_x0x_crdt::v2::events::GenesisPolicy;
use x0x_symphony_tracker_x0x_crdt::{
    client::{ClientError, KvKeyEntry, KvValue, StoreCreateOutcome, StoreDetailEntry},
    v2::{
        events::{
            approval_key, event_key, event_store_topic, slot_store_topic, APPROVAL_CONTEXT_V2,
            APPROVAL_KEY_PREFIX, CARD_SELF_KEY, CONSUME_KEY_PREFIX, EVENT_KEY_PREFIX,
            GENESIS_CONTEXT_V2, GENESIS_KEY, HANDOFF_KEY_PREFIX, TRANSITION_CONTEXT_V2,
        },
        fold_v2,
        gate::build_claim_transition,
        identity::{assemble_external_dst, derive_agent_id_hex},
        ApprovalEventV2, ApprovalVerdictV2, ConsumeEventV2, EventEnvelope, FoldOutput,
        GenesisManifestV2, HandoffEventV2, IssueStatusV2, OwnEventStore, StorePolicyMode,
        TransitionEventV2, TransitionKind, V2ApprovalGate, V2GateConfig, V2GateDecision,
        V2StoreApi, V2StoreError, V2StoreManager, V2_SCHEMA,
    },
};

type TestResult<T = ()> = std::result::Result<T, Box<dyn Error>>;

fn err(msg: impl Into<String>) -> Box<dyn Error> {
    Box::new(std::io::Error::other(msg.into()))
}

// ---------------------------------------------------------------------------
// Signing fixtures
// ---------------------------------------------------------------------------

struct Author {
    id: String,
    pk: Vec<u8>,
    sk: MlDsaSecretKey,
}

impl Author {
    fn generate() -> TestResult<Self> {
        let (pk, sk) = MlDsa65::new().generate_keypair()?;
        let pk = pk.as_bytes().to_vec();
        Ok(Self {
            id: derive_agent_id_hex(&pk),
            pk,
            sk,
        })
    }

    fn sign_envelope(&self, context: &str, payload: &[u8]) -> TestResult<EventEnvelope> {
        let canonical = assemble_external_dst(context, payload);
        let sig = MlDsa65::new().sign(&self.sk, &canonical)?;
        Ok(EventEnvelope {
            schema: V2_SCHEMA,
            context: context.to_owned(),
            algorithm: "x0x.agent-sign.v2.ml-dsa-65".to_owned(),
            payload_b64: BASE64.encode(payload),
            public_key_b64: BASE64.encode(&self.pk),
            signature_b64: BASE64.encode(sig.as_bytes()),
            signer_agent_id: self.id.clone(),
        })
    }
}

/// `SigningClient` backed by a local ML-DSA-65 keypair (the mock-crypto
/// pattern: real signatures, no daemon).
struct LocalSigner {
    author: Arc<Author>,
}

#[async_trait]
impl SigningClient for LocalSigner {
    async fn sign(
        &self,
        context: &str,
        payload: &[u8],
    ) -> std::result::Result<SignResponse, SigningError> {
        let canonical = assemble_external_dst(context, payload);
        let sig = MlDsa65::new()
            .sign(&self.author.sk, &canonical)
            .map_err(|e| SigningError::InvalidResponse(format!("{e}")))?;
        Ok(SignResponse {
            agent_id: self.author.id.clone(),
            public_key_b64: BASE64.encode(&self.author.pk),
            signature_b64: BASE64.encode(sig.as_bytes()),
            algorithm: "x0x.agent-sign.v2.ml-dsa-65".to_owned(),
            context: context.to_owned(),
        })
    }

    async fn verify(
        &self,
        _context: &str,
        _payload: &[u8],
        _signature: &[u8],
        _public_key: &[u8],
    ) -> std::result::Result<VerifyOutcome, SigningError> {
        Ok(VerifyOutcome::Valid)
    }

    async fn agent_identity(&self) -> std::result::Result<AgentInfo, SigningError> {
        Ok(AgentInfo {
            agent_id: self.author.id.clone(),
        })
    }
}

// ---------------------------------------------------------------------------
// In-memory daemon double
// ---------------------------------------------------------------------------

/// The two PUTs of an append.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Write {
    /// The claim of the `author_seq`, in the slot store.
    Slot,
    /// The record itself, in the event store.
    Record,
}

/// What the process leaves of the PUT during which it dies.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CrashPoint {
    /// Nothing reached the store (yet).
    Unwritten,
    /// Only the first half of the envelope bytes reached the store.
    Torn,
    /// The whole record is durable, but the process never learnt so.
    Durable,
}

#[derive(Default)]
struct MockDaemon {
    kv: Mutex<BTreeMap<(String, String), Vec<u8>>>,
    /// Daemon-anchored owner per store topic — the double mocks the
    /// anchoring NEGOTIATION (create anchors to the local agent, join
    /// anchors to the expected owner), never blessing topics by name.
    anchors: Mutex<BTreeMap<String, String>>,
    /// The daemon's local agent identity (owner of created stores).
    local_agent: Mutex<Option<String>>,
    /// Records that become visible only after the first consume (`cs-*`)
    /// write — simulates a partition healing right as we consume.
    staged: Mutex<Vec<(String, String, Vec<u8>)>>,
    /// The next PUT of this kind stops here: it leaves what the crash point says and
    /// never returns, so its caller can only be dropped.
    crash_next_put: Mutex<Option<(Write, CrashPoint)>>,
    /// The PUT that the crash left unwritten: it is still on its way.
    late_put: Mutex<Option<(String, String, Vec<u8>)>>,
    /// The late PUT arrives just before the next one.
    late_put_lands_next: Mutex<bool>,
    crashed: Notify,
}

impl MockDaemon {
    /// A new double that has the persisted state of this one, and no more.
    async fn restarted(&self) -> Self {
        Self {
            kv: Mutex::new(self.kv.lock().await.clone()),
            anchors: Mutex::new(self.anchors.lock().await.clone()),
            local_agent: Mutex::new(self.local_agent.lock().await.clone()),
            late_put: Mutex::new(self.late_put.lock().await.clone()),
            ..Self::default()
        }
    }

    async fn set_local_agent(&self, agent: &str) {
        *self.local_agent.lock().await = Some(agent.to_owned());
    }

    /// Anchor `topic` to `owner`, as the daemon would after a network
    /// ownership lookup (used when a peer store's records are seeded
    /// directly instead of arriving through a join).
    async fn anchor(&self, topic: &str, owner: &str) {
        self.anchors
            .lock()
            .await
            .insert(topic.to_owned(), owner.to_owned());
    }

    async fn seed(&self, topic: &str, key: &str, value: Vec<u8>) {
        self.kv
            .lock()
            .await
            .insert((topic.to_owned(), key.to_owned()), value);
    }

    async fn stage(&self, topic: &str, key: &str, value: Vec<u8>) {
        self.staged
            .lock()
            .await
            .push((topic.to_owned(), key.to_owned(), value));
    }

    async fn count_keys_with_prefix(&self, topic: &str, prefix: &str) -> usize {
        self.kv
            .lock()
            .await
            .keys()
            .filter(|(t, k)| t == topic && k.starts_with(prefix))
            .count()
    }
}

#[async_trait]
impl V2StoreApi for MockDaemon {
    async fn create_kv_store_with_policy(
        &self,
        _name: &str,
        topic: &str,
        policy: Option<&str>,
    ) -> std::result::Result<StoreCreateOutcome, ClientError> {
        if let Some(agent) = self.local_agent.lock().await.clone() {
            self.anchors
                .lock()
                .await
                .entry(topic.to_owned())
                .or_insert(agent);
        }
        Ok(StoreCreateOutcome {
            id: topic.to_owned(),
            policy: policy.map(str::to_owned),
        })
    }

    async fn join_kv_store(
        &self,
        topic: &str,
        expected_owner: &str,
    ) -> std::result::Result<(), ClientError> {
        let mut anchors = self.anchors.lock().await;
        match anchors.get(topic) {
            Some(owner) if owner != expected_owner => Err(ClientError::Http {
                status: StatusCode::UNPROCESSABLE_ENTITY,
                body: format!("expected owner mismatch: anchored to {owner}"),
            }),
            Some(_) => Ok(()),
            None => {
                anchors.insert(topic.to_owned(), expected_owner.to_owned());
                Ok(())
            }
        }
    }

    async fn kv_store_detail(
        &self,
        topic: &str,
    ) -> std::result::Result<Option<StoreDetailEntry>, ClientError> {
        let owner = self.anchors.lock().await.get(topic).cloned();
        Ok(owner.map(|owner| StoreDetailEntry {
            id: topic.to_owned(),
            owner: Some(owner),
            policy: Some("append_only".to_owned()),
        }))
    }

    async fn list_kv_keys(&self, topic: &str) -> std::result::Result<Vec<KvKeyEntry>, ClientError> {
        let kv = self.kv.lock().await;
        Ok(kv
            .keys()
            .filter(|(t, _)| t == topic)
            .map(|(_, key)| KvKeyEntry {
                key: key.clone(),
                content_type: None,
                content_hash: None,
                size: 0,
                updated_at: None,
            })
            .collect())
    }

    async fn get_kv(
        &self,
        topic: &str,
        key: &str,
    ) -> std::result::Result<Option<KvValue>, ClientError> {
        let kv = self.kv.lock().await;
        Ok(kv
            .get(&(topic.to_owned(), key.to_owned()))
            .map(|value| KvValue {
                key: key.to_owned(),
                value: value.clone(),
                content_type: None,
                content_hash: None,
                created_at: None,
                updated_at: None,
            }))
    }

    async fn put_kv(
        &self,
        topic: &str,
        key: &str,
        value: &[u8],
        _content_type: &str,
    ) -> std::result::Result<(), ClientError> {
        if std::mem::take(&mut *self.late_put_lands_next.lock().await) {
            if let Some((topic, key, value)) = self.late_put.lock().await.take() {
                self.seed(&topic, &key, value).await;
            }
        }
        let write = if topic.starts_with("symphony2-sl-") {
            Write::Slot
        } else {
            Write::Record
        };
        let crash = self
            .crash_next_put
            .lock()
            .await
            .take_if(|(at, _)| *at == write);
        if let Some((_, point)) = crash {
            match point {
                CrashPoint::Unwritten => {
                    *self.late_put.lock().await =
                        Some((topic.to_owned(), key.to_owned(), value.to_vec()));
                }
                CrashPoint::Torn => {
                    self.seed(topic, key, value[..value.len() / 2].to_vec())
                        .await;
                }
                CrashPoint::Durable => self.seed(topic, key, value.to_vec()).await,
            }
            self.crashed.notify_one();
            return std::future::pending().await;
        }
        {
            let mut kv = self.kv.lock().await;
            let entry = (topic.to_owned(), key.to_owned());
            if let Some(existing) = kv.get(&entry) {
                if existing == value {
                    return Ok(());
                }
                // Append-only: another value for the key is refused (WP-X).
                return Err(ClientError::Http {
                    status: StatusCode::CONFLICT,
                    body: "append_only: key exists".to_owned(),
                });
            }
            kv.insert(entry, value.to_vec());
        }
        if key.starts_with("cs-") {
            // Release "concurrently arriving" peer records.
            let staged: Vec<_> = self.staged.lock().await.drain(..).collect();
            let mut kv = self.kv.lock().await;
            for (t, k, v) in staged {
                kv.insert((t, k), v);
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Scenario setup
// ---------------------------------------------------------------------------

/// The four record types that share one author chain.
#[derive(Clone, Copy, Debug)]
enum OwnRecord {
    Transition,
    Approval,
    Consume,
    Handoff,
}

impl OwnRecord {
    const ALL: [Self; 4] = [
        Self::Transition,
        Self::Approval,
        Self::Consume,
        Self::Handoff,
    ];
}

struct GateWorld {
    daemon: Arc<MockDaemon>,
    manager: V2StoreManager,
    me: Arc<Author>,
    creator: Author,
    approver: Author,
    list_uuid: String,
    genesis_hash: String,
    open_hash: String,
    issue_id: String,
    approver_seq: u64,
    approver_prev: String,
}

impl GateWorld {
    /// Build: creator store (card-self + genesis + open i1), approver store
    /// (card-self), own store bound via the manager; roster = all three plus
    /// an optional extra member.
    async fn new(list_uuid: &str, extra_member: Option<&Author>) -> TestResult<Self> {
        let daemon = Arc::new(MockDaemon::default());
        let me = Arc::new(Author::generate()?);
        let creator = Author::generate()?;
        let approver = Author::generate()?;

        let mut roster = vec![creator.id.clone(), me.id.clone(), approver.id.clone()];
        if let Some(extra) = extra_member {
            roster.push(extra.id.clone());
        }
        let manifest = GenesisManifestV2 {
            schema: V2_SCHEMA,
            kind: "genesis".to_owned(),
            list_uuid: list_uuid.to_owned(),
            creator: creator.id.clone(),
            roster,
            policy: GenesisPolicy::default(),
            created_at: 1,
        };
        let genesis_payload = serde_json::to_vec(&manifest)?;
        let genesis_hash = sha256_hex(&genesis_payload);
        let genesis_env = creator.sign_envelope(GENESIS_CONTEXT_V2, &genesis_payload)?;

        let issue_id = "i1".to_owned();
        let open = TransitionEventV2 {
            schema: V2_SCHEMA,
            list_uuid: list_uuid.to_owned(),
            genesis_manifest_hash: genesis_hash.clone(),
            roster_epoch: 0,
            issue_id: issue_id.clone(),
            actor: creator.id.clone(),
            lamport: 1,
            author_seq: 1,
            prev_own_event_hash: genesis_hash.clone(),
            kind: TransitionKind::open("t".to_owned(), "s".to_owned()),
        };
        let open_payload = open.to_signed_bytes().map_err(err)?;
        let open_hash = sha256_hex(&open_payload);
        let open_env = creator.sign_envelope(TRANSITION_CONTEXT_V2, &open_payload)?;

        daemon.set_local_agent(&me.id).await;
        let creator_topic = event_store_topic(list_uuid, &creator.id);
        daemon.anchor(&creator_topic, &creator.id).await;
        daemon
            .seed(&creator_topic, CARD_SELF_KEY, creator.pk.clone())
            .await;
        daemon
            .seed(
                &creator_topic,
                GENESIS_KEY,
                genesis_env.encode().map_err(err)?,
            )
            .await;
        daemon
            .seed(
                &creator_topic,
                &event_key(&issue_id, &open_hash),
                open_env.encode().map_err(err)?,
            )
            .await;

        let approver_topic = event_store_topic(list_uuid, &approver.id);
        daemon.anchor(&approver_topic, &approver.id).await;
        daemon
            .seed(&approver_topic, CARD_SELF_KEY, approver.pk.clone())
            .await;

        Ok(Self {
            manager: Self::manager_over(&daemon, &me),
            daemon,
            me,
            creator,
            approver,
            list_uuid: list_uuid.to_owned(),
            genesis_hash: genesis_hash.clone(),
            open_hash,
            issue_id,
            approver_seq: 0,
            approver_prev: genesis_hash,
        })
    }

    fn manager_over(daemon: &Arc<MockDaemon>, me: &Arc<Author>) -> V2StoreManager {
        V2StoreManager::new(
            Arc::clone(daemon) as Arc<dyn V2StoreApi>,
            Arc::new(LocalSigner {
                author: Arc::clone(me),
            }),
            StorePolicyMode::AppendOnly,
        )
    }

    /// Start again from the persisted bytes: new daemon double, new manager,
    /// own store bound again.
    async fn restart(&mut self) -> TestResult<OwnEventStore> {
        self.daemon = Arc::new(self.daemon.restarted().await);
        self.manager = Self::manager_over(&self.daemon, &self.me);
        Ok(self.manager.ensure_own_store(&self.list_uuid).await?)
    }

    async fn fold(&self) -> TestResult<FoldOutput> {
        let input = self
            .manager
            .read_fold_input(&self.list_uuid, &self.creator.id)
            .await?;
        fold_v2(&input).map_err(|e| err(e.to_string()))
    }

    /// The view that an append starts from.
    async fn view(&self, own: &OwnEventStore) -> TestResult<FoldOutput> {
        Ok(self.manager.append_view(own, &self.creator.id).await?)
    }

    /// A world with one approval and an own claim.
    async fn claimed(list_uuid: &str) -> TestResult<(Self, OwnEventStore, String)> {
        let mut world = Self::new(list_uuid, None).await?;
        let approval = world
            .publish_approval(ApprovalVerdictV2::Approve, 1_000)
            .await?;
        let own = world.setup_own_claim().await?;
        Ok((world, own, approval))
    }

    /// A world with an own claim, in which the process died during one
    /// `write` of an append and was started again.
    async fn crashed(
        record: OwnRecord,
        write: Write,
        point: CrashPoint,
    ) -> TestResult<(Self, OwnEventStore, String)> {
        let (mut world, own, approval) = Self::claimed("gate-crash").await?;
        world
            .crash_append(&own, record, &approval, write, point)
            .await?;
        let own = world.restart().await?;
        Ok((world, own, approval))
    }

    async fn crash_append(
        &self,
        own: &OwnEventStore,
        record: OwnRecord,
        approval: &str,
        write: Write,
        point: CrashPoint,
    ) -> TestResult {
        *self.daemon.crash_next_put.lock().await = Some((write, point));
        tokio::select! {
            done = self.append(own, record, approval, "other") => {
                Err(err(format!("{record:?}, {write:?}: the append outlived the crash: {done:?}")))
            }
            () = self.daemon.crashed.notified() => Ok(()),
        }
    }

    /// The PUT of the dead process arrives. x0xd takes it when its key is
    /// free or holds the same bytes.
    async fn land_late_put(&self, accepted: bool) -> TestResult {
        let (topic, key, value) = self
            .daemon
            .late_put
            .lock()
            .await
            .take()
            .ok_or_else(|| err("no PUT is on its way"))?;
        let landed = self.daemon.put_kv(&topic, &key, &value, "").await;
        assert_eq!(landed.is_ok(), accepted, "{key}: {landed:?}");
        Ok(())
    }

    /// Append one `record` as an own process would: view first.
    async fn append(
        &self,
        own: &OwnEventStore,
        record: OwnRecord,
        approval_event_hash: &str,
        tag: &str,
    ) -> TestResult<String> {
        let out = self.view(own).await?;
        self.append_on(&out, own, record, approval_event_hash, tag)
            .await
    }

    /// Append one `record` at the chain link of `out`. `tag` makes the record
    /// different from any other of its type.
    async fn append_on(
        &self,
        out: &FoldOutput,
        own: &OwnEventStore,
        record: OwnRecord,
        approval_event_hash: &str,
        tag: &str,
    ) -> TestResult<String> {
        let IssueStatusV2::Claimed {
            claim_nonce,
            claim_event_hash,
            ..
        } = out.issues[&self.issue_id].status.clone()
        else {
            return Err(err("the own claim is gone"));
        };
        let (author_seq, prev_own_event_hash) = out.next_chain_link(&own.agent_id);
        let roster_epoch = 0;
        let list_uuid = self.list_uuid.clone();
        let genesis_manifest_hash = self.genesis_hash.clone();
        let issue_id = self.issue_id.clone();
        let actor = own.agent_id.clone();
        let lamport = out.max_admitted_lamport + 1;
        let hash = match record {
            OwnRecord::Transition => {
                let event = TransitionEventV2 {
                    schema: V2_SCHEMA,
                    list_uuid,
                    genesis_manifest_hash,
                    roster_epoch,
                    issue_id: format!("issue-{tag}"),
                    actor,
                    lamport,
                    author_seq,
                    prev_own_event_hash,
                    kind: TransitionKind::open(tag, tag),
                };
                self.manager.append_transition(own, &event).await?
            }
            OwnRecord::Approval => {
                let event = ApprovalEventV2 {
                    schema: V2_SCHEMA,
                    kind: "dispatch_approval".to_owned(),
                    list_uuid,
                    genesis_manifest_hash,
                    roster_epoch,
                    issue_id,
                    open_event_hash: self.open_hash.clone(),
                    actor,
                    lamport,
                    author_seq,
                    prev_own_event_hash,
                    verdict: ApprovalVerdictV2::Approve,
                    entropy: tag.to_owned(),
                    approved_at: 1_000,
                    v1_record_json: String::new(),
                };
                self.manager.append_approval(own, &event).await?
            }
            OwnRecord::Consume => {
                let event = ConsumeEventV2 {
                    schema: V2_SCHEMA,
                    kind: "consume".to_owned(),
                    list_uuid,
                    genesis_manifest_hash,
                    roster_epoch,
                    issue_id,
                    actor,
                    lamport,
                    author_seq,
                    prev_own_event_hash,
                    approval_event_hash: approval_event_hash.to_owned(),
                    approval_payload_sha256: approval_event_hash.to_owned(),
                    approver: self.approver.id.clone(),
                    claim_nonce,
                    claimed_event_hash: claim_event_hash,
                    entropy: tag.to_owned(),
                    v1_record_json: String::new(),
                };
                self.manager.append_consume(own, &event).await?
            }
            OwnRecord::Handoff => {
                let event = HandoffEventV2 {
                    schema: V2_SCHEMA,
                    kind: "handoff".to_owned(),
                    list_uuid,
                    genesis_manifest_hash,
                    roster_epoch,
                    issue_id,
                    actor,
                    lamport,
                    author_seq,
                    prev_own_event_hash,
                    claim_nonce,
                    claimed_event_hash: claim_event_hash,
                    summary: tag.to_owned(),
                    files_changed: vec![],
                    validation: vec![],
                    follow_up: vec![],
                    proofs_dir: None,
                };
                self.manager.append_handoff(own, &event).await?
            }
        };
        Ok(hash)
    }

    /// Every `author_seq` in the own store, sorted, from the raw payloads and
    /// without the fold.
    async fn persisted_author_seqs(&self, own: &OwnEventStore) -> TestResult<Vec<u64>> {
        let stream = self
            .manager
            .read_author_stream(&own.list_uuid, &own.agent_id)
            .await?;
        let mut seqs = Vec::new();
        for record in stream.records {
            let chained = [
                EVENT_KEY_PREFIX,
                APPROVAL_KEY_PREFIX,
                CONSUME_KEY_PREFIX,
                HANDOFF_KEY_PREFIX,
            ]
            .iter()
            .any(|prefix| record.key.starts_with(prefix));
            if !chained {
                continue;
            }
            let envelope = EventEnvelope::decode(&record.value).map_err(err)?;
            let payload: serde_json::Value =
                serde_json::from_slice(&envelope.payload_bytes().map_err(err)?)?;
            seqs.push(
                payload["author_seq"]
                    .as_u64()
                    .ok_or_else(|| err(format!("{} has no author_seq", record.key)))?,
            );
        }
        seqs.sort_unstable();
        Ok(seqs)
    }

    fn approval_event(&mut self, verdict: ApprovalVerdictV2, approved_at: u64) -> ApprovalEventV2 {
        self.approver_seq += 1;
        ApprovalEventV2 {
            schema: V2_SCHEMA,
            kind: "dispatch_approval".to_owned(),
            list_uuid: self.list_uuid.clone(),
            genesis_manifest_hash: self.genesis_hash.clone(),
            roster_epoch: 0,
            issue_id: self.issue_id.clone(),
            open_event_hash: self.open_hash.clone(),
            actor: self.approver.id.clone(),
            lamport: 10 + self.approver_seq,
            author_seq: self.approver_seq,
            prev_own_event_hash: self.approver_prev.clone(),
            verdict,
            entropy: format!("approver-entropy-{}", self.approver_seq),
            approved_at,
            v1_record_json: String::new(),
        }
    }

    /// Sign + seed one approver record and advance the approver chain.
    async fn publish_approval(
        &mut self,
        verdict: ApprovalVerdictV2,
        approved_at: u64,
    ) -> TestResult<String> {
        let event = self.approval_event(verdict, approved_at);
        let payload = event.to_signed_bytes().map_err(err)?;
        let hash = sha256_hex(&payload);
        let envelope = self.approver.sign_envelope(APPROVAL_CONTEXT_V2, &payload)?;
        let topic = event_store_topic(&self.list_uuid, &self.approver.id);
        self.daemon
            .seed(
                &topic,
                &approval_key(&self.issue_id, &hash),
                envelope.encode().map_err(err)?,
            )
            .await;
        self.approver_prev.clone_from(&hash);
        Ok(hash)
    }

    /// Bind the own store and claim the issue through the manager.
    async fn setup_own_claim(
        &self,
    ) -> TestResult<x0x_symphony_tracker_x0x_crdt::v2::OwnEventStore> {
        let own = self.manager.ensure_own_store(&self.list_uuid).await?;
        let input = self
            .manager
            .read_fold_input(&self.list_uuid, &self.creator.id)
            .await?;
        let out = fold_v2(&input).map_err(|e| err(e.to_string()))?;
        let claim = build_claim_transition(&out, &self.list_uuid, &own.agent_id, &self.issue_id);
        self.manager.append_transition(&own, &claim).await?;
        Ok(own)
    }

    fn gate_config() -> V2GateConfig {
        V2GateConfig {
            approval_ttl_secs: 3600,
            settle: std::time::Duration::ZERO,
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn happy_path_consumes_exactly_once() -> TestResult {
    let mut world = GateWorld::new("gate-happy", None).await?;
    let ap_hash = world
        .publish_approval(ApprovalVerdictV2::Approve, 1_000)
        .await?;
    let own = world.setup_own_claim().await?;

    let gate = V2ApprovalGate::new(&world.manager, GateWorld::gate_config());
    let decision = gate
        .evaluate_and_consume(&own, &world.creator.id, &world.issue_id, 1_100, "seed-1")
        .await?;
    let V2GateDecision::Proceed {
        approval_event_hash,
        ..
    } = decision
    else {
        return Err(err(format!("expected Proceed, got {decision:?}")));
    };
    assert_eq!(approval_event_hash, ap_hash);

    // Exactly-once: a second evaluation must NOT re-dispatch.
    let second = gate
        .evaluate_and_consume(&own, &world.creator.id, &world.issue_id, 1_101, "seed-2")
        .await?;
    assert_eq!(second, V2GateDecision::PendingApproval);
    assert_eq!(
        world.daemon.count_keys_with_prefix(&own.topic, "cs-").await,
        1,
        "exactly one durable consume record"
    );
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One deterministic partition-heal narrative.
async fn competing_consume_after_partition_heal_aborts_without_executing() -> TestResult {
    let competitor = Author::generate()?;
    let mut world = GateWorld::new("gate-race", Some(&competitor)).await?;
    let ap_hash = world
        .publish_approval(ApprovalVerdictV2::Approve, 1_000)
        .await?;
    let own = world.setup_own_claim().await?;

    // The competitor — in the other partition — claimed EARLIER: its claim
    // sits at lamport 2 (right after the open at 1), while ours lands at 12
    // (the approval seeded above pushed the local horizon to 11). Its
    // consume sits at lamport 15: after the approval (11) so the approval is
    // admitted by then, and after both claims, so it is fenced by the
    // fold-winning (competitor's) claim. Our consume (13) is unfenced at its
    // position — the competitor's is the effective one once visible.
    let comp_topic = event_store_topic(&world.list_uuid, &competitor.id);
    world.daemon.anchor(&comp_topic, &competitor.id).await;
    let comp_claim = TransitionEventV2 {
        schema: V2_SCHEMA,
        list_uuid: world.list_uuid.clone(),
        genesis_manifest_hash: world.genesis_hash.clone(),
        roster_epoch: 0,
        issue_id: world.issue_id.clone(),
        actor: competitor.id.clone(),
        lamport: 2,
        author_seq: 1,
        prev_own_event_hash: world.genesis_hash.clone(),
        kind: TransitionKind::Claim {
            claim_nonce: "nonce-comp".to_owned(),
        },
    };
    let claim_payload = comp_claim.to_signed_bytes().map_err(err)?;
    let comp_claim_hash = sha256_hex(&claim_payload);
    let claim_env = competitor.sign_envelope(TRANSITION_CONTEXT_V2, &claim_payload)?;

    let comp_consume = x0x_symphony_tracker_x0x_crdt::v2::ConsumeEventV2 {
        schema: V2_SCHEMA,
        kind: "consume".to_owned(),
        list_uuid: world.list_uuid.clone(),
        genesis_manifest_hash: world.genesis_hash.clone(),
        roster_epoch: 0,
        issue_id: world.issue_id.clone(),
        actor: competitor.id.clone(),
        lamport: 15,
        author_seq: 2,
        prev_own_event_hash: comp_claim_hash.clone(),
        approval_event_hash: ap_hash.clone(),
        approval_payload_sha256: ap_hash.clone(),
        approver: world.approver.id.clone(),
        claim_nonce: "nonce-comp".to_owned(),
        claimed_event_hash: comp_claim_hash.clone(),
        entropy: "comp-entropy".to_owned(),
        v1_record_json: String::new(),
    };
    let consume_payload = comp_consume.to_signed_bytes().map_err(err)?;
    let comp_consume_hash = sha256_hex(&consume_payload);
    let consume_env = competitor.sign_envelope(
        x0x_symphony_tracker_x0x_crdt::v2::events::CONSUME_CONTEXT_V2,
        &consume_payload,
    )?;

    // Stage: card-self + claim + consume become visible only after OUR
    // consume is written (partition heals mid-gate).
    world
        .daemon
        .stage(&comp_topic, CARD_SELF_KEY, competitor.pk.clone())
        .await;
    world
        .daemon
        .stage(
            &comp_topic,
            &event_key(&world.issue_id, &comp_claim_hash),
            claim_env.encode().map_err(err)?,
        )
        .await;
    world
        .daemon
        .stage(
            &comp_topic,
            &x0x_symphony_tracker_x0x_crdt::v2::events::consume_key(
                &world.issue_id,
                &comp_consume_hash,
            ),
            consume_env.encode().map_err(err)?,
        )
        .await;

    let gate = V2ApprovalGate::new(&world.manager, GateWorld::gate_config());
    let decision = gate
        .evaluate_and_consume(&own, &world.creator.id, &world.issue_id, 1_100, "seed-1")
        .await?;
    match decision {
        V2GateDecision::AbortCompetingConsume {
            approval_event_hash,
            winner_author,
            winner_event_hash,
        } => {
            assert_eq!(approval_event_hash, ap_hash);
            assert_eq!(winner_author, competitor.id);
            assert_eq!(winner_event_hash, comp_consume_hash);
        }
        other => {
            return Err(err(format!(
                "expected AbortCompetingConsume, got {other:?}"
            )))
        }
    }

    // The final fold agrees: competitor's consume effective, ours losing.
    let input = world
        .manager
        .read_fold_input(&world.list_uuid, &world.creator.id)
        .await?;
    let out = fold_v2(&input).map_err(|e| err(e.to_string()))?;
    let effective = out
        .effective_consumes
        .get(&ap_hash)
        .ok_or_else(|| err("no effective consume"))?;
    assert_eq!(effective.consume.actor, competitor.id);
    assert_eq!(out.losing_consumes.len(), 1);
    assert_eq!(out.losing_consumes[0].author, own.agent_id);
    Ok(())
}

#[tokio::test]
async fn crash_after_consume_recovers_via_reapproval() -> TestResult {
    let mut world = GateWorld::new("gate-crash", None).await?;
    let first_ap = world
        .publish_approval(ApprovalVerdictV2::Approve, 1_000)
        .await?;
    let own = world.setup_own_claim().await?;

    let gate = V2ApprovalGate::new(&world.manager, GateWorld::gate_config());
    let first = gate
        .evaluate_and_consume(&own, &world.creator.id, &world.issue_id, 1_100, "seed-1")
        .await?;
    assert!(matches!(first, V2GateDecision::Proceed { .. }));
    // CRASH here: the approval is spent, nothing executed (fail toward
    // zero). Re-evaluation must NOT grant a second execution...
    let after_crash = gate
        .evaluate_and_consume(&own, &world.creator.id, &world.issue_id, 1_101, "seed-2")
        .await?;
    assert_eq!(after_crash, V2GateDecision::PendingApproval);

    // ...until the operator re-approves.
    let second_ap = world
        .publish_approval(ApprovalVerdictV2::Approve, 1_200)
        .await?;
    let gate = V2ApprovalGate::new(&world.manager, GateWorld::gate_config());
    let recovered = gate
        .evaluate_and_consume(&own, &world.creator.id, &world.issue_id, 1_300, "seed-3")
        .await?;
    let V2GateDecision::Proceed {
        approval_event_hash,
        ..
    } = recovered
    else {
        return Err(err(format!("expected Proceed, got {recovered:?}")));
    };
    assert_eq!(approval_event_hash, second_ap);
    assert_ne!(second_ap, first_ap);

    // One effective consume per approval, ever.
    let input = world
        .manager
        .read_fold_input(&world.list_uuid, &world.creator.id)
        .await?;
    let out = fold_v2(&input).map_err(|e| err(e.to_string()))?;
    assert_eq!(out.effective_consumes.len(), 2);
    assert!(out.effective_consumes.contains_key(&first_ap));
    assert!(out.effective_consumes.contains_key(&second_ap));
    assert!(out.losing_consumes.is_empty());
    Ok(())
}

#[tokio::test]
async fn expired_approval_folds_but_gate_refuses() -> TestResult {
    let mut world = GateWorld::new("gate-ttl", None).await?;
    world
        .publish_approval(ApprovalVerdictV2::Approve, 1_000)
        .await?;
    let own = world.setup_own_claim().await?;

    // TTL 3600, approved at 1_000, now 10_000 → expired at the gate.
    let gate = V2ApprovalGate::new(&world.manager, GateWorld::gate_config());
    let decision = gate
        .evaluate_and_consume(&own, &world.creator.id, &world.issue_id, 10_000, "seed-1")
        .await?;
    assert_eq!(decision, V2GateDecision::PendingApproval);

    // C3: the expired approval still folds and is still unconsumed.
    let input = world
        .manager
        .read_fold_input(&world.list_uuid, &world.creator.id)
        .await?;
    let out = fold_v2(&input).map_err(|e| err(e.to_string()))?;
    assert_eq!(out.approvals.len(), 1);
    assert_eq!(out.unconsumed_approvals(&world.issue_id).len(), 1);
    assert!(out.effective_consumes.is_empty());
    Ok(())
}

#[tokio::test]
async fn denial_blocks_and_non_winner_cannot_consume() -> TestResult {
    let mut world = GateWorld::new("gate-deny", None).await?;
    world
        .publish_approval(ApprovalVerdictV2::Approve, 1_000)
        .await?;
    world
        .publish_approval(ApprovalVerdictV2::Deny, 1_001)
        .await?;
    let own = world.setup_own_claim().await?;

    let gate = V2ApprovalGate::new(&world.manager, GateWorld::gate_config());
    let decision = gate
        .evaluate_and_consume(&own, &world.creator.id, &world.issue_id, 1_100, "seed-1")
        .await?;
    assert_eq!(decision, V2GateDecision::Denied);

    // Without a claim at all (fresh world), the gate refuses to consume.
    let mut world2 = GateWorld::new("gate-nowin", None).await?;
    world2
        .publish_approval(ApprovalVerdictV2::Approve, 1_000)
        .await?;
    let own2 = world2.manager.ensure_own_store(&world2.list_uuid).await?;
    let gate2 = V2ApprovalGate::new(&world2.manager, GateWorld::gate_config());
    let decision2 = gate2
        .evaluate_and_consume(&own2, &world2.creator.id, &world2.issue_id, 1_100, "seed-1")
        .await?;
    assert_eq!(decision2, V2GateDecision::NotClaimWinner);
    Ok(())
}

/// F2 (issue #12), the deterministic twin of the live SIGKILL test: the
/// process dies while it appends and everything in memory is lost. Its PUT
/// may have arrived, may never arrive, or arrives after the new process has
/// appended. For each record type, each of the two writes of an append and
/// each of these, no `author_seq` may be in the store twice.
#[tokio::test]
async fn crash_during_append_never_reuses_an_author_seq() -> TestResult {
    for record in OwnRecord::ALL {
        // (PUT during which it dies, what that leaves, lands late, next author_seq)
        for (write, point, lands_late, next_seq) in [
            (Write::Slot, CrashPoint::Unwritten, false, 2),
            (Write::Slot, CrashPoint::Unwritten, true, 2),
            (Write::Slot, CrashPoint::Durable, false, 3),
            (Write::Record, CrashPoint::Unwritten, false, 3),
            (Write::Record, CrashPoint::Unwritten, true, 3),
            (Write::Record, CrashPoint::Durable, false, 3),
        ] {
            let case = format!("{record:?}, {write:?} {point:?}, late: {lands_late}");
            let (world, own, approval) = GateWorld::crashed(record, write, point).await?;

            let (link_seq, _) = world.view(&own).await?.next_chain_link(&own.agent_id);
            assert_eq!(link_seq, next_seq, "{case}: recovered author_seq");
            world.append(&own, record, &approval, "retry").await?;
            if lands_late {
                world.land_late_put(write == Write::Record).await?;
            }
            let last = world.append(&own, record, &approval, "next").await?;

            let expected: Vec<u64> = (1..=next_seq + 1).collect();
            assert_eq!(
                world.persisted_author_seqs(&own).await?,
                expected,
                "{case}: persisted author_seqs"
            );
            let out = world.fold().await?;
            assert!(out.forks.is_empty(), "{case}: {:?}", out.forks);
            assert!(out.held_back.is_empty(), "{case}: {:?}", out.held_back);
            assert!(out.rejections.is_empty(), "{case}: {:?}", out.rejections);
            assert_eq!(
                out.next_chain_link(&own.agent_id),
                (next_seq + 2, last),
                "{case}: the chain ends at the last append"
            );
        }
    }
    Ok(())
}

/// The late PUT arrives between this append's look at the slot and its PUT.
#[tokio::test]
async fn a_slot_that_is_taken_at_the_last_moment_is_taken() -> TestResult {
    for record in OwnRecord::ALL {
        let (world, own, approval) =
            GateWorld::crashed(record, Write::Slot, CrashPoint::Unwritten).await?;
        *world.daemon.late_put_lands_next.lock().await = true;
        let lost = world.append(&own, record, &approval, "mine").await;
        assert!(
            matches!(
                lost.as_ref().err().and_then(|e| e.downcast_ref()),
                Some(V2StoreError::SeqTaken { author_seq: 2, .. })
            ),
            "{record:?}: {lost:?}"
        );
        world.append(&own, record, &approval, "mine").await?;
        assert_eq!(world.persisted_author_seqs(&own).await?, [1, 2, 3]);
        assert!(world.fold().await?.held_back.is_empty(), "{record:?}");
    }
    Ok(())
}

#[tokio::test]
async fn the_gate_first_finishes_an_append_that_was_cut_short() -> TestResult {
    let (world, own, approval) =
        GateWorld::crashed(OwnRecord::Transition, Write::Record, CrashPoint::Unwritten).await?;
    let decision = V2ApprovalGate::new(&world.manager, GateWorld::gate_config())
        .evaluate_and_consume(&own, &world.creator.id, &world.issue_id, 1_100, "seed")
        .await?;
    assert!(
        matches!(&decision, V2GateDecision::Proceed { approval_event_hash, .. }
            if *approval_event_hash == approval),
        "{decision:?}"
    );
    assert_eq!(world.persisted_author_seqs(&own).await?, [1, 2, 3]);
    Ok(())
}

/// x0xd never stores half a value. If it is there all the same, the number
/// cannot be given out again, so the append says so and writes nothing.
#[tokio::test]
async fn half_a_record_stops_the_chain_loudly() -> TestResult {
    for record in OwnRecord::ALL {
        for write in [Write::Slot, Write::Record] {
            let case = format!("{record:?}, {write:?}");
            let (world, own, approval) =
                GateWorld::crashed(record, write, CrashPoint::Torn).await?;
            let before = world.daemon.kv.lock().await.clone();
            for _attempt in 0..2 {
                let refused = world.append(&own, record, &approval, "retry").await;
                assert!(refused.is_err(), "{case}: {refused:?}");
            }
            assert_eq!(*world.daemon.kv.lock().await, before, "{case}");
        }
    }
    Ok(())
}

/// The other append gets the number after this one has read the list. This one
/// is told so, whatever state the other is in, and works after a new read.
#[tokio::test]
async fn an_append_that_loses_its_number_says_so_and_finishes_the_other() -> TestResult {
    for record in OwnRecord::ALL {
        for other_finished in [false, true] {
            let case = format!("{record:?}, other finished: {other_finished}");
            let (world, own, approval) = GateWorld::claimed("gate-lost").await?;
            let view = world.view(&own).await?;
            if other_finished {
                world.append(&own, record, &approval, "other").await?;
            } else {
                world
                    .crash_append(
                        &own,
                        record,
                        &approval,
                        Write::Record,
                        CrashPoint::Unwritten,
                    )
                    .await?;
            }

            // Another record, and the very same one: both are too late. Two
            // processes must never both act on one consume.
            for tag in ["mine", "other"] {
                let lost = world.append_on(&view, &own, record, &approval, tag).await;
                let taken = lost.as_ref().err().and_then(|e| e.downcast_ref());
                assert!(
                    matches!(taken, Some(V2StoreError::SeqTaken { author_seq: 2, .. })),
                    "{case}, {tag}: {lost:?}"
                );
                assert!(taken.is_some_and(V2StoreError::is_unavailable), "{case}");
                assert_eq!(world.persisted_author_seqs(&own).await?, [1, 2], "{case}");
            }

            world.append(&own, record, &approval, "mine").await?;
            assert_eq!(
                world.persisted_author_seqs(&own).await?,
                [1, 2, 3],
                "{case}"
            );
            assert!(world.fold().await?.held_back.is_empty(), "{case}");
        }
    }
    Ok(())
}

/// Records from before the slot store have no slot. When one of them is not
/// admitted, an append after it would never be admitted either.
#[tokio::test]
async fn an_append_after_an_own_record_that_is_not_admitted_is_refused() -> TestResult {
    // (author_seq, lamport above the last one, roster epoch) of the old records:
    // a fork, a gap, a lamport too high, an epoch that has not arrived yet
    for old in [
        [(2, 1, 0), (2, 2, 0)].as_slice(),
        &[(3, 1, 0)],
        &[(2, 1_000, 0)],
        &[(2, 1, 1)],
    ] {
        let (world, own, approval) = GateWorld::claimed("gate-held").await?;
        let view = world.view(&own).await?;
        for (author_seq, ahead, roster_epoch) in old {
            let event = TransitionEventV2 {
                schema: V2_SCHEMA,
                list_uuid: world.list_uuid.clone(),
                genesis_manifest_hash: world.genesis_hash.clone(),
                roster_epoch: *roster_epoch,
                issue_id: "old".to_owned(),
                actor: own.agent_id.clone(),
                lamport: view.max_admitted_lamport + ahead,
                author_seq: *author_seq,
                prev_own_event_hash: view.next_chain_link(&own.agent_id).1,
                kind: TransitionKind::open("old", "old"),
            };
            let payload = event.to_signed_bytes().map_err(err)?;
            let envelope = world.me.sign_envelope(TRANSITION_CONTEXT_V2, &payload)?;
            let key = event_key("old", &sha256_hex(&payload));
            world
                .daemon
                .seed(&own.topic, &key, envelope.encode().map_err(err)?)
                .await;
        }
        let before = world.daemon.kv.lock().await.clone();
        let refused = world
            .append(&own, OwnRecord::Transition, &approval, "after")
            .await;
        let reason = refused.as_ref().err().and_then(|e| e.downcast_ref());
        let first = old[0].0;
        assert!(
            matches!(reason, Some(V2StoreError::NotAdmitted { author_seq, .. }) if *author_seq == first),
            "{old:?}: {refused:?}"
        );
        assert_eq!(*world.daemon.kv.lock().await, before, "{old:?}");
    }
    Ok(())
}

/// The slot store is only worth something if x0xd says that it is ours.
#[tokio::test]
async fn a_slot_store_of_somebody_else_is_refused() -> TestResult {
    let world = GateWorld::new("gate-slots", None).await?;
    let slots = slot_store_topic(&world.list_uuid, &world.me.id);
    world.daemon.anchor(&slots, &world.creator.id).await;
    let refused = world.manager.ensure_own_store(&world.list_uuid).await;
    assert!(
        matches!(&refused, Err(V2StoreError::AnchorMismatch { topic, .. }) if *topic == slots),
        "{refused:?}"
    );
    Ok(())
}

/// A record of an author who is not on the roster is never admitted. It must
/// not take a number, which would be missing if the author came back.
#[tokio::test]
async fn an_author_off_the_roster_takes_no_number() -> TestResult {
    let mut world = GateWorld::new("gate-off", None).await?;
    world.me = Arc::new(Author::generate()?);
    world.daemon.set_local_agent(&world.me.id).await;
    let own = world.restart().await?;
    let refused = world.manager.append_view(&own, &world.creator.id).await;
    assert!(
        matches!(&refused, Err(V2StoreError::Invalid(why)) if why.contains("roster")),
        "{refused:?}"
    );
    Ok(())
}
