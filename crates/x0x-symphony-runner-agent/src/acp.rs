//! The client side of the Agent Client Protocol, as far as a runner needs it.
//!
//! The agent gets no file or terminal access through the client: it works with
//! its own tools, inside the sandbox.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use serde_json::{json, Value};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    time::timeout,
};
use x0x_symphony_core::{TurnStatus, UsageReport};

use crate::{
    gateway::name_models,
    output::{Lines, Tail},
    permission::{Decider, Decision, PermissionRequest},
    session::Record,
    Error, Result,
};

const DECISION_LIMIT: Duration = Duration::from_mins(2);
const MOST_REFUSALS: u32 = 25;
const MOST_CALLS: usize = 4096;
const AUTH_REQUIRED: i64 = -32000;

pub(crate) struct Acp<R, W> {
    lines: Lines<R>,
    input: W,
    next_id: u64,
    session_id: String,
    /// The kind each tool call announced, for requests that leave it out.
    kinds: BTreeMap<String, String>,
}

/// How a turn ended.
#[derive(Debug)]
pub(crate) struct TurnEnd {
    pub(crate) status: TurnStatus,
    pub(crate) summary: String,
    pub(crate) usage: UsageReport,
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> Acp<R, W> {
    /// Open a session, with `model` if the agent has to be asked for one.
    pub(crate) async fn connect(
        output: R,
        input: W,
        workspace: &str,
        model: Option<&str>,
    ) -> Result<Self> {
        let mut acp = Self {
            lines: Lines::new(output),
            input,
            next_id: 0,
            session_id: String::new(),
            kinds: BTreeMap::new(),
        };
        let id = acp
            .ask(
                "initialize",
                json!({"protocolVersion": 1, "clientCapabilities": {}}),
            )
            .await?;
        acp.answer_to(id).await?;
        let id = acp
            .ask("session/new", json!({"cwd": workspace, "mcpServers": []}))
            .await?;
        let session = acp.answer_to(id).await?;
        session
            .get("sessionId")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::Protocol("session/new gave no sessionId".to_owned()))?
            .clone_into(&mut acp.session_id);
        if let Some(model) = model {
            acp.choose_model(&session, model).await?;
        }
        Ok(acp)
    }

    async fn choose_model(&mut self, session: &Value, model: &str) -> Result<()> {
        let options = session.get("configOptions").and_then(Value::as_array);
        let choice = options
            .into_iter()
            .flatten()
            .find(|option| option.get("category").and_then(Value::as_str) == Some("model"));
        let Some(id) = choice.and_then(|choice| choice.get("id")) else {
            return Err(Error::Protocol(
                "it does not let its model be chosen".to_owned(),
            ));
        };
        let offered = choice.map(values_of).unwrap_or_default();
        if !offered.iter().any(|offered| offered == model) {
            return Err(Error::config(
                "model.id",
                format!(
                    "the agent does not know the model \"{model}\". {}",
                    name_models(&offered)
                ),
            ));
        }
        let id = self
            .ask(
                "session/set_config_option",
                json!({"sessionId": self.session_id, "configId": id, "value": model}),
            )
            .await?;
        self.answer_to(id).await.map(drop)
    }

    pub(crate) async fn turn(
        &mut self,
        prompt: &str,
        decider: &Arc<dyn Decider>,
        record: &Record,
    ) -> Result<TurnEnd> {
        self.kinds.clear();
        let mut text = Tail::default();
        let mut refusals = 0;
        let session = self.session_id.clone();
        let id = self
            .ask(
                "session/prompt",
                json!({"sessionId": session, "prompt": [{"type": "text", "text": prompt}]}),
            )
            .await?;
        loop {
            let message = self.message().await?;
            if is_answer(&message, id) {
                return Ok(turn_end(&result_of(message)?, text.text()));
            }
            match message.get("method").and_then(Value::as_str) {
                Some("session/update") => self.note_update(&message, &mut text, record),
                Some("session/request_permission") => {
                    if !self.answer_permission(&message, decider, record).await? {
                        refusals += 1;
                    }
                    if refusals == MOST_REFUSALS {
                        self.send(&json!({"jsonrpc": "2.0", "method": "session/cancel", "params": {"sessionId": session}}))
                            .await?;
                        record.activity(&json!({"type": "too_many_refusals", "count": refusals}));
                        // Not waiting for its answer: it may not give one.
                        return Ok(TurnEnd {
                            status: TurnStatus::Cancelled,
                            summary: format!("stopped after {refusals} refused requests"),
                            usage: UsageReport::new(),
                        });
                    }
                }
                _ => self.refuse_unknown(&message).await?,
            }
        }
    }

    fn note_update(&mut self, message: &Value, text: &mut Tail, record: &Record) {
        let Some(update) = message.pointer("/params/update") else {
            return;
        };
        match update.get("sessionUpdate").and_then(Value::as_str) {
            Some("agent_message_chunk") => {
                if let Some(chunk) = update.pointer("/content/text").and_then(Value::as_str) {
                    text.push(chunk);
                    record.text(chunk);
                }
            }
            Some(change @ ("tool_call" | "tool_call_update")) => {
                let call = update
                    .get("toolCallId")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let kind = update.get("kind").and_then(Value::as_str);
                if let Some(kind) = kind {
                    if self.kinds.len() >= MOST_CALLS {
                        self.kinds.clear();
                    }
                    self.kinds.insert(call.to_owned(), kind.to_owned());
                }
                let status = update.get("status").and_then(Value::as_str);
                if change == "tool_call" || status.is_some() {
                    record.activity(&json!({
                        "type": change,
                        "call": short(call),
                        "kind": kind.or_else(|| self.kinds.get(call).map(String::as_str)),
                        "title": update.get("title").and_then(Value::as_str).map(short),
                        "status": status,
                    }));
                }
            }
            _ => {}
        }
    }

    /// Returns whether the answer was yes.
    async fn answer_permission(
        &mut self,
        message: &Value,
        decider: &Arc<dyn Decider>,
        record: &Record,
    ) -> Result<bool> {
        let call = message
            .pointer("/params/toolCall")
            .cloned()
            .unwrap_or(Value::Null);
        let known = call
            .get("toolCallId")
            .and_then(Value::as_str)
            .and_then(|id| self.kinds.get(id).cloned());
        let request = PermissionRequest {
            kind: call
                .get("kind")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or(known)
                .unwrap_or_else(|| "other".to_owned()),
            title: call
                .get("title")
                .and_then(Value::as_str)
                .map(short)
                .unwrap_or_default(),
            details: call,
        };
        let decision = timeout(DECISION_LIMIT, decider.decide(&request))
            .await
            .unwrap_or(Decision::Refuse);
        // Never "always": the next request has to be judged on its own.
        let wanted = match decision {
            Decision::Allow => "allow_once",
            Decision::Refuse => "reject_once",
        };
        let option = message
            .pointer("/params/options")
            .and_then(Value::as_array)
            .and_then(|options| {
                options
                    .iter()
                    .find(|option| option.get("kind").and_then(Value::as_str) == Some(wanted))
            })
            .and_then(|option| option.get("optionId").cloned());
        let allowed = decision == Decision::Allow && option.is_some();
        let outcome = option.map_or_else(
            || json!({"outcome": "cancelled"}),
            |id| json!({"outcome": "selected", "optionId": id}),
        );
        record.activity(&json!({"type": "permission", "kind": short(&request.kind), "title": request.title, "allowed": allowed}));
        self.send(
            &json!({"jsonrpc": "2.0", "id": message.get("id"), "result": {"outcome": outcome}}),
        )
        .await?;
        Ok(allowed)
    }

    async fn ask(&mut self, method: &str, params: Value) -> Result<u64> {
        self.next_id += 1;
        let id = self.next_id;
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
            .await?;
        Ok(id)
    }

    /// Wait for one answer, refusing anything asked in the meantime.
    async fn answer_to(&mut self, id: u64) -> Result<Value> {
        loop {
            let message = self.message().await?;
            if is_answer(&message, id) {
                return result_of(message);
            }
            self.refuse_unknown(&message).await?;
        }
    }

    async fn refuse_unknown(&mut self, message: &Value) -> Result<()> {
        if let (Some(id), Some(_method)) = (message.get("id"), message.get("method")) {
            self.send(&json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": "not supported"}}))
                .await?;
        }
        Ok(())
    }

    /// The next JSON message. Other output is ignored: some agents print
    /// notices first.
    async fn message(&mut self) -> Result<Value> {
        while let Some(line) = self.lines.next().await? {
            if let Ok(message @ Value::Object(_)) = serde_json::from_str(&line) {
                return Ok(message);
            }
        }
        Err(Error::Protocol("it stopped without finishing".to_owned()))
    }

    async fn send(&mut self, message: &Value) -> Result<()> {
        let mut line = message.to_string();
        line.push('\n');
        let sent = async {
            self.input.write_all(line.as_bytes()).await?;
            self.input.flush().await
        };
        sent.await
            .map_err(|source| Error::io("agent input", source))
    }
}

/// What a choice offers. Options can be in named groups.
fn values_of(choice: &Value) -> Vec<String> {
    let options = |of: &Value| of.get("options").and_then(Value::as_array).cloned();
    options(choice)
        .into_iter()
        .flatten()
        .flat_map(|option| options(&option).unwrap_or_else(|| vec![option]))
        .filter_map(|option| option.get("value")?.as_str().map(short))
        .collect()
}

fn is_answer(message: &Value, id: u64) -> bool {
    message.get("method").is_none() && message.get("id").and_then(Value::as_u64) == Some(id)
}

fn result_of(mut message: Value) -> Result<Value> {
    let Some(error) = message.get("error") else {
        return Ok(message
            .get_mut("result")
            .map(Value::take)
            .unwrap_or_default());
    };
    let text = short(
        error
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("no reason given"),
    );
    if error.get("code").and_then(Value::as_i64) == Some(AUTH_REQUIRED) {
        return Err(Error::SignIn(text));
    }
    Err(Error::Protocol(text))
}

fn turn_end(result: &Value, text: &str) -> TurnEnd {
    let reason = result
        .get("stopReason")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let status = match reason {
        "end_turn" => TurnStatus::Succeeded,
        "cancelled" => TurnStatus::Cancelled,
        _ => TurnStatus::Failed,
    };
    let summary = if status == TurnStatus::Succeeded {
        text.to_owned()
    } else {
        format!("the agent stopped early ({}). {text}", short(reason))
    };
    let count = |name: &str| {
        result
            .get("usage")
            .and_then(|usage| usage.get(name))
            .and_then(Value::as_u64)
    };
    let mut usage = UsageReport::new();
    usage.input_tokens = count("inputTokens");
    usage.output_tokens = count("outputTokens");
    usage.total_tokens = count("totalTokens");
    TurnEnd {
        status,
        summary,
        usage,
    }
}

/// Agents choose these texts, so keep them short and plain.
pub(crate) fn short(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(300).collect()
}
