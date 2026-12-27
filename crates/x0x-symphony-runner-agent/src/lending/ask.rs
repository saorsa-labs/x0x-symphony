//! Builds the request that a lent model gets out of the one a friend sent.
//!
//! Only the fields below go on, so nothing reaches the server's own switches.
//! Many clients send harmless fields of their own; those are dropped.

use hyper::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{api::Api, hosted::asked_of_provider, usage::asked_model};

/// The longest answer that a request may ask for, in tokens. One that names no
/// limit is passed on without: servers add it to the length of the request, and
/// refuse both if they do not fit together.
pub(super) const LONGEST_ANSWER: u64 = 16_384;

/// Why a request is not passed on.
pub(super) type Refusal = (StatusCode, String);

pub(super) struct Asked {
    pub(super) body: Vec<u8>,
    pub(super) streamed: bool,
    /// What to count if the server does not say what the answer used.
    pub(super) tokens: u64,
}

#[derive(Deserialize, Serialize)]
struct Request {
    #[serde(skip_deserializing)]
    model: String,
    messages: Vec<Message>,
    #[serde(default)]
    stream: Option<bool>,
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    stream_options: Option<StreamOptions>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_tokens: Option<u64>,
    #[serde(skip_serializing)]
    max_completion_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tools: Option<Vec<Tool>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tool_choice: Option<Choice>,
    #[serde(skip_serializing_if = "Option::is_none")]
    parallel_tool_calls: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    temperature: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    top_p: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    frequency_penalty: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    presence_penalty: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    seed: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stop: Option<Stop>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reasoning_effort: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_format: Option<Format>,
}

#[derive(Serialize)]
struct StreamOptions {
    include_usage: bool,
}

#[derive(Deserialize, Serialize)]
struct Message {
    role: Role,
    // Some servers want this even when it is null.
    #[serde(default)]
    content: Option<Content>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reasoning_content: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reasoning: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tool_calls: Option<Vec<Call>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tool_call_id: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Role {
    // Few local models know the newer name.
    #[serde(alias = "developer")]
    System,
    User,
    Assistant,
    Tool,
}

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum Content {
    Text(String),
    Parts(Vec<Part>),
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Part {
    Text { text: String },
    ImageUrl { image_url: Image },
}

#[derive(Deserialize, Serialize)]
struct Image {
    url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
}

#[derive(Deserialize, Serialize)]
struct Call {
    id: String,
    #[serde(rename = "type", default)]
    kind: Function,
    function: Called,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Function {
    #[default]
    Function,
}

#[derive(Deserialize, Serialize)]
struct Called {
    name: String,
    arguments: String,
}

#[derive(Deserialize, Serialize)]
struct Tool {
    #[serde(rename = "type")]
    kind: Function,
    function: Described,
}

#[derive(Deserialize, Serialize)]
struct Described {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    parameters: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    strict: Option<bool>,
}

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum Choice {
    Word(String),
    Named {
        #[serde(rename = "type")]
        kind: Function,
        function: Name,
    },
}

#[derive(Deserialize, Serialize)]
struct Name {
    name: String,
}

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum Stop {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize, Serialize)]
struct Format {
    #[serde(rename = "type")]
    kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    json_schema: Option<Value>,
}

/// Build the request for `model`, which the friend knows as `name`.
pub(super) fn rebuild(body: &[u8], name: &str, model: &str) -> Result<Asked, Refusal> {
    let bad = |what: &str| (StatusCode::BAD_REQUEST, what.to_owned());
    // First, because a link would have the server look up addresses in the
    // lender's own network.
    match asked_of_provider(Api::Openai, body) {
        Ok(None) => {}
        Ok(Some(what)) => {
            let message = format!("a model over x0x only thinks, so it does not do this: {what}");
            return Err((StatusCode::FORBIDDEN, message));
        }
        Err(()) => return Err(bad("the request is not one JSON object")),
    }
    if asked_model(body, None).as_deref() != Some(name) {
        let message = format!("only the model {name:?} is lent");
        return Err((StatusCode::NOT_FOUND, message));
    }
    let mut request: Request = serde_json::from_slice(body)
        .map_err(|error| bad(&format!("this request cannot be passed on: {error}")))?;
    let tools = request.tools.iter().flatten();
    let schemas = tools
        .filter_map(|tool| tool.function.parameters.as_ref())
        .chain(
            request
                .response_format
                .iter()
                .filter_map(|format| format.json_schema.as_ref()),
        );
    if schemas.into_iter().any(points_elsewhere) {
        let why = "a schema has to be in the request itself, not a link";
        return Err((StatusCode::FORBIDDEN, why.to_owned()));
    }
    request.max_tokens = request
        .max_completion_tokens
        .or(request.max_tokens)
        .map(|wish| wish.clamp(1, LONGEST_ANSWER));
    let streamed = request.stream == Some(true);
    model.clone_into(&mut request.model);
    request.stream = Some(streamed);
    request.stream_options = streamed.then_some(StreamOptions {
        include_usage: true,
    });
    let body = serde_json::to_vec(&request).map_err(|_| bad("the request cannot be passed on"))?;
    // About three bytes make one token.
    let tokens = u64::try_from(body.len() / 3)
        .unwrap_or(u64::MAX)
        .saturating_add(request.max_tokens.unwrap_or(LONGEST_ANSWER));
    Ok(Asked {
        body,
        streamed,
        tokens,
    })
}

/// Whether a server that follows the schema's references would open a link.
fn points_elsewhere(schema: &Value) -> bool {
    match schema {
        Value::Object(fields) => fields.iter().any(|(name, value)| {
            let link = value.as_str().is_some_and(|to| !to.starts_with('#'));
            (matches!(name.as_str(), "$ref" | "$dynamicRef" | "$recursiveRef") && link)
                || points_elsewhere(value)
        }),
        Value::Array(items) => items.iter().any(points_elsewhere),
        _ => false,
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rebuilt(request: &Value) -> Value {
        let asked = rebuild(request.to_string().as_bytes(), "kestrel", "/models/k.gguf")
            .unwrap_or_else(|(_, why)| panic!("{why}"));
        serde_json::from_slice(&asked.body).expect("JSON")
    }

    fn refused(request: &str) -> (u16, String) {
        match rebuild(request.as_bytes(), "kestrel", "k") {
            Err((status, why)) => (status.as_u16(), why),
            Ok(asked) => panic!("passed on: {}", String::from_utf8_lossy(&asked.body)),
        }
    }

    #[test]
    fn what_agents_send_goes_on_whole() {
        let messages = json!([
            {"role": "system", "content": "be brief", "reasoning": "r"},
            {"role": "user", "content": [
                {"type": "text", "text": "see https://a.b"},
                {"type": "image_url", "image_url": {"url": "data:image/png;base64,AA"}}
            ]},
            {"role": "assistant", "content": null, "reasoning_content": "hm", "tool_calls": [
                {"id": "1", "type": "function", "function": {"name": "f", "arguments": "{\"url\":\"https://a.b\"}"}}
            ]},
            {"role": "tool", "content": "done", "tool_call_id": "1"}
        ]);
        let tools = json!([{"type": "function", "function": {
            "name": "f", "description": "d", "strict": false,
            "parameters": {"$ref": "#/a", "properties": {"$ref": {"type": "string"}}}
        }}]);
        let request = json!({
            "model": "kestrel", "messages": messages, "tools": tools, "stream": true,
            "tool_choice": {"type": "function", "function": {"name": "f"}}, "stop": ["x"],
            "max_completion_tokens": 100, "temperature": 0.5, "seed": 7,
            "response_format": {"type": "json_schema", "json_schema": {"name": "n"}}
        });
        let mut wanted = request.clone();
        wanted["model"] = json!("/models/k.gguf");
        wanted["max_tokens"] = json!(100);
        wanted["stream_options"] = json!({"include_usage": true});
        wanted
            .as_object_mut()
            .expect("object")
            .remove("max_completion_tokens");
        assert_eq!(rebuilt(&request), wanted);
    }

    #[test]
    fn the_servers_own_switches_are_out_of_reach() {
        let built = rebuilt(&json!({
            "model": "kestrel", "n": 50, "max_tokens": 1_000_000_000, "keep_alive": -1,
            "options": {"num_ctx": 1}, "id_slot": 3, "chat_template_kwargs": {"a": 1},
            "stream_options": {"include_usage": false}, "logit_bias": {"1": 1},
            "messages": [{"role": "user", "content": "hi", "cache_control": {}}],
            "tools": [{"type": "function", "extra": 1, "function": {"name": "f", "more": 1}}]
        }));
        assert_eq!(
            built,
            json!({
                "model": "/models/k.gguf", "stream": false, "max_tokens": LONGEST_ANSWER,
                "messages": [{"role": "user", "content": "hi"}],
                "tools": [{"type": "function", "function": {"name": "f"}}]
            })
        );
    }

    #[test]
    fn what_would_reach_further_is_refused() {
        let with = |field: &str| format!(r#"{{"model":"kestrel","messages":[],{field}}}"#);
        for (request, status) in [
            (r#"{"model":"other","messages":[]}"#.to_owned(), 404),
            (r#"{"messages":[]}"#.to_owned(), 404),
            (with(r#""model":"kestrel""#), 404),
            ("[]".to_owned(), 400),
            (r#"{"model":"kestrel"}"#.to_owned(), 400),
            (with(r#""messages":[]"#), 400),
            (with(r#""tools":[{"type":"web_search"}]"#), 403),
            (with(r#""web_search_options":{}"#), 403),
            (
                with(r#""tools":[{"type":"function","function":{"name":"f","parameters":{"a":[{"$ref":"http://a/"}]}}}]"#),
                403,
            ),
            (
                r#"{"model":"kestrel","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"http://192.168.0.1/"}}]}]}"#.to_owned(),
                403,
            ),
            (
                r#"{"model":"kestrel","messages":[{"role":"user","content":[{"type":"file","file":{"file_id":"x"}}]}]}"#.to_owned(),
                400,
            ),
        ] {
            let (found, why) = refused(&request);
            assert_eq!(found, status, "{request}: {why}");
        }
    }

    #[test]
    fn an_answer_that_is_not_counted_has_a_price() {
        let body = json!({"model": "kestrel", "messages": [], "max_tokens": 50}).to_string();
        let asked =
            rebuild(body.as_bytes(), "kestrel", "k").unwrap_or_else(|(_, why)| panic!("{why}"));
        assert!((50..100).contains(&asked.tokens), "{}", asked.tokens);
        assert!(!asked.streamed);
    }

    #[test]
    fn small_things_that_servers_trip_over() {
        let built = rebuilt(&json!({
            "model": "kestrel", "max_tokens": 0,
            "messages": [{"role": "developer", "content": "be brief"}]
        }));
        assert_eq!(built["messages"][0]["role"], "system");
        assert_eq!(built["max_tokens"], 1, "some take 0 for no limit");
        let built = rebuilt(&json!({"model": "kestrel", "messages": []}));
        assert!(built["max_tokens"].is_null());
    }
}
