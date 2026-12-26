//! Reads the few facts the gateway needs from model traffic: which model a
//! request asks for, and how many tokens the server says an answer used.
//!
//! Requests come from an untrusted agent, so a request that two servers could
//! read in different ways names no model at all. Answers are read in pieces and
//! with bounded memory, and odd values in them are passed over, not treated as
//! errors.

use std::fmt;

use serde::de::{DeserializeOwned, Deserializer, IgnoredAny, MapAccess, Visitor};
use serde::Deserialize;
use serde_json::value::RawValue;

/// The longest line of a streamed answer that is kept.
const MAX_LINE: usize = 1024 * 1024;
/// The largest unstreamed answer that is kept.
const MAX_BODY: usize = 16 * 1024 * 1024;
const USAGE_OPTION: &[u8] = br#""stream_options":{"include_usage":true},"#;

/// The model a request asks for, or `None` if that is missing or unclear. Some
/// APIs name it in the path, and then the body must not.
///
/// Servers differ on which of two equal keys wins, and some match keys without
/// regard to case, so any second spelling of `model` makes the request unclear.
/// So does a list of other models to try.
pub(crate) fn asked_model(body: &[u8], in_path: Option<String>) -> Option<String> {
    let request: Request = serde_json::from_slice(body).ok()?;
    let wanted = usize::from(in_path.is_none());
    in_path
        .or(request.model)
        .filter(|_| request.model_keys == wanted && !request.has_other_models)
}

/// The body with a request for token counts added, or `None` if it should be
/// sent as it is: not streamed, not valid, or already has `stream_options`.
pub(crate) fn ask_for_usage(body: &[u8]) -> Option<Vec<u8>> {
    let request: Request = serde_json::from_slice(body).ok()?;
    if !request.stream || request.has_stream_options {
        return None;
    }
    // The body is a valid object, so only white space can precede this brace.
    let (before, rest) = body.split_at(body.iter().position(|&b| b == b'{')? + 1);
    Some([before, USAGE_OPTION, rest].concat())
}

/// The top-level facts of a request body.
#[derive(Default)]
struct Request {
    /// How many keys are `model` in any mix of upper and lower case.
    model_keys: usize,
    model: Option<String>,
    has_other_models: bool,
    stream: bool,
    has_stream_options: bool,
}

impl<'de> Deserialize<'de> for Request {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(RequestVisitor)
    }
}

struct RequestVisitor;

impl<'de> Visitor<'de> for RequestVisitor {
    type Value = Request;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Request, A::Error> {
        let mut request = Request::default();
        // Owned keys, so that escapes such as \u006d are decoded.
        while let Some(key) = map.next_key::<String>()? {
            request.model_keys += usize::from(key.eq_ignore_ascii_case("model"));
            request.has_other_models |= ["models", "fallbacks"]
                .iter()
                .any(|other| key.eq_ignore_ascii_case(other));
            request.has_stream_options |= key.eq_ignore_ascii_case("stream_options");
            match key.as_str() {
                "model" => request.model = map.next_value::<Lenient<String>>()?.0,
                "stream" => request.stream |= map.next_value::<Lenient<bool>>()?.0 == Some(true),
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(request)
    }
}

/// Finds the token count in an answer that arrives in pieces of any size.
pub(crate) struct UsageScan {
    streamed: bool,
    /// The current line, or the whole body, is too long and is being dropped.
    skipping: bool,
    /// The unfinished line, or the body so far.
    kept: Vec<u8>,
    seen: Counts,
}

impl UsageScan {
    /// `streamed` is true for server-sent events, false for one JSON body.
    pub(crate) fn new(streamed: bool) -> Self {
        Self {
            streamed,
            skipping: false,
            kept: Vec::new(),
            seen: Counts::default(),
        }
    }

    /// Takes the next piece of the answer.
    pub(crate) fn push(&mut self, part: &[u8]) {
        if !self.streamed {
            self.keep(part, MAX_BODY);
            return;
        }
        // Either byte ends a line; the empty line inside \r\n does no harm.
        for (index, piece) in part.split(|b| matches!(b, b'\r' | b'\n')).enumerate() {
            if index > 0 {
                self.seen = self.with_kept();
                self.kept.clear();
                self.skipping = false;
            }
            self.keep(piece, MAX_LINE);
        }
    }

    /// The total tokens stated so far, or `None` if none were. This reads what
    /// is still unfinished each time, so it is best called once, at the end.
    pub(crate) fn total(&self) -> Option<u64> {
        self.with_kept().total()
    }

    fn keep(&mut self, piece: &[u8], limit: usize) {
        if self.skipping || piece.len() > limit - self.kept.len() {
            self.skipping = true;
            self.kept = Vec::new();
        } else {
            self.kept.extend_from_slice(piece);
        }
    }

    /// The counts seen, together with those in the bytes now kept.
    fn with_kept(&self) -> Counts {
        let json = if self.streamed {
            self.kept.strip_prefix(b"data:").unwrap_or_default()
        } else {
            &self.kept
        };
        let mut seen = self.seen;
        // Most lines carry only text; this saves parsing them. The bytes begin
        // `usage`, `usageMetadata`, `finishReason` and `blockReason`.
        if json
            .windows(5)
            .any(|bytes| matches!(bytes, b"usage" | b"finis" | b"block"))
        {
            if let Ok(Lenient(Some(answer))) = serde_json::from_slice::<Lenient<Answer>>(json) {
                let nested = [answer.response, answer.message].map(|n| n.0.and_then(|n| n.usage.0));
                // What `message` says at the start is not the end result.
                seen.stated |= nested[0].is_some() || answer.usage.0.is_some();
                for usage in nested.into_iter().chain([answer.usage.0]).flatten() {
                    seen.add(&usage);
                }
                // Gemini states a running total with every part.
                seen.finished |= answer.candidates.0
                    || answer
                        .prompt_feedback
                        .0
                        .is_some_and(|why| why.block_reason.0.is_some());
                if let Some(usage) = answer.usage_metadata.0 {
                    seen.running = true;
                    seen.add_gemini(&usage);
                }
            }
        }
        seen
    }
}

/// The largest counts seen. Servers repeat running totals, so never a sum.
#[derive(Clone, Copy, Default)]
struct Counts {
    /// Whether the answer said what it used in the end, not only at the start.
    stated: bool,
    /// Whether an answer with a running total has ended.
    finished: bool,
    /// Whether the answer gives a running total, which holds once it has ended.
    running: bool,
    input: Option<u64>,
    output: Option<u64>,
    total: Option<u64>,
}

impl Counts {
    fn add(&mut self, usage: &Usage) {
        let mut input = usage.prompt_tokens.0.max(usage.input_tokens.0);
        // Anthropic leaves cached tokens out of `input_tokens`. Servers that
        // say `prompt_tokens` have already counted them there.
        if usage.prompt_tokens.0.is_none() {
            input = sum(input, usage.cache_creation_input_tokens.0);
            input = sum(input, usage.cache_read_input_tokens.0);
        }
        let output = usage.completion_tokens.0.max(usage.output_tokens.0);
        self.input = self.input.max(input);
        self.output = self.output.max(output);
        self.total = self.total.max(usage.total_tokens.0);
    }

    fn add_gemini(&mut self, usage: &UsageMetadata) {
        let input = sum(
            usage.prompt_token_count.0,
            usage.tool_use_prompt_token_count.0,
        );
        let output = sum(usage.candidates_token_count.0, usage.thoughts_token_count.0);
        self.input = self.input.max(input);
        self.output = self.output.max(output);
        self.total = self.total.max(usage.total_token_count.0);
    }

    fn total(self) -> Option<u64> {
        self.total
            .max(sum(self.input, self.output))
            .filter(|_| self.stated || (self.running && self.finished))
    }
}

/// Adds two counts; `None` only if neither was stated.
fn sum(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.saturating_add(b)),
        _ => a.or(b),
    }
}

/// An answer or stream event. Responses API events nest the usage in
/// `response`, and Anthropic's `message_start` nests it in `message`.
#[derive(Deserialize)]
struct Answer {
    #[serde(default, rename = "usageMetadata")]
    usage_metadata: Lenient<UsageMetadata>,
    #[serde(default)]
    candidates: Candidates,
    #[serde(default, rename = "promptFeedback")]
    prompt_feedback: Lenient<PromptFeedback>,
    #[serde(default)]
    usage: Lenient<Usage>,
    #[serde(default)]
    response: Lenient<Nested>,
    #[serde(default)]
    message: Lenient<Nested>,
}

#[derive(Deserialize)]
struct Nested {
    #[serde(default)]
    usage: Lenient<Usage>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
// The names are those in the JSON.
#[allow(clippy::struct_field_names)]
struct Usage {
    prompt_tokens: Lenient<u64>,
    input_tokens: Lenient<u64>,
    cache_creation_input_tokens: Lenient<u64>,
    cache_read_input_tokens: Lenient<u64>,
    completion_tokens: Lenient<u64>,
    output_tokens: Lenient<u64>,
    total_tokens: Lenient<u64>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
// The names are those in the JSON.
#[allow(clippy::struct_field_names)]
struct UsageMetadata {
    prompt_token_count: Lenient<u64>,
    tool_use_prompt_token_count: Lenient<u64>,
    candidates_token_count: Lenient<u64>,
    thoughts_token_count: Lenient<u64>,
    total_token_count: Lenient<u64>,
}

#[derive(Deserialize)]
struct PromptFeedback {
    #[serde(default, rename = "blockReason")]
    block_reason: Lenient<String>,
}

#[derive(Deserialize)]
struct Candidate {
    #[serde(default, rename = "finishReason")]
    finish_reason: Lenient<String>,
}

/// Whether any of Gemini's `candidates` says why it ended.
#[derive(Default)]
struct Candidates(bool);

impl<'de> Deserialize<'de> for Candidates {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = <&RawValue>::deserialize(deserializer)?.get();
        let list: Vec<Lenient<Candidate>> = serde_json::from_str(raw).unwrap_or_default();
        Ok(Self(list.into_iter().any(|one| {
            one.0.is_some_and(|one| one.finish_reason.0.is_some())
        })))
    }
}

/// A value of the wanted type, or `None` for JSON of any other type, which is
/// read past without being stored.
struct Lenient<T>(Option<T>);

impl<T> Default for Lenient<T> {
    fn default() -> Self {
        Self(None)
    }
}

impl<'de, T: DeserializeOwned> Deserialize<'de> for Lenient<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Borrowed from the input, so a hostile value takes no memory.
        let raw = <&RawValue>::deserialize(deserializer)?.get();
        // Nothing wanted is a list, but derived structs would accept one.
        if raw.starts_with('[') {
            return Ok(Self(None));
        }
        Ok(Self(serde_json::from_str(raw).ok()))
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn total_of(streamed: bool, parts: &[&[u8]]) -> Option<u64> {
        let mut scan = UsageScan::new(streamed);
        for part in parts {
            scan.push(part);
        }
        scan.total()
    }

    fn body(text: &str) -> Option<u64> {
        total_of(false, &[text.as_bytes()])
    }

    fn stream(text: &str) -> Option<u64> {
        total_of(true, &[text.as_bytes()])
    }

    #[test]
    fn model_is_read_when_it_is_clear() {
        let model = |text: &str| asked_model(text.as_bytes(), None);
        assert_eq!(model(r#"{"model":"a"}"#).as_deref(), Some("a"));
        assert_eq!(
            model(" \n{\"x\":[{\"model\":\"b\"}],\"model\":\"a\\u002fb\",\"n\":1e999} \n")
                .as_deref(),
            Some("a/b")
        );
        assert_eq!(model(r#"{"\u006dodel":"a"}"#).as_deref(), Some("a"));
    }

    #[test]
    fn unclear_or_missing_model_is_none() {
        for text in [
            r#"{"model":"a","model":"b"}"#,
            r#"{"model":"a","model":"a"}"#,
            r#"{"model":"a","MODEL":"b"}"#,
            r#"{"Model":"b","model":"a"}"#,
            r#"{"model":"a","\u006dodel":"b"}"#,
            r#"{"model":"a","\u004dODEL":"b"}"#,
            r#"{"model":"a","model":null}"#,
            r#"{"model":1,"model":"a"}"#,
            r#"{"Model":"a"}"#,
            r#"{"model":null}"#,
            r#"{"model":["a"]}"#,
            r#"{"model":{"model":"a"}}"#,
            r#"{"x":{"model":"a"}}"#,
            r#"{"model":"a"}{"model":"b"}"#,
            r#"{"model":"a"} x"#,
            r#"{"model":"a""#,
            r#"[{"model":"a"}]"#,
            r#"["a"]"#,
            r#""model""#,
            "{}",
            "",
        ] {
            assert_eq!(asked_model(text.as_bytes(), None), None, "{text}");
        }
    }

    #[test]
    fn a_model_in_the_path_must_be_the_only_one() {
        let named = |body: &str| asked_model(body.as_bytes(), Some("m".to_owned()));
        assert_eq!(named(r#"{"contents":[]}"#).as_deref(), Some("m"));
        for body in [
            r#"{"model":"m"}"#,
            r#"{"Model":1}"#,
            r#"{"models":[]}"#,
            "[]",
            "",
        ] {
            assert_eq!(named(body), None, "{body}");
        }
    }

    #[test]
    fn gemini_counts_only_when_it_has_ended() {
        let part = |used: u64, end: &str| {
            format!(
                r#"data: {{"candidates":[{{"content":{{}}{end}}}],"usageMetadata":{{"promptTokenCount":10,"candidatesTokenCount":{used},"thoughtsTokenCount":5,"toolUsePromptTokenCount":1}}}}"#
            )
        };
        let last = part(4, r#","finishReason":"STOP""#);
        assert_eq!(stream(&part(1, "")), None, "cut off");
        assert_eq!(
            stream(&format!("{}\r\n\r\n{last}\n\n", part(1, ""))),
            Some(20)
        );
        // The end and the count can come apart.
        let apart = format!(
            "{}\n\ndata: {{\"candidates\":[{{\"finishReason\":\"STOP\"}}]}}\n\n",
            part(1, "")
        );
        assert_eq!(stream(&apart), Some(17));
        assert_eq!(
            body(
                r#"{"promptFeedback":{"blockReason":"SAFETY"},"usageMetadata":{"totalTokenCount":9}}"#
            ),
            Some(9)
        );
        assert_eq!(
            body(r#"{"candidates":[{"finishReason":"STOP"}],"usageMetadata":7}"#),
            None
        );
        assert_eq!(
            body(r#"{"candidates":{"finishReason":"STOP"},"usageMetadata":{"totalTokenCount":9}}"#),
            None
        );
    }

    #[test]
    fn usage_is_asked_for_and_the_rest_is_untouched() {
        for text in [
            r#"{"stream":true}"#,
            " \r\n\t{ \"z\":1.50, \"a\" : 1E+2,\"stream\" :true,\"s\":\"{\\u00e9\u{e9}\"}\n",
            r#"{"stream":false,"stream":true}"#,
            r#"{"stream":[1],"x":{"stream_options":1},"stream":true}"#,
        ] {
            let sent = ask_for_usage(text.as_bytes()).expect("changed");
            let sent = String::from_utf8(sent).expect("UTF-8");
            let brace = text.find('{').expect("brace") + 1;
            assert_eq!(sent[..brace], text[..brace]);
            let rest = sent[brace..]
                .strip_prefix(r#""stream_options":{"include_usage":true},"#)
                .expect("option comes first");
            assert_eq!(rest, &text[brace..]);
            let parsed: Value = serde_json::from_str(&sent).expect("valid JSON");
            assert_eq!(parsed["stream_options"], json!({"include_usage": true}));
            assert_eq!(parsed["stream"], json!(true));
        }
    }

    #[test]
    fn other_requests_are_sent_unchanged() {
        for text in [
            r#"{"model":"a"}"#,
            r#"{"stream":false}"#,
            r#"{"stream":"true"}"#,
            r#"{"x":{"stream":true}}"#,
            r#"{"stream":true,"stream_options":null}"#,
            r#"{"Stream_Options":{},"stream":true}"#,
            r#"{"stream":true,"stream\u005foptions":{}}"#,
            r#"{"stream":true} {}"#,
            r#"{"stream":true"#,
            r#"[{"stream":true}]"#,
            "{}",
        ] {
            assert_eq!(ask_for_usage(text.as_bytes()), None, "{text}");
        }
    }

    #[test]
    fn whole_bodies() {
        let chat = r#"{"id":"x","choices":[{"message":{"content":"hi"}}],
            "usage":{"prompt_tokens":9,"completion_tokens":12,"total_tokens":21,
            "prompt_tokens_details":{"cached_tokens":4}}}"#;
        assert_eq!(body(chat), Some(21));
        let responses = r#"{"object":"response","usage":{"input_tokens":36,
            "input_tokens_details":{"cached_tokens":30},"output_tokens":87,"total_tokens":123}}"#;
        assert_eq!(body(responses), Some(123));
        let anthropic = r#"{"type":"message","content":[],"usage":{"input_tokens":10,
            "cache_creation_input_tokens":100,"cache_read_input_tokens":1000,"output_tokens":5}}"#;
        assert_eq!(body(anthropic), Some(1115));
        // Cached tokens are already part of prompt_tokens.
        let proxied = r#"{"usage":{"prompt_tokens":50,"cache_read_input_tokens":40,
            "completion_tokens":5}}"#;
        assert_eq!(body(proxied), Some(55));
    }

    #[test]
    fn odd_values_lose_only_themselves() {
        assert_eq!(body(r#"{"usage":null}"#), None);
        assert_eq!(body(r#"{"usage":{}}"#), None);
        assert_eq!(body(r#"{"usage":[7]}"#), None);
        assert_eq!(body(r#"[{"total_tokens":7},"usage"]"#), None);
        assert_eq!(body(r#"{"choices":[{"usage":{"total_tokens":7}}]}"#), None);
        assert_eq!(body(r#"{"text":"usage","n":1}"#), None);
        assert_eq!(body("not usage"), None);
        assert_eq!(body(""), None);
        let zeros = r#"{"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}"#;
        assert_eq!(body(zeros), Some(0));
        for bad in [
            "-5",
            "7.5",
            "\"8\"",
            "null",
            "true",
            "[9]",
            r#"{"a":[9]}"#,
            "1e30",
        ] {
            let only = format!(r#"{{"usage":{{"total_tokens":{bad}}}}}"#);
            assert_eq!(body(&only), None, "{bad}");
            let mixed = format!(
                r#"{{"usage":{{"total_tokens":{bad},"prompt_tokens":3,"completion_tokens":4}}}}"#
            );
            assert_eq!(body(&mixed), Some(7), "{bad}");
            let elsewhere = format!(
                r#"{{"usage":{bad},"message":{bad},"response":{{"usage":{{"total_tokens":6}}}}}}"#
            );
            assert_eq!(body(&elsewhere), Some(6), "{bad}");
        }
        let huge = format!(
            r#"{{"usage":{{"input_tokens":{0},"output_tokens":{0}}}}}"#,
            u64::MAX
        );
        assert_eq!(body(&huge), Some(u64::MAX));
    }

    #[test]
    fn chat_streams_take_the_largest() {
        let text = concat!(
            ": hello\n\n",
            "data: {\"choices\":[],\"usage\":null}\n\n",
            "data: {\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":1,\"total_tokens\":6}}\n\n",
            "data:{\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":9,\"total_tokens\":14}}\n\n",
            "data: {\"usage\":{\"prompt_tokens\":0,\"completion_tokens\":0,\"total_tokens\":0}}\n\n",
            "data: [DONE]\n\n",
        );
        assert_eq!(stream(text), Some(14));
        assert_eq!(stream("data: {\"usage\":null}\n\ndata: [DONE]\n\n"), None);
        assert_eq!(stream("event: usage\n: usage\ndata: usage\n\n"), None);
        assert_eq!(stream("{\"usage\":{\"total_tokens\":3}}\n"), None);
    }

    #[test]
    fn responses_streams() {
        for event in ["response.completed", "response.incomplete"] {
            let text = format!(
                "event: response.created\ndata: {{\"response\":{{\"usage\":null}}}}\n\n\
                 event: {event}\ndata: {{\"type\":\"{event}\",\"response\":{{\"usage\":\
                 {{\"input_tokens\":7,\"output_tokens\":4,\"total_tokens\":11}}}}}}\n\n"
            );
            assert_eq!(stream(&text), Some(11));
        }
    }

    const ANTHROPIC: &str = concat!(
        "event: message_start\r\n",
        "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":20,",
        "\"cache_creation_input_tokens\":3,\"cache_read_input_tokens\":200,\"output_tokens\":1}}}\r\n\r\n",
        "data: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"usage \u{1f980}\u{e9}\"}}\r\n\r\n",
        "event: message_delta\r\n",
        "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":15}}",
    );

    #[test]
    fn splits_do_not_change_the_total() {
        let line_feeds = ANTHROPIC.replace("\r\n", "\n");
        let returns = ANTHROPIC.replace("\r\n", "\r");
        for base in [ANTHROPIC, &line_feeds, &returns] {
            // With and without an end to the last line.
            for text in [base.to_owned(), format!("{base}\r\n\r\n")] {
                let bytes = text.as_bytes();
                for at in 0..=bytes.len() {
                    let (a, b) = bytes.split_at(at);
                    assert_eq!(total_of(true, &[a, b]), Some(238), "split at {at}");
                }
                let single: Vec<&[u8]> = bytes.chunks(1).collect();
                assert_eq!(total_of(true, &single), Some(238));
            }
        }
        let whole = r#"{"é":"🦀","usage":{"total_tokens":42}}"#.as_bytes();
        for at in 0..=whole.len() {
            let (a, b) = whole.split_at(at);
            assert_eq!(total_of(false, &[a, b]), Some(42), "split at {at}");
        }
    }

    #[test]
    fn total_can_be_asked_mid_stream() {
        let mut scan = UsageScan::new(true);
        scan.push(b"data: {\"usage\":{\"total_tokens\":5}}");
        assert_eq!(scan.total(), Some(5));
        scan.push(b"\n\ndata: {\"usage\":{\"total_to");
        assert_eq!(scan.total(), Some(5));
        scan.push(b"kens\":8}}\n");
        assert_eq!(scan.total(), Some(8));
    }

    /// A data line of exactly `len` bytes that states 99 tokens.
    fn long_line(len: usize) -> Vec<u8> {
        let mut line = b"data: {\"usage\":{\"total_tokens\":99}}".to_vec();
        line.resize(len, b' ');
        line
    }

    #[test]
    fn giant_lines_are_skipped() {
        let after = b"\ndata: {\"usage\":{\"total_tokens\":5}}\n";
        assert_eq!(total_of(true, &[&long_line(MAX_LINE), after]), Some(99));
        let giant = long_line(MAX_LINE + 1);
        assert_eq!(total_of(true, &[&giant]), None);
        assert_eq!(total_of(true, &[&giant, after]), Some(5));
        assert_eq!(total_of(true, &[&[&giant[..], after].concat()]), Some(5));

        let mut scan = UsageScan::new(true);
        for _ in 0..5 {
            for piece in giant.chunks(1000) {
                scan.push(piece);
                assert!(scan.kept.capacity() <= 2 * MAX_LINE);
            }
        }
        assert_eq!(scan.kept.capacity(), 0);
        scan.push(after);
        assert_eq!(scan.total(), Some(5));
    }

    #[test]
    fn giant_bodies_are_dropped() {
        let mut text = br#"{"usage":{"total_tokens":99}}"#.to_vec();
        text.resize(MAX_BODY, b' ');
        let mut scan = UsageScan::new(false);
        scan.push(&text);
        assert_eq!(scan.total(), Some(99));
        scan.push(b" ");
        assert_eq!(scan.total(), None);
        assert_eq!(scan.kept.capacity(), 0);
        scan.push(br#"{"usage":{"total_tokens":1}}"#);
        assert_eq!(scan.total(), None);
    }
}
