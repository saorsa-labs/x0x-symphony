//! Builds the answer that a friend gets out of the one the model server gave.
//! A server may name files, versions or settings of the lender's machine in it.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// The longest line of a streamed answer.
const LONGEST_LINE: usize = 1024 * 1024;

#[derive(Deserialize, Serialize)]
struct Answer {
    #[serde(skip_deserializing)]
    model: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    object: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    created: Option<Value>,
    // Some leave it out of the last part, which only has the counts.
    #[serde(default)]
    choices: Option<Vec<Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    usage: Option<Value>,
    #[serde(skip_serializing)]
    error: Option<Value>,
}

/// What a friend is told when the server did not give a proper answer.
fn stopped() -> Value {
    json!({"error": {"message": "the lent model stopped in the middle", "type": "lender"}})
}

/// One whole answer, or `None` if it is not one.
pub(super) fn rebuild(answer: &[u8], name: &str) -> Option<Vec<u8>> {
    let mut answer: Answer = serde_json::from_slice(answer).ok()?;
    if answer.error.is_some() || (answer.choices.is_none() && answer.usage.is_none()) {
        return None;
    }
    answer.choices.get_or_insert_default();
    name.clone_into(&mut answer.model);
    serde_json::to_vec(&answer).ok()
}

/// Rebuilds a streamed answer that arrives in pieces of any size.
pub(super) struct Lines {
    name: String,
    kept: Vec<u8>,
    /// Whether the server's own end has been passed on.
    ended: bool,
    broken: bool,
}

impl Lines {
    pub(super) const fn new(name: String) -> Self {
        Self {
            name,
            kept: Vec::new(),
            ended: false,
            broken: false,
        }
    }

    /// What the friend gets for the next piece.
    pub(super) fn push(&mut self, part: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for (index, piece) in part.split(|byte| matches!(byte, b'\r' | b'\n')).enumerate() {
            if index > 0 {
                let line = std::mem::take(&mut self.kept);
                self.line(&line, &mut out);
            }
            if self.broken || self.kept.len() + piece.len() > LONGEST_LINE {
                self.fail(&mut out);
            } else {
                self.kept.extend_from_slice(piece);
            }
        }
        out
    }

    /// The last words, for an answer that broke off.
    pub(super) fn finish(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        let line = std::mem::take(&mut self.kept);
        self.line(&line, &mut out);
        if !self.ended {
            self.fail(&mut out);
        }
        out
    }

    /// Whether nothing more is to come.
    pub(super) const fn is_over(&self) -> bool {
        self.ended || self.broken
    }

    fn line(&mut self, line: &[u8], out: &mut Vec<u8>) {
        if self.is_over() {
            return;
        }
        // Comments keep the connection open while the model reads.
        if line.starts_with(b":") {
            out.extend_from_slice(b":\n\n");
        }
        let Some(data) = line.strip_prefix(b"data:") else {
            return;
        };
        let data = data.trim_ascii();
        if data.is_empty() {
            return;
        }
        if data == b"[DONE]" {
            self.ended = true;
            out.extend_from_slice(b"data: [DONE]\n\n");
        } else if let Some(answer) = rebuild(data, &self.name) {
            out.extend_from_slice(b"data: ");
            out.extend_from_slice(&answer);
            out.extend_from_slice(b"\n\n");
        } else {
            self.fail(out);
        }
    }

    fn fail(&mut self, out: &mut Vec<u8>) {
        if !self.is_over() {
            self.broken = true;
            self.kept = Vec::new();
            out.extend_from_slice(format!("data: {}\n\n", stopped()).as_bytes());
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    const STREAM: &str = concat!(
        ": loading /models/k.gguf\n\ndata: {\"choices\":[],\"usage\":null}\n\n",
        "event: x\r\ndata: {\"id\":\"1\",\"model\":\"/models/k.gguf\",\"system_fingerprint\":\"b1\",",
        "\"timings\":{},\"choices\":[{\"delta\":{\"content\":\"hé\"}}]}\r\n\r\n",
        "data:{\"model\":\"/models/k.gguf\",\"usage\":{\"total_tokens\":9}}\n\ndata:\n\n",
        "data: [DONE]\n\ndata: {\"choices\":[]}\n\n"
    );

    fn through(stream: &str, size: usize) -> String {
        let mut lines = Lines::new("kestrel".to_owned());
        let mut out: Vec<u8> = Vec::new();
        for part in stream.as_bytes().chunks(size) {
            out.extend(lines.push(part));
        }
        out.extend(lines.finish());
        String::from_utf8(out).expect("text")
    }

    #[test]
    fn only_the_answer_itself_gets_through() {
        for size in [1, 7, 4096] {
            let out = through(STREAM, size);
            assert!(!out.contains("gguf") && !out.contains("b1") && !out.contains("timings"));
            assert!(
                out.contains("hé") && out.contains(r#""model":"kestrel""#),
                "{out}"
            );
            assert!(out.contains(r#""total_tokens":9"#));
            assert!(out.ends_with("data: [DONE]\n\n"), "{out}");
        }
    }

    #[test]
    fn an_error_is_told_without_its_text() {
        let start = "data: {\"choices\":[{}]}\n\n";
        for end in [
            "data: {\"error\":{\"message\":\"/models/k.gguf broke\"}}\n\ndata: [DONE]\n\n",
            "data: {\"choices\":[{}],\"error\":\"/models/k.gguf\"}\n\n",
            "data: {\"choices\":[",
            "",
        ] {
            let out = through(&format!("{start}{end}"), 5);
            assert!(
                out.contains("stopped in the middle") && !out.contains("gguf"),
                "{out}"
            );
            assert_eq!(out.matches("data:").count(), 2, "{out}");
        }
        let long = format!("data: {}", "x".repeat(LONGEST_LINE + 1));
        assert_eq!(through(&long, 1 << 16).matches("stopped").count(), 1);
        assert!(rebuild(br#"{"error":"/models"}"#, "k").is_none());
    }
}
