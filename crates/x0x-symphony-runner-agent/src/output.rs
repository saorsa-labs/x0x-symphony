//! Reading what an agent writes.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};

use crate::{Error, Result};

const LONGEST_LINE: usize = 16 * 1024 * 1024;

/// How to read the output of a one-command-per-turn agent.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputSpec {
    /// Whole lines of text, or one JSON value per line.
    #[serde(default)]
    pub format: Format,
    /// Which JSON lines carry the answer's text.
    #[serde(default)]
    pub text: Option<Pick>,
    /// Which JSON lines say that a tool is used.
    #[serde(default)]
    pub activity: Option<Pick>,
    /// Which JSON lines mean that the turn failed.
    #[serde(default)]
    pub failed: Option<Pick>,
}

/// Output format.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    /// Every line is part of the answer.
    #[default]
    Text,
    /// One JSON value per line.
    Json,
}

/// Picks a value out of matching JSON lines. Keys are JSON pointers.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pick {
    /// All of these must match.
    #[serde(rename = "where")]
    pub conditions: BTreeMap<String, Value>,
    /// Where the value is.
    pub value: String,
}

impl Pick {
    /// The value, if this line matches.
    #[must_use]
    pub fn find(&self, line: &Value) -> Option<String> {
        let matches = self
            .conditions
            .iter()
            .all(|(pointer, wanted)| line.pointer(pointer) == Some(wanted));
        matches.then(|| match line.pointer(&self.value) {
            Some(Value::String(text)) => text.clone(),
            Some(other) => other.to_string(),
            None => String::new(),
        })
    }
}

/// Reads lines with an upper size. Dropping a pending read loses nothing.
pub(crate) struct Lines<R> {
    reader: BufReader<R>,
    partial: Vec<u8>,
}

impl<R: AsyncRead + Unpin> Lines<R> {
    pub(crate) fn new(reader: R) -> Self {
        Self {
            reader: BufReader::new(reader),
            partial: Vec::new(),
        }
    }

    pub(crate) async fn next(&mut self) -> Result<Option<String>> {
        loop {
            let ready = self
                .reader
                .fill_buf()
                .await
                .map_err(|source| Error::io("agent output", source))?;
            if ready.is_empty() {
                let last = std::mem::take(&mut self.partial);
                return Ok((!last.is_empty()).then(|| String::from_utf8_lossy(&last).into_owned()));
            }
            let end = ready.iter().position(|byte| *byte == b'\n');
            let taken = end.map_or(ready.len(), |end| end + 1);
            self.partial.extend_from_slice(&ready[..taken]);
            self.reader.consume(taken);
            if self.partial.len() > LONGEST_LINE {
                return Err(Error::Protocol(
                    "it sent a line of more than 16 MiB".to_owned(),
                ));
            }
            if end.is_some() {
                let mut line = std::mem::take(&mut self.partial);
                line.pop();
                return Ok(Some(String::from_utf8_lossy(&line).into_owned()));
            }
        }
    }
}

/// Keeps the end of a text, which is where an answer's conclusion is.
#[derive(Debug, Default)]
pub(crate) struct Tail(String);

impl Tail {
    const LONGEST: usize = 4000;

    pub(crate) fn push(&mut self, text: &str) {
        self.0.push_str(text);
        if self.0.len() > 2 * Self::LONGEST {
            let mut cut = self.0.len() - Self::LONGEST;
            while !self.0.is_char_boundary(cut) {
                cut += 1;
            }
            self.0.drain(..cut);
        }
    }

    pub(crate) fn text(&self) -> &str {
        self.0.trim()
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn picks_only_matching_lines() {
        let pick: Pick =
            serde_json::from_value(json!({"where": {"/type": "say", "/a/b": 1}, "value": "/text"}))
                .expect("pick");
        assert_eq!(
            pick.find(&json!({"type": "say", "a": {"b": 1}, "text": "hi"}))
                .as_deref(),
            Some("hi")
        );
        assert_eq!(
            pick.find(&json!({"type": "say", "a": {"b": 2}, "text": "hi"})),
            None
        );
        assert_eq!(pick.find(&json!({"type": "say", "text": "hi"})), None);
    }

    #[tokio::test]
    async fn splits_lines_and_keeps_an_unfinished_last_one() {
        let mut lines = Lines::new(&b"one\n\ntwo"[..]);
        let mut all = Vec::new();
        while let Some(line) = lines.next().await.expect("line") {
            all.push(line);
        }
        assert_eq!(all, ["one", "", "two"]);
    }

    #[tokio::test]
    async fn an_endless_line_is_refused() {
        assert!(Lines::new(tokio::io::repeat(b'x')).next().await.is_err());
    }

    #[test]
    fn tail_keeps_the_end_and_whole_characters() {
        let mut tail = Tail::default();
        for _ in 0..5000 {
            tail.push("é€");
        }
        tail.push("end");
        assert!(tail.text().len() <= 2 * Tail::LONGEST && tail.text().ends_with("€end"));
    }
}
