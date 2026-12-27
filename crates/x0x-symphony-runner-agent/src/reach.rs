//! Asking a borrowed model from outside a job, in plain words and with no tools.

use std::{collections::BTreeSet, time::Duration};

use futures_util::StreamExt;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{
    borrowing::over,
    credential::Secret,
    gateway::said,
    lending::client,
    secrets::{secret_in, Found},
};

const LARGEST_ANSWER: usize = 1024 * 1024;

/// Who says something.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Whoever set the model up.
    System,
    /// Whoever asks it.
    User,
    /// The model.
    Assistant,
}

/// One thing that was said.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Said {
    /// Who said it.
    pub role: Role,
    /// What they said.
    pub content: String,
}

/// Why there is no answer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NoAnswer {
    /// The talk is longer than the model can take in.
    TooLong,
    /// Something in it looks like a password or a key, so it was not sent.
    Secret(String),
    /// The reason, for the owner.
    Because(String),
}

/// An open way to a borrowed model.
pub struct Reach {
    url: String,
    model: String,
    key: Secret,
}

impl Reach {
    pub(crate) fn new(local: &str, model: String, key: Secret) -> Self {
        let url = format!("http://{local}/v1/chat/completions");
        Self { url, model, key }
    }

    /// What the lender calls the model.
    #[must_use]
    pub fn model(&self) -> &str {
        &self.model
    }

    /// The model's answer to `talk`, if it comes within `limit`. Nothing is sent
    /// if a password or a key is found in it.
    ///
    /// # Errors
    ///
    /// Says why there is none.
    pub async fn answer(&self, talk: &[Said], limit: Duration) -> Result<String, NoAnswer> {
        let body = json!({"model": self.model, "messages": talk, "stream": false}).to_string();
        let found = secret_in(body.as_bytes(), &BTreeSet::new())
            .map_err(|()| NoAnswer::Because("this cannot be sent".to_owned()))?;
        if let Some(Found { kind, .. }) = found {
            return Err(NoAnswer::Secret(kind.to_owned()));
        }
        tokio::time::timeout(limit, self.ask(body))
            .await
            .unwrap_or_else(|_late| {
                let why = format!("{} took too long to answer", self.model);
                Err(NoAnswer::Because(why))
            })
    }

    async fn ask(&self, body: String) -> Result<String, NoAnswer> {
        let away = || {
            NoAnswer::Because(format!(
                "the lender of {} does not answer. Their machine may be off, or they took the \
                 loan back",
                self.model
            ))
        };
        let client = client().map_err(|_error| away())?;
        let request = client
            .post(&self.url)
            .header("content-type", "application/json")
            .bearer_auth(self.key.reveal())
            .body(body);
        let answer = request.send().await.map_err(|_error| away())?;
        let status = answer.status();
        let mut text = Vec::new();
        let mut parts = answer.bytes_stream();
        while let Some(part) = parts.next().await {
            text.extend_from_slice(&part.map_err(|_error| away())?);
            if text.len() > LARGEST_ANSWER {
                return Err(NoAnswer::Because("the answer is too large".to_owned()));
            }
        }
        if !status.is_success() {
            return Err(self.refused(status, &String::from_utf8_lossy(&text)));
        }
        words(&text).ok_or_else(|| {
            NoAnswer::Because(format!("{} gave an answer without words", self.model))
        })
    }

    fn refused(&self, status: StatusCode, text: &str) -> NoAnswer {
        if let Some(why) = over(status, text) {
            return NoAnswer::Because(why);
        }
        let why = said(text).unwrap_or_else(|| "it gave no reason".to_owned());
        if status == StatusCode::BAD_REQUEST && why.contains("context window") {
            return NoAnswer::TooLong;
        }
        NoAnswer::Because(format!("{} was not asked: {why}", self.model))
    }
}

/// What the model says, without what it only thought.
fn words(answer: &[u8]) -> Option<String> {
    let answer: Value = serde_json::from_slice(answer).ok()?;
    let text = answer.pointer("/choices/0/message/content")?.as_str()?;
    let text = text.trim_start();
    let text = match text.strip_prefix("<think>") {
        Some(thought) => thought.split_once("</think>")?.1,
        None => text,
    };
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn thoughts_are_not_an_answer() {
        let answer = |text: &str| {
            let answer = json!({"choices": [{"message": {"content": text}}]});
            words(answer.to_string().as_bytes())
        };
        assert_eq!(answer(" hello "), Some("hello".to_owned()));
        assert_eq!(
            answer("<think>a greeting</think>\nhello"),
            Some("hello".to_owned())
        );
        assert_eq!(answer("<think>it was cut off"), None);
        assert_eq!(answer(""), None);
        assert_eq!(words(b"{}"), None);
    }
}
