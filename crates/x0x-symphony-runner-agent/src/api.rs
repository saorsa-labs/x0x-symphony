//! What differs between the kinds of model server.

use hyper::header::{self, HeaderName};
use serde::Deserialize;

/// The API that a model server speaks.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Api {
    /// `OpenAI`'s, which most local servers and many providers speak too.
    #[default]
    Openai,
    /// Anthropic's Messages API.
    Anthropic,
    /// Google's Gemini API.
    Gemini,
}

impl Api {
    /// The header that carries a plain key, if it is not `Authorization`.
    pub(crate) const fn key_header(self) -> Option<HeaderName> {
        match self {
            Self::Openai => None,
            Self::Anthropic => Some(HeaderName::from_static("x-api-key")),
            Self::Gemini => Some(HeaderName::from_static("x-goog-api-key")),
        }
    }

    /// Ask the server at `url` for its models.
    pub(crate) fn list_models(
        self,
        client: &reqwest::Client,
        url: &str,
    ) -> reqwest::RequestBuilder {
        match self {
            Self::Openai => client.get(format!("{url}/models")),
            Self::Anthropic => client
                .get(format!("{url}/v1/models?limit=1000"))
                .header("anthropic-version", "2023-06-01"),
            Self::Gemini => client.get(format!("{url}/v1beta/models?pageSize=1000")),
        }
    }

    /// Add the owner's key to a request.
    pub(crate) fn sign(
        self,
        request: reqwest::RequestBuilder,
        key: &str,
    ) -> reqwest::RequestBuilder {
        match self.key_header() {
            Some(name) => request.header(name, key),
            None => request.header(header::AUTHORIZATION, format!("Bearer {key}")),
        }
    }

    /// Whether a tool with this `type` runs where the agent runs. New kinds are
    /// not known here, and so are taken to run at the provider.
    pub(crate) fn is_local_tool(self, kind: Option<&str>) -> bool {
        match self {
            Self::Openai => matches!(kind, Some("function" | "custom")),
            Self::Anthropic => kind.is_none_or(|kind| {
                kind == "custom"
                    // Only with a date: `bash_code_execution_…` runs elsewhere.
                    || ["bash_", "text_editor_", "memory_", "computer_"]
                        .iter()
                        .filter_map(|start| kind.strip_prefix(start))
                        .any(|date| {
                            !date.is_empty() && date.bytes().all(|byte| byte.is_ascii_digit())
                        })
            }),
            // Its tools have no type; see `hosted`.
            Self::Gemini => false,
        }
    }

    /// Whether a part of a request is what a tool was given or gave back. The
    /// server does not follow links in there.
    pub(crate) fn is_tool_data(self, key: &str) -> bool {
        match self {
            Self::Openai => false,
            Self::Anthropic => key == "input",
            Self::Gemini => matches!(key, "args" | "response"),
        }
    }
}
