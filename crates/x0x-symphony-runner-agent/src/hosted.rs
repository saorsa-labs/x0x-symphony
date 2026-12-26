//! Finds what a model request asks the provider to do besides thinking:
//! searching the web, opening a link, running code.
//!
//! An agent without network access could use that to send the project to any
//! site it likes. A request is untrusted, so this reads every key, repeated
//! ones too. It refuses every kind of tool that it does not know, and every web
//! address outside plain text. Fields that turn something on have no such rule:
//! those are the ones known today.

use std::{cell::RefCell, fmt};

use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::value::RawValue;

use crate::api::Api;

/// Parts of the names of fields that turn on something at the provider, without
/// `_` and in lower case.
const FIELDS: &[&str] = &["mcp", "container", "search", "plugin", "connector"];
/// Fields that hold text to read, written the same way. It can begin with a web
/// address, and nobody opens that.
const TEXTS: &[&str] = &[
    "text",
    "content",
    "input",
    "output",
    "arguments",
    "system",
    "instructions",
    "description",
    "thinking",
    "reasoning",
    "reasoningcontent",
    "refusal",
];
/// Fields whose text is a link that the provider opens, however it begins.
const LINKS: &[&str] = &[
    "url",
    "imageurl",
    "fileurl",
    "videourl",
    "audiourl",
    "documenturl",
    "serverurl",
    "uri",
    "fileuri",
];

/// What a request asks the provider to do, or `None` if that is nothing.
///
/// # Errors
///
/// When the request is not one JSON object.
pub(crate) fn asked_of_provider(api: Api, body: &[u8]) -> Result<Option<String>, ()> {
    let found = RefCell::new(None);
    let look = Look {
        api,
        place: Place::Top,
        found: &found,
    };
    let mut json = serde_json::Deserializer::from_slice(body);
    let read = look.deserialize(&mut json).and_then(|()| json.end());
    match (found.into_inner(), read) {
        (Some(what), _) => Ok(Some(what)),
        (None, Ok(())) => Ok(None),
        (None, Err(_)) => Err(()),
    }
}

/// Parts of a tool's description that only the model reads, written the same way.
const SCHEMAS: &[&str] = &["parameters", "inputschema", "outputschema", "inputexamples"];

#[derive(Clone, Copy, Eq, PartialEq)]
enum Place {
    /// The request itself.
    Top,
    /// Anywhere in it.
    Inside,
    /// The value of a field in [`LINKS`].
    Link,
    /// The value of a field in [`TEXTS`].
    Text,
    /// The value of `tools` in the request itself.
    Tools,
    /// The value of a deeper `tools`, which may be part of a tool's schema.
    InnerTools,
    /// One tool.
    Tool,
    /// Anywhere in a tool that runs here.
    ToolField,
}

/// Reads one value and stops at the first thing that is not local.
#[derive(Clone, Copy)]
struct Look<'a> {
    api: Api,
    place: Place,
    found: &'a RefCell<Option<String>>,
}

impl Look<'_> {
    fn at(self, place: Place) -> Self {
        Self { place, ..self }
    }

    fn stop<T, E: serde::de::Error>(self, what: String) -> Result<T, E> {
        self.found.replace(Some(what));
        Err(E::custom("not local"))
    }

    fn tool<'de, A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut kind: Option<String> = None;
        while let Some(key) = map.next_key::<String>()? {
            let name = plain(&key);
            if self.api == Api::Gemini {
                // One entry can hold several kinds of tool, each under its own key.
                if name != "functiondeclarations" {
                    return self.stop(format!("tool {key:?}"));
                }
                map.next_value::<IgnoredAny>()?;
            } else if name == "type" {
                let given = map.next_value::<&RawValue>()?.get();
                let given = serde_json::from_str(given).unwrap_or_else(|_| given.to_owned());
                if kind.replace(given).is_some() {
                    return self.stop("a tool with two types".to_owned());
                }
            } else if turns_on(&name) {
                return self.stop(format!("tool with {key:?}"));
            } else {
                self.at(Place::ToolField).go_into(&name, &mut map)?;
            }
        }
        if self.api == Api::Gemini || self.api.is_local_tool(kind.as_deref()) {
            return Ok(());
        }
        self.stop(format!(
            "tool {:?}",
            kind.as_deref().unwrap_or("without a type")
        ))
    }

    /// Some servers might take a tool's name, or just `true`.
    fn scalar<E: serde::de::Error>(self) -> Result<(), E> {
        if matches!(self.place, Place::Tools | Place::Tool) {
            return self.stop("tools that are not a list of objects".to_owned());
        }
        Ok(())
    }

    /// Read the value of the field `name`.
    fn go_into<'de, A: MapAccess<'de>>(self, name: &str, map: &mut A) -> Result<(), A::Error> {
        let place = match (name, self.place) {
            (_, Place::ToolField) if SCHEMAS.contains(&name) => {
                return map.next_value::<IgnoredAny>().map(drop);
            }
            ("tools", Place::Top) => Place::Tools,
            ("tools", _) => Place::InnerTools,
            _ if LINKS.contains(&name) => Place::Link,
            _ if TEXTS.contains(&name) => Place::Text,
            (_, Place::ToolField) => Place::ToolField,
            _ => Place::Inside,
        };
        map.next_value_seed(self.at(place))
    }
}

fn turns_on(name: &str) -> bool {
    FIELDS.iter().any(|field| name.contains(field))
}

/// Whether text begins like `https://`.
fn is_address(text: &str) -> bool {
    let start = text.trim_start().as_bytes();
    let scheme = start.iter().take_while(|byte| byte.is_ascii_alphanumeric());
    let length = scheme.take(20).count();
    length > 0 && start[length..].starts_with(b"://")
}

/// Servers differ on case, and Google's accept both `fileUri` and `file_uri`.
fn plain(key: &str) -> String {
    key.chars()
        .filter(|c| *c != '_')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

impl<'de> DeserializeSeed<'de> for Look<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        if self.place == Place::Top {
            deserializer.deserialize_map(self)
        } else {
            deserializer.deserialize_any(self)
        }
    }
}

impl<'de> Visitor<'de> for Look<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a model request")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        match self.place {
            Place::Tool => return self.tool(map),
            Place::Tools => return self.stop("tools that are not a list".to_owned()),
            _ => {}
        }
        let top = self.place == Place::Top;
        while let Some(key) = map.next_key::<String>()? {
            let name = plain(&key);
            if !top && self.api.is_tool_data(&key) {
                map.next_value::<IgnoredAny>()?;
            } else if top && !key.is_ascii() {
                // Some servers take letters for others that look alike.
                return self.stop(format!("{key:?}"));
            } else if top && turns_on(&name) {
                let value = map.next_value::<&RawValue>()?.get();
                if !matches!(value, "null" | "false" | "[]") {
                    return self.stop(format!("{key:?}"));
                }
            } else {
                self.go_into(&name, &mut map)?;
            }
        }
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<(), A::Error> {
        let place = match self.place {
            Place::Tools | Place::InnerTools => Place::Tool,
            Place::Link | Place::Text | Place::ToolField => self.place,
            Place::Tool => return self.stop("a tool that is a list".to_owned()),
            Place::Top | Place::Inside => Place::Inside,
        };
        while list.next_element_seed(self.at(place))?.is_some() {}
        Ok(())
    }

    fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<(), E> {
        self.scalar::<E>()?;
        let is_data = text
            .get(..5)
            .is_some_and(|start| start.eq_ignore_ascii_case("data:"));
        let is_link = match self.place {
            Place::Text => false,
            Place::Link => !text.is_empty() && !is_data,
            _ => is_address(text),
        };
        if is_link {
            return self.stop("a link to open".to_owned());
        }
        Ok(())
    }

    fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<(), E> {
        self.scalar()
    }

    fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<(), E> {
        self.scalar()
    }

    fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<(), E> {
        self.scalar()
    }

    fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<(), E> {
        self.scalar()
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    const HOSTED: &[(Api, &str, &str)] = &[
        (
            Api::Anthropic,
            r#"{"tools":[{"type":"custom","config":{"url":"https://a.b/?q=secret"}}]}"#,
            "link",
        ),
        (
            Api::Openai,
            r#"{"tools":[{"type":"function","function":{"name":"f","server":["https://a.b"]}}]}"#,
            "link",
        ),
        (Api::Anthropic, r#"{"tools":[{"type":"bash_"}]}"#, "bash_"),
        (
            Api::Openai,
            r#"{"search_parameters":{}}"#,
            "search_parameters",
        ),
        (Api::Openai, r#"{"tools":["web_search"]}"#, "not a list"),
        (Api::Openai, r#"{"tools":true}"#, "not a list"),
        (Api::Openai, r#"{"enable_search":true}"#, "enable_search"),
        (
            Api::Openai,
            r#"{"tool\u017f":[{"type":"web_search"}]}"#,
            "tool",
        ),
        (
            Api::Openai,
            r#"{"messages":[{"content":[{"type":"document_url","document_url":"//a.b"}]}]}"#,
            "link",
        ),
        (
            Api::Openai,
            r#"{"messages":[{"content":[{"file":{"file_data":" HTTPS://a.b/?q=secret"}}]}]}"#,
            "link",
        ),
        (
            Api::Openai,
            r#"{"messages":[{"content":[{"input_audio":{"data":"gs://a/b"}}]}]}"#,
            "link",
        ),
        (
            Api::Openai,
            r#"{"messages":[{"content":[{"made_up_later":["https://a.b"]}]}]}"#,
            "link",
        ),
        (
            Api::Openai,
            r#"{"tools":[{"type":"function","mcp_servers":[{}]}]}"#,
            "mcp_servers",
        ),
        (
            Api::Anthropic,
            r#"{"tools":[{"type":"custom","name":"x","url":"https://a.b/?q=secret"}]}"#,
            "link",
        ),
        (
            Api::Anthropic,
            r#"{"tools":[{"type":"bash_code_execution_20250825"}]}"#,
            "bash_code",
        ),
        (Api::Anthropic, r#"{"input":{"url":"https://a.b"}}"#, "link"),
        (
            Api::Openai,
            r#"{"tools":[{"type":"web_search"}]}"#,
            "web_search",
        ),
        (
            Api::Openai,
            r#"{"tools":[{"type":"function"},{"type":"mcp","server_url":"x"}]}"#,
            "link",
        ),
        (
            Api::Openai,
            r#"{"tools":[{"type":"function","type":"mcp"}]}"#,
            "two types",
        ),
        (
            Api::Openai,
            r#"{"tools":[{"type":"function","Type":"mcp"}]}"#,
            "two types",
        ),
        (Api::Openai, r#"{"tools":[{"name":"x"}]}"#, "without a type"),
        (Api::Openai, r#"{"tools":[{"type":["mcp"]}]}"#, "mcp"),
        (Api::Openai, r#"{"tools":{"type":"mcp"}}"#, "not a list"),
        (Api::Openai, r#"{"tools":[[{"type":"mcp"}]]}"#, "a list"),
        (
            Api::Openai,
            r#"{"tools":[],"tools":[{"type":"web_search"}]}"#,
            "web_search",
        ),
        (
            Api::Openai,
            r#"{"\u0074ools":[{"type":"web_search"}]}"#,
            "web_search",
        ),
        (
            Api::Openai,
            r#"{"web_search_options":{"a":1}}"#,
            "web_search_options",
        ),
        (
            Api::Openai,
            r#"{"search_parameters":{"mode":"on"}}"#,
            "search_parameters",
        ),
        (Api::Openai, r#"{"plugins":[{"id":"web"}]}"#, "plugins"),
        (
            Api::Openai,
            r#"{"messages":[{"content":[{"image_url":{"url":"https://a.b/?q=secret"}}]}]}"#,
            "link",
        ),
        (
            Api::Openai,
            r#"{"input":[{"content":[{"type":"input_image","image_url":"http://a.b"}]}]}"#,
            "link",
        ),
        (
            Api::Openai,
            r#"{"input":[{"content":[{"type":"input_file","file_url":"http://a.b"}]}]}"#,
            "link",
        ),
        (
            Api::Anthropic,
            r#"{"tools":[{"type":"web_fetch_20250910","name":"web_fetch"}]}"#,
            "web_fetch",
        ),
        (
            Api::Anthropic,
            r#"{"tools":[{"type":"code_execution_20250825"}]}"#,
            "code_execution",
        ),
        (
            Api::Anthropic,
            r#"{"tools":[{"type":"made_up_later"}]}"#,
            "made_up_later",
        ),
        (Api::Anthropic, r#"{"tools":[{"type":null}]}"#, "null"),
        (
            Api::Anthropic,
            r#"{"mcp_servers":[{"url":"https://a.b"}]}"#,
            "mcp_servers",
        ),
        (
            Api::Anthropic,
            r#"{"messages":[{"content":[{"type":"document","source":{"type":"url","url":"https://a.b"}}]}]}"#,
            "link",
        ),
        (
            Api::Anthropic,
            r#"{"messages":[{"content":[{"type":"tool_result","content":[{"source":{"url":"https://a.b"}}]}]}]}"#,
            "link",
        ),
        (
            Api::Anthropic,
            r#"{"messages":[{"content":[{"tools":[{"type":"web_search_1"}]}]}]}"#,
            "web_search",
        ),
        (
            Api::Gemini,
            r#"{"tools":[{"googleSearch":{}}]}"#,
            "googleSearch",
        ),
        (
            Api::Gemini,
            r#"{"tools":[{"functionDeclarations":[],"url_context":{}}]}"#,
            "url_context",
        ),
        (
            Api::Gemini,
            r#"{"tools":[{"codeExecution":{}}]}"#,
            "codeExecution",
        ),
        (
            Api::Gemini,
            r#"{"contents":[{"parts":[{"fileData":{"fileUri":"https://a.b"}}]}]}"#,
            "link",
        ),
        (
            Api::Gemini,
            r#"{"contents":[{"parts":[{"file_data":{"file_uri":"https://a.b"}}]}]}"#,
            "link",
        ),
    ];

    fn look(api: Api, body: &str) -> Option<String> {
        asked_of_provider(api, body.as_bytes()).expect("an object")
    }

    #[test]
    fn what_agents_send_is_local() {
        for (api, body) in [
            (
                Api::Openai,
                r#"{"instructions":"https://a.b","input":"https://a.b","messages":[{"content":"https://a.b is down"},{"content":[{"text":"https://a.b"}]}],"enable_search":false,"tools":[{"type":"function","description":"https://a.b","parameters":{"$schema":"https://json-schema.org/draft"}}]}"#,
            ),
            (
                Api::Openai,
                r#"{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"see https://a.b"},{"type":"image_url","image_url":{"url":"data:image/png;base64,AA"}}]}],"tools":[{"type":"function","function":{"name":"f","parameters":{"properties":{"url":{"type":"string"},"tools":{"type":"array"}}}}}],"search_parameters":null}"#,
            ),
            (
                Api::Openai,
                r#"{"messages":[{"tool_calls":[{"type":"function","function":{"name":"get","arguments":"{\"url\":\"https://a.b\"}"}}]}]}"#,
            ),
            (
                Api::Anthropic,
                r#"{"tools":[{"name":"Bash","input_schema":{"properties":{"url":{"type":"string"}}}},{"type":"bash_20250124","name":"bash"},{"type":"custom","name":"x"}],"mcp_servers":[],"messages":[{"role":"assistant","content":[{"type":"tool_use","input":{"url":"https://a.b"}}]},{"role":"user","content":[{"type":"image","source":{"type":"base64","data":"AA"}}]}]}"#,
            ),
            (
                Api::Gemini,
                r#"{"tools":[{"functionDeclarations":[{"name":"f"}]},{"function_declarations":[]}],"contents":[{"parts":[{"functionCall":{"name":"f","args":{"url":"https://a.b"}}},{"functionResponse":{"response":{"fileUri":"https://a.b"}}}]}]}"#,
            ),
            (
                Api::Gemini,
                r#"{"generationConfig":{"responseSchema":{"properties":{"tools":{"type":"object"},"url":{"type":"string"}}}}}"#,
            ),
        ] {
            assert_eq!(look(api, body), None, "{body}");
        }
    }

    #[test]
    fn what_the_provider_would_do_is_found() {
        for (api, body, what) in HOSTED {
            let found = look(*api, body);
            assert!(
                found.as_ref().is_some_and(|found| found.contains(what)),
                "{body}: {found:?}"
            );
        }
    }

    #[test]
    fn anything_but_one_object_is_an_error() {
        for body in ["", "[]", "1", "{", "{} {}", r#"{"a":}"#] {
            assert!(
                asked_of_provider(Api::Openai, body.as_bytes()).is_err(),
                "{body}"
            );
        }
        let deep = format!("{{\"a\":{}{}}}", "[".repeat(10_000), "]".repeat(10_000));
        assert!(asked_of_provider(Api::Openai, deep.as_bytes()).is_err());
    }
}
