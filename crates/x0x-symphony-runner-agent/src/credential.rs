//! Sign-ins, read outside the sandbox when a request needs one.

use std::{
    fmt,
    path::{Path, PathBuf},
};

use serde::Deserialize;
use serde_json::Value;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

use crate::{config::expand, Error, Result};

#[cfg(unix)]
const LARGEST_FILE: u64 = 256 * 1024;

/// Where a sign-in comes from.
///
/// Never the runner's environment: macOS lets any program of the same user read
/// that, and a sandbox cannot forbid it.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(tag = "from", rename_all = "snake_case", deny_unknown_fields)]
pub enum SignIn {
    /// The model needs none.
    #[default]
    None,
    /// A file with an API key and nothing else.
    File {
        /// The file.
        path: PathBuf,
        /// What the owner should do when there is no key, or a refused one.
        #[serde(default)]
        renew: Option<String>,
    },
    /// A field in a JSON file kept by the vendor's own program. If the field is
    /// not at the top, the file must hold exactly one entry that has it.
    JsonFile {
        /// The file.
        path: PathBuf,
        /// Field that holds the token.
        field: String,
        /// Field that holds the time it stops working, in RFC 3339.
        #[serde(default)]
        expires: Option<String>,
        /// What the owner should do when it has expired.
        #[serde(default)]
        renew: Option<String>,
    },
    /// The key of a borrowed model. No file can say this.
    #[serde(skip)]
    Held(Secret),
}

/// A secret that cannot be printed by accident.
#[derive(Clone)]
pub struct Secret(String);

impl Secret {
    pub(crate) fn new(value: String) -> Self {
        Self(value)
    }

    pub(crate) fn reveal(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("Secret(hidden)")
    }
}

impl SignIn {
    pub(crate) fn expand(&mut self) {
        if let Self::File { path, .. } | Self::JsonFile { path, .. } = self {
            *path = expand(path);
        }
    }

    /// The file the agent must never read, if there is one.
    pub(crate) fn file(&self) -> Option<&Path> {
        match self {
            Self::None | Self::Held(_) => None,
            Self::File { path, .. } | Self::JsonFile { path, .. } => Some(path),
        }
    }

    /// Whether an API key is there, for a file that only the owner writes. A
    /// vendor's own file may still change before the first request.
    ///
    /// # Errors
    ///
    /// Says what to do when there is none.
    pub(crate) fn check_key(&self) -> Result<()> {
        match self {
            Self::File { .. } => self.read_file().map(drop),
            Self::None | Self::JsonFile { .. } | Self::Held(_) => Ok(()),
        }
    }

    /// What to tell the owner when the sign-in no longer works.
    pub(crate) fn renew_hint(&self) -> String {
        match self {
            Self::File {
                renew: Some(renew), ..
            }
            | Self::JsonFile {
                renew: Some(renew), ..
            } => renew.clone(),
            Self::File { path, .. } => format!("put a working API key in {}", path.display()),
            Self::JsonFile { path, .. } => format!("renew the sign-in in {}", path.display()),
            Self::None | Self::Held(_) => {
                "the model server wants a sign-in, but none is configured".to_owned()
            }
        }
    }

    /// Read the sign-in. Errors never contain its value.
    pub(crate) async fn read(&self) -> Result<Option<Secret>> {
        match self {
            Self::None => Ok(None),
            Self::Held(key) => Ok(Some(key.clone())),
            Self::File { .. } | Self::JsonFile { .. } => {
                let source = self.clone();
                tokio::task::spawn_blocking(move || source.read_file())
                    .await
                    .map_err(|_join| Error::SignIn(self.renew_hint()))?
                    .map(Some)
            }
        }
    }

    fn read_file(&self) -> Result<Secret> {
        if let Self::File { path, .. } = self {
            return self.read_key(path);
        }
        let Self::JsonFile {
            path,
            field,
            expires,
            ..
        } = self
        else {
            return Err(Error::SignIn(self.renew_hint()));
        };
        let text = read_private_file(path)?;
        // The parser's own message could quote the file, so it is dropped.
        let file: Value = serde_json::from_str(&text)
            .map_err(|_error| Error::config(path.display().to_string(), "is not valid JSON"))?;
        let entry = find_entry(&file, field).ok_or_else(|| {
            Error::config(
                path.display().to_string(),
                format!("needs exactly one entry with {field:?}"),
            )
        })?;
        if let Some(until) = expires
            .as_ref()
            .and_then(|name| entry.get(name))
            .and_then(Value::as_str)
        {
            let expired = OffsetDateTime::parse(until, &Rfc3339)
                .is_ok_and(|until| until <= OffsetDateTime::now_utc());
            if expired {
                return Err(Error::SignIn(self.renew_hint()));
            }
        }
        entry
            .get(field)
            .and_then(Value::as_str)
            .filter(|token| !token.is_empty())
            .map(|token| Secret::new(token.to_owned()))
            .ok_or_else(|| Error::SignIn(self.renew_hint()))
    }
}

impl SignIn {
    fn read_key(&self, path: &Path) -> Result<Secret> {
        let text = match read_private_file(path) {
            Err(Error::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
                String::new()
            }
            text => text?,
        };
        // Editors and `echo` end a file with a new line.
        let key = text.trim();
        if key.is_empty() {
            return Err(Error::config(
                path.display().to_string(),
                format!("there is no key yet. {}", self.renew_hint()),
            ));
        }
        if !key.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(Error::config(
                path.display().to_string(),
                "must hold one API key and nothing else",
            ));
        }
        Ok(Secret::new(key.to_owned()))
    }
}

fn find_entry<'a>(file: &'a Value, field: &str) -> Option<&'a Value> {
    if file.get(field).is_some() {
        return Some(file);
    }
    let mut entries = file
        .as_object()?
        .values()
        .filter(|entry| entry.get(field).is_some());
    let first = entries.next()?;
    entries.next().is_none().then_some(first)
}

#[cfg(unix)]
fn read_private_file(path: &Path) -> Result<String> {
    use std::{
        io::Read,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
    };
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags((nix::fcntl::OFlag::O_NOFOLLOW | nix::fcntl::OFlag::O_NONBLOCK).bits())
        .open(path)
        .map_err(|source| Error::io(path, source))?;
    let about = file.metadata().map_err(|source| Error::io(path, source))?;
    let mine = about.uid() == nix::unistd::geteuid().as_raw();
    if !about.is_file() || !mine || about.mode() & 0o077 != 0 || about.len() > LARGEST_FILE {
        return Err(Error::config(
            path.display().to_string(),
            "must be an ordinary file that only you can open",
        ));
    }
    let mut text = String::new();
    file.take(LARGEST_FILE)
        .read_to_string(&mut text)
        .map_err(|source| Error::io(path, source))?;
    Ok(text)
}

#[cfg(not(unix))]
fn read_private_file(path: &Path) -> Result<String> {
    Err(Error::config(
        path.display().to_string(),
        "sign-in files are not supported on this system yet",
    ))
}

#[cfg(all(test, unix))]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const TOKEN: &str = "made-up-token";

    fn file(dir: &Path, text: &str) -> SignIn {
        let path = dir.join("sign-in.json");
        std::fs::write(&path, text).expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        SignIn::JsonFile {
            path,
            field: "key".to_owned(),
            expires: Some("until".to_owned()),
            renew: None,
        }
    }

    async fn read(sign_in: &SignIn) -> Option<String> {
        sign_in
            .read()
            .await
            .ok()
            .flatten()
            .map(|secret| secret.reveal().to_owned())
    }

    #[tokio::test]
    async fn finds_the_token_at_the_top_or_in_the_only_entry() {
        let dir = tempfile::tempdir().expect("tempdir");
        for text in [
            format!(r#"{{"key":"{TOKEN}"}}"#),
            format!(r#"{{"a::b":{{"key":"{TOKEN}","until":"2999-01-01T00:00:00Z"}},"other":1}}"#),
        ] {
            assert_eq!(read(&file(dir.path(), &text)).await.as_deref(), Some(TOKEN));
        }
        for text in [
            r#"{"a":{"key":"1"},"b":{"key":"2"}}"#.to_owned(),
            r#"{"key":""}"#.to_owned(),
            "{}".to_owned(),
            format!(r#"{{"key":"{TOKEN}","until":"2001-01-01T00:00:00Z"}}"#),
        ] {
            assert_eq!(read(&file(dir.path(), &text)).await, None, "{text}");
        }
    }

    #[tokio::test]
    async fn open_or_linked_files_are_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let good = file(dir.path(), &format!(r#"{{"key":"{TOKEN}"}}"#));
        let SignIn::JsonFile { path, .. } = &good else {
            unreachable!()
        };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        assert_eq!(read(&good).await, None);
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(path, &link).expect("link");
        let linked = SignIn::JsonFile {
            path: link,
            field: "key".to_owned(),
            expires: None,
            renew: None,
        };
        assert_eq!(read(&linked).await, None);
    }

    #[tokio::test]
    async fn a_key_file_holds_one_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("key");
        let sign_in = SignIn::File {
            path: path.clone(),
            renew: Some("make one".to_owned()),
        };
        let missing = sign_in.check_key().expect_err("missing").to_string();
        assert!(missing.contains("no key yet") && missing.contains("make one"));
        let put = |text: &str, mode| {
            std::fs::write(&path, text).expect("write");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");
        };
        for text in [TOKEN.to_owned(), format!("{TOKEN}\r\n")] {
            put(&text, 0o600);
            assert_eq!(read(&sign_in).await.as_deref(), Some(TOKEN));
        }
        for text in ["", "\n", "two words", "two\nlines", "a\u{7}b", "caf\u{e9}"] {
            put(text, 0o600);
            let error = sign_in.check_key().expect_err("not a key").to_string();
            assert!(text.trim().is_empty() || !error.contains(text), "{error}");
        }
        put(TOKEN, 0o644);
        assert!(sign_in.check_key().is_err(), "others can read it");
    }

    #[tokio::test]
    async fn no_message_contains_the_token() {
        let dir = tempfile::tempdir().expect("tempdir");
        for text in [
            format!("{{\"key\": {TOKEN}"),
            format!(r#"{{"key":["{TOKEN}"]}}"#),
        ] {
            let error = file(dir.path(), &text).read().await.expect_err("malformed");
            assert!(!format!("{error} {error:?}").contains(TOKEN));
        }
        assert!(!format!("{:?}", Secret::new(TOKEN.to_owned())).contains(TOKEN));
    }
}
