//! Keeps secrets out of the environment the daemon was started with.
//!
//! Any program of the same user can read the environment another one was
//! started with, and a sandbox cannot always forbid it. A program can change
//! its own environment later, but the first copy stays visible. So the daemon
//! starts itself again without its secrets, hands them over in a pipe, and only
//! then puts them back where the rest of the program looks for them.

use std::{
    ffi::OsStr,
    io::{Read, Write},
    os::unix::{ffi::OsStrExt, process::CommandExt},
    process::Command,
};

/// Set for the second start, which finds the secrets on standard input.
const HANDED_OVER: &str = "X0X_SYMPHONY_SECRETS_ON_STDIN";
const SECRET_WORDS: &[&str] = &[
    "TOKEN",
    "KEY",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "CREDENTIAL",
    "AUTH",
];
/// Always fits in a pipe that nobody reads yet.
const MOST_BYTES: usize = 16 * 1024;

/// Start again if the environment holds anything that looks like a secret.
///
/// Call it before any thread starts: it replaces the process or changes its
/// environment.
///
/// # Errors
///
/// Returns an error when the secrets do not fit or the program cannot start
/// itself. It must not go on then.
pub fn hide() -> std::io::Result<()> {
    // The process id stays the same, so a value left over from another program
    // is not taken for ours.
    let id = std::process::id().to_string();
    if std::env::var_os(HANDED_OVER).is_some_and(|value| value == *id) {
        std::env::remove_var(HANDED_OVER);
        let mut handed_over = Vec::new();
        std::io::stdin().read_to_end(&mut handed_over)?;
        for (name, value) in unpack(&handed_over) {
            std::env::set_var(OsStr::from_bytes(name), OsStr::from_bytes(value));
        }
        return Ok(());
    }

    let mut again = Command::new(std::env::current_exe()?);
    again.args(std::env::args_os().skip(1));
    let mut packed = Vec::new();
    for (name, value) in std::env::vars_os().filter(|(name, _)| is_secret(name)) {
        again.env_remove(&name);
        packed.extend_from_slice(name.as_bytes());
        packed.push(b'=');
        packed.extend_from_slice(value.as_bytes());
        packed.push(0);
    }
    if packed.is_empty() {
        return Ok(());
    }
    if packed.len() > MOST_BYTES {
        return Err(std::io::Error::other(
            "the environment holds too many secrets; start the daemon with only those it needs",
        ));
    }
    let (reader, mut writer) = std::io::pipe()?;
    writer.write_all(&packed)?;
    drop(writer);
    // Only returns if it failed.
    Err(again.env(HANDED_OVER, id).stdin(reader).exec())
}

fn is_secret(name: &OsStr) -> bool {
    let name = name.to_string_lossy().to_ascii_uppercase();
    SECRET_WORDS.iter().any(|word| name.contains(word))
}

fn unpack(packed: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    packed.split(|byte| *byte == 0).filter_map(|entry| {
        let end = entry.iter().position(|byte| *byte == b'=')?;
        Some((&entry[..end], &entry[end + 1..]))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_are_known_by_name() {
        for name in ["X0X_API_TOKEN", "X0XD_TOKEN", "some_api_key", "DB_PASSWORD"] {
            assert!(is_secret(OsStr::new(name)), "{name}");
        }
        for name in ["PATH", "HOME", "LANG", "RUST_LOG"] {
            assert!(!is_secret(OsStr::new(name)), "{name}");
        }
    }

    #[test]
    fn values_survive_the_handover() {
        let packed = b"A_TOKEN=one=two\0B_KEY=\0";
        let expected: [(&[u8], &[u8]); 2] = [(b"A_TOKEN", b"one=two"), (b"B_KEY", b"")];
        assert!(unpack(packed).eq(expected));
    }
}
