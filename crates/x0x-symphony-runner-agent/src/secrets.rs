//! Finds passwords and keys in a request, before it goes to a friend's machine.
//!
//! This is a net for mistakes and not a wall: an agent that wants to hide a key
//! only has to write it differently. It knows keys that begin in a known way,
//! AWS secret keys by their name, private keys, signed tokens, and passwords in
//! addresses. `password = "..."` could be anything, so it is not looked for.

use std::{cell::RefCell, collections::BTreeSet, fmt};

use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};

/// A real key has at least so many different characters, `ghp_xxxx` has not.
const DIFFERENT: usize = 8;
/// The key of a private key block is among its first so many words.
const BLOCK: usize = 60;
/// How the first line of every OpenSSH key begins. Keys of one kind can have all
/// of that line in common, so the second one tells them apart.
const OPENSSH: &[u8] = b"b3BlbnNzaC1rZXktdjE";

/// Which characters follow the beginning of a key.
#[derive(Clone, Copy)]
enum Of {
    Hex,
    Alphanumeric,
    /// Letters, digits, `_` and `-`.
    Word,
    /// `Word` and `.`.
    Dotted,
    /// `Word` and `/`.
    Path,
}

/// What a key is, how it can begin, and which and how many characters follow at
/// least.
const KEYS: &[(&str, &[&str], Of, usize)] = &[
    (
        "a GitHub token",
        &["ghp_", "gho_", "ghu_", "ghr_"],
        Of::Alphanumeric,
        36,
    ),
    ("a GitHub token", &["ghs_"], Of::Dotted, 36),
    ("a GitHub token", &["github_pat_"], Of::Word, 60),
    ("a GitLab token", &["glpat-", "gldt-"], Of::Word, 20),
    ("an Anthropic key", &["sk-ant-"], Of::Word, 40),
    (
        "an OpenAI key",
        &["sk-proj-", "sk-svcacct-", "sk-admin-"],
        Of::Word,
        40,
    ),
    ("an OpenRouter key", &["sk-or-v1-"], Of::Hex, 40),
    ("an API key", &["sk-"], Of::Alphanumeric, 32),
    ("a Google key", &["AIza"], Of::Word, 35),
    ("an xAI key", &["xai-"], Of::Alphanumeric, 40),
    ("a Groq key", &["gsk_"], Of::Alphanumeric, 40),
    ("a Perplexity key", &["pplx-"], Of::Alphanumeric, 40),
    ("a Hugging Face token", &["hf_"], Of::Alphanumeric, 34),
    (
        "a Slack token",
        &[
            "xoxb-",
            "xoxp-",
            "xoxe-",
            "xoxa-",
            "xoxs-",
            "xapp-",
            "xoxe.xoxp-",
            "xoxe.xoxb-",
        ],
        Of::Word,
        24,
    ),
    (
        "a Stripe key",
        &["sk_live_", "rk_live_"],
        Of::Alphanumeric,
        20,
    ),
    ("an npm token", &["npm_"], Of::Alphanumeric, 36),
    ("a PyPI token", &["pypi-AgEIcHlwaS5vcmc"], Of::Word, 50),
    ("a RubyGems key", &["rubygems_"], Of::Hex, 48),
    (
        "a DigitalOcean token",
        &["dop_v1_", "doo_v1_", "dor_v1_"],
        Of::Hex,
        64,
    ),
    ("a SendGrid key", &["SG."], Of::Dotted, 60),
    ("a Shopify token", &["shpat_"], Of::Hex, 32),
    ("a Databricks token", &["dapi"], Of::Hex, 32),
    ("a Vault token", &["hvs."], Of::Word, 24),
    ("a Tailscale key", &["tskey-"], Of::Word, 20),
    (
        "a Slack webhook",
        &["https://hooks.slack.com/services/T"],
        Of::Path,
        35,
    ),
    (
        "a Discord webhook",
        &["https://discord.com/api/webhooks/"],
        Of::Path,
        60,
    ),
    ("a Linear key", &["lin_api_"], Of::Alphanumeric, 40),
    ("a Notion token", &["ntn_"], Of::Alphanumeric, 46),
    ("a Doppler token", &["dp.pt."], Of::Alphanumeric, 43),
    ("a Pulumi token", &["pul-"], Of::Hex, 40),
    ("an age key", &["AGE-SECRET-KEY-1"], Of::Alphanumeric, 58),
];
const ADDRESS: &str = "an address with a password";
/// These have exactly 16 more letters and digits.
const AWS: &[&str] = &["AKIA", "ASIA"];
/// What the other half of an AWS key is called. It has no beginning of its own.
const AWS_NAMES: &[&str] = &["secret_access_key", "secretaccesskey"];
/// The signature of the example token on `jwt.io`.
const FAMOUS: &str = "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
/// Parts of texts that stand where a key goes.
const STAND_INS: &[&str] = &["example", "password", "placeholder", "xxxx", "your"];
/// Passwords that nobody would keep secret.
const NO_PASSWORDS: &[&str] = &[
    "admin", "changeme", "guest", "hunter2", "pass", "passwd", "token", "postgres", "root",
    "secret", "test", "user",
];
/// Ends of names that belong to this machine or to nobody.
const NOWHERE: &[&str] = &[
    ".example",
    ".example.com",
    ".example.net",
    ".example.org",
    ".invalid",
    ".local",
    ".localhost",
    ".test",
];

/// Beginnings of addresses of this machine, and of those for documentation.
const NO_ADDRESSES: &[&str] = &["127.", "0.0.0.0", "192.0.2.", "198.51.100.", "203.0.113."];

/// Something in a request that should not leave this machine.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Found {
    /// What it looks like, such as `a GitHub token`.
    pub(crate) kind: &'static str,
    /// The name it is given to, such as `GITHUB_TOKEN`, so that its owner finds
    /// it. Empty if there is none.
    pub(crate) after: String,
}

/// The first password or key in a request that is not one of `made_up`. Those are
/// compared whole: a part of a made-up key could begin a real one.
///
/// # Errors
///
/// When the request is not JSON.
pub(crate) fn secret_in(body: &[u8], made_up: &BTreeSet<String>) -> Result<Option<Found>, ()> {
    let found = RefCell::new(None);
    let look = Look {
        made_up,
        found: &found,
    };
    let mut json = serde_json::Deserializer::from_slice(body);
    let read = look.deserialize(&mut json).and_then(|()| json.end());
    match (found.into_inner(), read) {
        (Some(found), _) => Ok(Some(found)),
        (None, Ok(())) => Ok(None),
        (None, Err(_)) => Err(()),
    }
}

/// Reads all text in a request, also the names of fields and repeated ones.
#[derive(Clone, Copy)]
struct Look<'a> {
    made_up: &'a BTreeSet<String>,
    found: &'a RefCell<Option<Found>>,
}

impl<'de> DeserializeSeed<'de> for Look<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Look<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a model request")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while map.next_key_seed(self)?.is_some() {
            map.next_value_seed(self)?;
        }
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<(), A::Error> {
        while list.next_element_seed(self)?.is_some() {}
        Ok(())
    }

    fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<(), E> {
        let Some(found) = search(text, self.made_up) else {
            return Ok(());
        };
        self.found.replace(Some(found));
        Err(E::custom("a secret"))
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
}

/// What a secret looks like, and the secret.
type Match<'a> = Option<(&'static str, &'a [u8])>;

fn search(text: &str, made_up: &BTreeSet<String>) -> Option<Found> {
    let bytes = text.as_bytes();
    (0..bytes.len()).find_map(|at| {
        let (kind, secret) = match bytes[at] {
            b':' => password(text.get(at..)?)?,
            b'-' => private_key(&bytes[at..])?,
            first if first.is_ascii_alphabetic() => {
                let text = &bytes[at..];
                let known = begins_word(&bytes[..at]).then(|| key(text)).flatten();
                known.or_else(|| aws_secret(text))?
            }
            _ => return None,
        };
        let secret = std::str::from_utf8(secret).ok()?;
        // A git diff puts a `+` before a line of a private key.
        let line = secret.strip_prefix('+').unwrap_or(secret);
        let is_made_up = made_up.contains(secret) || made_up.contains(line);
        (!is_made_up).then(|| Found {
            kind,
            after: name_before(&text[..at], kind == ADDRESS),
        })
    })
}

/// Whether a key can begin after `before`. Inside a longer word nothing begins, so
/// that no word is read twice. A `-` before it is fine, as in a git diff.
fn begins_word(before: &[u8]) -> bool {
    ends_word(before) || before.strip_suffix(b"-").is_some_and(ends_word)
}

/// Whether `text` ends with something that is not part of a word, or with a
/// letter that only looks like one.
fn ends_word(text: &[u8]) -> bool {
    let back = |count: usize| Some(text[text.len().checked_sub(count)?]);
    let Some(last) = back(1) else { return true };
    let is_part = last.is_ascii_alphanumeric() || b"_-.".contains(&last);
    // Tools are given JSON inside JSON, where `\n` and `\u0022` are written out.
    let is_escape = back(2) == Some(b'\\') && b"nrtbf".contains(&last)
        || back(6) == Some(b'\\') && back(5) == Some(b'u');
    let is_percent = back(3) == Some(b'%');
    let is_colour = last == b'm' && (2..24).any(|count| back(count) == Some(b'\x1b'));
    !is_part || is_escape || is_percent || is_colour
}

fn key(text: &[u8]) -> Match<'_> {
    let known = KEYS.iter().find_map(|(kind, starts, of, least)| {
        let start = starts
            .iter()
            .find(|start| text.starts_with(start.as_bytes()))?;
        let body = &text[start.len()..];
        let length = run(body, *of);
        // It can be the end of a sentence.
        let dots = body[..length]
            .iter()
            .rev()
            .take_while(|byte| **byte == b'.');
        let length = length - dots.count();
        let body = &body[..length];
        let is_key = matches!(of, Of::Hex | Of::Alphanumeric) || !is_words(body);
        (length >= *least && is_random(body) && is_key)
            .then_some((*kind, &text[..start.len() + length]))
    });
    known.or_else(|| aws(text)).or_else(|| signed_token(text))
}

fn aws(text: &[u8]) -> Match<'_> {
    AWS.iter()
        .find(|start| text.starts_with(start.as_bytes()))?;
    let length = run(text, Of::Alphanumeric);
    let word = &text[..length];
    let fits = length == 20
        && word
            .iter()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit());
    (fits && is_random(&word[4..])).then_some(("an AWS key", word))
}

fn aws_secret<'a>(text: &'a [u8]) -> Match<'a> {
    let rest = AWS_NAMES.iter().find_map(|name| {
        let (start, rest) = text.split_at_checked(name.len())?;
        start.eq_ignore_ascii_case(name.as_bytes()).then_some(rest)
    })?;
    let skip = |text: &'a [u8]| {
        let gap = text
            .iter()
            .take_while(|byte| b" \t\r\n\"'\\:=>".contains(byte));
        &text[gap.take(80).count()..]
    };
    let rest = skip(rest);
    // Kubernetes names a variable on one line and gives it a value on the next.
    let rest = rest.strip_prefix(b"value").map_or(rest, skip);
    let is_part = |byte: &&u8| byte.is_ascii_alphanumeric() || b"+/".contains(byte);
    let secret = &rest[..rest.iter().take_while(is_part).take(41).count()];
    (secret.len() == 40 && is_random(secret)).then_some(("an AWS secret key", secret))
}

/// Three parts with dots between them. The first two are JSON, in base64.
fn signed_token(text: &[u8]) -> Match<'_> {
    if !text.starts_with(b"eyJ") {
        return None;
    }
    let length = run(text, Of::Dotted);
    let mut parts = text[..length].split(|byte| *byte == b'.');
    let (head, claims, signature) = (parts.next()?, parts.next()?, parts.next()?);
    let length = head.len() + claims.len() + signature.len() + 2;
    let is_famous = signature == FAMOUS.as_bytes();
    (claims.starts_with(b"eyJ") && signature.len() >= 20 && is_random(signature) && !is_famous)
        .then_some(("a signed token", &text[..length]))
}

/// A block with a key in it. One line stands for all of it.
fn private_key(text: &[u8]) -> Match<'_> {
    let rest = text.strip_prefix(b"-----BEGIN ")?;
    let (title, block) = rest.split_at(rest.iter().position(|byte| *byte == b'-')?);
    if !title.ends_with(b"PRIVATE KEY") && !title.ends_with(b"PRIVATE KEY BLOCK") {
        return None;
    }
    // Code that only names the block has no key in it.
    // A line break can be written out as `\n`, and its `n` is not part of the key.
    let mut escaped = false;
    let mut lines = block
        .split(|byte| {
            let ends = escaped || (!byte.is_ascii_alphanumeric() && !b"+/=".contains(byte));
            escaped = !escaped && *byte == b'\\';
            ends
        })
        .take(BLOCK)
        .filter(|line| line.len() >= 40 && is_random(line));
    let first = lines.next()?;
    // In a git diff it has a `+` before it.
    let start = first.strip_prefix(b"+").unwrap_or(first);
    let line = if start.starts_with(OPENSSH) {
        lines.next().unwrap_or(first)
    } else {
        first
    };
    Some(("a private key", line))
}

/// `scheme://user:password@host`, from the first `:` on.
fn password(text: &str) -> Match<'_> {
    let rest = text.strip_prefix("://")?;
    let ends = |c: char| c.is_whitespace() || "/?#\"'`<>\\,;".contains(c);
    let address = &rest[..rest.find(ends).unwrap_or(rest.len())];
    let (user, host) = address.rsplit_once('@')?;
    let (_, password) = user.split_once(':')?;
    let is_real = !stands_for_one(password) && !is_nowhere(host);
    is_real.then_some((ADDRESS, password.as_bytes()))
}

fn stands_for_one(password: &str) -> bool {
    let lower = password.to_ascii_lowercase();
    lower.len() < 4
        || lower.starts_with(['$', '{', '(', '[', '<', '%', '*'])
        || lower.contains("${")
        || NO_PASSWORDS.contains(&lower.as_str())
        || different(password.as_bytes()) < 3
        || is_stand_in(password.as_bytes())
}

fn is_nowhere(host: &str) -> bool {
    if let Some(address) = host.strip_prefix('[') {
        let address = address.to_ascii_lowercase();
        return !address.contains(':')
            || address.starts_with("::1]")
            || address.starts_with("2001:db8:");
    }
    let is_name = |c: char| c.is_ascii_alphanumeric() || "-.".contains(c);
    let name = host.split(|c| !is_name(c)).next().unwrap_or(host);
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    // Names without a dot are of containers, or of this machine.
    !name.contains('.')
        || NO_ADDRESSES.iter().any(|start| name.starts_with(start))
        || NOWHERE
            .iter()
            .any(|end| name.ends_with(end) || name == end[1..])
}

fn run(text: &[u8], of: Of) -> usize {
    let fits = |byte: &u8| match of {
        Of::Hex => byte.is_ascii_hexdigit(),
        Of::Alphanumeric => byte.is_ascii_alphanumeric(),
        Of::Word => byte.is_ascii_alphanumeric() || b"_-".contains(byte),
        Of::Dotted => byte.is_ascii_alphanumeric() || b"_-.".contains(byte),
        Of::Path => byte.is_ascii_alphanumeric() || b"_-/".contains(byte),
    };
    text.iter().take_while(|byte| fits(byte)).count()
}

fn is_random(text: &[u8]) -> bool {
    different(text) >= DIFFERENT && !is_stand_in(text)
}

/// Such as `token-for-the-pipeline`.
fn is_words(text: &[u8]) -> bool {
    !text
        .iter()
        .any(|byte| byte.is_ascii_digit() || byte.is_ascii_uppercase())
}

fn is_stand_in(text: &[u8]) -> bool {
    let lower = String::from_utf8_lossy(text).to_ascii_lowercase();
    STAND_INS.iter().any(|part| lower.contains(part))
}

fn different(text: &[u8]) -> usize {
    text.iter().collect::<BTreeSet<_>>().len()
}

/// The name in `name = "`, which a secret or an address with one follows. Any
/// other word before it could be a password itself.
fn name_before(text: &str, is_address: bool) -> String {
    let is_name = |c: char| c.is_ascii_alphanumeric() || "_-.".contains(c);
    let quoted = |c: char| " \t\"'`\\".contains(c);
    let line = if is_address {
        text.trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == '+')
    } else {
        text
    };
    let Some(line) = line.trim_end_matches(quoted).strip_suffix(['=', ':']) else {
        return String::new();
    };
    let line = line.trim_end_matches(quoted);
    let (before, name) = line.split_at(line.trim_end_matches(is_name).len());
    // The `n` of a written-out `\n` is not part of the name.
    let skipped = usize::from(before.ends_with('\\'));
    name.chars().skip(skipped).take(40).collect()
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    /// `start` and `length` more letters and digits. No real key.
    fn made(start: &str, length: usize) -> String {
        let body = "aB3dE5gH7jK9mN2pQ4sT6vW8".chars().cycle().take(length);
        start.chars().chain(body).collect()
    }

    fn hex(start: &str, length: usize) -> String {
        let body = "0123456789abcdef".chars().cycle().take(length);
        start.chars().chain(body).collect()
    }

    fn kind(text: &str) -> Option<&'static str> {
        search(text, &BTreeSet::new()).map(|found| found.kind)
    }

    fn block(title: &str) -> String {
        format!("-----BEGIN {title}-----\n{}\n{0}\n", made("", 64))
    }

    fn token() -> String {
        format!("{}.{}.{}", made("eyJ", 20), made("eyJ", 30), made("", 43))
    }

    #[test]
    fn known_keys_are_found() {
        for (secret, wanted) in [
            (made("ghp_", 36), "a GitHub token"),
            (made("github_pat_", 82), "a GitHub token"),
            (made("glpat-", 20), "a GitLab token"),
            (made("sk-ant-api03-", 95), "an Anthropic key"),
            (made("sk-proj-", 60), "an OpenAI key"),
            (hex("sk-or-v1-", 64), "an OpenRouter key"),
            (hex("sk-", 32), "an API key"),
            (made("AIza", 35), "a Google key"),
            (made("hf_", 34), "a Hugging Face token"),
            (made("xoxb-", 50), "a Slack token"),
            (made("sk_live_", 24), "a Stripe key"),
            (hex("dop_v1_", 64), "a DigitalOcean token"),
            (["AKIA", "Q3EGRZT5MVLB7XWH"].concat(), "an AWS key"),
            (
                format!("AWS_SECRET_ACCESS_KEY = \"{}/", made("", 39)),
                "an AWS secret key",
            ),
            (
                format!("\"SecretAccessKey\": \"{}", made("", 40)),
                "an AWS secret key",
            ),
            (made("tskey-auth-", 30), "a Tailscale key"),
            (
                made("https://hooks.slack.com/services/T", 40),
                "a Slack webhook",
            ),
            (token(), "a signed token"),
            (made("hvs.", 24), "a Vault token"),
            (made("xoxe.xoxp-1-", 40), "a Slack token"),
            (
                format!("TF_VAR_aws_secret_access_key={}", made("", 40)),
                "an AWS secret key",
            ),
            (
                format!("<SecretAccessKey>{}<", made("", 40)),
                "an AWS secret key",
            ),
            (
                format!("AWS_SECRET_ACCESS_KEY\n    value: {}", made("", 40)),
                "an AWS secret key",
            ),
            (
                "postgres://app:x$9Kq!2z@db.acme.io/x".to_owned(),
                "an address with a password",
            ),
            (
                "redis://:tr0ub4dor@[2606:4700::1]:6379".to_owned(),
                "an address with a password",
            ),
            (
                "redis://:tr0ub4dor@10.0.0.7:6379".to_owned(),
                "an address with a password",
            ),
            (block("PRIVATE KEY"), "a private key"),
            (block("OPENSSH PRIVATE KEY"), "a private key"),
            (
                "postgres://app:tr0ub4dor@db.acme.io/x".to_owned(),
                "an address with a password",
            ),
        ] {
            for text in [
                secret.clone(),
                format!("x=\"{secret}\";"),
                format!("é: {secret}"),
                format!("a\n-{secret}\n+b"),
                format!("${{KEY:-{secret}}}"),
                format!("\u{1b}[1;38;5;208m{secret}\u{1b}[0m"),
                format!("a?b%3D{secret}."),
                format!("{{\\\"a\\\":\\\"b\\n{secret}\\\"}}"),
                format!("\\u0022{secret}\\u0022"),
            ] {
                assert_eq!(kind(&text), Some(wanted), "{text}");
            }
        }
        // A tool's argument has a block's lines in one.
        let in_one = block("RSA PRIVATE KEY").replace('\n', "\\n");
        assert_eq!(kind(&in_one), Some("a private key"));
    }

    #[test]
    fn what_only_looks_like_a_key_is_not() {
        let famous = format!("{}.{}.{}", made("eyJ", 20), made("eyJ", 30), FAMOUS);
        let part = made("ghp_", 20);
        let long = made("AKIA", 30).to_ascii_uppercase();
        for text in [
            "",
            "ghp_",
            "xoxb-your-token-goes-in-this-place",
            "xapp-onboarder-service-account-token",
            "https://oauth2:TOKEN@gitlab.com",
            "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
            "sk-to-be-or-not-to-be-that-is-the-question-of-today",
            "AKIAIOSFODNN7EXAMPLE",
            "if text.starts_with(\"-----BEGIN PRIVATE KEY-----\") {",
            "-----BEGIN CERTIFICATE-----",
            "password = \"correct horse battery staple\"",
            "postgres://postgres:postgres@db.acme.io/x",
            "postgres://app:tr0ub4dor@localhost:5432/x",
            "postgres://app:tr0ub4dor@db/x",
            "https://user:tr0ub4dor@example.com",
            "https://user:tr0ub4dor@192.0.2.7",
            "[docs](https://user:tr0ub4dor@example.com)",
            "see https://user:tr0ub4dor@example.com.",
            "redis://:tr0ub4dor@[::1]:6379",
            "redis://:tr0ub4dor@[2001:DB8::1]:6379",
            "https://$USER:$PASS@acme.io",
            "https://user:<your password>@acme.io",
            "https://git@acme.io/a:b@c.d",
            "ssh://git@acme.io:22/x",
            "https://acme.io/@scope/name:1",
            &format!("a{}", made("ghp_", 36)),
            &format!("aws_secret_access_key={}", made("", 41)),
            &format!("aws_secret_access_key={}EXAMPLEKEY", made("", 30)),
            &famous,
            &part,
            &long,
        ] {
            assert_eq!(kind(text), None, "{text}");
        }
    }

    #[test]
    fn long_text_is_read_once() {
        let nothing = BTreeSet::new();
        let start = std::time::Instant::now();
        for part in [
            "sk-ant-",
            "eyJ.",
            "eyJ-",
            "a",
            "://",
            "://a:b@",
            "-----BEGIN ",
            "https://hooks.slack.com/services/T",
            "-----BEGIN PRIVATE KEY-----",
            "SG.",
            "\\n",
            "-",
            "aws_secret_access_key=",
            "secretaccesskey/",
            "secretaccesskey:",
            "secretaccesskey:value",
            "-----BEGIN PRIVATE KEY-----\\n",
        ] {
            let text = part.repeat(256 * 1024 / part.len());
            assert_eq!(search(&text, &nothing), None, "{part}");
        }
        assert!(start.elapsed().as_secs() < 10, "{:?}", start.elapsed());
    }

    #[test]
    fn the_owner_can_name_made_up_keys() {
        let (first, second) = (made("ghp_", 36), made("ghp_", 40));
        let made_up = BTreeSet::from([
            first.clone(),
            made("", 64),
            "tr0ub4dor".to_owned(),
            "AKIA".to_owned(),
        ]);
        let key = ["AKIA", "Q3EGRZT5MVLB7XWH"].concat();
        for fine in [&first, &block("PRIVATE KEY"), "ftp://a:tr0ub4dor@b.io"] {
            assert_eq!(search(fine, &made_up), None, "{fine}");
            let found = search(&format!("{fine} TOKEN={second}"), &made_up);
            assert_eq!(found.expect("the other one").after, "TOKEN");
        }
        assert!(search(&key, &made_up).is_some(), "only whole keys count");

        let token = token();
        let made_up = BTreeSet::from([token.clone(), made("", 64), made("", 1600)]);
        for fine in [
            format!("{token}."),
            format!("{token}.split()"),
            block("PRIVATE KEY").replace('\n', "\n+"),
            block("PRIVATE KEY").replace('\n', "\\n12\\t"),
            block("PRIVATE KEY").replace('\n', "\\n"),
            block("PRIVATE KEY").replace('\n', "\\r\\n"),
            format!("-----BEGIN PRIVATE KEY-----\n{}", made("", 1600)),
        ] {
            assert_eq!(search(&fine, &made_up), None, "{fine}");
        }
    }

    #[test]
    fn one_made_up_openssh_key_does_not_allow_all() {
        let head = format!("b3BlbnNzaC1rZXktdjE{}", made("", 51));
        let block = |rest: &str| format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{head}\n{rest}\n");
        let made_up = BTreeSet::from([head.clone(), made("", 70)]);
        assert_eq!(search(&block(&made("", 70)), &made_up), None);
        let another = block(&made("Q", 69));
        assert!(search(&another, &made_up).is_some());
        let in_diff = another.replace('\n', "\n+");
        assert!(search(&in_diff, &made_up).is_some());
        assert!(search(&block("cut off"), &BTreeSet::new()).is_some());
    }

    #[test]
    fn a_whole_request_is_read() {
        let key = made("ghp_", 36);
        let look = |body: &str| secret_in(body.as_bytes(), &BTreeSet::new());
        let found = Ok(Some(Found {
            kind: "a GitHub token",
            after: "GITHUB_TOKEN".to_owned(),
        }));
        for body in [
            format!(r#"{{"a":[1,-1,1.5,null,true,{{"b":"GITHUB_TOKEN={key}"}}]}}"#),
            format!(r#"{{"a":"export GITHUB_TOKEN = \"{key}\"","a":"b"}}"#),
            format!(r#"{{"GITHUB_TOKEN: {key}":1}}"#),
            format!(r#"{{"a":"x\nGITHUB_TOKEN=\u0067{}"}}"#, &key[1..]),
        ] {
            assert_eq!(look(&body), found, "{body}");
        }
        assert_eq!(look(r#"{"a":"b"}"#), Ok(None));
        assert_eq!(look(r#"{"a":"b"} {}"#), Err(()));
        assert_eq!(look("{"), Err(()));
    }

    #[test]
    fn the_name_before_a_secret_is_only_a_name() {
        for (before, name) in [
            ("", ""),
            ("GITHUB_TOKEN=", "GITHUB_TOKEN"),
            ("other = 1\n  \"api.key\": \"", "api.key"),
            ("A=\n", ""),
            ("a\\nGITHUB_TOKEN=", "GITHUB_TOKEN"),
            ("é = ", ""),
            // It could be a password itself.
            ("tr0ub4dor ", ""),
        ] {
            assert_eq!(name_before(before, false), name, "{before:?}");
        }
        assert_eq!(name_before("DATABASE_URL=\"postgres", true), "DATABASE_URL");
        assert_eq!(name_before("see postgres", true), "");
        assert_eq!(
            name_before(&format!("{}=", "x".repeat(100)), false).len(),
            40
        );
    }
}
