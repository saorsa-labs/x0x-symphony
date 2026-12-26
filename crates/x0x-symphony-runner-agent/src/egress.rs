//! The way to other hosts: a CONNECT proxy that reaches only the named ones.

use std::{
    collections::BTreeSet,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use base64::Engine;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{
        tcp::{ReadHalf, WriteHalf},
        TcpStream,
    },
    time::{sleep_until, timeout, Instant},
};

use crate::{
    door::{new_token, same_token, Door},
    Error, Result,
};

const LARGEST_HEAD: usize = 8 * 1024;
const HEAD_LIMIT: Duration = Duration::from_secs(10);
const CONNECT_LIMIT: Duration = Duration::from_secs(10);
/// A tunnel that carries nothing for this long is closed.
const LONGEST_SILENCE: Duration = Duration::from_mins(10);

pub(crate) struct Egress {
    pub(crate) door: Door,
    /// Proxy URL with this session's token in it.
    pub(crate) url: String,
}

struct Rules {
    hosts: BTreeSet<(String, u16)>,
    credentials: String,
    report: Report,
    /// Only a test may reach a server on this machine.
    private_addresses: bool,
}

/// Called with each refused or opened host.
pub(crate) type Report = Arc<dyn Fn(&str, bool) + Send + Sync>;

impl Egress {
    pub(crate) async fn open(hosts: &BTreeSet<String>, report: Report) -> Result<Self> {
        Self::open_with(hosts, report, false).await
    }

    async fn open_with(
        hosts: &BTreeSet<String>,
        report: Report,
        private_addresses: bool,
    ) -> Result<Self> {
        let token = new_token();
        let rules = Arc::new(Rules {
            hosts: hosts
                .iter()
                .map(|host| parse_host(host))
                .collect::<Result<_>>()?,
            credentials: base64::engine::general_purpose::STANDARD.encode(format!("agent:{token}")),
            report,
            private_addresses,
        });
        let door = Door::open(move |stream| connect(stream, Arc::clone(&rules))).await?;
        let url = format!("http://agent:{token}@127.0.0.1:{}", door.port());
        Ok(Self { door, url })
    }
}

/// `name` or `name:port`. Addresses are refused, so that every destination was
/// written down as a name.
pub(crate) fn parse_host(entry: &str) -> Result<(String, u16)> {
    let refuse = || Error::config("hosts", format!("{entry:?} is not a host name"));
    let (name, port) = match entry.rsplit_once(':') {
        Some((name, port)) => (name, port.parse().map_err(|_error| refuse())?),
        None => (entry, 443),
    };
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let plain = name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.');
    // The last label of a real name is never a number, which also rules out
    // every way of writing an IPv4 address.
    let last = name.rsplit('.').next().unwrap_or_default();
    let number = last.starts_with("0x") || last.bytes().all(|byte| byte.is_ascii_digit());
    if name.is_empty() || !plain || number || port == 0 {
        return Err(refuse());
    }
    Ok((name, port))
}

async fn connect(mut client: TcpStream, rules: Arc<Rules>) {
    let (status, host) = match admit(&mut client, &rules).await {
        Ok((mut server, host)) => {
            (rules.report)(&host, true);
            if client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.is_ok() {
                carry(&mut client, &mut server).await;
            }
            return;
        }
        Err(refusal) => refusal,
    };
    if let Some(host) = host {
        (rules.report)(&host, false);
    }
    let answer = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let _ = client.write_all(answer.as_bytes()).await;
}

/// Copy both ways until both sides are done or nothing moves any more.
async fn carry(client: &mut TcpStream, server: &mut TcpStream) {
    let started = Instant::now();
    // Milliseconds after `started` when something last moved.
    let moved = AtomicU64::new(0);
    let last = || started + Duration::from_millis(moved.load(Ordering::Relaxed));
    let (mut client_out, mut client_in) = client.split();
    let (mut server_out, mut server_in) = server.split();
    let both = async {
        tokio::join!(
            one_way(&mut client_out, &mut server_in, started, &moved),
            one_way(&mut server_out, &mut client_in, started, &moved),
        );
    };
    let silence = async {
        while last().elapsed() < LONGEST_SILENCE {
            sleep_until(last() + LONGEST_SILENCE).await;
        }
    };
    tokio::select! {
        () = both => {}
        () = silence => {}
    }
}

async fn one_way(
    from: &mut ReadHalf<'_>,
    to: &mut WriteHalf<'_>,
    started: Instant,
    moved: &AtomicU64,
) {
    let mut part = vec![0; 16 * 1024];
    while let Ok(size @ 1..) = from.read(&mut part).await {
        if to.write_all(&part[..size]).await.is_err() {
            break;
        }
        let now = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        moved.store(now, Ordering::Relaxed);
    }
    let _ = to.shutdown().await;
}

type Refusal = (&'static str, Option<String>);

async fn admit(
    client: &mut TcpStream,
    rules: &Rules,
) -> std::result::Result<(TcpStream, String), Refusal> {
    let head = timeout(HEAD_LIMIT, read_head(client))
        .await
        .ok()
        .flatten()
        .ok_or(("400 Bad Request", None))?;
    let mut lines = head.split("\r\n");
    let mut request = lines.next().unwrap_or_default().split(' ');
    let (method, target) = (request.next(), request.next().unwrap_or_default());
    let allowed = lines
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _value)| name.eq_ignore_ascii_case("proxy-authorization"))
        .filter_map(|(_name, value)| value.trim().split_once(' '))
        .any(|(scheme, value)| {
            scheme.eq_ignore_ascii_case("basic") && same_token(&rules.credentials, value.trim())
        });
    if !allowed {
        return Err(("407 Proxy Authentication Required", None));
    }
    if method != Some("CONNECT") {
        return Err(("405 Method Not Allowed", None));
    }
    let shown: String = target
        .chars()
        .filter(char::is_ascii_graphic)
        .take(120)
        .collect();
    let refused = || ("403 Forbidden", Some(shown.clone()));
    let wanted = parse_host(target).map_err(|_error| refused())?;
    if !rules.hosts.contains(&wanted) {
        return Err(refused());
    }
    // Resolved once and dialled by address, so the name cannot change its
    // meaning in between.
    let found: Vec<SocketAddr> = timeout(
        CONNECT_LIMIT,
        tokio::net::lookup_host((wanted.0.as_str(), wanted.1)),
    )
    .await
    .ok()
    .and_then(std::result::Result::ok)
    .ok_or(("502 Bad Gateway", Some(shown.clone())))?
    .collect();
    if found.is_empty()
        || (!rules.private_addresses && found.iter().any(|address| !is_public(address.ip())))
    {
        return Err(refused());
    }
    let server = timeout(CONNECT_LIMIT, TcpStream::connect(found.as_slice()))
        .await
        .ok()
        .and_then(std::result::Result::ok)
        .ok_or(("502 Bad Gateway", Some(shown)))?;
    Ok((server, wanted.0))
}

async fn read_head(client: &mut TcpStream) -> Option<String> {
    let mut head = Vec::new();
    // Byte by byte, so nothing after the head is swallowed.
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() == LARGEST_HEAD {
            return None;
        }
        head.push(client.read_u8().await.ok()?);
    }
    String::from_utf8(head).ok()
}

/// Whether an address is on the public internet.
fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !(a == 0
                || a >= 224
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_documentation()
                || (a == 100 && (64..128).contains(&b))
                || (a == 198 && (18..20).contains(&b))
                || (a == 192 && b == 0 && c == 0))
        }
        IpAddr::V6(v6) => {
            // Only 2000::/3 is public. That leaves out loopback, link-local,
            // unique local, multicast and IPv4 written as IPv6.
            let first = v6.segments()[0];
            let second = v6.segments()[1];
            first & 0xe000 == 0x2000
                && first != 0x2002
                && !(first == 0x2001 && (second == 0 || second == 0x0db8))
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::net::TcpListener;

    fn hosts(entries: &[&str]) -> BTreeSet<String> {
        entries.iter().map(ToString::to_string).collect()
    }

    fn quiet() -> Report {
        Arc::new(|_, _| {})
    }

    async fn ask(egress: &Egress, target: &str, token: Option<&str>) -> (u16, TcpStream) {
        let mut stream = TcpStream::connect(("127.0.0.1", egress.door.port()))
            .await
            .expect("connect");
        let own = egress
            .url
            .trim_start_matches("http://")
            .split('@')
            .next()
            .expect("token")
            .to_owned();
        let secret = base64::engine::general_purpose::STANDARD.encode(token.unwrap_or(&own));
        stream
            .write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {secret}\r\n\r\n").as_bytes())
            .await
            .expect("write");
        let head = read_head(&mut stream).await.expect("answer");
        (head[9..12].parse().expect("status"), stream)
    }

    #[test]
    fn only_public_addresses_pass() {
        for bad in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "::ffff:127.0.0.1",
            "::ffff:8.8.8.8",
            "ff02::1",
            "64:ff9b::7f00:1",
            "2002:7f00:1::",
            "2001:db8::1",
            "198.18.0.1",
        ] {
            assert!(!is_public(bad.parse().expect("address")), "{bad}");
        }
        for good in ["8.8.8.8", "1.1.1.1", "2606:4700::1111", "2a00:1450::1"] {
            assert!(is_public(good.parse().expect("address")), "{good}");
        }
    }

    #[test]
    fn addresses_are_not_names() {
        for bad in [
            "127.0.0.1",
            "[::1]:443",
            "::1",
            "2130706433",
            "0x7f.1",
            "0x7f000001",
            "",
            "a b",
            "a:0",
            "a:x",
            "a/b",
        ] {
            assert!(parse_host(bad).is_err(), "{bad}");
        }
        assert_eq!(
            parse_host("Example.COM.").expect("name"),
            ("example.com".to_owned(), 443)
        );
    }

    #[tokio::test]
    async fn refuses_what_was_not_listed() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let report: Report =
            Arc::new(move |host, ok| log.lock().expect("log").push((host.to_owned(), ok)));
        let egress = Egress::open(&hosts(&["localhost", "allowed.example"]), report)
            .await
            .expect("open");
        assert_eq!(ask(&egress, "other.example:443", None).await.0, 403);
        assert_eq!(ask(&egress, "allowed.example:80", None).await.0, 403);
        assert_eq!(ask(&egress, "127.0.0.1:443", None).await.0, 403);
        // Listed, but it leads back to this machine.
        assert_eq!(ask(&egress, "localhost:443", None).await.0, 403);
        assert_eq!(
            ask(&egress, "allowed.example:443", Some("agent:wrong"))
                .await
                .0,
            407
        );
        assert_eq!(seen.lock().expect("log").len(), 4);
    }

    #[tokio::test]
    async fn carries_bytes_both_ways_until_closed() {
        let server = TcpListener::bind("127.0.0.1:0").await.expect("server");
        let port = server.local_addr().expect("address").port();
        tokio::spawn(async move {
            let (mut stream, _) = server.accept().await.expect("accept");
            let mut word = [0; 4];
            while stream.read_exact(&mut word).await.is_ok() {
                stream.write_all(&word).await.expect("echo");
            }
        });
        let target = format!("localhost:{port}");
        let egress = Egress::open_with(&hosts(&[&target]), quiet(), true)
            .await
            .expect("open");
        let (status, mut stream) = ask(&egress, &target, None).await;
        assert_eq!(status, 200);
        stream.write_all(b"ping").await.expect("send");
        let mut word = [0; 4];
        stream.read_exact(&mut word).await.expect("echo");
        assert_eq!(&word, b"ping");
        egress.door.close().await;
        assert_eq!(
            stream.read(&mut word).await.unwrap_or(0),
            0,
            "still connected after close"
        );
    }
}
