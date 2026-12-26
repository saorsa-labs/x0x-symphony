//! The daemon starts itself again to hide its secrets, and must still use them.
#![cfg(unix)]

use std::{
    error::Error,
    io::{Read, Write},
    net::TcpListener,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[test]
fn the_daemon_still_has_its_token_after_hiding_it() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let x0xd = TcpListener::bind("127.0.0.1:0")?;
    x0xd.set_nonblocking(true)?;
    let workflow = include_str!("../../../WORKFLOW.md").replacen(
        "\nsigning:\n",
        &format!("\nsigning:\n  x0xd_url: http://{}\n", x0xd.local_addr()?),
        1,
    );
    let config = dir.path().join("WORKFLOW.md");
    std::fs::write(&config, workflow)?;
    let mut daemon = Command::new(env!("CARGO_BIN_EXE_x0x-symphonyd"))
        .arg("--config")
        .arg(&config)
        .arg("--data-dir")
        .arg(dir.path().join("data"))
        .env("X0X_API_TOKEN", "made-up-token")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(20);
    let request = loop {
        match x0xd.accept() {
            Ok((mut stream, _)) => {
                stream.set_nonblocking(false)?;
                let mut request = vec![0; 4096];
                let size = stream.read(&mut request)?;
                let _ = stream.write_all(b"HTTP/1.1 500 no\r\nContent-Length: 0\r\n\r\n");
                break Some(String::from_utf8_lossy(&request[..size]).into_owned());
            }
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(_) => break None,
        }
    };
    let _ = daemon.kill();
    let _ = daemon.wait();
    let request = request.ok_or("the daemon never asked x0xd")?;
    assert!(request.contains("Bearer made-up-token"), "{request}");
    Ok(())
}
