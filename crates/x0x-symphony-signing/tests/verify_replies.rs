//! What a reply from x0xd says about the signature that was to be verified.

#![cfg(test)]

use std::error::Error;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use x0x_symphony_signing::{SigningClient, SigningError, VerifyOutcome, X0xdClient};

async fn verify_with_reply(
    status: &str,
) -> Result<Result<VerifyOutcome, SigningError>, Box<dyn Error>> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let client = X0xdClient::with_token(&format!("http://{}", listener.local_addr()?), None)?;
    let answer = async {
        let (mut stream, _) = listener.accept().await?;
        let _ = stream.read(&mut [0; 4096]).await?;
        let reply = format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\n\r\n");
        stream.write_all(reply.as_bytes()).await
    };
    let (outcome, sent) =
        tokio::join!(client.verify("context", b"payload", b"sig", b"key"), answer);
    sent?;
    Ok(outcome)
}

#[tokio::test]
async fn only_a_malformed_signature_counts_against_it() -> Result<(), Box<dyn Error>> {
    let malformed = verify_with_reply("400 Bad Request").await?;
    assert!(matches!(malformed, Ok(VerifyOutcome::Invalid(_))));

    let away = verify_with_reply("503 Service Unavailable").await?;
    assert!(matches!(away, Ok(VerifyOutcome::TransportError(_))));

    let refused = verify_with_reply("401 Unauthorized").await?;
    assert!(refused.is_err_and(|error| !error.is_unavailable()));
    Ok(())
}
