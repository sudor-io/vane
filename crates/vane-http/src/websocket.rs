//! A small WebSocket client: one handshake, a few text messages, the replies.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use crate::{find_bytes, HttpStack, SendError};

/// Any 16 bytes do; the server only has to hash them.
const KEY: &str = "dmFuZS13ZWJzb2NrZXQtMQ==";
const MASK: [u8; 4] = [0x76, 0x61, 0x6e, 0x65];
const MAX_READ: usize = 1 << 20;
const TEXT: u8 = 1;
const CLOSE: u8 = 8;

/// What a WebSocket connection answered.
#[derive(Debug, Clone, Default)]
pub struct WsOutcome {
    /// The handshake as sent.
    pub request: Vec<u8>,
    /// Status line and headers of the answer to it.
    pub response: Vec<u8>,
    pub status: u16,
    /// Messages received before anything was sent.
    pub greeting: Vec<String>,
    /// Messages received after each one sent.
    pub replies: Vec<Vec<String>>,
}

impl WsOutcome {
    pub fn opened(&self) -> bool {
        self.status == 101
    }
}

fn frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x80 | opcode];
    match payload.len() {
        n @ 0..=125 => out.push(0x80 | n as u8),
        n @ 126..=0xffff => {
            out.push(0x80 | 126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(0x80 | 127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    out.extend_from_slice(&MASK);
    out.extend(payload.iter().zip(MASK.iter().cycle()).map(|(b, m)| b ^ m));
    out
}

/// The first complete frame of `buffer`: whether it ends its message, its
/// opcode, and its payload.
fn take_frame(buffer: &mut Vec<u8>) -> Option<(bool, u8, Vec<u8>)> {
    let (first, second) = (*buffer.first()?, *buffer.get(1)?);
    let (length, mut at) = match second & 0x7f {
        126 => {
            let bytes = buffer.get(2..4)?.try_into().ok()?;
            (u16::from_be_bytes(bytes) as usize, 4)
        }
        127 => {
            let bytes = buffer.get(2..10)?.try_into().ok()?;
            (usize::try_from(u64::from_be_bytes(bytes)).ok()?, 10)
        }
        n => (n as usize, 2),
    };
    let mask: Option<[u8; 4]> = if second & 0x80 != 0 {
        at += 4;
        Some(buffer.get(at - 4..at)?.try_into().ok()?)
    } else {
        None
    };
    let end = at.checked_add(length)?;
    let mut payload = buffer.get(at..end)?.to_vec();
    if let Some(mask) = mask {
        for (b, m) in payload.iter_mut().zip(mask.iter().cycle()) {
            *b ^= m;
        }
    }
    buffer.drain(..end);
    Some((first & 0x80 != 0, first & 0x0f, payload))
}

/// Messages that are complete in `buffer`; `partial` keeps a split one.
/// `None` when the server closed the connection.
fn messages(buffer: &mut Vec<u8>, partial: &mut Vec<u8>) -> (Vec<String>, bool) {
    let mut out = Vec::new();
    while let Some((last, opcode, payload)) = take_frame(buffer) {
        match opcode {
            0..=2 => {
                partial.extend_from_slice(&payload);
                if last {
                    out.push(String::from_utf8_lossy(partial).into_owned());
                    partial.clear();
                }
            }
            CLOSE => return (out, true),
            _ => {} // the connection is too short for pings to matter
        }
    }
    (out, false)
}

impl HttpStack {
    /// Open a WebSocket at `url` (`http`/`https`), send `texts` one by one,
    /// and collect what arrives within `wait` of each. `headers` are sent
    /// besides those of the handshake; nothing of the session is added.
    pub async fn websocket(
        &self,
        url: &url::Url,
        headers: &[(String, String)],
        texts: &[String],
        wait: Duration,
    ) -> Result<WsOutcome, SendError> {
        const OPENING: Duration = Duration::from_secs(10);
        let (host, port, secure, proxy) = self.raw_route(url)?;
        let _permit = self.gate(url).acquire().await;
        self.rate_wait().await;
        let mut request = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {KEY}\r\n",
            &url[url::Position::BeforePath..url::Position::AfterQuery],
            &url[url::Position::BeforeHost..url::Position::AfterPort],
        );
        for (name, value) in headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str("\r\n");
        let failed = |e: std::io::Error| SendError::Transport(e.to_string());
        let (mut stream, _) = self
            .open_raw(&host, port, secure, OPENING, proxy, Some(b"http/1.1"))
            .await?;
        stream.write_all(request.as_bytes()).await.map_err(failed)?;
        stream.flush().await.map_err(failed)?;

        let mut buffer = Vec::new();
        let mut chunk = [0u8; 4096];
        let deadline = Instant::now() + OPENING;
        let head_end = loop {
            if let Some(at) = find_bytes(&buffer, b"\r\n\r\n") {
                break at + 4;
            }
            let read = tokio::time::timeout_at(deadline, stream.read(&mut chunk))
                .await
                .map_err(|_| SendError::Timeout(OPENING))?
                .map_err(failed)?;
            if read == 0 || buffer.len() > MAX_READ {
                return Err(SendError::Transport(
                    "connection closed during the WebSocket handshake".into(),
                ));
            }
            buffer.extend_from_slice(&chunk[..read]);
        };
        let response: Vec<u8> = buffer.drain(..head_end).collect();
        let status = String::from_utf8_lossy(&response)
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let mut outcome = WsOutcome {
            request: request.into_bytes(),
            response,
            status,
            ..Default::default()
        };
        if !outcome.opened() {
            return Ok(outcome);
        }

        let mut partial = Vec::new();
        let mut read_total = 0;
        for text in std::iter::once(None).chain(texts.iter().map(Some)) {
            if let Some(text) = text {
                let sent = stream.write_all(&frame(TEXT, text.as_bytes())).await;
                if sent.is_err() || stream.flush().await.is_err() {
                    break;
                }
            }
            let mut received = Vec::new();
            let mut closed = false;
            // A greeting is not worth waiting for as long as an answer is.
            let deadline = Instant::now()
                + match text {
                    Some(_) => wait,
                    None => wait / 4,
                };
            loop {
                let (new, ended) = messages(&mut buffer, &mut partial);
                received.extend(new);
                closed |= ended;
                if closed || read_total > MAX_READ {
                    break;
                }
                match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
                    Err(_) => break,
                    Ok(Ok(0)) | Ok(Err(_)) => closed = true,
                    Ok(Ok(n)) => {
                        read_total += n;
                        buffer.extend_from_slice(&chunk[..n]);
                    }
                }
            }
            match text {
                Some(_) => outcome.replies.push(received),
                None => outcome.greeting = received,
            }
            if closed {
                break;
            }
        }
        let _ = stream
            .write_all(&frame(CLOSE, &1000u16.to_be_bytes()))
            .await;
        Ok(outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_survive_a_round_trip() {
        for size in [0, 5, 125, 126, 70_000] {
            let payload = vec![b'x'; size];
            let mut bytes = frame(TEXT, &payload);
            assert_eq!(take_frame(&mut bytes), Some((true, TEXT, payload)));
            assert!(bytes.is_empty());
        }
        let mut short = frame(TEXT, b"hello");
        short.pop();
        assert_eq!(take_frame(&mut short), None);
    }

    #[test]
    fn split_messages_are_joined_and_pings_ignored() {
        // Unmasked, as servers send them: "ab" + ping + "c", then a close.
        let mut bytes = vec![0x01, 2, b'a', b'b', 0x89, 0, 0x80, 1, b'c', 0x88, 0];
        let mut partial = Vec::new();
        let (got, closed) = messages(&mut bytes, &mut partial);
        assert_eq!((got, closed), (vec!["abc".to_string()], true));
    }
}
