//! One HTTP/2 request written frame by frame.
//!
//! An ordinary client refuses to send a request whose headers contradict its
//! body. Whether a front end notices, or passes the contradiction on to an
//! HTTP/1.1 server behind it, can only be seen by sending one.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;
use vane_core::active::{H2Probe, H2ProbeOutcome};

use crate::{HttpStack, SendError};

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const DATA: u8 = 0;
const HEADERS: u8 = 1;
const RST_STREAM: u8 = 3;
const SETTINGS: u8 = 4;
const GOAWAY: u8 = 7;
const END_STREAM: u8 = 1;
const ACK: u8 = 1;
const END_HEADERS: u8 = 4;
/// Largest frame a peer has to accept without agreeing to more.
const MAX_FRAME: usize = 16_384;

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let length = (payload.len() as u32).to_be_bytes();
    let mut out = vec![length[1], length[2], length[3], kind, flags];
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// A string of a header block, not compressed.
fn string(out: &mut Vec<u8>, text: &str) {
    let mut rest = text.len();
    if rest < 127 {
        out.push(rest as u8);
    } else {
        out.push(127);
        rest -= 127;
        while rest >= 128 {
            out.push((rest % 128) as u8 | 128);
            rest /= 128;
        }
        out.push(rest as u8);
    }
    out.extend_from_slice(text.as_bytes());
}

fn header_block(headers: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, value) in headers {
        out.push(0); // a literal that is not to be remembered
        string(&mut out, name);
        string(&mut out, value);
    }
    out
}

/// The status, when it is one of those the standard gives a number.
fn status(block: &[u8]) -> Option<u16> {
    // A change of the table size may come first.
    let first = block.iter().find(|b| **b & 0xe0 != 0x20)?;
    Some(match first {
        0x88 => 200,
        0x89 => 204,
        0x8a => 206,
        0x8b => 304,
        0x8c => 400,
        0x8d => 404,
        0x8e => 500,
        _ => return None,
    })
}

/// The first complete frame of `buffer`: kind, flags, stream, payload.
fn take_frame(buffer: &mut Vec<u8>) -> Option<(u8, u8, u32, Vec<u8>)> {
    let head = buffer.get(..9)?;
    let length = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
    let (kind, flags) = (head[3], head[4]);
    let stream = u32::from_be_bytes([head[5] & 0x7f, head[6], head[7], head[8]]);
    if buffer.len() < 9 + length {
        return None;
    }
    let payload = buffer[9..9 + length].to_vec();
    buffer.drain(..9 + length);
    Some((kind, flags, stream, payload))
}

impl HttpStack {
    /// Send `probe` over its own HTTP/2 connection and report whether it was
    /// answered. Only `https` addresses are supported.
    pub async fn send_h2(
        &self,
        url: &url::Url,
        probe: &H2Probe,
        timeout: Duration,
    ) -> Result<H2ProbeOutcome, SendError> {
        let (host, port, secure, proxy) = self.raw_route(url)?;
        let unsupported = H2ProbeOutcome::default();
        if !secure {
            return Ok(unsupported);
        }
        let _permit = self.gate(url).acquire().await;
        self.rate_wait().await;
        let opened = self
            .open_raw(&host, port, true, timeout, proxy, Some(b"h2"))
            .await;
        let (mut stream, chosen) = match opened {
            Ok(opened) => opened,
            // Servers without HTTP/2 may end the handshake.
            Err(SendError::Transport(_)) => return Ok(unsupported),
            Err(e) => return Err(e),
        };
        if chosen.as_deref() != Some(b"h2") {
            return Ok(unsupported);
        }

        let host = &url[url::Position::BeforeHost..url::Position::AfterPort];
        let path = &url[url::Position::BeforePath..url::Position::AfterQuery];
        let mut headers: Vec<(String, String)> = [
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", host),
            (":path", path),
        ]
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .to_vec();
        headers.extend(probe.headers.iter().cloned());
        let block = header_block(&headers);
        if block.len() > MAX_FRAME || probe.body.len() > MAX_FRAME {
            return Err(SendError::Transport("HTTP/2 probe is too large".into()));
        }
        let mut out = PREFACE.to_vec();
        out.extend(frame(SETTINGS, 0, 0, &[]));
        out.extend(frame(HEADERS, END_HEADERS, 1, &block));
        out.extend(frame(DATA, END_STREAM, 1, &probe.body));

        let started = Instant::now();
        let deadline = started + timeout;
        let mut outcome = H2ProbeOutcome {
            supported: true,
            ..Default::default()
        };
        let failed = |e: std::io::Error| SendError::Transport(e.to_string());
        stream.write_all(&out).await.map_err(failed)?;
        stream.flush().await.map_err(failed)?;
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 4096];
        'reading: loop {
            while let Some((kind, flags, id, payload)) = take_frame(&mut buffer) {
                match (kind, id) {
                    (SETTINGS, _) if flags & ACK == 0 => {
                        stream
                            .write_all(&frame(SETTINGS, ACK, 0, &[]))
                            .await
                            .map_err(failed)?;
                        stream.flush().await.map_err(failed)?;
                    }
                    (HEADERS, 1) => {
                        outcome.answered = true;
                        outcome.status = status(&payload);
                        break 'reading;
                    }
                    (RST_STREAM, 1) | (GOAWAY, _) => {
                        outcome.refused = true;
                        break 'reading;
                    }
                    _ => {}
                }
            }
            match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
                Err(_) => {
                    outcome.timed_out = true;
                    break;
                }
                Ok(Ok(0)) | Ok(Err(_)) => {
                    outcome.refused = true;
                    break;
                }
                Ok(Ok(n)) => buffer.extend_from_slice(&chunk[..n]),
            }
        }
        outcome.elapsed = started.elapsed();
        Ok(outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_survive_a_round_trip() {
        let mut bytes = frame(HEADERS, END_HEADERS, 1, b"abc");
        assert_eq!(bytes[..9], [0, 0, 3, 1, 4, 0, 0, 0, 1]);
        bytes.extend(frame(DATA, END_STREAM, 1, b""));
        bytes.extend([0, 0, 9]); // the start of one still on its way
        let first = take_frame(&mut bytes).unwrap();
        assert_eq!(first, (HEADERS, END_HEADERS, 1, b"abc".to_vec()));
        assert_eq!(take_frame(&mut bytes).unwrap().0, DATA);
        assert!(take_frame(&mut bytes).is_none());
        assert_eq!(bytes.len(), 3);
    }

    #[test]
    fn header_blocks_hold_plain_literals() {
        let block = header_block(&[("te".into(), "x".into())]);
        assert_eq!(block, [0, 2, b't', b'e', 1, b'x']);
        // The length example of RFC 7541, C.1.2, with a 7-bit prefix.
        let mut long = Vec::new();
        string(&mut long, &"a".repeat(1337));
        assert_eq!(long[..3], [127, 0xba, 0x09]);
        assert_eq!(status(&[0x88, 0x61]), Some(200));
        assert_eq!(status(&[0x20, 0x8d]), Some(404));
        assert_eq!(status(&[0x48, 0x03]), None);
    }
}
