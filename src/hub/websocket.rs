//! Minimal RFC 6455 WebSocket server for the `/traffic` stream. Only the
//! server-side handshake and unmasked text frames are needed.

use std::io;

use base64::Engine;
use hyper::upgrade::Upgraded;
use sha1::{Digest, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
/// Largest client frame we will buffer. A malicious `len` in the frame header
/// must never turn into an unbounded `vec![0u8; len]` allocation.
pub const MAX_FRAME: usize = 1024 * 1024;
/// A client that sends a header but never the payload must not pin the task.
const FRAME_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

pub struct Websocket<S = Upgraded> {
    inner: S,
}

impl Websocket<Upgraded> {
    /// Perform the upgrade handshake if the request carries a valid key.
    pub fn accept(key: &str) -> Vec<u8> {
        let mut hasher = Sha1::new();
        hasher.update(key.as_bytes());
        hasher.update(WS_GUID);
        let accept = base64::engine::general_purpose::STANDARD.encode(hasher.finalize());
        format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
            accept
        )
        .into_bytes()
    }
}

impl<S> Websocket<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    pub fn new(inner: S) -> Self {
        Self { inner }
    }

    /// Send one unmasked text frame.
    pub async fn send_text(&mut self, text: &str) -> io::Result<()> {
        let payload = text.as_bytes();
        let mut header = vec![0x81]; // FIN + text opcode
        let len = payload.len();
        if len < 126 {
            header.push(len as u8);
        } else if len <= 0xffff {
            header.push(126);
            header.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            header.push(127);
            header.extend_from_slice(&(len as u64).to_be_bytes());
        }
        self.inner.write_all(&header).await?;
        self.inner.write_all(payload).await?;
        self.inner.flush().await
    }

    /// Read a client frame, detecting a close frame. Client frames are masked.
    pub async fn recv_frame(&mut self) -> io::Result<Option<Vec<u8>>> {
        let mut head = [0u8; 2];
        self.inner.read_exact(&mut head).await?;
        let fin = head[0] & 0x80 != 0;
        let opcode = head[0] & 0x0f;
        let len_code = head[1] & 0x7f;
        validate_control_header(fin, opcode, len_code)?;

        let mut len = len_code as u64;
        if len_code == 126 {
            let mut buf = [0u8; 2];
            self.inner.read_exact(&mut buf).await?;
            len = u16::from_be_bytes(buf) as u64;
        } else if len_code == 127 {
            let mut buf = [0u8; 8];
            self.inner.read_exact(&mut buf).await?;
            len = u64::from_be_bytes(buf);
        }
        if opcode == 0x8 && len == 1 {
            return Err(protocol_error("websocket: invalid one-byte close payload"));
        }
        let len = usize::try_from(len)
            .map_err(|_| protocol_error("websocket: frame length does not fit platform"))?;

        let masked = head[1] & 0x80 != 0;
        let mut mask = [0u8; 4];
        if masked {
            self.inner.read_exact(&mut mask).await?;
        }
        // Keep the allocation bound and the read timeout from the main line,
        // and the u64→usize conversion check from the control-frame fix.
        let len = usize::try_from(len)
            .map_err(|_| protocol_error("websocket: frame length does not fit platform"))?;
        if len > MAX_FRAME {
            return Err(protocol_error("websocket: frame payload exceeds controller limit"));
        }
        let mut payload = vec![0u8; len];
        tokio::time::timeout(FRAME_READ_TIMEOUT, self.inner.read_exact(&mut payload))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "websocket frame read timed out"))??;
        if masked {
            for (i, byte) in payload.iter_mut().enumerate() {
                *byte ^= mask[i % 4];
            }
        }
        if opcode == 0x8 {
            return Ok(None);
        }
        Ok(Some(payload))
    }
}

fn validate_control_header(fin: bool, opcode: u8, len_code: u8) -> io::Result<()> {
    if opcode & 0x08 == 0 {
        return Ok(());
    }
    if !matches!(opcode, 0x8 | 0x9 | 0xA) {
        return Err(protocol_error("websocket: reserved control opcode"));
    }
    if !fin {
        return Err(protocol_error("websocket: fragmented control frame"));
    }
    if len_code >= 126 {
        return Err(protocol_error("websocket: control payload exceeds 125 bytes"));
    }
    Ok(())
}

fn protocol_error(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::duplex;

    fn client_frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mask = [0x12, 0x34, 0x56, 0x78];
        let mut frame = vec![(if fin { 0x80 } else { 0 }) | opcode];
        if payload.len() < 126 {
            frame.push(0x80 | payload.len() as u8);
        } else if payload.len() <= u16::MAX as usize {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        frame.extend(
            payload
                .iter()
                .enumerate()
                .map(|(i, byte)| byte ^ mask[i % 4]),
        );
        frame
    }

    async fn assert_invalid_frame(frame: Vec<u8>) {
        let (mut peer, client) = duplex(4096);
        let mut ws = Websocket::new(client);
        peer.write_all(&frame).await.unwrap();
        let result = tokio::time::timeout(Duration::from_secs(1), ws.recv_frame())
            .await
            .expect("invalid frame should be rejected from its header");
        let error = result.expect_err("invalid frame must return a protocol error");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn accept_key_matches_rfc_example() {
        // RFC 6455 §1.3 example: key "dGhlIHNhbXBsZSBub25jZQ==" ->
        // "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        let response = String::from_utf8(Websocket::accept("dGhlIHNhbXBsZSBub25jZQ==")).unwrap();
        assert!(response.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
    }

    #[tokio::test]
    async fn rejects_oversized_control_headers_with_only_short_payloads() {
        for opcode in [0x8, 0x9, 0xA] {
            for len_code in [126u8, 127u8] {
                let mut frame = vec![0x80 | opcode, 0x80 | len_code];
                if len_code == 126 {
                    frame.extend_from_slice(&126u16.to_be_bytes());
                } else {
                    frame.extend_from_slice(&(64u64 * 1024 * 1024).to_be_bytes());
                }
                frame.extend_from_slice(&[0x12, 0x34, 0x56, 0x78]);
                frame.extend_from_slice(&[0x03, 0xE8]);
                assert_invalid_frame(frame).await;
            }
        }
    }

    #[tokio::test]
    async fn rejects_non_final_control_frames_before_reading_mask_or_payload() {
        for opcode in [0x8, 0x9, 0xA] {
            assert_invalid_frame(vec![opcode, 0x80]).await;
        }
    }

    #[tokio::test]
    async fn rejects_oversized_data_frame_before_payload_allocation() {
        let mut frame = vec![0x82, 0xFF];
        frame.extend_from_slice(&(64u64 * 1024 * 1024).to_be_bytes());
        frame.extend_from_slice(&[0x12, 0x34, 0x56, 0x78]);
        frame.extend_from_slice(&[0xAA, 0xBB]);
        assert_invalid_frame(frame).await;
    }

    #[tokio::test]
    async fn accepts_125_byte_control_frames_and_normal_data_frames() {
        let (mut peer, client) = duplex(4096);
        let mut ws = Websocket::new(client);
        let ping = vec![0xA5; 125];
        let pong = vec![0x5A; 125];
        let close = [vec![0x03, 0xE8], vec![0x44; 123]].concat();
        let data = vec![0x2A; 126];

        peer.write_all(&client_frame(true, 0x9, &ping)).await.unwrap();
        peer.write_all(&client_frame(true, 0xA, &pong)).await.unwrap();
        peer.write_all(&client_frame(true, 0x2, &data)).await.unwrap();
        peer.write_all(&client_frame(true, 0x8, &close)).await.unwrap();

        assert_eq!(ws.recv_frame().await.unwrap(), Some(ping));
        assert_eq!(ws.recv_frame().await.unwrap(), Some(pong));
        assert_eq!(ws.recv_frame().await.unwrap(), Some(data));
        assert_eq!(ws.recv_frame().await.unwrap(), None);
    }
}
