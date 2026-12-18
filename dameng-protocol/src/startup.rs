//! STARTUP (200): the plaintext first exchange that negotiates the message version, the
//! character set, TLS and login encryption (DM's JDBC driver `dm.jdbc.a.a.ai`).

use crate::cmd;
use crate::crypto::PUBLIC_KEY_LEN;
use crate::error::Result;
use crate::frame::{Reply, Request};
use crate::reader::Reader;

const CLIENT_VERSION: &[u8] = b"8.1.3.140";
pub const CLIENT_MESSAGE_VERSION: u16 = 11;

/// Asks for login encryption with the client's Diffie-Hellman public key.
pub fn request(client_public_key: &[u8; PUBLIC_KEY_LEN]) -> Request {
    let mut body = Vec::with_capacity(4 + CLIENT_VERSION.len() + 1 + 4 + PUBLIC_KEY_LEN);
    body.extend_from_slice(&(CLIENT_VERSION.len() as i32).to_le_bytes());
    body.extend_from_slice(CLIENT_VERSION);
    body.push(0);
    body.extend_from_slice(&(PUBLIC_KEY_LEN as i32).to_le_bytes());
    body.extend_from_slice(client_public_key);
    Request::new(cmd::STARTUP, 0)
        .i32(20, 0)
        .i32(24, 0)
        .u8(28, 1)
        .u8(29, 2)
        .u8(30, 0)
        .u16(35, CLIENT_MESSAGE_VERSION)
        .body(body)
}

/// The server's TLS setting, `ENABLE_ENCRYPT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerTls {
    None,
    Session,
    HandshakeOnly,
    Gmssl,
    Unknown(i32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupReply {
    pub tls: ServerTls,
    /// 0 GB18030, 1 UTF-8, 2 EUC-KR.
    pub encoding: i32,
    pub message_version: u16,
    pub server_version: String,
    /// Some when the server offers encryption; -1 means login encryption only.
    pub cipher_id: Option<i32>,
    pub key_pair_flag: u8,
    pub server_public_key: Option<Vec<u8>>,
}

impl StartupReply {
    /// A cipher for the whole session (`COMM_ENCRYPT_NAME`), or ZB crypto.
    pub fn requires_session_cipher(&self) -> bool {
        self.key_pair_flag == 2 || matches!(self.cipher_id, Some(id) if id != -1)
    }

    pub fn login_encryption_key(&self) -> Option<&[u8]> {
        if self.key_pair_flag == 1 && self.cipher_id.unwrap_or(-1) == -1 {
            self.server_public_key.as_deref()
        } else {
            None
        }
    }
}

/// A successful reply; the caller handles a negative code first. On an error reply the encoding
/// sits at @20 plus one, which `error_encoding` reads.
pub fn parse_reply(reply: &Reply) -> Result<StartupReply> {
    let header = &reply.header;
    let key_pair_flag = header.u8(40);
    let common_encrypt = header.u8(41);
    let mut reader = Reader::new(&reply.body);
    for _ in 0..4 {
        reader.bytes_u32()?;
    }
    let server_version = String::from_utf8_lossy(reader.bytes_u32()?).into_owned();
    let cipher_id = if common_encrypt > 0 {
        Some(reader.i32()?)
    } else {
        None
    };
    let server_public_key = if key_pair_flag == 1 {
        Some(reader.bytes_u32()?.to_vec())
    } else {
        None
    };
    Ok(StartupReply {
        tls: match header.i32(20) {
            0 => ServerTls::None,
            1 => ServerTls::Session,
            2 => ServerTls::HandshakeOnly,
            3 => ServerTls::Gmssl,
            other => ServerTls::Unknown(other),
        },
        encoding: header.i32(28),
        message_version: header.u16(48).min(CLIENT_MESSAGE_VERSION),
        server_version,
        cipher_id,
        key_pair_flag,
        server_public_key,
    })
}

pub fn error_encoding(reply: &Reply) -> i32 {
    reply.header.i32(20) - 1
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::Header;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn request_asks_for_login_encryption() {
        let request = request(&[0xAB; 64]);
        let header = request.header_bytes();
        assert_eq!(request.command(), 200);
        assert_eq!(&header[20..28], &[0; 8]);
        assert_eq!((header[28], header[29], header[30]), (1, 2, 0));
        assert_eq!(&header[35..37], &11u16.to_le_bytes());
        let body = request.body_bytes();
        assert_eq!(&body[..4], &9i32.to_le_bytes());
        assert_eq!(&body[4..13], b"8.1.3.140");
        assert_eq!(body[13], 0);
        assert_eq!(&body[14..18], &64i32.to_le_bytes());
        assert_eq!(&body[18..], &[0xAB; 64]);
    }

    // The reply DM 8.1 sent on a GB18030 server: login encryption only, cipher -1.
    #[test]
    fn reply_names_the_charset_and_the_server_key() {
        let mut header = [0u8; 64];
        header[4] = 200;
        header[20..24].copy_from_slice(&0i32.to_le_bytes());
        header[28..32].copy_from_slice(&0i32.to_le_bytes());
        header[40] = 1;
        header[41] = 2;
        header[48..50].copy_from_slice(&10u16.to_le_bytes());
        let mut body = hex("00000000000000000000000000000000");
        body.extend_from_slice(&8i32.to_le_bytes());
        body.extend_from_slice(b"8.1.3.12");
        body.extend_from_slice(&(-1i32).to_le_bytes());
        body.extend_from_slice(&64i32.to_le_bytes());
        body.extend_from_slice(&[0x55; 64]);
        body.extend_from_slice(&(-1i32).to_le_bytes());
        let reply = parse_reply(&Reply {
            header: Header(header),
            body,
        })
        .unwrap();
        assert_eq!(reply.tls, ServerTls::None);
        assert_eq!(reply.encoding, 0);
        assert_eq!(reply.message_version, 10);
        assert_eq!(reply.server_version, "8.1.3.12");
        assert_eq!(reply.login_encryption_key(), Some(&[0x55u8; 64][..]));
        assert!(!reply.requires_session_cipher());
    }

    #[test]
    fn a_session_cipher_is_flagged() {
        let mut header = [0u8; 64];
        header[20] = 1;
        header[40] = 1;
        header[41] = 1;
        let mut body = vec![0u8; 16];
        body.extend_from_slice(&3i32.to_le_bytes());
        body.extend_from_slice(b"8.1");
        body.extend_from_slice(&517i32.to_le_bytes());
        body.extend_from_slice(&4i32.to_le_bytes());
        body.extend_from_slice(&[1, 2, 3, 4]);
        let reply = parse_reply(&Reply {
            header: Header(header),
            body,
        })
        .unwrap();
        assert_eq!(reply.tls, ServerTls::Session);
        assert!(reply.requires_session_cipher());
        assert_eq!(reply.login_encryption_key(), None);
    }
}
