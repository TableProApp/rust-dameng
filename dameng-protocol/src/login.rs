//! LOGIN (1) and its reply (DM's JDBC driver `dm.jdbc.a.a.w`).

use crate::cmd;
use crate::error::Result;
use crate::frame::{Reply, Request};
use crate::reader::Reader;

/// READ COMMITTED; zero would be READ UNCOMMITTED (measured: dirty reads).
pub const READ_COMMITTED: i32 = 1;

pub struct LoginRequest<'a> {
    /// In the server charset, encrypted when STARTUP negotiated it.
    pub user: &'a [u8],
    pub password: &'a [u8],
    pub isolation: i32,
    /// 0 Chinese, 1 English.
    pub language: i32,
    /// Session time zone, minutes east of UTC.
    pub time_zone_minutes: i16,
    pub app_name: &'a [u8],
    pub os_name: &'a [u8],
    pub host_name: &'a [u8],
}

pub fn request(login: &LoginRequest<'_>) -> Request {
    let mut body = Vec::new();
    for field in [
        login.user,
        login.password,
        login.app_name,
        login.os_name,
        login.host_name,
    ] {
        body.extend_from_slice(&(field.len() as i32).to_le_bytes());
        body.extend_from_slice(field);
    }
    // No read-write standby, and an empty server option list behind a u16 length.
    body.push(0);
    body.extend_from_slice(&0u16.to_le_bytes());
    Request::new(cmd::LOGIN, 0)
        .i32(20, 2)
        .i32(24, login.isolation)
        .i32(28, login.language)
        .u8(32, 0)
        .i16(33, login.time_zone_minutes)
        .i32(35, 0)
        .u8(39, 0)
        .u8(40, 0)
        .u8(41, 1)
        .u8(42, 0)
        .u8(43, 1)
        .u8(44, 1)
        .body(body)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginReply {
    pub db_time_zone_minutes: i16,
    pub new_lob: bool,
    pub long_lob: bool,
    /// FETCH batch size in KB.
    pub buffer_prefetch_kb: i32,
    pub session_id: i64,
}

pub fn parse_reply(reply: &Reply) -> Result<LoginReply> {
    let header = &reply.header;
    let mut reader = Reader::new(&reply.body);
    for _ in 0..4 {
        reader.bytes_u32()?;
    }
    reader.bytes_u32()?; // instance name
    reader.bytes_u32()?; // schema
    reader.bytes_u32()?; // last login address
    reader.bytes_u32()?; // last login time
    reader.skip(12)?; // failed attempts, login warning, grace time
    reader.bytes_u32()?; // guid
    reader.bytes_u32()?; // database name
    if header.u8(42) == 1 {
        reader.bytes_u32()?;
        reader.skip(6)?;
    }
    let session_id = if reader.remaining() >= 8 {
        reader.i64()?
    } else {
        0
    };
    Ok(LoginReply {
        db_time_zone_minutes: header.i16(40),
        new_lob: header.u8(43) == 1,
        long_lob: header.u8(51) == 1,
        buffer_prefetch_kb: header.i32(44),
        session_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::Header;

    #[test]
    fn request_carries_isolation_language_and_time_zone() {
        let request = request(&LoginRequest {
            user: b"U",
            password: b"PW",
            isolation: READ_COMMITTED,
            language: 1,
            time_zone_minutes: -330,
            app_name: b"app",
            os_name: b"os",
            host_name: b"h",
        });
        let header = request.header_bytes();
        assert_eq!(request.command(), 1);
        assert_eq!(&header[20..24], &2i32.to_le_bytes());
        assert_eq!(&header[24..28], &1i32.to_le_bytes());
        assert_eq!(&header[28..32], &1i32.to_le_bytes());
        assert_eq!(&header[33..35], &(-330i16).to_le_bytes());
        assert_eq!(&header[41..45], &[1, 0, 1, 1]);
        let mut body = Vec::new();
        for field in [&b"U"[..], b"PW", b"app", b"os", b"h"] {
            body.extend_from_slice(&(field.len() as i32).to_le_bytes());
            body.extend_from_slice(field);
        }
        body.extend_from_slice(&[0, 0, 0]);
        assert_eq!(request.body_bytes(), &body[..]);
    }

    #[test]
    fn reply_gives_the_database_zone_prefetch_and_session() {
        let mut header = [0u8; 64];
        header[40..42].copy_from_slice(&480i16.to_le_bytes());
        header[43] = 1;
        header[44..48].copy_from_slice(&512i32.to_le_bytes());
        let mut body = Vec::new();
        let string = |body: &mut Vec<u8>, s: &[u8]| {
            body.extend_from_slice(&(s.len() as i32).to_le_bytes());
            body.extend_from_slice(s);
        };
        for _ in 0..4 {
            string(&mut body, b"");
        }
        for s in [&b"DMSERVER"[..], b"SYSDBA", b"127.0.0.1", b"2026-12-18"] {
            string(&mut body, s);
        }
        body.extend_from_slice(&[0; 12]);
        string(&mut body, b"guid");
        string(&mut body, b"DAMENG");
        body.extend_from_slice(&140734761103608i64.to_le_bytes());
        let reply = parse_reply(&Reply {
            header: Header(header),
            body,
        })
        .unwrap();
        assert_eq!(reply.db_time_zone_minutes, 480);
        assert!(reply.new_lob);
        assert!(!reply.long_lob);
        assert_eq!(reply.buffer_prefetch_kb, 512);
        assert_eq!(reply.session_id, 140734761103608);
    }
}
