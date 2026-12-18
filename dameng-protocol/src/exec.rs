//! Statement requests: EXEC_DIRECT (91) with typed binds, and the PREPARE, PRE_EXEC, PUT_DATA2,
//! EXECUTE2 sequence that binds a value too long to travel inline as a LOB (DM's JDBC driver
//! `dm.jdbc.a.a.f`, `z`, `aa`, `ac`, and `dm.jdbc.a.a.b()`).

use crate::cmd;
use crate::error::{Error, Result};
use crate::frame::{Reply, Request};

/// The longest value a bind carries behind its u16 length (JDBC f.java:301).
pub const INLINE_LIMIT: usize = 65280;
/// A text or byte value longer than this goes as a LOB (JDBC J2DB.java:1396, a.java:449).
pub fn lob_threshold(message_version: u16) -> usize {
    if message_version >= 10 {
        16384
    } else {
        2048
    }
}
/// PUT_DATA2 chunk size, JDBC's `lobReadWriteLen`.
pub const LOB_CHUNK: usize = 32000;
pub const LOB_CTL_LEN: usize = 21;
/// The lobCtl a LOB's first PUT_DATA2 sends: a new LOB with no id and no page yet.
pub const LOB_CTL_INITIAL: [u8; LOB_CTL_LEN] = [
    2, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF,
];
const NULL_MARKER: u16 = 0xFFFE;
const LOB_MARKER: u16 = 0xFFF9;

/// A parameter descriptor: wire type, precision and scale, with the precisions JDBC sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParamType {
    pub wire_type: i32,
    pub precision: i32,
    pub scale: i32,
}

impl ParamType {
    pub const VARCHAR: ParamType = ParamType::new(2, 32767, 0);
    pub const VARBINARY: ParamType = ParamType::new(18, 32767, 0);
    pub const CLOB: ParamType = ParamType::new(19, i32::MAX, 0);
    pub const BLOB: ParamType = ParamType::new(12, i32::MAX, 0);
    pub const REAL: ParamType = ParamType::new(10, 4, 0);
    pub const DOUBLE: ParamType = ParamType::new(11, 8, 0);
    pub const DATE: ParamType = ParamType::new(14, 3, 0);
    pub const TIME: ParamType = ParamType::new(15, 5, 6);
    pub const DATETIME: ParamType = ParamType::new(16, 8, 6);
    pub const DATETIME2: ParamType = ParamType::new(26, 9, 9);

    pub const fn new(wire_type: i32, precision: i32, scale: i32) -> Self {
        ParamType {
            wire_type,
            precision,
            scale,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindValue {
    Null,
    /// At most `INLINE_LIMIT` bytes.
    Data(Vec<u8>),
    /// A LOB already sent with PUT_DATA2, named by its final lobCtl.
    Lob([u8; LOB_CTL_LEN]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecOptions {
    pub autocommit: bool,
    /// i64::MAX for no limit.
    pub max_rows: i64,
    /// -1 for none.
    pub timeout_seconds: i32,
}

fn descriptors(out: &mut Vec<u8>, types: &[ParamType]) {
    for param in types {
        out.push(0);
        out.extend_from_slice(&param.wire_type.to_le_bytes());
        out.extend_from_slice(&param.precision.to_le_bytes());
        out.extend_from_slice(&param.scale.to_le_bytes());
    }
}

fn values(out: &mut Vec<u8>, values: &[BindValue]) -> Result<()> {
    for value in values {
        match value {
            BindValue::Null => out.extend_from_slice(&NULL_MARKER.to_le_bytes()),
            BindValue::Data(data) => {
                if data.len() > INLINE_LIMIT {
                    return Err(Error::Malformed(format!(
                        "an inline bind of {} bytes exceeds {INLINE_LIMIT}",
                        data.len()
                    )));
                }
                out.extend_from_slice(&(data.len() as u16).to_le_bytes());
                out.extend_from_slice(data);
            }
            BindValue::Lob(lob_ctl) => {
                out.extend_from_slice(&LOB_MARKER.to_le_bytes());
                out.extend_from_slice(lob_ctl);
            }
        }
    }
    Ok(())
}

/// The header EXEC_DIRECT and EXECUTE2 share (JDBC f.java `a(paramNum, rowNum)`). @23 stays 0:
/// with 1, a maxRows of 0 returns no rows at all (measured).
fn execution_header(request: Request, param_count: usize, options: ExecOptions) -> Request {
    request
        .u8(20, u8::from(options.autocommit))
        .u16(21, param_count as u16)
        .u8(23, 0)
        .i64(24, 1)
        .i64(32, 0)
        .i64(40, options.max_rows)
        .u8(48, 0)
        .u8(49, 0)
        .u8(50, 0)
        .u8(51, 0)
        .i32(52, options.timeout_seconds)
        .i32(56, 0)
        .u8(60, 0)
        .u8(61, 0)
        .u8(62, 0)
}

pub fn exec_direct(
    handle: i32,
    sql: &[u8],
    types: &[ParamType],
    bind_values: &[BindValue],
    options: ExecOptions,
) -> Result<Request> {
    let mut body = Vec::with_capacity(sql.len() + 1 + types.len() * 16);
    body.extend_from_slice(sql);
    body.push(0);
    descriptors(&mut body, types);
    values(&mut body, bind_values)?;
    Ok(execution_header(Request::new(cmd::EXEC_DIRECT, handle), types.len(), options).body(body))
}

pub fn prepare(handle: i32, sql: &[u8], options: ExecOptions) -> Request {
    let mut body = Vec::with_capacity(sql.len() + 1);
    body.extend_from_slice(sql);
    body.push(0);
    Request::new(cmd::PREPARE, handle)
        .u8(20, u8::from(options.autocommit))
        .u8(21, 0)
        .u8(22, 0)
        .u8(23, 0)
        .u8(24, 0)
        .i16(25, 0)
        .i64(27, options.max_rows)
        .u8(35, 0)
        .i16(36, 0)
        .u8(38, 0)
        .u8(39, 0)
        .u8(40, 0)
        .i32(41, 0)
        .u8(45, 0)
        .body(body)
}

pub fn pre_exec(handle: i32, types: &[ParamType]) -> Request {
    let mut body = Vec::with_capacity(types.len() * 13);
    descriptors(&mut body, types);
    Request::new(cmd::PRE_EXEC, handle)
        .u16(20, types.len() as u16)
        .u8(22, 0)
        .body(body)
}

/// One chunk of the LOB at parameter `index`; the reply's body is the lobCtl the next chunk sends.
pub fn put_data2(handle: i32, index: u16, lob_ctl: &[u8; LOB_CTL_LEN], chunk: &[u8]) -> Request {
    let mut body = Vec::with_capacity(LOB_CTL_LEN + 8 + chunk.len());
    body.extend_from_slice(lob_ctl);
    body.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
    body.extend_from_slice(&u32::MAX.to_le_bytes());
    body.extend_from_slice(chunk);
    Request::new(cmd::PUT_DATA2, handle)
        .u16(20, index)
        .body(body)
}

pub fn lob_ctl(reply: &Reply) -> Result<[u8; LOB_CTL_LEN]> {
    reply
        .body
        .get(..LOB_CTL_LEN)
        .and_then(|ctl| ctl.try_into().ok())
        .ok_or(Error::Truncated {
            needed: LOB_CTL_LEN,
            available: reply.body.len(),
        })
}

pub fn execute2(
    handle: i32,
    types: &[ParamType],
    bind_values: &[BindValue],
    options: ExecOptions,
) -> Result<Request> {
    let mut body = Vec::with_capacity(types.len() * 40);
    descriptors(&mut body, types);
    values(&mut body, bind_values)?;
    Ok(execution_header(Request::new(cmd::EXECUTE2, handle), types.len(), options).body(body))
}

pub fn allocate_statement() -> Request {
    Request::new(cmd::STMT_ALLOCATE, 0).u8(20, 1)
}

pub fn free_statement(handle: i32) -> Request {
    Request::new(cmd::STMT_FREE, handle)
}

/// Closes an unfinished cursor and keeps the handle.
pub fn close_cursor(handle: i32) -> Request {
    Request::new(cmd::STMT_CLOSE, handle)
}

pub fn commit() -> Request {
    Request::new(cmd::COMMIT, 0)
}

pub fn rollback() -> Request {
    Request::new(cmd::ROLLBACK, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    const OPTIONS: ExecOptions = ExecOptions {
        autocommit: true,
        max_rows: i64::MAX,
        timeout_seconds: -1,
    };

    #[test]
    fn exec_direct_header_matches_jdbc() {
        let request = exec_direct(
            5,
            b"SELECT ?",
            &[ParamType::VARCHAR],
            &[BindValue::Null],
            ExecOptions {
                autocommit: false,
                max_rows: 101,
                timeout_seconds: 30,
            },
        )
        .unwrap();
        let header = request.header_bytes();
        assert_eq!(request.command(), 91);
        assert_eq!(&header[0..4], &5i32.to_le_bytes());
        assert_eq!(header[20], 0);
        assert_eq!(&header[21..23], &1u16.to_le_bytes());
        assert_eq!(header[23], 0);
        assert_eq!(&header[24..32], &1i64.to_le_bytes());
        assert_eq!(&header[32..40], &0i64.to_le_bytes());
        assert_eq!(&header[40..48], &101i64.to_le_bytes());
        assert_eq!(&header[52..56], &30i32.to_le_bytes());
        assert_eq!(&header[56..64], &[0; 8]);
    }

    #[test]
    fn binds_follow_the_sql_as_descriptors_then_values() {
        let request = exec_direct(
            1,
            b"X",
            &[ParamType::VARCHAR, ParamType::VARBINARY, ParamType::DOUBLE],
            &[
                BindValue::Data(Vec::new()),
                BindValue::Null,
                BindValue::Data(1.5f64.to_le_bytes().to_vec()),
            ],
            OPTIONS,
        )
        .unwrap();
        let mut expected = b"X\0".to_vec();
        expected.extend(hex("0002000000ff7f000000000000"));
        expected.extend(hex("00120000"));
        expected.extend(hex("00ff7f000000000000"));
        expected.extend(hex("000b0000000800000000000000"));
        expected.extend(hex("0000"));
        expected.extend(hex("feff"));
        expected.extend(hex("0800"));
        expected.extend(1.5f64.to_le_bytes());
        assert_eq!(request.body_bytes(), &expected[..]);
    }

    #[test]
    fn an_empty_value_is_not_null() {
        let request = exec_direct(
            1,
            b"",
            &[ParamType::VARCHAR],
            &[BindValue::Data(Vec::new())],
            OPTIONS,
        )
        .unwrap();
        assert!(request.body_bytes().ends_with(&[0, 0]));
        assert!(!request.body_bytes().ends_with(&[0xFE, 0xFF]));
    }

    #[test]
    fn an_inline_value_over_the_limit_is_refused() {
        let result = exec_direct(
            1,
            b"",
            &[ParamType::VARCHAR],
            &[BindValue::Data(vec![0; INLINE_LIMIT + 1])],
            OPTIONS,
        );
        assert!(result.is_err());
    }

    // The exchange measured on DM 8.1 for INSERT INTO T VALUES (?, ?, ?) with a CLOB and a BLOB.
    #[test]
    fn lob_bind_sequence_matches_the_measured_exchange() {
        let pre = pre_exec(
            4,
            &[ParamType::new(7, 4, 0), ParamType::CLOB, ParamType::BLOB],
        );
        assert_eq!(pre.command(), 90);
        assert_eq!(&pre.header_bytes()[20..23], &[3, 0, 0]);
        assert_eq!(
            pre.body_bytes(),
            &hex(concat!(
                "00070000000400000000000000",
                "0013000000ffffff7f00000000",
                "000c000000ffffff7f00000000"
            ))[..]
        );
        assert_eq!(
            LOB_CTL_INITIAL.to_vec(),
            hex("02ffffffffffffffff00000000ffffffffffffffff")
        );
        let put = put_data2(4, 1, &LOB_CTL_INITIAL, b"abc");
        assert_eq!(put.command(), 26);
        assert_eq!(&put.header_bytes()[20..22], &1u16.to_le_bytes());
        let mut body = LOB_CTL_INITIAL.to_vec();
        body.extend(hex("03000000ffffffff"));
        body.extend(b"abc");
        assert_eq!(put.body_bytes(), &body[..]);

        let final_ctl: [u8; 21] = hex("02eb02000000000000007d00000400000000f6000000")[..21]
            .try_into()
            .unwrap();
        let exec = execute2(
            4,
            &[ParamType::new(7, 4, 0), ParamType::CLOB],
            &[
                BindValue::Data(1i32.to_le_bytes().to_vec()),
                BindValue::Lob(final_ctl),
            ],
            OPTIONS,
        )
        .unwrap();
        let header = exec.header_bytes();
        assert_eq!(exec.command(), 13);
        assert_eq!(&header[0..4], &4i32.to_le_bytes());
        assert_eq!(
            &header[20..56],
            &hex(concat!(
                "01",
                "0200",
                "00",
                "0100000000000000",
                "0000000000000000",
                "ffffffffffffff7f",
                "00000000",
                "ffffffff"
            ))[..]
        );
        assert!(exec
            .body_bytes()
            .ends_with(&[&[0xF9, 0xFF][..], &final_ctl[..]].concat()));
    }

    #[test]
    fn prepare_sends_sql_and_row_limit() {
        let request = prepare(
            2,
            b"SELECT 1",
            ExecOptions {
                max_rows: 11,
                ..OPTIONS
            },
        );
        let header = request.header_bytes();
        assert_eq!(request.command(), 5);
        assert_eq!(&header[20..24], &[1, 0, 0, 0]);
        assert_eq!(&header[27..35], &11i64.to_le_bytes());
        assert_eq!(request.body_bytes(), b"SELECT 1\0");
    }

    #[test]
    fn statement_and_transaction_requests() {
        assert_eq!(allocate_statement().header_bytes()[20], 1);
        assert_eq!(&free_statement(9).header_bytes()[0..6], &[9, 0, 0, 0, 4, 0]);
        assert_eq!(&close_cursor(9).header_bytes()[0..6], &[9, 0, 0, 0, 17, 0]);
        assert_eq!(commit().command(), 8);
        assert_eq!(rollback().command(), 9);
        assert_eq!(&commit().header_bytes()[0..4], &[0; 4]);
    }
}
