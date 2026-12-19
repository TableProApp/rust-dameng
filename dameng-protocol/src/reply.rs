//! The reply EXEC_DIRECT, EXECUTE2 and FETCH share: header fields, the PRINT area, column
//! descriptors and rows (DM's JDBC driver `dm.jdbc.a.a.f` `s()`, `a(colNum)`, and `y` rows).

use crate::error::{Error, Result};
use crate::frame::Reply;
use crate::reader::Reader;

/// What the statement was, from the reply's @20.
pub mod sql_type {
    pub const SELECT: i16 = 160;
    /// A PL/SQL block or procedure call; its rows count is already final in updateCount.
    pub const BLOCK: i16 = 162;
    pub const SET_SCHEMA: i16 = 153;
    pub const SET_TIME_ZONE: i16 = 165;
    pub const INSERT: i16 = 157;
    pub const UPDATE: i16 = 159;
    pub const MERGE: i16 = 200;
}

/// The cursor is still open on the server when updateCount is this.
pub const UNFINISHED: i64 = i64::MAX;
const NULL_LENGTH: u16 = 0xFFFE;
const LONG_LENGTH: u16 = 0xFFFF;

/// What the session negotiated that the reply layout depends on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    pub message_version: u16,
    /// From STMT_ALLOCATE's reply @20.
    pub base_column_names: bool,
}

impl Layout {
    fn rowid_len(&self) -> usize {
        if self.message_version >= 9 {
            12
        } else {
            8
        }
    }
}

/// A complex column's type, after the column list (JDBC `ComplexTypeDesc.unpack`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComplexType {
    pub wire_type: i32,
    pub name: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnDesc {
    pub wire_type: i32,
    pub precision: i32,
    /// With the time zone bits cleared.
    pub scale: i32,
    pub nullable: bool,
    pub flags: i16,
    pub name: Vec<u8>,
    pub type_name: Vec<u8>,
    pub table: Vec<u8>,
    pub schema: Vec<u8>,
    pub lob_table_id: i32,
    pub lob_column_id: i16,
    /// TIMESTAMP WITH LOCAL TIME ZONE: sent in the database's zone.
    pub local_time_zone: bool,
    pub complex: Option<ComplexType>,
}

const FLAG_LOB: i16 = 2;
const FLAG_FULL_ENCRYPT: i16 = 0x200;

pub type Row = Vec<Option<Vec<u8>>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecReply {
    /// Positive for a warning.
    pub code: i32,
    pub sql_type: i16,
    pub column_count: usize,
    pub update_count: i64,
    pub print: Vec<u8>,
    pub columns: Vec<ColumnDesc>,
    pub rows: Vec<Row>,
    /// A SET TIME ZONE reply's new session zone, in minutes.
    pub time_zone_minutes: Option<i16>,
    /// A SET SCHEMA reply's schema, in the server charset.
    pub schema: Option<Vec<u8>>,
}

impl ExecReply {
    pub fn has_result_set(&self) -> bool {
        matches!(self.sql_type, sql_type::SELECT | sql_type::BLOCK) && self.column_count > 0
    }

    /// Rows the server will still send on FETCH. A block's updateCount is its final row count;
    /// a query's is `UNFINISHED` until the last row is out.
    pub fn row_total(&self) -> Option<i64> {
        if self.update_count == UNFINISHED {
            None
        } else {
            Some(self.update_count)
        }
    }
}

/// `described` holds the columns a PREPARE reply gave: an EXECUTE2 reply to a prepared query
/// carries rows with a column count of 0 (DM's JDBC driver, `f.s()`).
pub fn parse_exec(reply: &Reply, layout: Layout, described: &[ColumnDesc]) -> Result<ExecReply> {
    let header = &reply.header;
    let sql_type = header.i16(20);
    let column_count = header.i16(22);
    let column_count = usize::try_from(column_count)
        .map_err(|_| Error::Malformed(format!("column count {column_count}")))?;
    let update_count = header.i64(24);
    let param_count = header.u16(32);
    let fetched = header.i32(35);
    let fetched =
        usize::try_from(fetched).map_err(|_| Error::Malformed(format!("row count {fetched}")))?;
    let print_len = header.i32(39);
    let print_len = usize::try_from(print_len)
        .map_err(|_| Error::Malformed(format!("print length {print_len}")))?;
    if matches!(sql_type, sql_type::SELECT | sql_type::BLOCK) && header.u8(43) == 2 {
        return Err(Error::Malformed("a columnar (BDTA) result set".into()));
    }

    let mut reader = Reader::new(&reply.body);
    let print = reader.bytes(print_len)?.to_vec();
    if layout.message_version >= 9
        && matches!(
            sql_type,
            sql_type::INSERT | sql_type::UPDATE | sql_type::MERGE
        )
    {
        reader.skip(12)?;
    }
    // Output parameters, one row of them; this driver binds input parameters only.
    for _ in 0..param_count {
        match reader.u16()? {
            NULL_LENGTH => {}
            LONG_LENGTH => {
                reader.bytes_u32()?;
            }
            length => reader.skip(usize::from(length))?,
        }
    }

    let mut parsed = ExecReply {
        code: header.code(),
        sql_type,
        column_count,
        update_count,
        print,
        columns: Vec::new(),
        rows: Vec::new(),
        time_zone_minutes: None,
        schema: None,
    };
    match sql_type {
        sql_type::SELECT | sql_type::BLOCK => {
            if column_count > 0 {
                parsed.columns = parse_columns(&mut reader, column_count, layout)?;
            } else if !described.is_empty() {
                parsed.columns = described.to_vec();
                parsed.column_count = described.len();
            }
            parsed.rows = parse_rows(&mut reader, fetched, parsed.column_count, layout)?;
        }
        sql_type::SET_TIME_ZONE => parsed.time_zone_minutes = Some(reader.i16()?),
        sql_type::SET_SCHEMA => parsed.schema = Some(reader.bytes_u32()?.to_vec()),
        _ => {}
    }
    Ok(parsed)
}

pub fn parse_columns(
    reader: &mut Reader<'_>,
    count: usize,
    layout: Layout,
) -> Result<Vec<ColumnDesc>> {
    let mut columns = Vec::with_capacity(count);
    for _ in 0..count {
        let wire_type = reader.i32()?;
        let precision = reader.i32()?;
        let mut scale = reader.i32()?;
        let nullable = reader.i32()? != 0;
        let flags = reader.i16()?;
        reader.skip(6)?;
        let name_len = usize::from(reader.u16()?);
        let type_name_len = usize::from(reader.u16()?);
        let table_len = usize::from(reader.u16()?);
        let schema_len = usize::from(reader.u16()?);
        let name = reader.bytes(name_len)?.to_vec();
        let type_name = reader.bytes(type_name_len)?.to_vec();
        let table = reader.bytes(table_len)?.to_vec();
        let schema = reader.bytes(schema_len)?.to_vec();
        if layout.base_column_names {
            reader.bytes_u16()?;
        }
        let (mut lob_table_id, mut lob_column_id) = (0, 0);
        if flags & FLAG_LOB != 0 {
            lob_table_id = reader.i32()?;
            lob_column_id = reader.i16()?;
        }
        if flags & FLAG_FULL_ENCRYPT != 0 {
            reader.skip(4)?;
            reader.bytes_u16()?;
        }
        let mut local_time_zone = false;
        if matches!(wire_type, 16 | 26) {
            if scale & 0x1000 != 0 {
                scale &= !0x1000;
                local_time_zone = true;
            } else if scale & 0x2000 != 0 {
                scale &= !0x2000;
            }
        }
        columns.push(ColumnDesc {
            wire_type,
            precision,
            scale,
            nullable,
            flags,
            name,
            type_name,
            table,
            schema,
            lob_table_id,
            lob_column_id,
            local_time_zone,
            complex: None,
        });
    }
    for column in &mut columns {
        if dameng_wire_is_complex(column.wire_type, column.scale) {
            column.complex = Some(parse_complex(reader)?);
        }
    }
    Ok(columns)
}

/// A statement parameter as the server described it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParamDesc {
    pub wire_type: i32,
    pub precision: i32,
    pub scale: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrepareReply {
    pub sql_type: i16,
    pub params: Vec<ParamDesc>,
    pub columns: Vec<ColumnDesc>,
}

/// The reply to PREPARE (5) and PRE_EXEC (90): parameter descriptors, then column descriptors
/// (DM's JDBC driver, `z.s()` and `z.h()`).
pub fn parse_prepare(reply: &Reply, layout: Layout) -> Result<PrepareReply> {
    let header = &reply.header;
    let sql_type = header.i16(20);
    let param_count = usize::from(header.u16(22));
    let column_count = header.i16(24);
    let column_count = usize::try_from(column_count)
        .map_err(|_| Error::Malformed(format!("column count {column_count}")))?;
    let mut reader = Reader::new(&reply.body);
    let mut params = Vec::with_capacity(param_count);
    for _ in 0..param_count {
        let wire_type = reader.i32()?;
        let precision = reader.i32()?;
        let scale = reader.i32()?;
        reader.skip(4)?; // nullable
        let flags = reader.i16()?;
        reader.skip(6)?; // unused, io type
        let lengths = [reader.u16()?, reader.u16()?, reader.u16()?, reader.u16()?];
        for length in lengths {
            reader.skip(usize::from(length))?;
        }
        if flags & FLAG_LOB != 0 {
            reader.skip(6)?;
        }
        if flags & FLAG_FULL_ENCRYPT != 0 {
            reader.skip(4)?;
            reader.bytes_u16()?;
        }
        params.push(ParamDesc {
            wire_type,
            precision,
            scale,
        });
    }
    for param in &params {
        if dameng_wire_is_complex(param.wire_type, param.scale) {
            parse_complex(&mut reader)?;
        }
    }
    let columns = parse_columns(&mut reader, column_count, layout)?;
    Ok(PrepareReply {
        sql_type,
        params,
        columns,
    })
}

fn dameng_wire_is_complex(wire_type: i32, scale: i32) -> bool {
    (wire_type == 12 && scale == 5) || matches!(wire_type, 117 | 119 | 121 | 122)
}

// Deeper than any type DM8 builds; a descriptor past it is malformed, and recursing on it could overflow the stack.
const MAX_COMPLEX_DEPTH: usize = 32;

fn parse_complex(reader: &mut Reader<'_>) -> Result<ComplexType> {
    parse_complex_at(reader, 0)
}

fn parse_complex_at(reader: &mut Reader<'_>, depth: usize) -> Result<ComplexType> {
    if depth > MAX_COMPLEX_DEPTH {
        return Err(Error::Malformed(
            "a type nested deeper than the driver reads".into(),
        ));
    }
    let wire_type = reader.i32()?;
    let named = |reader: &mut Reader<'_>| -> Result<(Vec<u8>, i32)> {
        let name = reader.bytes_u16()?.to_vec();
        reader.skip(8)?; // schema id, package id
        let object_id = reader.i32()?;
        reader.skip(4)?; // object version
        Ok((name, object_id))
    };
    let name = match wire_type {
        117 | 122 => {
            let (name, _) = named(reader)?;
            reader.skip(4)?; // size
            parse_complex_at(reader, depth + 1)?;
            name
        }
        119 => {
            let (name, object_id) = named(reader)?;
            if object_id == 4 {
                reader.skip(10)?; // outer id, outer version, sub id
                match reader.u16()? {
                    1 | 2 => {
                        reader.skip(4)?;
                        parse_complex_at(reader, depth + 1)?;
                    }
                    3 => {
                        return Err(Error::Malformed(
                            "a collection type this driver cannot read".into(),
                        ))
                    }
                    _ => {}
                }
            } else {
                for _ in 0..reader.u16()? {
                    parse_complex_at(reader, depth + 1)?;
                }
            }
            name
        }
        121 => {
            let (name, _) = named(reader)?;
            for _ in 0..reader.u16()? {
                parse_complex_at(reader, depth + 1)?;
            }
            name
        }
        _ => {
            reader.skip(8)?; // precision, scale
            Vec::new()
        }
    };
    Ok(ComplexType { wire_type, name })
}

/// Rows: a u16 row length, the rowid, a u16 offset per column, then each value behind a u16
/// length. 0xFFFE is NULL; 0xFFFF puts an i32 length in front of a long value; 0 is an empty
/// value, not NULL.
pub fn parse_rows(
    reader: &mut Reader<'_>,
    count: usize,
    column_count: usize,
    layout: Layout,
) -> Result<Vec<Row>> {
    let prefix = 2 + layout.rowid_len() + 2 * column_count;
    // Each value takes at least its two-byte length, which bounds the rows the body can hold.
    let smallest = prefix + 2 * column_count;
    if count > reader.remaining() / smallest {
        return Err(Error::Malformed(format!(
            "{count} rows in {} bytes",
            reader.remaining()
        )));
    }
    let mut rows = Vec::with_capacity(count);
    for _ in 0..count {
        reader.skip(prefix)?;
        let mut row = Vec::with_capacity(column_count);
        for _ in 0..column_count {
            row.push(match reader.u16()? {
                NULL_LENGTH => None,
                LONG_LENGTH => Some(reader.bytes_u32()?.to_vec()),
                length => Some(reader.bytes(usize::from(length))?.to_vec()),
            });
        }
        rows.push(row);
    }
    Ok(rows)
}

/// The message of an error reply: three blocks DM's drivers skip, then the text behind an i32
/// length. A reply without that body, such as -7036's, has no text.
pub fn error_message(body: &[u8]) -> Vec<u8> {
    let mut reader = Reader::new(body);
    for _ in 0..3 {
        if reader.bytes_u32().is_err() {
            return Vec::new();
        }
    }
    reader.bytes_u32().map(<[u8]>::to_vec).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::Header;

    #[test]
    fn a_type_nested_past_the_limit_is_malformed() {
        let mut nested = Vec::new();
        for _ in 0..=MAX_COMPLEX_DEPTH + 1 {
            nested.extend_from_slice(&117i32.to_le_bytes());
            nested.extend_from_slice(&0u16.to_le_bytes());
            nested.extend_from_slice(&[0; 8]);
            nested.extend_from_slice(&0i32.to_le_bytes());
            nested.extend_from_slice(&[0; 8]);
        }
        let error = parse_complex(&mut Reader::new(&nested)).unwrap_err();
        assert!(matches!(error, Error::Malformed(_)), "{error:?}");
    }

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    const LAYOUT: Layout = Layout {
        message_version: 10,
        base_column_names: true,
    };

    fn reply(
        sql_type: i16,
        columns: i16,
        update_count: i64,
        fetched: i32,
        print: i32,
        body: Vec<u8>,
    ) -> Reply {
        let mut header = [0u8; 64];
        header[20..22].copy_from_slice(&sql_type.to_le_bytes());
        header[22..24].copy_from_slice(&columns.to_le_bytes());
        header[24..32].copy_from_slice(&update_count.to_le_bytes());
        header[35..39].copy_from_slice(&fetched.to_le_bytes());
        header[39..43].copy_from_slice(&print.to_le_bytes());
        header[6..10].copy_from_slice(&(body.len() as i32).to_le_bytes());
        Reply {
            header: Header(header),
            body,
        }
    }

    // `SELECT ID, O, Z FROM T` on DM 8.1 with O of object type NATIVE_OT (A INT, B VARCHAR(10)):
    // two rows, (1, NATIVE_OT(5, 'xy'), 9) and (2, NULL, 8).
    const OBJECT_REPLY: &str = "07000000040000000000000001000000000000000000010002000300090006004944494e544e41544956455f4d33535953444241020049440c000000ffffff7f0500000001000000020000000000010001000900090006004f4e41544956455f4f544e41544956455f4d3353595344424101004f0c050000010007000000040000000000000001000000000000000000010001000300090006005a494e544e41544956455f4d3353595344424101005a7700000009004e41544956455f4f5401000009000000003204000e0000000002000700000004000000000000000200000028000000000000007d0000000000000000000000000114001a0077000400010000005b00010c130000000000002c00000000000000000000000c05000001000000000000000000000000010000000000000000ffe4a70411000000770000020007000400000002002800000000130000000001040005000000000102007879040009000000220000000000000000000000000214001a001c00040002000000feff040008000000";

    #[test]
    fn object_columns_keep_the_rows_aligned() {
        let parsed = parse_exec(&reply(160, 3, 2, 2, 0, hex(OBJECT_REPLY)), LAYOUT, &[]).unwrap();
        assert_eq!(parsed.columns.len(), 3);
        let object = &parsed.columns[1];
        assert_eq!(object.wire_type, 12);
        assert_eq!(object.type_name, b"NATIVE_OT");
        assert_eq!(
            object.complex,
            Some(ComplexType {
                wire_type: 119,
                name: b"NATIVE_OT".to_vec()
            })
        );
        assert_eq!(parsed.rows.len(), 2);
        assert_eq!(parsed.rows[0][0], Some(1i32.to_le_bytes().to_vec()));
        assert_eq!(parsed.rows[0][1].as_ref().map(Vec::len), Some(91));
        assert_eq!(parsed.rows[0][2], Some(9i32.to_le_bytes().to_vec()));
        assert_eq!(
            parsed.rows[1],
            vec![
                Some(2i32.to_le_bytes().to_vec()),
                None,
                Some(8i32.to_le_bytes().to_vec())
            ]
        );
    }

    fn column(name: &[u8], wire_type: i32, scale: i32, flags: i16) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(wire_type.to_le_bytes());
        out.extend(8i32.to_le_bytes());
        out.extend(scale.to_le_bytes());
        out.extend(1i32.to_le_bytes());
        out.extend(flags.to_le_bytes());
        out.extend([0; 6]);
        out.extend((name.len() as u16).to_le_bytes());
        out.extend(4u16.to_le_bytes());
        out.extend(1u16.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out.extend(name);
        out.extend(b"TYPE");
        out.extend(b"T");
        out.extend((name.len() as u16).to_le_bytes());
        out.extend(name);
        if flags & 2 != 0 {
            out.extend(1234i32.to_le_bytes());
            out.extend(3i16.to_le_bytes());
        }
        out
    }

    fn row(values: &[Option<&[u8]>]) -> Vec<u8> {
        let mut out = vec![0u8; 2 + 12 + 2 * values.len()];
        for value in values {
            match value {
                None => out.extend([0xFE, 0xFF]),
                Some(value) => {
                    out.extend((value.len() as u16).to_le_bytes());
                    out.extend(*value);
                }
            }
        }
        out
    }

    #[test]
    fn empty_values_stay_apart_from_null() {
        let mut body = b"hello\nworld\n".to_vec();
        body.extend(column(b"V", 2, 0, 0));
        body.extend(column(b"C", 19, 0, 2));
        body.extend(column(b"TS", 16, 0x1006, 0));
        body.extend(row(&[Some(b""), None, Some(&[1, 2, 3, 4, 5, 6, 7, 8])]));
        body.extend(row(&[None, Some(b"x"), None]));
        let parsed = parse_exec(&reply(160, 3, UNFINISHED, 2, 12, body), LAYOUT, &[]).unwrap();
        assert_eq!(parsed.print, b"hello\nworld\n");
        assert_eq!(parsed.rows[0][0], Some(Vec::new()));
        assert_eq!(parsed.rows[0][1], None);
        assert_eq!(parsed.rows[1][0], None);
        assert_eq!(parsed.columns[1].lob_table_id, 1234);
        assert!(parsed.columns[2].local_time_zone);
        assert_eq!(parsed.columns[2].scale, 6);
        assert_eq!(parsed.row_total(), None);
        assert!(parsed.has_result_set());
    }

    #[test]
    fn long_values_carry_an_i32_length() {
        let mut body = column(b"V", 2, 0, 0);
        body.extend(vec![0u8; 2 + 12 + 2]);
        body.extend([0xFF, 0xFF]);
        body.extend(70000i32.to_le_bytes());
        body.extend(vec![b'a'; 70000]);
        let parsed = parse_exec(&reply(160, 1, 1, 1, 0, body), LAYOUT, &[]).unwrap();
        assert_eq!(parsed.rows[0][0].as_ref().map(Vec::len), Some(70000));
    }

    // Replies DM 8.1 sent for SET SCHEMA SYSDBA, ALTER SESSION SET TIME_ZONE = '+07:00' and
    // BEGIN PRINT 'hello'; PRINT 'world'; END;
    #[test]
    fn short_replies_parse() {
        let schema = parse_exec(
            &reply(153, 0, 0, 0, 0, hex("06000000535953444241")),
            LAYOUT,
            &[],
        )
        .unwrap();
        assert_eq!(schema.schema.as_deref(), Some(&b"SYSDBA"[..]));
        let zone = parse_exec(&reply(165, 0, 0, 0, 0, hex("a401")), LAYOUT, &[]).unwrap();
        assert_eq!(zone.time_zone_minutes, Some(420));
        let print = parse_exec(
            &reply(162, 0, 0, 0, 12, b"hello\nworld\n".to_vec()),
            LAYOUT,
            &[],
        )
        .unwrap();
        assert_eq!(print.print, b"hello\nworld\n");
        assert!(!print.has_result_set());
    }

    #[test]
    fn dml_replies_skip_the_rowid() {
        let parsed = parse_exec(&reply(157, 0, 1000, 0, 0, vec![0; 12]), LAYOUT, &[]).unwrap();
        assert_eq!(parsed.update_count, 1000);
    }

    // The -6515 reply DM 8.1 sent for a cancelled statement.
    #[test]
    fn error_text_follows_three_skipped_blocks() {
        let mut body = hex("000000000000000000000000");
        body.extend(25i32.to_le_bytes());
        body.extend(b"The operation is canceled");
        assert_eq!(error_message(&body), b"The operation is canceled");
        assert!(error_message(&[]).is_empty());
        assert!(error_message(&[1, 0]).is_empty());
    }

    #[test]
    fn a_row_count_the_body_cannot_hold_is_refused_before_allocating() {
        let mut body = column(b"V", 7, 0, 0);
        body.extend(row(&[Some(&[1, 0, 0, 0])]));
        let parsed = parse_exec(&reply(160, 1, 1, 1, 0, body.clone()), LAYOUT, &[]).unwrap();
        assert_eq!(parsed.rows.len(), 1);
        assert!(parse_exec(&reply(160, 1, 1, 2, 0, body.clone()), LAYOUT, &[]).is_err());
        assert!(parse_exec(&reply(160, 1, 1, i32::MAX, 0, body), LAYOUT, &[]).is_err());
        let mut empty = Reader::new(&[]);
        assert!(parse_rows(&mut empty, usize::MAX, 0, LAYOUT).is_err());
    }

    #[test]
    fn a_columnar_result_is_refused() {
        let mut r = reply(160, 1, 1, 0, 0, Vec::new());
        r.header.0[43] = 2;
        assert!(parse_exec(&r, LAYOUT, &[]).is_err());
    }

    // PREPARE of `SELECT ? AS X, 2 AS Y FROM DUAL` on DM 8.1, then its EXECUTE2 reply, which
    // carries the row with a column count of 0.
    #[test]
    fn prepared_queries_take_their_columns_from_prepare() {
        let mut header = [0u8; 64];
        header[20..22].copy_from_slice(&160i16.to_le_bytes());
        header[22..24].copy_from_slice(&1u16.to_le_bytes());
        header[24..26].copy_from_slice(&2i16.to_le_bytes());
        let prepared = parse_prepare(
            &Reply {
                header: Header(header),
                body: hex(concat!(
                    "02000000ff7f0000000000000100000008000000000000000000000000000000",
                    "02000000ff7f00000000000001000000040000000000010001000700000000005856415243484152",
                    "0000",
                    "070000000400000000000000010000000400000000000100010007000000000059494e5445474552",
                    "0000",
                    "00"
                )),
            },
            LAYOUT,
        )
        .unwrap();
        assert_eq!(prepared.sql_type, 160);
        assert_eq!(
            prepared.params,
            vec![ParamDesc {
                wire_type: 2,
                precision: 32767,
                scale: 0
            }]
        );
        let names: Vec<_> = prepared.columns.iter().map(|c| c.name.clone()).collect();
        assert_eq!(names, vec![b"X".to_vec(), b"Y".to_vec()]);

        let executed = reply(
            160,
            0,
            1,
            1,
            0,
            hex("1d00000000000000000000000000120017000300616263040002000000"),
        );
        let parsed = parse_exec(&executed, LAYOUT, &prepared.columns).unwrap();
        assert_eq!(parsed.columns.len(), 2);
        assert_eq!(
            parsed.rows,
            vec![vec![Some(b"abc".to_vec()), Some(vec![2, 0, 0, 0])]]
        );
    }
}
