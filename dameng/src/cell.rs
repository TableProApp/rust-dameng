//! Column values as text or bytes, the way DM's own tools print them.

use dameng_protocol::reply::ColumnDesc;
use dameng_types::{decode_from_server, number, wire, DmInterval, ServerEncoding, Temporal};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Column {
    pub name: String,
    /// The type as the DDL spelled it, such as NUMBER or LONGVARCHAR.
    pub type_name: String,
    pub wire_type: i32,
    pub precision: i32,
    pub scale: i32,
    pub nullable: bool,
}

impl Column {
    pub(crate) fn from_desc(desc: &ColumnDesc, encoding: ServerEncoding) -> Self {
        Column {
            name: decode_from_server(encoding, &desc.name),
            type_name: decode_from_server(encoding, &desc.type_name),
            wire_type: desc.wire_type,
            precision: desc.precision,
            scale: desc.scale,
            nullable: desc.nullable,
        }
    }
}

/// NULL only for the wire's NULL marker: an empty string stays an empty string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cell {
    Null,
    Text(String),
    Bytes(Vec<u8>),
}

impl Cell {
    pub(crate) fn byte_count(&self) -> usize {
        match self {
            Cell::Null => 0,
            Cell::Text(text) => text.len(),
            Cell::Bytes(bytes) => bytes.len(),
        }
    }
}

pub(crate) fn is_lob(wire_type: i32) -> bool {
    matches!(wire_type, wire::BLOB | wire::CLOB)
}

fn fixed<const N: usize>(raw: &[u8]) -> Option<[u8; N]> {
    raw.try_into().ok()
}

/// A value that does not decode as its type is handed over as its bytes, never as NULL.
/// `zone_shift_minutes` moves TIMESTAMP WITH LOCAL TIME ZONE values from the database's zone
/// into the session's.
pub(crate) fn decode(
    desc: &ColumnDesc,
    raw: Vec<u8>,
    encoding: ServerEncoding,
    zone_shift_minutes: i32,
) -> Cell {
    let text = match desc.wire_type {
        wire::CHAR | wire::VARCHAR2 | wire::VARCHAR => {
            return Cell::Text(decode_from_server(encoding, &raw))
        }
        wire::BIT | wire::BOOLEAN => raw
            .first()
            .filter(|_| raw.len() == 1)
            .map(|b| if *b != 0 { "1" } else { "0" }.to_string()),
        wire::TINYINT => fixed::<1>(&raw).map(|b| (b[0] as i8).to_string()),
        wire::SMALLINT => fixed(&raw).map(|b| i16::from_le_bytes(b).to_string()),
        wire::INT => fixed(&raw).map(|b| i32::from_le_bytes(b).to_string()),
        wire::BIGINT => fixed(&raw).map(|b| i64::from_le_bytes(b).to_string()),
        wire::DECIMAL => number::decimal_text(&raw),
        wire::REAL => fixed(&raw).map(|b| number::real_text(f32::from_le_bytes(b))),
        wire::DOUBLE => fixed(&raw).map(|b| number::double_text(f64::from_le_bytes(b))),
        wire::DATE
        | wire::TIME
        | wire::DATETIME
        | wire::TIME_TZ
        | wire::DATETIME_TZ
        | wire::DATETIME2
        | wire::DATETIME2_TZ => Temporal::decode(&raw).map(|value| {
            if desc.local_time_zone {
                value.shifted(zone_shift_minutes).to_string()
            } else {
                value.to_string()
            }
        }),
        wire::INTERVAL_YM | wire::INTERVAL_DT => DmInterval::decode(&raw).map(|v| v.to_string()),
        _ => None,
    };
    match text {
        Some(text) => Cell::Text(text),
        None => Cell::Bytes(raw),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn desc(wire_type: i32) -> ColumnDesc {
        ColumnDesc {
            wire_type,
            precision: 0,
            scale: 0,
            nullable: true,
            flags: 0,
            name: b"C".to_vec(),
            type_name: b"T".to_vec(),
            table: Vec::new(),
            schema: Vec::new(),
            lob_table_id: 0,
            lob_column_id: 0,
            local_time_zone: false,
            complex: None,
        }
    }

    fn text(wire_type: i32, raw: &[u8]) -> Cell {
        decode(&desc(wire_type), raw.to_vec(), ServerEncoding::Utf8, 0)
    }

    #[test]
    fn empty_text_is_not_null() {
        assert_eq!(text(wire::VARCHAR, b""), Cell::Text(String::new()));
        assert_eq!(text(wire::VARBINARY, b""), Cell::Bytes(Vec::new()));
    }

    #[test]
    fn numbers_print_as_dm_does() {
        assert_eq!(
            text(wire::INT, &(-5i32).to_le_bytes()),
            Cell::Text("-5".into())
        );
        assert_eq!(
            text(wire::BIGINT, &i64::MAX.to_le_bytes()),
            Cell::Text(i64::MAX.to_string())
        );
        assert_eq!(text(wire::TINYINT, &[0xFF]), Cell::Text("-1".into()));
        assert_eq!(text(wire::BIT, &[1]), Cell::Text("1".into()));
        assert_eq!(
            text(wire::DECIMAL, &[0xc2, 0x52, 0x59]),
            Cell::Text("8188".into())
        );
        assert_eq!(
            text(wire::DOUBLE, &1e300f64.to_le_bytes()),
            Cell::Text("1E300".into())
        );
        assert_eq!(
            text(wire::REAL, &3.4e38f32.to_le_bytes()),
            Cell::Text("3.4E38".into())
        );
    }

    #[test]
    fn text_decodes_from_the_server_charset() {
        assert_eq!(
            decode(
                &desc(wire::VARCHAR),
                vec![0xC4, 0xE3, 0xBA, 0xC3],
                ServerEncoding::Gb18030,
                0
            ),
            Cell::Text("你好".into())
        );
    }

    #[test]
    fn local_time_zone_columns_shift_into_the_session() {
        let mut column = desc(wire::DATETIME);
        let raw = vec![0xe8, 0x07, 0xe9, 0x77, 0xdf, 0x21, 0xa1, 0x07];
        assert_eq!(
            decode(&column, raw.clone(), ServerEncoding::Utf8, -480),
            Cell::Text("2024-02-29 23:59:59.250".into())
        );
        column.local_time_zone = true;
        assert_eq!(
            decode(&column, raw, ServerEncoding::Utf8, -480),
            Cell::Text("2024-02-29 15:59:59.250".into())
        );
    }

    #[test]
    fn undecodable_values_keep_their_bytes() {
        assert_eq!(text(wire::INT, &[1, 2]), Cell::Bytes(vec![1, 2]));
        assert_eq!(
            text(wire::DATETIME, &[1, 2, 3, 4]),
            Cell::Bytes(vec![1, 2, 3, 4])
        );
        assert_eq!(text(54, &[9]), Cell::Bytes(vec![9]));
    }
}
