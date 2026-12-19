//! Parameters and their wire form: typed values in DM's binary encoding, text in the server
//! charset, and text or bytes past the LOB threshold held whole until the server describes the
//! parameter.

use crate::error::Error;
use chrono::{NaiveDate, NaiveDateTime, NaiveTime};
use dameng_protocol::exec::{BindValue, ParamType};
use dameng_types::{encode_to_server, encode_to_server_chunks, temporal, wire, ServerEncoding};

#[derive(Debug, Clone, PartialEq)]
pub enum Param {
    Null,
    Text(String),
    Bytes(Vec<u8>),
    Double(f64),
    Real(f32),
    Date(NaiveDate),
    Time(NaiveTime),
    /// With the number of fraction digits written: more than six need DATETIME2.
    Timestamp(NaiveDateTime, usize),
}

impl Param {
    /// Text that does not parse as the kind stays text, for the server to convert or refuse.
    pub fn double(text: &str) -> Param {
        match text.parse::<f64>() {
            Ok(value) if value.is_finite() => Param::Double(value),
            _ => Param::Text(text.to_string()),
        }
    }

    pub fn real(text: &str) -> Param {
        match text.parse::<f32>() {
            Ok(value) if value.is_finite() => Param::Real(value),
            _ => Param::Text(text.to_string()),
        }
    }

    pub fn date(text: &str) -> Param {
        temporal::parse_date(text).map_or_else(|| Param::Text(text.to_string()), Param::Date)
    }

    pub fn time(text: &str) -> Param {
        temporal::parse_time(text).map_or_else(
            || Param::Text(text.to_string()),
            |(time, _)| Param::Time(time),
        )
    }

    pub fn timestamp(text: &str) -> Param {
        temporal::parse_timestamp(text).map_or_else(
            || Param::Text(text.to_string()),
            |(value, digits)| Param::Timestamp(value, digits),
        )
    }
}

/// Text in the binary form of the type PREPARE gives its parameter, as DM's JDBC driver binds a
/// typed value: DM converts text to a DOUBLE inexactly and reads a date by the session's NLS
/// format. A TIMESTAMP WITH LOCAL TIME ZONE takes the session's local value unchanged. A BIT
/// takes `true` and `false`, which DM refuses as text.
pub(crate) fn as_described(param: &Param, wire_type: i32, scale: i32) -> Param {
    let Param::Text(text) = param else {
        return param.clone();
    };
    let zoned = scale & wire::TIME_ZONE_SCALE != 0;
    match wire_type {
        wire::DOUBLE => Param::double(text),
        wire::REAL => Param::real(text),
        wire::DATE => Param::date(text),
        wire::TIME if !zoned => Param::time(text),
        wire::DATETIME | wire::DATETIME2 if !zoned => Param::timestamp(text),
        wire::BIT | wire::BOOLEAN if text.eq_ignore_ascii_case("true") => Param::Text("1".into()),
        wire::BIT | wire::BOOLEAN if text.eq_ignore_ascii_case("false") => Param::Text("0".into()),
        _ => param.clone(),
    }
}

pub(crate) enum Bound {
    Inline(ParamType, BindValue),
    /// Text or bytes past the LOB threshold. They go as a CLOB or BLOB only when the server
    /// describes the parameter as one, as DM's JDBC driver does: DM 8.1 refuses a CLOB bound to a
    /// VARCHAR parameter with -2201 (measured). `text` keeps the characters, for chunks cut on
    /// whole characters.
    Long {
        text: Option<String>,
        bytes: Vec<u8>,
    },
}

impl Bound {
    pub(crate) fn inline(self) -> (ParamType, BindValue) {
        match self {
            Bound::Inline(param_type, value) => (param_type, value),
            Bound::Long {
                text: Some(_),
                bytes,
            } => (ParamType::VARCHAR, BindValue::Data(bytes)),
            Bound::Long { text: None, bytes } => (ParamType::VARBINARY, BindValue::Data(bytes)),
        }
    }
}

pub(crate) fn unencodable(character: char, encoding: ServerEncoding) -> Error {
    Error::client(format!(
        "the character '{character}' (U+{:04X}) cannot be stored in this database's {} character set",
        u32::from(character),
        encoding.name()
    ))
}

// DM counts a CLOB's characters per chunk, so a chunk has to end on a whole character.
pub(crate) fn clob_chunks(
    bytes: &[u8],
    encoding: ServerEncoding,
    max_bytes: usize,
) -> Option<Vec<Vec<u8>>> {
    let text = encoding
        .encoding()
        .decode_without_bom_handling_and_without_replacement(bytes)?;
    let chunks = encode_to_server_chunks(encoding, &text, max_bytes).ok()?;
    chunks.iter().flatten().eq(bytes).then_some(chunks)
}

pub(crate) fn bind(
    param: &Param,
    encoding: ServerEncoding,
    lob_threshold: usize,
) -> Result<Bound, Error> {
    let inline =
        |param_type: ParamType, data: Vec<u8>| Bound::Inline(param_type, BindValue::Data(data));
    Ok(match param {
        Param::Null => Bound::Inline(ParamType::VARCHAR, BindValue::Null),
        Param::Text(text) => {
            let bytes = encode_to_server(encoding, text).map_err(|c| unencodable(c, encoding))?;
            if bytes.len() > lob_threshold {
                Bound::Long {
                    text: Some(text.clone()),
                    bytes,
                }
            } else {
                inline(ParamType::VARCHAR, bytes)
            }
        }
        Param::Bytes(bytes) if bytes.len() > lob_threshold => Bound::Long {
            text: None,
            bytes: bytes.clone(),
        },
        Param::Bytes(bytes) => inline(ParamType::VARBINARY, bytes.clone()),
        Param::Double(value) => inline(ParamType::DOUBLE, value.to_le_bytes().to_vec()),
        Param::Real(value) => inline(ParamType::REAL, value.to_le_bytes().to_vec()),
        Param::Date(value) => inline(ParamType::DATE, temporal::encode_date(*value).to_vec()),
        Param::Time(value) => inline(ParamType::TIME, temporal::encode_time(*value).to_vec()),
        Param::Timestamp(value, digits) if *digits > 6 => inline(
            ParamType::DATETIME2,
            temporal::encode_datetime2(*value).to_vec(),
        ),
        Param::Timestamp(value, _) => inline(
            ParamType::DATETIME,
            temporal::encode_datetime(*value).to_vec(),
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inline(bound: Bound) -> (ParamType, BindValue) {
        match bound {
            Bound::Inline(param_type, value) => (param_type, value),
            Bound::Long { .. } => panic!("expected an inline bind"),
        }
    }

    #[test]
    fn typed_text_parses_or_stays_text() {
        assert_eq!(Param::double("0.1"), Param::Double(0.1));
        assert_eq!(Param::double("1e300"), Param::Double(1e300));
        assert_eq!(Param::double("abc"), Param::Text("abc".into()));
        assert_eq!(Param::double("inf"), Param::Text("inf".into()));
        assert_eq!(Param::real("3.4e39"), Param::Text("3.4e39".into()));
        assert_eq!(Param::real("1.5"), Param::Real(1.5));
        assert_eq!(
            Param::date("2024-02-29"),
            Param::Date(NaiveDate::from_ymd_opt(2024, 2, 29).unwrap())
        );
        assert_eq!(Param::date("29/02/2024"), Param::Text("29/02/2024".into()));
        assert!(matches!(Param::time("10:00:00.5"), Param::Time(_)));
        assert!(matches!(
            Param::timestamp("2024-02-29 10:00:00.123456789"),
            Param::Timestamp(_, 9)
        ));
        assert_eq!(Param::timestamp("soon"), Param::Text("soon".into()));
    }

    #[test]
    fn text_takes_the_type_its_parameter_is_described_as() {
        let text = |value: &str| Param::Text(value.into());
        assert_eq!(
            as_described(&text("0.1"), wire::DOUBLE, 0),
            Param::Double(0.1)
        );
        assert_eq!(as_described(&text("1.5"), wire::REAL, 0), Param::Real(1.5));
        assert_eq!(
            as_described(&text("2024-02-29"), wire::DATE, 0),
            Param::Date(NaiveDate::from_ymd_opt(2024, 2, 29).unwrap())
        );
        assert!(matches!(
            as_described(&text("10:00:00.5"), wire::TIME, 3),
            Param::Time(_)
        ));
        assert!(matches!(
            as_described(&text("2024-02-29 10:00:00"), wire::DATETIME, 6),
            Param::Timestamp(_, 0)
        ));
        let local = wire::LOCAL_TIME_ZONE_SCALE | 6;
        assert!(matches!(
            as_described(&text("2024-02-29 10:00:00"), wire::DATETIME, local),
            Param::Timestamp(_, 0)
        ));
        let zoned = wire::TIME_ZONE_SCALE | 6;
        assert_eq!(
            as_described(&text("2024-02-29 10:00:00"), wire::DATETIME, zoned),
            text("2024-02-29 10:00:00")
        );
        assert_eq!(as_described(&text("TRUE"), wire::BIT, 0), text("1"));
        assert_eq!(as_described(&text("false"), wire::BIT, 0), text("0"));
        assert_eq!(as_described(&text("1"), wire::BIT, 0), text("1"));
        assert_eq!(as_described(&text("0.1"), wire::DECIMAL, 2), text("0.1"));
        assert_eq!(as_described(&text("abc"), wire::DOUBLE, 0), text("abc"));
        assert_eq!(
            as_described(&Param::Bytes(vec![1]), wire::DOUBLE, 0),
            Param::Bytes(vec![1])
        );
        assert_eq!(as_described(&Param::Null, wire::DATE, 0), Param::Null);
    }

    #[test]
    fn values_bind_in_their_binary_form() {
        let (ty, value) = inline(bind(&Param::Double(1.5), ServerEncoding::Utf8, 16384).unwrap());
        assert_eq!(ty, ParamType::DOUBLE);
        assert_eq!(value, BindValue::Data(1.5f64.to_le_bytes().to_vec()));
        let (ty, _) = inline(bind(&Param::Real(1.5), ServerEncoding::Utf8, 16384).unwrap());
        assert_eq!(ty, ParamType::REAL);
        let stamp = Param::timestamp("2024-02-29 23:59:59.25");
        let (ty, value) = inline(bind(&stamp, ServerEncoding::Utf8, 16384).unwrap());
        assert_eq!(ty, ParamType::DATETIME);
        assert_eq!(
            value,
            BindValue::Data(vec![0xe8, 0x07, 0xe9, 0x77, 0xdf, 0x21, 0xa1, 0x07])
        );
        let (ty, _) = inline(
            bind(
                &Param::timestamp("2024-02-29 23:59:59.123456789"),
                ServerEncoding::Utf8,
                16384,
            )
            .unwrap(),
        );
        assert_eq!(ty, ParamType::DATETIME2);
    }

    #[test]
    fn empty_text_and_bytes_are_values_not_null() {
        let (ty, value) =
            inline(bind(&Param::Text(String::new()), ServerEncoding::Utf8, 16384).unwrap());
        assert_eq!(
            (ty, value),
            (ParamType::VARCHAR, BindValue::Data(Vec::new()))
        );
        let (ty, value) =
            inline(bind(&Param::Bytes(Vec::new()), ServerEncoding::Utf8, 16384).unwrap());
        assert_eq!(
            (ty, value),
            (ParamType::VARBINARY, BindValue::Data(Vec::new()))
        );
        let (_, value) = inline(bind(&Param::Null, ServerEncoding::Utf8, 16384).unwrap());
        assert_eq!(value, BindValue::Null);
    }

    #[test]
    fn text_is_sent_in_the_server_charset() {
        let (_, value) =
            inline(bind(&Param::Text("你好".into()), ServerEncoding::Gb18030, 16384).unwrap());
        assert_eq!(value, BindValue::Data(vec![0xC4, 0xE3, 0xBA, 0xC3]));
        let Err(error) = bind(&Param::Text("😀".into()), ServerEncoding::EucKr, 16384) else {
            panic!()
        };
        assert_eq!(
            error.message,
            "the character '😀' (U+1F600) cannot be stored in this database's EUC-KR character set"
        );
    }

    #[test]
    fn bytes_bound_to_a_clob_are_cut_on_whole_characters() {
        let utf8 = "a中😀".repeat(5000).into_bytes();
        let chunks = clob_chunks(&utf8, ServerEncoding::Utf8, 32000).unwrap();
        assert!(chunks.len() > 1);
        assert_eq!(chunks.concat(), utf8);
        for chunk in &chunks {
            assert!(chunk.len() <= 32000 && std::str::from_utf8(chunk).is_ok());
        }
        let gb = encode_to_server(ServerEncoding::Gb18030, &"中文".repeat(200)).unwrap();
        let chunks = clob_chunks(&gb, ServerEncoding::Gb18030, 101).unwrap();
        assert!(chunks.len() > 1);
        assert_eq!(chunks.concat(), gb);
        assert!(chunks
            .iter()
            .all(|chunk| chunk.len() <= 101 && chunk.len() % 2 == 0));
        assert_eq!(
            clob_chunks(&[b'a', 0xFF, b'b'], ServerEncoding::Utf8, 32000),
            None
        );
        assert_eq!(clob_chunks(&[0xBE], ServerEncoding::EucKr, 32000), None);
    }

    #[test]
    fn long_values_are_held_whole_past_the_threshold() {
        let at = "a".repeat(16384);
        assert!(matches!(
            bind(&Param::Text(at), ServerEncoding::Utf8, 16384).unwrap(),
            Bound::Inline(..)
        ));
        let over = "中".repeat(6000);
        let Bound::Long { text, bytes } =
            bind(&Param::Text(over.clone()), ServerEncoding::Utf8, 16384).unwrap()
        else {
            panic!()
        };
        assert_eq!((text.as_deref(), bytes.len()), (Some(over.as_str()), 18000));
        // GB18030 holds the same text in 12000 bytes, under the threshold.
        assert!(matches!(
            bind(&Param::Text(over), ServerEncoding::Gb18030, 16384).unwrap(),
            Bound::Inline(..)
        ));
        let long = bind(&Param::Bytes(vec![1; 70000]), ServerEncoding::Utf8, 16384).unwrap();
        assert!(matches!(&long, Bound::Long { text: None, bytes } if bytes.len() == 70000));
        assert_eq!(long.inline().0, ParamType::VARBINARY);
    }
}
