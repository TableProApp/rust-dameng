//! Parameters and their wire form: typed values in DM's binary encoding, text in the server
//! charset, and text or bytes past the LOB threshold as LOB chunks.

use crate::error::Error;
use chrono::{NaiveDate, NaiveDateTime, NaiveTime};
use dameng_protocol::exec::{BindValue, ParamType, LOB_CHUNK};
use dameng_types::{encode_to_server, encode_to_server_chunks, temporal, ServerEncoding};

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

pub(crate) enum Bound {
    Inline(ParamType, BindValue),
    Lob(ParamType, Vec<Vec<u8>>),
}

impl Bound {
    pub(crate) fn param_type(&self) -> ParamType {
        match self {
            Bound::Inline(param_type, _) | Bound::Lob(param_type, _) => *param_type,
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
                let chunks = encode_to_server_chunks(encoding, text, LOB_CHUNK)
                    .map_err(|c| unencodable(c, encoding))?;
                Bound::Lob(ParamType::CLOB, chunks)
            } else {
                inline(ParamType::VARCHAR, bytes)
            }
        }
        Param::Bytes(bytes) if bytes.len() > lob_threshold => Bound::Lob(
            ParamType::BLOB,
            bytes.chunks(LOB_CHUNK).map(<[u8]>::to_vec).collect(),
        ),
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
            Bound::Lob(..) => panic!("expected an inline bind"),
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
    fn long_values_go_as_lob_chunks_past_the_threshold() {
        let at = "a".repeat(16384);
        assert!(matches!(
            bind(&Param::Text(at.clone()), ServerEncoding::Utf8, 16384).unwrap(),
            Bound::Inline(..)
        ));
        let over = "中".repeat(6000);
        let Bound::Lob(ty, chunks) =
            bind(&Param::Text(over.clone()), ServerEncoding::Utf8, 16384).unwrap()
        else {
            panic!()
        };
        assert_eq!(ty, ParamType::CLOB);
        assert_eq!(chunks.concat(), over.as_bytes());
        // GB18030 holds the same text in 12000 bytes, under the threshold.
        assert!(matches!(
            bind(&Param::Text(over), ServerEncoding::Gb18030, 16384).unwrap(),
            Bound::Inline(..)
        ));
        let Bound::Lob(ty, chunks) =
            bind(&Param::Bytes(vec![1; 70000]), ServerEncoding::Utf8, 16384).unwrap()
        else {
            panic!()
        };
        assert_eq!(ty, ParamType::BLOB);
        assert_eq!(
            chunks.iter().map(Vec::len).collect::<Vec<_>>(),
            vec![32000, 32000, 6000]
        );
    }
}
