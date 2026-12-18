//! DM's wire type codes, as column and parameter descriptors carry them (DmdbType in DM's JDBC
//! driver). The DDL spelling a column was declared with only shows in its type name.

pub const CHAR: i32 = 0;
pub const VARCHAR2: i32 = 1;
pub const VARCHAR: i32 = 2;
pub const BIT: i32 = 3;
pub const TINYINT: i32 = 5;
pub const SMALLINT: i32 = 6;
pub const INT: i32 = 7;
pub const BIGINT: i32 = 8;
pub const DECIMAL: i32 = 9;
pub const REAL: i32 = 10;
pub const DOUBLE: i32 = 11;
pub const BLOB: i32 = 12;
pub const BOOLEAN: i32 = 13;
pub const DATE: i32 = 14;
pub const TIME: i32 = 15;
pub const DATETIME: i32 = 16;
pub const BINARY: i32 = 17;
pub const VARBINARY: i32 = 18;
pub const CLOB: i32 = 19;
pub const INTERVAL_YM: i32 = 20;
pub const INTERVAL_DT: i32 = 21;
pub const TIME_TZ: i32 = 22;
pub const DATETIME_TZ: i32 = 23;
pub const DATETIME2: i32 = 26;
pub const DATETIME2_TZ: i32 = 27;
pub const ARRAY: i32 = 117;
pub const CLASS: i32 = 119;
pub const RECORD: i32 = 121;
pub const SARRAY: i32 = 122;

/// A BLOB with scale 5 holds an object; the other four are collections and records. Their
/// descriptors carry a type description after the column list.
pub fn is_complex(wire_type: i32, scale: i32) -> bool {
    (wire_type == BLOB && scale == 5) || matches!(wire_type, ARRAY | CLASS | RECORD | SARRAY)
}

/// Scale bit DM sets on a DATETIME column declared WITH LOCAL TIME ZONE.
pub const LOCAL_TIME_ZONE_SCALE: i32 = 0x1000;
/// Scale bit DM sets on a DATETIME column declared WITH TIME ZONE through a domain.
pub const TIME_ZONE_SCALE: i32 = 0x2000;
