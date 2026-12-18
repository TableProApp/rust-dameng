//! Command codes (DM's JDBC driver, `dm.jdbc.a.a.y`).

pub const LOGIN: u16 = 1;
pub const STMT_ALLOCATE: u16 = 3;
pub const STMT_FREE: u16 = 4;
pub const PREPARE: u16 = 5;
pub const FETCH: u16 = 7;
pub const COMMIT: u16 = 8;
pub const ROLLBACK: u16 = 9;
pub const EXECUTE2: u16 = 13;
pub const STMT_CLOSE: u16 = 17;
pub const PUT_DATA2: u16 = 26;
pub const GET_LOB_DATA: u16 = 32;
pub const PRE_EXEC: u16 = 90;
pub const EXEC_DIRECT: u16 = 91;
pub const STARTUP: u16 = 200;
/// A frame the server sends unprompted; clients skip it.
pub const SERVER_NOTICE: u16 = 269;
