//! DM8 wire protocol: frames, the requests DM's JDBC driver sends, and the replies it reads.
//!
//! Every layout here follows DM's JDBC driver (`dm.jdbc.a.a.*`) and was measured against DM 8.1.

pub mod cmd;
pub mod crypto;
pub mod error;
pub mod exec;
pub mod fetch;
pub mod frame;
pub mod lob;
pub mod login;
pub mod reader;
pub mod reply;
pub mod startup;

pub use error::{Error, Result};
pub use frame::{Header, Reply, Request, HEADER_LEN};
