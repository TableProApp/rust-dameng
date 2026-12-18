//! A blocking DM8 client: one session, one statement handle, binds on the wire, cancel from a
//! second session, and a caller-supplied TLS layer.

mod cell;
mod client;
mod error;
mod io;
mod options;
mod param;
mod transport;

pub use cell::{Cell, Column};
pub use client::{BatchSink, Canceller, Client, Outcome};
pub use error::{Error, TlsRefusal};
pub use options::{ConnectOptions, MessageLanguage, TlsMode};
pub use param::Param;
pub use transport::{TlsConnector, TlsFailure, Transport};
