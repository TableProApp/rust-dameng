use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::Duration;

/// The byte stream a session runs on: a TCP stream, or TLS over one.
pub trait Transport: Read + Write + Send {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
    /// Closes both directions without reading.
    fn shutdown(&self);
}

impl Transport for TcpStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, timeout)
    }

    fn shutdown(&self) {
        let _ = TcpStream::shutdown(self, Shutdown::Both);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsFailure {
    /// The server's certificate failed the mode's check; the text is the system's reason.
    Certificate(String),
    Handshake(String),
}

/// The TLS layer, supplied by the caller so this crate carries no TLS library. STARTUP runs in
/// plaintext first; the server's answer decides which of the two is called.
pub trait TlsConnector: Send + Sync {
    /// TLS for the rest of the session (server ENABLE_ENCRYPT=1).
    fn wrap(&self, stream: TcpStream, host: &str) -> Result<Box<dyn Transport>, TlsFailure>;
    /// A handshake only, after which the session continues in plaintext on `stream`
    /// (ENABLE_ENCRYPT=2). Nothing may be written to `stream` after it returns.
    fn handshake_only(&self, stream: &TcpStream, host: &str) -> Result<(), TlsFailure>;
}
