use crate::transport::TlsConnector;
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageLanguage {
    Chinese = 0,
    English = 1,
}

/// Which of the server's TLS answers the client accepts. The server decides whether TLS is used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsMode {
    /// Refuses a server that requires TLS.
    Disabled,
    /// Follows the server.
    Preferred,
    /// Refuses a server that does not encrypt the session.
    Required,
    VerifyCa,
    VerifyIdentity,
}

impl TlsMode {
    pub(crate) fn needs_encrypted_session(self) -> bool {
        matches!(
            self,
            TlsMode::Required | TlsMode::VerifyCa | TlsMode::VerifyIdentity
        )
    }
}

#[derive(Clone)]
pub struct ConnectOptions {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: String,
    /// Bounds the TCP connect and the whole login exchange.
    pub connect_timeout: Duration,
    pub language: MessageLanguage,
    /// Minutes east of UTC, -779 to 840.
    pub session_time_zone_minutes: i16,
    pub tls_mode: TlsMode,
    /// Does the handshake for every mode but Disabled.
    pub tls: Option<Arc<dyn TlsConnector>>,
    pub app_name: String,
}

impl std::fmt::Debug for ConnectOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectOptions")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("connect_timeout", &self.connect_timeout)
            .field("language", &self.language)
            .field("session_time_zone_minutes", &self.session_time_zone_minutes)
            .field("tls_mode", &self.tls_mode)
            .finish_non_exhaustive()
    }
}
