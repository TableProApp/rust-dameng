use std::fmt;

/// Why the client refused the server's TLS or encryption setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsRefusal {
    None,
    ServerHasNoTls,
    ServerRequiresTls,
    AuthenticationOnly,
    UnsupportedEncryption,
    Certificate,
}

/// A failed call. The flags are independent: a cancelled statement can also have cost the
/// connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub message: String,
    /// The server's code, or zero when the failure did not come from the server.
    pub code: i32,
    pub cancelled: bool,
    pub timed_out: bool,
    /// The connection is closed and serves no further call.
    pub connection_lost: bool,
    pub tls_refusal: TlsRefusal,
}

impl Error {
    pub(crate) fn client(message: impl Into<String>) -> Self {
        Error {
            message: message.into(),
            code: 0,
            cancelled: false,
            timed_out: false,
            connection_lost: false,
            tls_refusal: TlsRefusal::None,
        }
    }

    pub(crate) fn server(code: i32, message: impl Into<String>) -> Self {
        Error {
            code,
            cancelled: code == CANCELLED,
            timed_out: code == TIMED_OUT,
            ..Error::client(message)
        }
    }

    pub(crate) fn lost(message: impl Into<String>) -> Self {
        Error {
            connection_lost: true,
            ..Error::client(message)
        }
    }

    pub(crate) fn tls(refusal: TlsRefusal, message: impl Into<String>) -> Self {
        Error {
            tls_refusal: refusal,
            ..Error::client(message)
        }
    }

    pub(crate) fn cancelled(message: impl Into<String>) -> Self {
        Error {
            cancelled: true,
            ..Error::client(message)
        }
    }

    pub(crate) fn cancelled_lost(message: impl Into<String>) -> Self {
        Error {
            cancelled: true,
            ..Error::lost(message)
        }
    }
}

/// The statement was cancelled by SP_CANCEL_SESSION_OPERATION.
pub(crate) const CANCELLED: i32 = -6515;
/// The server's own query timeout fired.
pub(crate) const TIMED_OUT: i32 = -608;
/// The cancelling session lacks the DBA role.
pub(crate) const NO_EXECUTE_PRIVILEGE: i32 = -5598;
/// A FETCH past the end of the cursor; DM's JDBC driver treats it as the end.
pub(crate) const PAST_LAST_ROW: i32 = -7036;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.code != 0 {
            write!(f, "[{}] {}", self.code, self.message)
        } else {
            f.write_str(&self.message)
        }
    }
}

impl std::error::Error for Error {}
