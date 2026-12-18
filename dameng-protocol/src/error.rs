use std::fmt;

/// A reply that does not have the layout its command defines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Truncated { needed: usize, available: usize },
    Malformed(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Truncated { needed, available } => write!(
                f,
                "the server's reply ended early: {needed} more bytes expected, {available} left"
            ),
            Error::Malformed(message) => write!(f, "the server's reply is malformed: {message}"),
        }
    }
}

impl std::error::Error for Error {}
