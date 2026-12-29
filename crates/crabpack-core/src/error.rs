use std::fmt;
use std::io;

/// Unified error type for all Crabpack core archive operations.
#[derive(Debug)]
pub enum CrabError {
    Io(io::Error),
    Format(String),
    InvalidPath(String),
    Encrypted(String),
    Corrupt(String),
    Unsupported(String),
    Cancelled,
    ResourceLimit(String),
}

impl fmt::Display for CrabError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CrabError::Io(e) => write!(f, "I/O error: {e}"),
            CrabError::Format(s) => write!(f, "Format error: {s}"),
            CrabError::InvalidPath(s) => write!(f, "Unsafe path rejected: {s}"),
            CrabError::Encrypted(s) => write!(f, "Encryption/password error: {s}"),
            CrabError::Corrupt(s) => write!(f, "Corrupt archive data: {s}"),
            CrabError::Unsupported(s) => write!(f, "Unsupported operation: {s}"),
            CrabError::Cancelled => write!(f, "Operation cancelled by user"),
            CrabError::ResourceLimit(s) => write!(f, "Resource limit exceeded: {s}"),
        }
    }
}

impl std::error::Error for CrabError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            CrabError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for CrabError {
    fn from(value: io::Error) -> Self {
        CrabError::Io(value)
    }
}

pub type CrabResult<T> = Result<T, CrabError>;
