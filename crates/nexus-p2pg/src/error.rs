//! Stable error taxonomy of the stage protocol (protocol v0.1 section 8).
//!
//! The numeric value of each [`ErrorCode`] is its position in the C++ `ErrorCode` enum (`result.hpp`). It goes on
//! the wire in Error frames (protocol v0.2 section 7), so the order is append-only and must never change.
//!
//! Security: errors carry a fixed code and a fixed `&'static str` detail written in this crate, never peer
//! text, so nothing a peer sends can be echoed into logs or back to the peer (CWE-209, CWE-117).

use std::fmt;

/// Error codes in wire order (append-only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
#[allow(missing_docs)]
pub enum ErrorCode {
    BadMagic = 0,
    UnsupportedVersion = 1,
    UnknownMessageType = 2,
    PayloadTooLarge = 3,
    Truncated = 4,
    ChecksumMismatch = 5,
    SequenceReplay = 6,
    SequenceGap = 7,
    InvalidPlan = 8,
    PlanExpired = 9,
    PlanTtlTooLong = 10,
    PlanReplay = 11,
    UntrustedSigner = 12,
    BadSignature = 13,
    ModelNotAllowed = 14,
    NotAssigned = 15,
    DeviceInvalid = 16,
    InsufficientCapacity = 17,
    LatencyTooHigh = 18,
    InvalidTransition = 19,
    InvalidArgument = 20,
    Overflow = 21,
    ResourceExhausted = 22,
}

/// All codes in wire order (index == value).
pub const ALL_CODES: [ErrorCode; 23] = [
    ErrorCode::BadMagic,
    ErrorCode::UnsupportedVersion,
    ErrorCode::UnknownMessageType,
    ErrorCode::PayloadTooLarge,
    ErrorCode::Truncated,
    ErrorCode::ChecksumMismatch,
    ErrorCode::SequenceReplay,
    ErrorCode::SequenceGap,
    ErrorCode::InvalidPlan,
    ErrorCode::PlanExpired,
    ErrorCode::PlanTtlTooLong,
    ErrorCode::PlanReplay,
    ErrorCode::UntrustedSigner,
    ErrorCode::BadSignature,
    ErrorCode::ModelNotAllowed,
    ErrorCode::NotAssigned,
    ErrorCode::DeviceInvalid,
    ErrorCode::InsufficientCapacity,
    ErrorCode::LatencyTooHigh,
    ErrorCode::InvalidTransition,
    ErrorCode::InvalidArgument,
    ErrorCode::Overflow,
    ErrorCode::ResourceExhausted,
];

impl ErrorCode {
    /// The wire value.
    pub fn as_u16(self) -> u16 {
        self as u16
    }

    /// The code for a wire value, or `None` for an unknown one (a peer value: CWE-20).
    pub fn from_u16(v: u16) -> Option<Self> {
        ALL_CODES.get(v as usize).copied()
    }

    /// The C++ name (`to_string(ErrorCode)`), used in logs and the head's ERR lines.
    pub fn name(self) -> &'static str {
        match self {
            ErrorCode::BadMagic => "BadMagic",
            ErrorCode::UnsupportedVersion => "UnsupportedVersion",
            ErrorCode::UnknownMessageType => "UnknownMessageType",
            ErrorCode::PayloadTooLarge => "PayloadTooLarge",
            ErrorCode::Truncated => "Truncated",
            ErrorCode::ChecksumMismatch => "ChecksumMismatch",
            ErrorCode::SequenceReplay => "SequenceReplay",
            ErrorCode::SequenceGap => "SequenceGap",
            ErrorCode::InvalidPlan => "InvalidPlan",
            ErrorCode::PlanExpired => "PlanExpired",
            ErrorCode::PlanTtlTooLong => "PlanTtlTooLong",
            ErrorCode::PlanReplay => "PlanReplay",
            ErrorCode::UntrustedSigner => "UntrustedSigner",
            ErrorCode::BadSignature => "BadSignature",
            ErrorCode::ModelNotAllowed => "ModelNotAllowed",
            ErrorCode::NotAssigned => "NotAssigned",
            ErrorCode::DeviceInvalid => "DeviceInvalid",
            ErrorCode::InsufficientCapacity => "InsufficientCapacity",
            ErrorCode::LatencyTooHigh => "LatencyTooHigh",
            ErrorCode::InvalidTransition => "InvalidTransition",
            ErrorCode::InvalidArgument => "InvalidArgument",
            ErrorCode::Overflow => "Overflow",
            ErrorCode::ResourceExhausted => "ResourceExhausted",
        }
    }
}

/// A protocol error: a stable code plus a fixed detail written in this crate (never peer data).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2pgError {
    /// The code (goes on the wire in Error frames).
    pub code: ErrorCode,
    /// Fixed explanation for logs; never contains peer bytes or secrets (CWE-209).
    pub detail: &'static str,
}

impl P2pgError {
    /// Builds an error.
    pub const fn new(code: ErrorCode, detail: &'static str) -> Self {
        Self { code, detail }
    }
}

impl fmt::Display for P2pgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.detail.is_empty() {
            f.write_str(self.code.name())
        } else {
            write!(f, "{}: {}", self.code.name(), self.detail)
        }
    }
}

impl std::error::Error for P2pgError {}

/// Result alias of this crate.
pub type Result<T> = std::result::Result<T, P2pgError>;

/// Shorthand used throughout the crate.
pub(crate) const fn err<T>(code: ErrorCode, detail: &'static str) -> Result<T> {
    Err(P2pgError::new(code, detail))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_values_follow_the_cpp_enum_order() {
        for (i, c) in ALL_CODES.iter().enumerate() {
            assert_eq!(c.as_u16() as usize, i);
            assert_eq!(ErrorCode::from_u16(i as u16), Some(*c));
        }
        assert_eq!(ErrorCode::from_u16(23), None);
        assert_eq!(ErrorCode::PlanReplay.as_u16(), 11);
        assert_eq!(ErrorCode::ResourceExhausted.as_u16(), 22);
    }
}
