//! Wire protocol shared by the Named Pipe server and CLI client.
//!
//! Messages are encoded with bincode (through serde) and sent on the pipe with a
//! 4-byte little-endian length prefix. See [`crate::ipc`] for the framing code.
//!
//! [`PROTOCOL_VERSION`] is the protocol's major version. It is carried in every
//! request and response and the server rejects requests from a different major
//! version with a structured error. Within the same major version the bincode
//! struct layout is frozen; any layout change requires bumping the version.

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Major protocol version implemented by this build.
pub const PROTOCOL_VERSION: u32 = 3;

/// Default number of hits returned when a request does not specify a limit.
pub const DEFAULT_LIMIT: u32 = 100;

/// Hard upper bound on hits returned by one request.
pub const MAX_LIMIT: u32 = 10_000;

/// Maximum encoded size of one [`SearchRequest`] (the request frame payload).
pub const MAX_REQUEST_FRAME_BYTES: usize = 64 * 1024;

/// Maximum encoded size of one [`SearchResponse`] (the response frame payload).
pub const MAX_RESPONSE_FRAME_BYTES: usize = 64 * 1024 * 1024;

/// How a query is compared against a file name. Comparisons are case-insensitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchMode {
    /// The query appears anywhere in the file name.
    #[default]
    Substring,
    /// The file name starts with the query.
    Prefix,
}

impl fmt::Display for MatchMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Substring => f.write_str("substring"),
            Self::Prefix => f.write_str("prefix"),
        }
    }
}

/// A single search request sent from the CLI to the server.
///
/// An empty `query` is a lightweight health/status request: the server answers
/// with `index_ready`, `files_indexed_so_far`, `protocol_version`, and timing
/// information without returning matches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchRequest {
    /// Major protocol version of the sender.
    pub protocol_version: u32,
    /// Term matched against file names (not directory components).
    pub query: String,
    /// Substring or prefix matching.
    pub mode: MatchMode,
    /// Maximum number of matches to return. `0` means [`DEFAULT_LIMIT`];
    /// values above [`MAX_LIMIT`] are clamped by [`Self::effective_limit`].
    pub limit: u32,
}

impl SearchRequest {
    /// Create a substring request with the default limit and current protocol version.
    pub fn new(query: impl Into<String>) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            query: query.into(),
            mode: MatchMode::Substring,
            limit: DEFAULT_LIMIT,
        }
    }

    /// Select substring or prefix matching.
    pub fn with_mode(mut self, mode: MatchMode) -> Self {
        self.mode = mode;
        self
    }

    /// Set the maximum number of returned matches.
    pub fn with_limit(mut self, limit: u32) -> Self {
        self.limit = limit;
        self
    }

    /// Override the protocol version (used by compatibility tests).
    pub fn with_protocol_version(mut self, protocol_version: u32) -> Self {
        self.protocol_version = protocol_version;
        self
    }

    /// True when this request speaks the server's major protocol version.
    pub fn is_version_compatible(&self) -> bool {
        self.protocol_version == PROTOCOL_VERSION
    }

    /// Limit actually applied by the server: `0` maps to the default and
    /// oversized values are clamped to [`MAX_LIMIT`].
    pub fn effective_limit(&self) -> usize {
        let limit = if self.limit == 0 {
            DEFAULT_LIMIT
        } else {
            self.limit
        };
        limit.min(MAX_LIMIT) as usize
    }
}

/// The server's reply to one [`SearchRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchResponse {
    /// Major protocol version of the server.
    pub protocol_version: u32,
    /// Full paths of the matched files, capped at the request's effective limit.
    pub matches: Vec<String>,
    /// Total number of matches in the index, even when `matches` was truncated.
    pub total_matches: u64,
    /// True when more files matched than were returned in `matches`.
    pub truncated: bool,
    /// Time spent handling the request on the server, in microseconds.
    pub elapsed_us: u64,
    /// False while the initial index is still being built in the background.
    pub index_ready: bool,
    /// Files indexed so far: the live file count once ready, otherwise build progress.
    pub files_indexed_so_far: u64,
    /// Selected indexer strategy: `"mft"` or `"walk"`.
    pub indexer_mode: String,
    /// Last initial-build error, if the index is not ready because builds are failing.
    pub last_error: Option<String>,
    /// Human-readable rejection/error message (for example, a protocol mismatch).
    pub error: Option<String>,
}

impl Default for SearchResponse {
    fn default() -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            matches: Vec::new(),
            total_matches: 0,
            truncated: false,
            elapsed_us: 0,
            index_ready: false,
            files_indexed_so_far: 0,
            indexer_mode: String::new(),
            last_error: None,
            error: None,
        }
    }
}

impl SearchResponse {
    /// Build an error response carrying the server's protocol version.
    pub fn error(message: impl Into<String>) -> Self {
        Self {
            error: Some(message.into()),
            ..Self::default()
        }
    }

    /// Response sent when the request's major protocol version differs.
    pub fn version_mismatch(client_version: u32) -> Self {
        Self::error(format!(
            "protocol version mismatch: client sent v{client_version}, server requires v{PROTOCOL_VERSION}"
        ))
    }
}

/// Errors produced while encoding or decoding protocol messages.
#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("bincode encode error: {0}")]
    Encode(#[from] bincode::error::EncodeError),

    #[error("bincode decode error: {0}")]
    Decode(#[from] bincode::error::DecodeError),

    #[error("message is {size} bytes, exceeding the {limit}-byte limit")]
    TooLarge { size: usize, limit: usize },

    #[error("message has {trailing} trailing byte(s) after the bincode payload")]
    TrailingBytes { trailing: usize },
}

fn encode_message<T: Serialize>(value: &T, limit: usize) -> Result<Vec<u8>, ProtoError> {
    let bytes = bincode::serde::encode_to_vec(value, bincode::config::standard())?;
    if bytes.len() > limit {
        return Err(ProtoError::TooLarge {
            size: bytes.len(),
            limit,
        });
    }
    Ok(bytes)
}

fn decode_message<T, const LIMIT: usize>(bytes: &[u8]) -> Result<T, ProtoError>
where
    T: serde::de::DeserializeOwned,
{
    // The compile-time limit makes bincode reject bogus container lengths before
    // allocating memory for them (important for data arriving from a pipe).
    let config = bincode::config::standard().with_limit::<LIMIT>();
    let (value, consumed) = bincode::serde::decode_from_slice::<T, _>(bytes, config)?;
    if consumed != bytes.len() {
        return Err(ProtoError::TrailingBytes {
            trailing: bytes.len() - consumed,
        });
    }
    Ok(value)
}

/// Encode a [`SearchRequest`] to its bincode payload (no length prefix).
pub fn encode_request(request: &SearchRequest) -> Result<Vec<u8>, ProtoError> {
    encode_message(request, MAX_REQUEST_FRAME_BYTES)
}

/// Decode a [`SearchRequest`] bincode payload (no length prefix).
pub fn decode_request(bytes: &[u8]) -> Result<SearchRequest, ProtoError> {
    decode_message::<SearchRequest, MAX_REQUEST_FRAME_BYTES>(bytes)
}

/// Encode a [`SearchResponse`] to its bincode payload (no length prefix).
pub fn encode_response(response: &SearchResponse) -> Result<Vec<u8>, ProtoError> {
    encode_message(response, MAX_RESPONSE_FRAME_BYTES)
}

/// Decode a [`SearchResponse`] bincode payload (no length prefix).
pub fn decode_response(bytes: &[u8]) -> Result<SearchResponse, ProtoError> {
    decode_message::<SearchResponse, MAX_RESPONSE_FRAME_BYTES>(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_bincode_roundtrip() {
        let request = SearchRequest::new("quarterly report")
            .with_mode(MatchMode::Prefix)
            .with_limit(25);

        let bytes = encode_request(&request).expect("request should encode");
        assert!(!bytes.is_empty());

        let decoded = decode_request(&bytes).expect("request should decode");
        assert_eq!(decoded, request);
    }

    #[test]
    fn response_bincode_roundtrip() {
        let response = SearchResponse {
            protocol_version: PROTOCOL_VERSION,
            matches: vec![
                r"C:\Users\soumia\Documents\alpha.txt".to_owned(),
                r"C:\Users\soumia\Documents\Résumé.PDF".to_owned(),
            ],
            total_matches: 42,
            truncated: true,
            elapsed_us: 1_234,
            index_ready: true,
            files_indexed_so_far: 12_345,
            indexer_mode: "mft".to_owned(),
            last_error: Some("simulated".to_owned()),
            error: None,
        };

        let bytes = encode_response(&response).expect("response should encode");
        let decoded = decode_response(&bytes).expect("response should decode");
        assert_eq!(decoded, response);
    }

    #[test]
    fn empty_response_roundtrip() {
        let response = SearchResponse::default();
        assert_eq!(response.protocol_version, PROTOCOL_VERSION);
        let bytes = encode_response(&response).expect("response should encode");
        let decoded = decode_response(&bytes).expect("response should decode");
        assert_eq!(decoded, response);
    }

    #[test]
    fn trailing_bytes_are_rejected() {
        let request = SearchRequest::new("alpha");
        let mut bytes = encode_request(&request).expect("request should encode");
        bytes.push(0xFF);

        let err = decode_request(&bytes).expect_err("trailing garbage must be rejected");
        assert!(matches!(err, ProtoError::TrailingBytes { trailing: 1 }));
    }

    #[test]
    fn oversized_request_is_rejected_before_encoding() {
        let request = SearchRequest::new("x".repeat(MAX_REQUEST_FRAME_BYTES + 1));
        let err = encode_request(&request).expect_err("oversized request must fail");
        assert!(matches!(err, ProtoError::TooLarge { .. }));
    }

    #[test]
    fn corrupt_payload_fails_to_decode() {
        let err = decode_request(&[0xFF, 0xFF, 0xFF]).expect_err("garbage must not decode");
        assert!(matches!(err, ProtoError::Decode(_)));
    }

    #[test]
    fn effective_limit_applies_default_and_clamps() {
        assert_eq!(
            SearchRequest::new("a").with_limit(0).effective_limit(),
            DEFAULT_LIMIT as usize
        );
        assert_eq!(SearchRequest::new("a").with_limit(7).effective_limit(), 7);
        assert_eq!(
            SearchRequest::new("a")
                .with_limit(u32::MAX)
                .effective_limit(),
            MAX_LIMIT as usize
        );
    }

    #[test]
    fn requests_default_to_current_protocol_version() {
        let request = SearchRequest::new("alpha");
        assert_eq!(request.protocol_version, PROTOCOL_VERSION);
        assert!(request.is_version_compatible());

        let old = request.clone().with_protocol_version(PROTOCOL_VERSION - 1);
        assert!(!old.is_version_compatible());
    }

    #[test]
    fn version_mismatch_error_is_clear() {
        let response = SearchResponse::version_mismatch(1);
        assert_eq!(response.protocol_version, PROTOCOL_VERSION);
        let message = response.error.expect("error message");
        assert!(message.contains("protocol version mismatch"));
        assert!(message.contains("v1"));
        assert!(message.contains(&format!("v{PROTOCOL_VERSION}")));
    }
}
