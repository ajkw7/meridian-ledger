//! Fixed-width, `serde_json`-valid canonical encoding for `meridian-core` audit records.
//!
//! Every field matches [`meridian_core::audit::compute_audit_hash`] byte-for-byte so that
//! `meridian_core::audit::verify_audit_chain` validates the exact same SHA-256 digest chain
//! proved inside the Groth16 R1CS circuit.

use meridian_core::audit::{AuditRecord, compute_audit_hash};
use meridian_core::{Direction, PostingInput, validate_postings_balanced};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Number of journal entries proved in a single Groth16 batch.
pub const BATCH_SIZE: usize = 2;

/// Maximum number of postings per journal entry in a batch circuit.
pub const MAX_POSTINGS: usize = 4;

/// Fixed RFC 3339 UTC timestamp length (`YYYY-MM-DDTHH:MM:SSZ`).
pub const TIMESTAMP_LEN: usize = 20;

/// Fixed audit `event_type` string hashed into every ZK batch record.
pub const EVENT_TYPE: &str = "entry.posted";

/// Fixed audit `actor` ASCII field length.
pub const ACTOR_LEN: usize = 8;

/// Fixed audit `entity_type` string hashed into every ZK batch record.
pub const ENTITY_TYPE: &str = "journal_entry";

/// Fixed audit `entity_id` ASCII field length.
pub const ENTITY_ID_LEN: usize = 16;

/// Fixed lowercase hex length of a 32-byte SHA-256 digest.
pub const HASH_HEX_LEN: usize = 64;

/// Fixed ASCII currency code length (ISO-style 3 uppercase alphanumeric bytes).
pub const CURRENCY_LEN: usize = 3;

/// Fixed lowercase hex length of a big-endian `u64` posting amount.
pub const AMOUNT_HEX_LEN: usize = 16;

/// Fixed byte length of one canonical posting tuple `["CCC","D","0000000000000000","1"]`.
pub const POSTING_JSON_LEN: usize = 34;

/// Fixed byte length of the full canonical `payload_json` for [`MAX_POSTINGS`] slots.
pub const PAYLOAD_JSON_LEN: usize = 6 + MAX_POSTINGS * POSTING_JSON_LEN + (MAX_POSTINGS - 1) + 2;

/// Errors produced during canonical ZK encoding or witness validation.
#[derive(Debug, Error)]
pub enum EncodingError {
    #[error("invalid ASCII field {field}: {reason}")]
    InvalidAsciiField { field: &'static str, reason: String },
    #[error("invalid posting currency bytes: {0}")]
    InvalidCurrency(String),
    #[error("invalid posting amount {0}: must fit in non-negative i64")]
    InvalidAmount(u64),
    #[error("inactive posting slot {slot} must have amount 0, got {amount}")]
    NonZeroInactiveAmount { slot: usize, amount: u64 },
    #[error("active posting slot {slot} must have strictly positive amount")]
    ZeroActiveAmount { slot: usize },
    #[error("sequence number overflow at start_seq={start_seq}, offset={offset}")]
    SequenceOverflow { start_seq: u64, offset: usize },
    #[error("invalid hex digest: {0}")]
    InvalidHexDigest(String),
    #[error("invalid UTF-8 in encoded field: {0}")]
    InvalidUtf8(String),
    #[error("ledger validation failed: {0}")]
    LedgerValidation(#[from] meridian_core::LedgerError),
}

/// A single fixed-width posting slot inside a journal entry witness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostingWitness {
    pub active: bool,
    pub currency: [u8; CURRENCY_LEN],
    pub is_credit: bool,
    pub amount: u64,
}

impl PostingWitness {
    /// Creates an active posting slot.
    pub fn active(currency: [u8; CURRENCY_LEN], is_credit: bool, amount: u64) -> Self {
        Self {
            active: true,
            currency,
            is_credit,
            amount,
        }
    }

    /// Creates an inactive padding slot with zero amount.
    pub fn inactive() -> Self {
        Self {
            active: false,
            currency: *b"USD",
            is_credit: false,
            amount: 0,
        }
    }
}

/// A single fixed-width journal entry witness inside a ZK batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryWitness {
    pub timestamp: [u8; TIMESTAMP_LEN],
    pub actor: [u8; ACTOR_LEN],
    pub entity_id: [u8; ENTITY_ID_LEN],
    pub postings: [PostingWitness; MAX_POSTINGS],
}

/// Validates that a byte is uppercase ASCII letter or ASCII digit (`'A'..='Z'` or `'0'..='9'`).
pub fn is_valid_currency_byte(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit()
}

/// Validates that a byte is printable ASCII excluding quotes and backslashes so JSON stays valid.
pub fn is_safe_json_ascii(b: u8) -> bool {
    (0x20..=0x7E).contains(&b) && b != b'"' && b != b'\\'
}

/// Validates a fixed-width ASCII metadata field.
pub fn validate_ascii_field(field: &'static str, bytes: &[u8]) -> Result<(), EncodingError> {
    for &b in bytes {
        if !is_safe_json_ascii(b) {
            return Err(EncodingError::InvalidAsciiField {
                field,
                reason: format!("byte 0x{b:02x} is not safe printable ASCII"),
            });
        }
    }
    Ok(())
}

/// Encodes `N` raw bytes as `2 * N` lowercase ASCII hex bytes.
pub fn bytes_to_lower_hex_ascii(input: &[u8], output: &mut [u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, &b) in input.iter().enumerate() {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0f);
        output[2 * i] = HEX[hi];
        output[2 * i + 1] = HEX[lo];
    }
}

/// Parses a 64-character lowercase hex SHA-256 string into 32 raw bytes.
pub fn parse_hash_hex(hex_str: &str) -> Result<[u8; 32], EncodingError> {
    let raw = hex::decode(hex_str).map_err(|e| EncodingError::InvalidHexDigest(e.to_string()))?;
    let arr: [u8; 32] = raw.try_into().map_err(|_| {
        EncodingError::InvalidHexDigest("expected exactly 32 decoded bytes".to_string())
    })?;
    Ok(arr)
}

/// Encodes an entry's fixed [`MAX_POSTINGS`] slots into the canonical JSON payload string.
pub fn encode_payload_bytes(postings: &[PostingWitness; MAX_POSTINGS]) -> [u8; PAYLOAD_JSON_LEN] {
    let mut out = [0u8; PAYLOAD_JSON_LEN];
    let mut cursor = 0usize;

    let prefix = br#"{"p":["#;
    out[cursor..cursor + prefix.len()].copy_from_slice(prefix);
    cursor += prefix.len();

    for (idx, p) in postings.iter().enumerate() {
        if idx > 0 {
            out[cursor] = b',';
            cursor += 1;
        }
        out[cursor] = b'[';
        cursor += 1;
        out[cursor] = b'"';
        cursor += 1;
        out[cursor..cursor + CURRENCY_LEN].copy_from_slice(&p.currency);
        cursor += CURRENCY_LEN;
        out[cursor..cursor + 3].copy_from_slice(br#"",""#);
        cursor += 3;
        out[cursor] = if p.is_credit { b'C' } else { b'D' };
        cursor += 1;
        out[cursor..cursor + 3].copy_from_slice(br#"",""#);
        cursor += 3;
        bytes_to_lower_hex_ascii(
            &p.amount.to_be_bytes(),
            &mut out[cursor..cursor + AMOUNT_HEX_LEN],
        );
        cursor += AMOUNT_HEX_LEN;
        out[cursor..cursor + 3].copy_from_slice(br#"",""#);
        cursor += 3;
        out[cursor] = if p.active { b'1' } else { b'0' };
        cursor += 1;
        out[cursor..cursor + 2].copy_from_slice(br#""]"#);
        cursor += 2;
    }

    let suffix = br#"]}"#;
    out[cursor..cursor + suffix.len()].copy_from_slice(suffix);
    out
}

/// Validates an [`EntryWitness`] structurally and against `meridian_core::validate_postings_balanced`.
pub fn validate_entry_witness(entry: &EntryWitness) -> Result<(), EncodingError> {
    validate_ascii_field("timestamp", &entry.timestamp)?;
    validate_ascii_field("actor", &entry.actor)?;
    validate_ascii_field("entity_id", &entry.entity_id)?;

    let mut active_inputs = Vec::with_capacity(MAX_POSTINGS);
    for (slot, p) in entry.postings.iter().enumerate() {
        if !p.currency.iter().copied().all(is_valid_currency_byte) {
            return Err(EncodingError::InvalidCurrency(format!(
                "slot {slot} currency bytes {:?} must be uppercase ASCII alphanumeric",
                p.currency
            )));
        }
        if p.amount > i64::MAX as u64 {
            return Err(EncodingError::InvalidAmount(p.amount));
        }
        if p.active {
            if p.amount == 0 {
                return Err(EncodingError::ZeroActiveAmount { slot });
            }
            let curr = std::str::from_utf8(&p.currency)
                .map_err(|e| EncodingError::InvalidUtf8(e.to_string()))?;
            active_inputs.push(PostingInput {
                account_id: format!("zk-slot-{slot}"),
                direction: if p.is_credit {
                    Direction::Credit
                } else {
                    Direction::Debit
                },
                amount: i64::try_from(p.amount)
                    .map_err(|_| EncodingError::InvalidAmount(p.amount))?,
                currency: curr.to_string(),
                memo: None,
            });
        } else if p.amount != 0 {
            return Err(EncodingError::NonZeroInactiveAmount {
                slot,
                amount: p.amount,
            });
        }
    }

    validate_postings_balanced(&active_inputs)?;
    Ok(())
}

/// Builds a `meridian_core::AuditRecord` using the exact canonical payload encoding and
/// [`meridian_core::audit::compute_audit_hash`].
pub fn build_zk_audit_record(
    seq: u64,
    prev_hash: &[u8; 32],
    entry: &EntryWitness,
) -> Result<AuditRecord, EncodingError> {
    let seq_i64 = i64::try_from(seq).map_err(|_| EncodingError::SequenceOverflow {
        start_seq: seq,
        offset: 0,
    })?;
    let mut prev_hex_buf = [0u8; HASH_HEX_LEN];
    bytes_to_lower_hex_ascii(prev_hash, &mut prev_hex_buf);
    let prev_hex = std::str::from_utf8(&prev_hex_buf)
        .map_err(|e| EncodingError::InvalidUtf8(e.to_string()))?
        .to_string();

    let timestamp = std::str::from_utf8(&entry.timestamp)
        .map_err(|e| EncodingError::InvalidUtf8(e.to_string()))?
        .to_string();
    let actor = std::str::from_utf8(&entry.actor)
        .map_err(|e| EncodingError::InvalidUtf8(e.to_string()))?
        .to_string();
    let entity_id = std::str::from_utf8(&entry.entity_id)
        .map_err(|e| EncodingError::InvalidUtf8(e.to_string()))?
        .to_string();

    let payload_bytes = encode_payload_bytes(&entry.postings);
    let payload_json = std::str::from_utf8(&payload_bytes)
        .map_err(|e| EncodingError::InvalidUtf8(e.to_string()))?
        .to_string();

    let entry_hash = compute_audit_hash(
        seq_i64,
        &prev_hex,
        &timestamp,
        EVENT_TYPE,
        &actor,
        ENTITY_TYPE,
        &entity_id,
        &payload_json,
    );

    Ok(AuditRecord {
        seq: seq_i64,
        timestamp,
        event_type: EVENT_TYPE.to_string(),
        actor,
        entity_type: ENTITY_TYPE.to_string(),
        entity_id,
        payload_json,
        prev_hash: prev_hex,
        entry_hash,
    })
}

/// Builds the full sequence of `AuditRecord`s and returns `(records, final_hash)`.
pub fn build_zk_audit_batch(
    start_seq: u64,
    prev_hash: &[u8; 32],
    entries: &[EntryWitness; BATCH_SIZE],
) -> Result<(Vec<AuditRecord>, [u8; 32]), EncodingError> {
    let mut records = Vec::with_capacity(BATCH_SIZE);
    let mut current_hash = *prev_hash;

    for (i, entry) in entries.iter().enumerate() {
        let seq = start_seq
            .checked_add(i as u64)
            .ok_or(EncodingError::SequenceOverflow {
                start_seq,
                offset: i,
            })?;
        let record = build_zk_audit_record(seq, &current_hash, entry)?;
        current_hash = parse_hash_hex(&record.entry_hash)?;
        records.push(record);
    }

    Ok((records, current_hash))
}

/// Helper to pack 16 big-endian bytes into a `u128`.
pub fn bytes16_to_u128_be(bytes: &[u8]) -> u128 {
    let mut acc = 0u128;
    for &b in bytes.iter().take(16) {
        acc = (acc << 8) | u128::from(b);
    }
    acc
}
