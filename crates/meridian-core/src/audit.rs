use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::LedgerError;

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditRecord {
    pub seq: i64,
    pub timestamp: String,
    pub event_type: String,
    pub actor: String,
    pub entity_type: String,
    pub entity_id: String,
    pub payload_json: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditVerificationResult {
    pub valid: bool,
    pub records_checked: usize,
    pub head_hash: Option<String>,
    pub first_invalid_seq: Option<i64>,
    pub reason: Option<String>,
}

fn update_len_prefixed(hasher: &mut Sha256, field: &[u8]) {
    let len = (field.len() as u64).to_be_bytes();
    hasher.update(len);
    hasher.update(field);
}

#[allow(clippy::too_many_arguments)]
pub fn compute_audit_hash(
    seq: i64,
    prev_hash: &str,
    timestamp: &str,
    event_type: &str,
    actor: &str,
    entity_type: &str,
    entity_id: &str,
    payload_json: &str,
) -> String {
    let mut hasher = Sha256::new();
    update_len_prefixed(&mut hasher, &seq.to_be_bytes());
    update_len_prefixed(&mut hasher, prev_hash.as_bytes());
    update_len_prefixed(&mut hasher, timestamp.as_bytes());
    update_len_prefixed(&mut hasher, event_type.as_bytes());
    update_len_prefixed(&mut hasher, actor.as_bytes());
    update_len_prefixed(&mut hasher, entity_type.as_bytes());
    update_len_prefixed(&mut hasher, entity_id.as_bytes());
    update_len_prefixed(&mut hasher, payload_json.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn verify_audit_chain(records: &[AuditRecord]) -> AuditVerificationResult {
    let mut expected_prev = GENESIS_HASH.to_string();

    for (expected_seq, record) in (1_i64..).zip(records.iter()) {
        if record.seq != expected_seq {
            return AuditVerificationResult {
                valid: false,
                records_checked: records.len(),
                head_hash: Some(expected_prev),
                first_invalid_seq: Some(record.seq),
                reason: Some(format!(
                    "sequence gap or mismatch: expected {expected_seq}, got {}",
                    record.seq
                )),
            };
        }

        if record.prev_hash != expected_prev {
            return AuditVerificationResult {
                valid: false,
                records_checked: records.len(),
                head_hash: Some(expected_prev.clone()),
                first_invalid_seq: Some(record.seq),
                reason: Some(format!(
                    "prev_hash mismatch at seq {}: expected {expected_prev}, got {}",
                    record.seq, record.prev_hash
                )),
            };
        }

        let recomputed = compute_audit_hash(
            record.seq,
            &record.prev_hash,
            &record.timestamp,
            &record.event_type,
            &record.actor,
            &record.entity_type,
            &record.entity_id,
            &record.payload_json,
        );

        if record.entry_hash != recomputed {
            return AuditVerificationResult {
                valid: false,
                records_checked: records.len(),
                head_hash: Some(expected_prev),
                first_invalid_seq: Some(record.seq),
                reason: Some(format!(
                    "entry_hash mismatch at seq {}: expected {recomputed}, got {}",
                    record.seq, record.entry_hash
                )),
            };
        }

        expected_prev = record.entry_hash.clone();
    }

    AuditVerificationResult {
        valid: true,
        records_checked: records.len(),
        head_hash: if records.is_empty() {
            None
        } else {
            Some(expected_prev)
        },
        first_invalid_seq: None,
        reason: None,
    }
}

fn canonicalize_value(val: serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::Object(map) => {
            let mut sorted: BTreeMap<String, serde_json::Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k, canonicalize_value(v));
            }
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.into_iter().map(canonicalize_value).collect())
        }
        other => other,
    }
}

pub fn canonical_request_hash<T: Serialize>(value: &T) -> Result<String, LedgerError> {
    let raw = serde_json::to_value(value)
        .map_err(|e| LedgerError::InvalidInput(format!("failed to serialize request: {e}")))?;
    let canonical = canonicalize_value(raw);
    let bytes = serde_json::to_vec(&canonical)
        .map_err(|e| LedgerError::InvalidInput(format!("failed to encode canonical JSON: {e}")))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(hex::encode(hasher.finalize()))
}
