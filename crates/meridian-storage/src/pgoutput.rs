//! Pure-Rust decoder for PostgreSQL logical replication `pgoutput` protocol v1
//! frames emitted for `outbox_events` and `audit_log`.

use std::collections::HashMap;
use std::fmt;

use chrono::{DateTime, Utc};
use meridian_core::{AuditRecord, LedgerError, OutboxEvent};
use serde::{Deserialize, Serialize};

/// PostgreSQL Write-Ahead Log Log Sequence Number (`high/low` 32-bit hex pair).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PgLsn(pub u64);

impl PgLsn {
    pub fn parse(raw: &str) -> Result<Self, LedgerError> {
        let (hi, lo) = raw
            .trim()
            .split_once('/')
            .ok_or_else(|| LedgerError::InvalidInput(format!("invalid pg_lsn '{raw}'")))?;
        let hi_val = u64::from_str_radix(hi, 16)
            .map_err(|_| LedgerError::InvalidInput(format!("invalid pg_lsn high part '{hi}'")))?;
        let lo_val = u64::from_str_radix(lo, 16)
            .map_err(|_| LedgerError::InvalidInput(format!("invalid pg_lsn low part '{lo}'")))?;
        Ok(Self((hi_val << 32) | lo_val))
    }
}

impl fmt::Display for PgLsn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:X}/{:X}", self.0 >> 32, self.0 & 0xFFFF_FFFF)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "stream", content = "record", rename_all = "snake_case")]
pub enum CdcPayload {
    Outbox(OutboxEvent),
    Audit(AuditRecord),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdcEvent {
    pub lsn: PgLsn,
    pub xid: Option<u32>,
    pub table: String,
    pub payload: CdcPayload,
}

#[derive(Debug, Clone)]
struct RelationInfo {
    name: String,
    columns: Vec<String>,
}

/// Stateful per-session decoder for `pgoutput` v1 binary protocol messages.
#[derive(Debug, Default)]
pub struct PgOutputDecoder {
    relations: HashMap<u32, RelationInfo>,
    current_xid: Option<u32>,
    commit_end: Option<PgLsn>,
}

impl PgOutputDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// The end of the transaction whose `Commit` was decoded since the last call. Only such a
    /// position may be acknowledged: PostgreSQL repeats a transaction in full until its commit
    /// record lies before the acknowledged position.
    pub fn take_commit_end(&mut self) -> Option<PgLsn> {
        self.commit_end.take()
    }

    /// Decodes a single `pgoutput` binary message at `lsn`. Returns `Ok(Some(event))`
    /// for `INSERT` messages on `outbox_events` or `audit_log`, and `Ok(None)` for
    /// metadata/control messages (`Begin`, `Commit`, `Relation`, etc.).
    pub fn decode_frame(
        &mut self,
        lsn: PgLsn,
        data: &[u8],
    ) -> Result<Option<CdcEvent>, LedgerError> {
        let mut cursor = Cursor::new(data);
        let msg_type = cursor.read_u8()?;
        match msg_type {
            b'B' => {
                let _final_lsn = cursor.read_u64()?;
                let _commit_ts = cursor.read_i64()?;
                let xid = cursor.read_u32()?;
                self.current_xid = Some(xid);
                Ok(None)
            }
            b'C' => {
                let _flags = cursor.read_u8()?;
                let _commit_lsn = cursor.read_u64()?;
                let end_lsn = cursor.read_u64()?;
                let _commit_ts = cursor.read_i64()?;
                self.current_xid = None;
                self.commit_end = Some(PgLsn(end_lsn));
                Ok(None)
            }
            b'R' => {
                self.decode_relation(&mut cursor)?;
                Ok(None)
            }
            b'I' => self.decode_insert(lsn, &mut cursor),
            _ => Ok(None),
        }
    }

    fn decode_relation(&mut self, cursor: &mut Cursor<'_>) -> Result<(), LedgerError> {
        let oid = cursor.read_u32()?;
        let _namespace = cursor.read_cstr()?;
        let name = cursor.read_cstr()?;
        let _replica_identity = cursor.read_u8()?;
        let num_cols = usize::from(cursor.read_u16()?);
        let mut columns = Vec::with_capacity(num_cols);
        for _ in 0..num_cols {
            let _flags = cursor.read_u8()?;
            let col_name = cursor.read_cstr()?;
            let _type_oid = cursor.read_u32()?;
            let _type_mod = cursor.read_i32()?;
            columns.push(col_name);
        }
        self.relations.insert(oid, RelationInfo { name, columns });
        Ok(())
    }

    fn decode_insert(
        &self,
        lsn: PgLsn,
        cursor: &mut Cursor<'_>,
    ) -> Result<Option<CdcEvent>, LedgerError> {
        let oid = cursor.read_u32()?;
        let marker = cursor.read_u8()?;
        if marker != b'N' {
            return Err(LedgerError::Storage(format!(
                "expected 'N' tuple marker in pgoutput Insert, got 0x{marker:02x}"
            )));
        }
        let Some(rel) = self.relations.get(&oid) else {
            return Err(LedgerError::Storage(format!(
                "pgoutput Insert references unknown relation oid {oid}"
            )));
        };
        let values = read_tuple_data(cursor)?;
        let cols: HashMap<&str, Option<&str>> = rel
            .columns
            .iter()
            .zip(values.iter())
            .map(|(k, v)| (k.as_str(), v.as_deref()))
            .collect();

        let payload = match rel.name.as_str() {
            "outbox_events" => CdcPayload::Outbox(decode_outbox_row(&cols)?),
            "audit_log" => CdcPayload::Audit(decode_audit_row(&cols)?),
            _ => return Ok(None),
        };
        Ok(Some(CdcEvent {
            lsn,
            xid: self.current_xid,
            table: rel.name.clone(),
            payload,
        }))
    }
}

fn read_tuple_data(cursor: &mut Cursor<'_>) -> Result<Vec<Option<String>>, LedgerError> {
    let num_cols = usize::from(cursor.read_u16()?);
    let mut values = Vec::with_capacity(num_cols);
    for _ in 0..num_cols {
        let kind = cursor.read_u8()?;
        match kind {
            b'n' | b'u' => values.push(None),
            b't' => {
                let len = cursor.read_u32()? as usize;
                let raw = cursor.read_bytes(len)?;
                let text = std::str::from_utf8(raw)
                    .map_err(|e| LedgerError::Storage(format!("invalid UTF-8 in pgoutput: {e}")))?;
                values.push(Some(text.to_string()));
            }
            other => {
                return Err(LedgerError::Storage(format!(
                    "unsupported pgoutput tuple column kind 0x{other:02x}"
                )));
            }
        }
    }
    Ok(values)
}

fn decode_outbox_row(cols: &HashMap<&str, Option<&str>>) -> Result<OutboxEvent, LedgerError> {
    let id = req_col(cols, "id")?.to_string();
    let event_type = req_col(cols, "event_type")?.to_string();
    let aggregate_id = req_col(cols, "aggregate_id")?.to_string();
    let payload_json = req_col(cols, "payload_json")?.to_string();
    let created_at = parse_ts(req_col(cols, "created_at")?)?;
    Ok(OutboxEvent {
        id,
        event_type,
        aggregate_id,
        payload_json,
        created_at,
    })
}

fn decode_audit_row(cols: &HashMap<&str, Option<&str>>) -> Result<AuditRecord, LedgerError> {
    let seq_raw = req_col(cols, "seq")?;
    let seq: i64 = seq_raw
        .parse()
        .map_err(|e| LedgerError::Storage(format!("invalid audit_log seq '{seq_raw}': {e}")))?;
    let timestamp = req_col(cols, "timestamp")?.to_string();
    let payload_json = req_col(cols, "payload_json")?.to_string();
    Ok(AuditRecord {
        seq,
        timestamp,
        event_type: req_col(cols, "event_type")?.to_string(),
        actor: req_col(cols, "actor")?.to_string(),
        entity_type: req_col(cols, "entity_type")?.to_string(),
        entity_id: req_col(cols, "entity_id")?.to_string(),
        payload_json,
        prev_hash: req_col(cols, "prev_hash")?.to_string(),
        entry_hash: req_col(cols, "entry_hash")?.to_string(),
    })
}

fn req_col<'a>(cols: &HashMap<&str, Option<&'a str>>, name: &str) -> Result<&'a str, LedgerError> {
    cols.get(name)
        .and_then(|v| *v)
        .ok_or_else(|| LedgerError::Storage(format!("pgoutput row missing column '{name}'")))
}

fn parse_ts(raw: &str) -> Result<DateTime<Utc>, LedgerError> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| LedgerError::Storage(format!("invalid timestamp '{raw}': {e}")))
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], LedgerError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| LedgerError::Storage("pgoutput frame length overflow".to_string()))?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| LedgerError::Storage("pgoutput frame truncated".to_string()))?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, LedgerError> {
        self.read_bytes(1)?
            .first()
            .copied()
            .ok_or_else(|| LedgerError::Storage("pgoutput frame truncated".to_string()))
    }

    fn read_u16(&mut self) -> Result<u16, LedgerError> {
        let b: [u8; 2] = self
            .read_bytes(2)?
            .try_into()
            .map_err(|_| LedgerError::Storage("pgoutput frame truncated".to_string()))?;
        Ok(u16::from_be_bytes(b))
    }

    fn read_u32(&mut self) -> Result<u32, LedgerError> {
        let b: [u8; 4] = self
            .read_bytes(4)?
            .try_into()
            .map_err(|_| LedgerError::Storage("pgoutput frame truncated".to_string()))?;
        Ok(u32::from_be_bytes(b))
    }

    fn read_i32(&mut self) -> Result<i32, LedgerError> {
        let b: [u8; 4] = self
            .read_bytes(4)?
            .try_into()
            .map_err(|_| LedgerError::Storage("pgoutput frame truncated".to_string()))?;
        Ok(i32::from_be_bytes(b))
    }

    fn read_u64(&mut self) -> Result<u64, LedgerError> {
        let b: [u8; 8] = self
            .read_bytes(8)?
            .try_into()
            .map_err(|_| LedgerError::Storage("pgoutput frame truncated".to_string()))?;
        Ok(u64::from_be_bytes(b))
    }

    fn read_i64(&mut self) -> Result<i64, LedgerError> {
        let b: [u8; 8] = self
            .read_bytes(8)?
            .try_into()
            .map_err(|_| LedgerError::Storage("pgoutput frame truncated".to_string()))?;
        Ok(i64::from_be_bytes(b))
    }

    fn read_cstr(&mut self) -> Result<String, LedgerError> {
        let rest = self
            .data
            .get(self.pos..)
            .ok_or_else(|| LedgerError::Storage("pgoutput frame truncated".to_string()))?;
        let nul_pos = rest
            .iter()
            .position(|b| *b == 0)
            .ok_or_else(|| LedgerError::Storage("unterminated C string in pgoutput".to_string()))?;
        let slice = self.read_bytes(nul_pos)?;
        let _nul = self.read_u8()?;
        let text = std::str::from_utf8(slice)
            .map_err(|e| LedgerError::Storage(format!("invalid UTF-8 in pgoutput: {e}")))?;
        Ok(text.to_string())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    fn encode_relation(oid: u32, name: &str, cols: &[&str]) -> Vec<u8> {
        let mut buf = vec![b'R'];
        buf.extend_from_slice(&oid.to_be_bytes());
        buf.extend_from_slice(b"public\0");
        buf.extend_from_slice(name.as_bytes());
        buf.push(0);
        buf.push(b'f'); // REPLICA IDENTITY FULL
        buf.extend_from_slice(&(cols.len() as u16).to_be_bytes());
        for col in cols {
            buf.push(0);
            buf.extend_from_slice(col.as_bytes());
            buf.push(0);
            buf.extend_from_slice(&25u32.to_be_bytes()); // text oid
            buf.extend_from_slice(&(-1i32).to_be_bytes());
        }
        buf
    }

    fn encode_insert(oid: u32, values: &[Option<&str>]) -> Vec<u8> {
        let mut buf = vec![b'I'];
        buf.extend_from_slice(&oid.to_be_bytes());
        buf.push(b'N');
        buf.extend_from_slice(&(values.len() as u16).to_be_bytes());
        for v in values {
            match v {
                None => buf.push(b'n'),
                Some(s) => {
                    buf.push(b't');
                    buf.extend_from_slice(&(s.len() as u32).to_be_bytes());
                    buf.extend_from_slice(s.as_bytes());
                }
            }
        }
        buf
    }

    #[test]
    fn pg_lsn_parse_and_display_round_trip() {
        let lsn = PgLsn::parse("0/16B3748").unwrap();
        assert_eq!(lsn.0, 0x16B3748);
        assert_eq!(lsn.to_string(), "0/16B3748");
        assert!(PgLsn::parse("not-an-lsn").is_err());
    }

    #[test]
    fn decodes_begin_relation_insert_commit_for_outbox_and_audit() {
        let mut dec = PgOutputDecoder::new();
        let mut begin = vec![b'B'];
        begin.extend_from_slice(&100u64.to_be_bytes());
        begin.extend_from_slice(&0i64.to_be_bytes());
        begin.extend_from_slice(&42u32.to_be_bytes());
        assert!(dec.decode_frame(PgLsn(1), &begin).unwrap().is_none());

        let rel_outbox = encode_relation(
            10,
            "outbox_events",
            &[
                "id",
                "event_type",
                "aggregate_id",
                "payload_json",
                "created_at",
            ],
        );
        assert!(dec.decode_frame(PgLsn(2), &rel_outbox).unwrap().is_none());

        let ins_outbox = encode_insert(
            10,
            &[
                Some("evt-1"),
                Some("entry.posted"),
                Some("je-1"),
                Some(r#"{"amount":500}"#),
                Some("2026-12-25T12:00:00Z"),
            ],
        );
        let ev = dec.decode_frame(PgLsn(3), &ins_outbox).unwrap().unwrap();
        assert_eq!(ev.xid, Some(42));
        assert_eq!(ev.table, "outbox_events");
        match ev.payload {
            CdcPayload::Outbox(o) => {
                assert_eq!(o.id, "evt-1");
                assert_eq!(o.event_type, "entry.posted");
                assert_eq!(o.payload_json, r#"{"amount":500}"#);
            }
            CdcPayload::Audit(_) => panic!("expected outbox event"),
        }

        let rel_audit = encode_relation(
            20,
            "audit_log",
            &[
                "seq",
                "timestamp",
                "event_type",
                "actor",
                "entity_type",
                "entity_id",
                "payload_json",
                "prev_hash",
                "entry_hash",
            ],
        );
        dec.decode_frame(PgLsn(4), &rel_audit).unwrap();
        let ins_audit = encode_insert(
            20,
            &[
                Some("1"),
                Some("2026-12-25T12:00:00Z"),
                Some("entry.posted"),
                Some("system"),
                Some("journal_entry"),
                Some("je-1"),
                Some(r#"{"ok":true}"#),
                Some("0000"),
                Some("abcd"),
            ],
        );
        let ev2 = dec.decode_frame(PgLsn(5), &ins_audit).unwrap().unwrap();
        match ev2.payload {
            CdcPayload::Audit(a) => {
                assert_eq!(a.seq, 1);
                assert_eq!(a.entry_hash, "abcd");
            }
            CdcPayload::Outbox(_) => panic!("expected audit record"),
        }

        let mut commit = vec![b'C', 0];
        commit.extend_from_slice(&100u64.to_be_bytes());
        commit.extend_from_slice(&110u64.to_be_bytes());
        commit.extend_from_slice(&0i64.to_be_bytes());
        assert_eq!(dec.take_commit_end(), None);
        assert!(dec.decode_frame(PgLsn(6), &commit).unwrap().is_none());
        assert_eq!(dec.take_commit_end(), Some(PgLsn(110)));
        assert_eq!(dec.take_commit_end(), None);
        assert!(dec.current_xid.is_none());
    }

    #[test]
    fn truncated_frames_return_error() {
        let mut dec = PgOutputDecoder::new();
        assert!(dec.decode_frame(PgLsn(1), &[]).is_err());
        assert!(dec.decode_frame(PgLsn(1), &[b'B', 1, 2]).is_err());
        assert!(
            dec.decode_frame(PgLsn(1), &[b'I', 0, 0, 0, 99, b'N'])
                .is_err()
        );
    }
}
