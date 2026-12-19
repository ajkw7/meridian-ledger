use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::error::LedgerError;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OutboxEvent {
    pub id: String,
    pub event_type: String,
    pub aggregate_id: String,
    pub payload_json: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebhookEndpoint {
    pub id: String,
    pub url: String,
    pub secret: String,
    pub event_types: Vec<String>,
    pub active: bool,
    pub created_at: DateTime<Utc>,
}

impl WebhookEndpoint {
    pub fn matches_event(&self, event_type: &str) -> bool {
        if !self.active {
            return false;
        }
        if self.event_types.is_empty() {
            return true;
        }
        self.event_types
            .iter()
            .any(|t| t == "*" || t == event_type)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegisterWebhookRequest {
    pub url: String,
    pub secret: String,
    #[serde(default)]
    pub event_types: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryStatus {
    Pending,
    InFlight,
    Delivered,
    DeadLetter,
}

impl DeliveryStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::InFlight => "in_flight",
            Self::Delivered => "delivered",
            Self::DeadLetter => "dead_letter",
        }
    }

    pub fn parse(s: &str) -> Result<Self, LedgerError> {
        match s {
            "pending" => Ok(Self::Pending),
            "in_flight" => Ok(Self::InFlight),
            "delivered" => Ok(Self::Delivered),
            "dead_letter" => Ok(Self::DeadLetter),
            other => Err(LedgerError::InvalidInput(format!(
                "unknown delivery status: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebhookDelivery {
    pub id: String,
    pub outbox_event_id: String,
    pub endpoint_id: String,
    pub endpoint_url: String,
    pub endpoint_secret: String,
    pub event_type: String,
    pub payload_json: String,
    pub status: DeliveryStatus,
    pub attempts: u32,
    pub max_attempts: u32,
    pub next_attempt_at: DateTime<Utc>,
    pub last_http_status: Option<u16>,
    pub last_error: Option<String>,
    pub locked_by: Option<String>,
    pub locked_until: Option<DateTime<Utc>>,
    pub delivered_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

pub fn sign_webhook_payload(
    secret: &str,
    timestamp: i64,
    body: &[u8],
) -> Result<String, LedgerError> {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|e| LedgerError::InvalidInput(format!("invalid webhook secret: {e}")))?;
    mac.update(format!("{timestamp}.").as_bytes());
    mac.update(body);
    let sig_hex = hex::encode(mac.finalize().into_bytes());
    Ok(format!("t={timestamp},v1={sig_hex}"))
}

pub fn verify_webhook_signature(
    secret: &str,
    signature_header: &str,
    body: &[u8],
    now_unix: i64,
    tolerance_secs: i64,
) -> bool {
    let mut ts_opt: Option<i64> = None;
    let mut sig_opt: Option<&str> = None;

    for part in signature_header.split(',') {
        let trimmed = part.trim();
        if let Some(t_str) = trimmed.strip_prefix("t=") {
            ts_opt = t_str.parse::<i64>().ok();
        } else if let Some(v_str) = trimmed.strip_prefix("v1=") {
            sig_opt = Some(v_str);
        }
    }

    let (Some(ts), Some(sig_hex)) = (ts_opt, sig_opt) else {
        return false;
    };

    if now_unix.abs_diff(ts) > tolerance_secs.max(0) as u64 {
        return false;
    }

    let Ok(sig_bytes) = hex::decode(sig_hex) else {
        return false;
    };

    let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(format!("{ts}.").as_bytes());
    mac.update(body);
    mac.verify_slice(&sig_bytes).is_ok()
}
