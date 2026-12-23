use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use url::{Host, Url};

use crate::error::LedgerError;

type HmacSha256 = Hmac<Sha256>;

/// Attempts before a delivery is dead-lettered. With the dispatcher's default backoff
/// (5 s doubling up to 1 h) this keeps retrying for about ten hours.
pub const DELIVERY_MAX_ATTEMPTS: u32 = 20;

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
    /// Never serialized, so API responses cannot leak it.
    #[serde(skip_serializing, default)]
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
        self.event_types.iter().any(|t| t == "*" || t == event_type)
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
    /// Never serialized, so API responses cannot leak it.
    #[serde(skip_serializing, default)]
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

/// Checks that a webhook URL parses, has a host, and uses a scheme the dispatcher can deliver to.
pub fn validate_webhook_url(url: &str) -> Result<Url, LedgerError> {
    let parsed = Url::parse(url)
        .map_err(|e| LedgerError::InvalidInput(format!("invalid webhook url: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(LedgerError::InvalidInput(format!(
            "unsupported webhook url scheme '{}': expected http or https",
            parsed.scheme()
        )));
    }
    if parsed.host().is_none() {
        return Err(LedgerError::InvalidInput(
            "webhook url must have a host".to_string(),
        ));
    }
    Ok(parsed)
}

/// Rejects a webhook URL whose host is, by itself, an internal address or a localhost name.
/// Names that merely resolve to an internal address are caught by the transport at send time.
pub fn check_webhook_target(url: &Url) -> Result<(), LedgerError> {
    let internal = match url.host() {
        Some(Host::Ipv4(ip)) => is_internal_ip(IpAddr::V4(ip)),
        Some(Host::Ipv6(ip)) => is_internal_ip(IpAddr::V6(ip)),
        Some(Host::Domain(name)) => {
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            name == "localhost" || name.ends_with(".localhost")
        }
        None => true,
    };
    if internal {
        return Err(LedgerError::InvalidInput(
            "webhook url points to an internal address".to_string(),
        ));
    }
    Ok(())
}

/// True for loopback, private, link-local and other addresses that are not on the public internet.
pub fn is_internal_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_internal_ipv4(v4),
        IpAddr::V6(v6) => is_internal_ipv6(v6),
    }
}

fn is_internal_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || a == 0
        || a >= 240
        || (a == 100 && (64..128).contains(&b)) // carrier-grade NAT
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b == 18 || b == 19)) // benchmarking
}

fn is_internal_ipv6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    let embedded = |hi: u16, lo: u16| {
        let ([a, b], [c, d]) = (hi.to_be_bytes(), lo.to_be_bytes());
        is_internal_ipv4(Ipv4Addr::new(a, b, c, d))
    };
    match s {
        // Unspecified, loopback, and IPv4-compatible / IPv4-mapped / NAT64 / 6to4 forms.
        [0, 0, 0, 0, 0, 0 | 0xffff, hi, lo] | [0x64, 0xff9b, 0, 0, 0, 0, hi, lo] => {
            embedded(hi, lo)
        }
        [0x2002, hi, lo, ..] => embedded(hi, lo),
        _ => {
            ip.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // unique local
                || (s[0] & 0xffc0) == 0xfe80 // link-local
                || (s[0] & 0xffc0) == 0xfec0 // deprecated site-local
        }
    }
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
