use std::collections::BTreeMap;
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FaultPoint {
    BeforeCommit,
    AfterCommitBeforeResponse,
    OccVersionBump,
    SqlBusyContention,
    WebhookTransportFailure,
    WebhookCrashMidFlight,
}

impl FaultPoint {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BeforeCommit => "BeforeCommit",
            Self::AfterCommitBeforeResponse => "AfterCommitBeforeResponse",
            Self::OccVersionBump => "OccVersionBump",
            Self::SqlBusyContention => "SqlBusyContention",
            Self::WebhookTransportFailure => "WebhookTransportFailure",
            Self::WebhookCrashMidFlight => "WebhookCrashMidFlight",
        }
    }
}

#[derive(Debug, Clone)]
pub struct FaultRule {
    pub point: FaultPoint,
    pub probability: f64,
    pub remaining: Option<u32>,
}

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }

    fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1_u64 << 53) as f64
    }
}

struct FaultInjectorState {
    rng: SplitMix64,
    rules: BTreeMap<FaultPoint, FaultRule>,
    counts: BTreeMap<FaultPoint, u64>,
}

pub struct FaultInjector {
    state: Mutex<FaultInjectorState>,
}

impl FaultInjector {
    pub fn new_seeded(seed: u64) -> Self {
        Self {
            state: Mutex::new(FaultInjectorState {
                rng: SplitMix64::new(seed),
                rules: BTreeMap::new(),
                counts: BTreeMap::new(),
            }),
        }
    }

    pub fn inject_once(&self, point: FaultPoint) {
        self.inject_n_times(point, 1);
    }

    pub fn inject_n_times(&self, point: FaultPoint, n: u32) {
        if let Ok(mut guard) = self.state.lock() {
            guard.rules.insert(
                point,
                FaultRule {
                    point,
                    probability: 1.0,
                    remaining: Some(n),
                },
            );
        }
    }

    pub fn inject_with_probability(&self, point: FaultPoint, prob: f64) {
        if let Ok(mut guard) = self.state.lock() {
            guard.rules.insert(
                point,
                FaultRule {
                    point,
                    probability: prob.clamp(0.0, 1.0),
                    remaining: None,
                },
            );
        }
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.rules.clear();
        }
    }

    pub fn should_trigger(&self, point: FaultPoint) -> bool {
        let Ok(mut guard) = self.state.lock() else {
            return false;
        };
        let Some(rule) = guard.rules.get(&point).cloned() else {
            return false;
        };
        if let Some(rem) = rule.remaining
            && rem == 0
        {
            return false;
        }
        let roll = guard.rng.next_f64();
        if roll < rule.probability {
            if let Some(rem) = rule.remaining {
                let next = rem.saturating_sub(1);
                if next == 0 {
                    guard.rules.remove(&point);
                } else if let Some(entry) = guard.rules.get_mut(&point) {
                    entry.remaining = Some(next);
                }
            }
            *guard.counts.entry(point).or_insert(0) += 1;
            true
        } else {
            false
        }
    }

    pub fn trigger_count(&self, point: FaultPoint) -> u64 {
        self.state
            .lock()
            .ok()
            .and_then(|guard| guard.counts.get(&point).copied())
            .unwrap_or(0)
    }
}
