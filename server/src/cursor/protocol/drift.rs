//! In-process Fail-Open protocol-drift telemetry.
use std::{
    collections::{HashMap, VecDeque},
    fmt,
    sync::atomic::{AtomicBool, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

const MAX_EVENTS: usize = 200;
const MAX_AGGREGATES: usize = 64;
const MAX_SAMPLE_BYTES: usize = 64;
const MAX_DETAIL_BUCKET: usize = 96;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftSeverity {
    FailOpen,
    Degraded,
    Inspect,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DriftKey {
    pub kind: String,
    pub endpoint: String,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DriftEvent {
    pub id: String,
    pub ts_ms: u64,
    pub kind: String,
    pub endpoint: String,
    pub detail: String,
    pub request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sample_b64_prefix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sniffed_model_id: Option<String>,
    pub severity: DriftSeverity,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DriftAggregate {
    pub kind: String,
    pub endpoint: String,
    pub detail: String,
    pub count: u64,
    pub first_ts_ms: u64,
    pub last_ts_ms: u64,
    pub last_sample: Option<String>,
    pub acknowledged: bool,
    pub severity: DriftSeverity,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum InspectStatus {
    Ok,
    Drift,
    Unavailable,
    Error,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct InspectClient {
    pub kind: String,
    pub version: Option<String>,
    pub commit: Option<String>,
    pub root: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct InspectRpcDiff {
    pub missing: Vec<String>,
    pub added: Vec<String>,
    pub unchanged: usize,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct InspectFieldChange {
    pub message: String,
    pub field: String,
    pub repo_tag: Option<u32>,
    pub client_tag: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repo_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_type: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct InspectFieldDiff {
    pub changed: Vec<InspectFieldChange>,
    pub missing: Vec<InspectFieldChange>,
    pub added: Vec<InspectFieldChange>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct InspectReport {
    pub status: InspectStatus,
    pub client: Option<InspectClient>,
    pub bundles: Vec<String>,
    pub compared_at_ms: u64,
    pub rpc: InspectRpcDiff,
    pub fields: InspectFieldDiff,
    pub repair_command: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl InspectReport {
    pub fn drifted(&self) -> bool {
        matches!(self.status, InspectStatus::Drift)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DriftSnapshot {
    pub status: String,
    pub unread: bool,
    pub fail_open_count: u64,
    pub kinds: Vec<DriftAggregate>,
    pub recent: Vec<DriftEvent>,
    pub inspect: Option<InspectReport>,
}

struct Inner {
    events: Mutex<VecDeque<DriftEvent>>,
    aggregates: Mutex<HashMap<DriftKey, DriftAggregate>>,
    inspect: Mutex<Option<InspectReport>>,
    inspect_acked: AtomicBool,
    unread: AtomicBool,
}

pub struct ProtocolDriftTracker {
    inner: Inner,
}

impl Default for ProtocolDriftTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl ProtocolDriftTracker {
    pub fn new() -> Self {
        Self {
            inner: Inner {
                events: Mutex::new(VecDeque::new()),
                aggregates: Mutex::new(HashMap::new()),
                inspect: Mutex::new(None),
                inspect_acked: AtomicBool::new(true),
                unread: AtomicBool::new(false),
            },
        }
    }

    pub fn record_fail_open(
        &self,
        kind: &str,
        endpoint: &str,
        error: &impl fmt::Display,
        request_id: Option<&str>,
    ) {
        self.record_fail_open_sample(kind, endpoint, error, request_id, None, None);
    }

    pub fn record_fail_open_sample(
        &self,
        kind: &str,
        endpoint: &str,
        error: &impl fmt::Display,
        request_id: Option<&str>,
        sample: Option<&[u8]>,
        sniffed_model_id: Option<&str>,
    ) {
        self.record(
            kind,
            endpoint,
            error.to_string(),
            request_id,
            sample,
            sniffed_model_id,
            DriftSeverity::FailOpen,
        );
    }

    pub fn record_degraded(
        &self,
        kind: &str,
        endpoint: &str,
        error: &impl fmt::Display,
        request_id: Option<&str>,
    ) {
        self.record(
            kind,
            endpoint,
            error.to_string(),
            request_id,
            None,
            None,
            DriftSeverity::Degraded,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        kind: &str,
        endpoint: &str,
        detail: String,
        request_id: Option<&str>,
        sample: Option<&[u8]>,
        sniffed_model_id: Option<&str>,
        severity: DriftSeverity,
    ) {
        let ts_ms = now_ms();
        let bucket = detail_bucket(&detail, request_id);
        let sample_hex = sample.map(sample_hex);
        let event = DriftEvent {
            id: uuid::Uuid::new_v4().to_string(),
            ts_ms,
            kind: kind.to_owned(),
            endpoint: endpoint.to_owned(),
            detail,
            request_id: request_id.map(str::to_owned),
            sample_b64_prefix: sample_hex.clone(),
            sniffed_model_id: sniffed_model_id.map(str::to_owned),
            severity,
        };
        {
            let mut events = self.inner.events.lock();
            events.push_back(event);
            while events.len() > MAX_EVENTS {
                events.pop_front();
            }
        }
        let key = DriftKey {
            kind: kind.to_owned(),
            endpoint: endpoint.to_owned(),
            detail: bucket.clone(),
        };
        {
            let mut aggregates = self.inner.aggregates.lock();
            if aggregates.len() >= MAX_AGGREGATES && !aggregates.contains_key(&key) {
                if let Some(evict) = aggregates
                    .iter()
                    .min_by_key(|(_, aggregate)| aggregate.last_ts_ms)
                    .map(|(existing, _)| existing.clone())
                {
                    aggregates.remove(&evict);
                }
            }
            let aggregate = aggregates.entry(key).or_insert_with(|| DriftAggregate {
                kind: kind.to_owned(),
                endpoint: endpoint.to_owned(),
                detail: bucket,
                count: 0,
                first_ts_ms: ts_ms,
                last_ts_ms: ts_ms,
                last_sample: None,
                acknowledged: false,
                severity,
            });
            aggregate.count += 1;
            aggregate.last_ts_ms = ts_ms;
            aggregate.last_sample = sample_hex;
            aggregate.acknowledged = false;
            aggregate.severity = severity;
        }
        if severity == DriftSeverity::FailOpen {
            self.inner.unread.store(true, Ordering::Relaxed);
        }
    }

    pub fn snapshot(&self) -> DriftSnapshot {
        let kinds = {
            let aggregates = self.inner.aggregates.lock();
            let mut kinds = aggregates.values().cloned().collect::<Vec<_>>();
            kinds.sort_by_key(|left| std::cmp::Reverse(left.last_ts_ms));
            kinds
        };
        let recent = {
            let events = self.inner.events.lock();
            events.iter().rev().take(20).cloned().collect::<Vec<_>>()
        };
        let inspect = self.inner.inspect.lock().clone();
        let fail_open_count = kinds
            .iter()
            .filter(|kind| kind.severity == DriftSeverity::FailOpen)
            .map(|kind| kind.count)
            .sum();
        let unread_fail_open = kinds
            .iter()
            .any(|kind| kind.severity == DriftSeverity::FailOpen && !kind.acknowledged);
        let inspect_drift = inspect.as_ref().is_some_and(|report| {
            report.drifted() && !self.inner.inspect_acked.load(Ordering::Relaxed)
        });
        let unread = unread_fail_open || inspect_drift;
        self.inner.unread.store(unread, Ordering::Relaxed);
        let status = if unread_fail_open {
            "fail_open"
        } else if inspect_drift {
            "inspect_drift"
        } else {
            "ok"
        };
        DriftSnapshot {
            status: status.into(),
            unread,
            fail_open_count,
            kinds,
            recent,
            inspect,
        }
    }

    pub fn acknowledge(&self, keys: Option<Vec<DriftKey>>) {
        {
            let mut aggregates = self.inner.aggregates.lock();
            match keys {
                Some(keys) if !keys.is_empty() => {
                    for key in keys {
                        if let Some(aggregate) = aggregates.get_mut(&key) {
                            aggregate.acknowledged = true;
                        } else if let Some(aggregate) = aggregates.values_mut().find(|item| {
                            item.kind == key.kind
                                && item.endpoint == key.endpoint
                                && (key.detail.is_empty() || item.detail == key.detail)
                        }) {
                            aggregate.acknowledged = true;
                        }
                    }
                }
                _ => {
                    for aggregate in aggregates.values_mut() {
                        aggregate.acknowledged = true;
                    }
                }
            }
        }
        self.inner.inspect_acked.store(true, Ordering::Relaxed);
        self.inner.unread.store(false, Ordering::Relaxed);
        let _ = self.snapshot();
    }

    pub fn clear(&self, keep_inspect: bool) {
        self.inner.events.lock().clear();
        self.inner.aggregates.lock().clear();
        self.inner.unread.store(false, Ordering::Relaxed);
        if !keep_inspect {
            *self.inner.inspect.lock() = None;
        }
        self.inner.inspect_acked.store(true, Ordering::Relaxed);
    }

    pub fn set_inspect(&self, report: InspectReport) {
        let drifted = report.drifted();
        *self.inner.inspect.lock() = Some(report);
        self.inner.inspect_acked.store(!drifted, Ordering::Relaxed);
        if drifted {
            self.inner.unread.store(true, Ordering::Relaxed);
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

fn detail_bucket(detail: &str, request_id: Option<&str>) -> String {
    let mut value = detail.to_owned();
    if let Some(request_id) = request_id.filter(|id| !id.is_empty()) {
        value = value.replace(request_id, "*");
    }
    let value = value.split_whitespace().collect::<Vec<_>>().join(" ");
    if value.chars().count() <= MAX_DETAIL_BUCKET {
        value
    } else {
        format!(
            "{}…",
            value.chars().take(MAX_DETAIL_BUCKET).collect::<String>()
        )
    }
}

fn sample_hex(bytes: &[u8]) -> String {
    hex::encode(&bytes[..bytes.len().min(MAX_SAMPLE_BYTES)])
}

pub fn mount_repair_command() -> String {
    "docker run --rm -v \"$HOME/.cursor-server:/root/.cursor-server:ro\" -e CURSOR_PROTOCOL_INSPECT_ROOT=/root/.cursor-server <cursor-byok-server-image>  或  CURSOR_PROTOCOL_INSPECT_ROOT=$HOME/.cursor-server".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregates_ack_and_clear() {
        let tracker = ProtocolDriftTracker::new();
        tracker.record_fail_open(
            "run_request_prost_decode",
            "/aiserver.v1.BidiService/BidiAppend",
            &"TLV sniffer failing open",
            Some("req-1"),
        );
        tracker.record_fail_open(
            "run_request_prost_decode",
            "/aiserver.v1.BidiService/BidiAppend",
            &"TLV sniffer failing open",
            Some("req-2"),
        );
        let snapshot = tracker.snapshot();
        assert_eq!(snapshot.status, "fail_open");
        assert!(snapshot.unread);
        assert_eq!(snapshot.fail_open_count, 2);
        assert_eq!(snapshot.kinds.len(), 1);
        assert_eq!(snapshot.kinds[0].count, 2);
        assert!(!snapshot.kinds[0].acknowledged);
        tracker.acknowledge(None);
        let snapshot = tracker.snapshot();
        assert_eq!(snapshot.status, "ok");
        assert!(!snapshot.unread);
        assert_eq!(snapshot.fail_open_count, 2);
        assert!(snapshot.kinds[0].acknowledged);
        tracker.clear(true);
        let snapshot = tracker.snapshot();
        assert_eq!(snapshot.fail_open_count, 0);
        assert!(snapshot.kinds.is_empty());
        assert!(snapshot.recent.is_empty());
    }

    #[test]
    fn degraded_does_not_raise_fail_open_banner() {
        let tracker = ProtocolDriftTracker::new();
        tracker.record_degraded(
            "catalog_upstream_unavailable",
            "/aiserver.v1.AiService/AvailableModels",
            &"upstream down",
            None,
        );
        let snapshot = tracker.snapshot();
        assert_eq!(snapshot.status, "ok");
        assert_eq!(snapshot.fail_open_count, 0);
        assert!(!snapshot.unread);
    }

    #[test]
    fn inspect_drift_lights_banner_until_ack() {
        let tracker = ProtocolDriftTracker::new();
        tracker.set_inspect(InspectReport {
            status: InspectStatus::Drift,
            client: None,
            bundles: Vec::new(),
            compared_at_ms: 1,
            rpc: InspectRpcDiff {
                missing: vec!["aiserver.v1.BidiService/BidiAppend".into()],
                added: Vec::new(),
                unchanged: 0,
            },
            fields: InspectFieldDiff::default(),
            repair_command: None,
            error: None,
        });
        let snapshot = tracker.snapshot();
        assert_eq!(snapshot.status, "inspect_drift");
        assert!(snapshot.unread);
        tracker.acknowledge(None);
        let snapshot = tracker.snapshot();
        assert_eq!(snapshot.status, "ok");
        assert!(!snapshot.unread);
        assert!(snapshot.inspect.is_some());
    }

    #[test]
    fn ring_buffer_evicts_oldest_events() {
        let tracker = ProtocolDriftTracker::new();
        for index in 0..(MAX_EVENTS + 10) {
            tracker.record_fail_open(
                "sse_request_id_decode",
                "/agent.v1.AgentService/RunSSE",
                &format!("decode {index}"),
                None,
            );
        }
        let snapshot = tracker.snapshot();
        assert_eq!(snapshot.recent.len(), 20);
        assert_eq!(snapshot.kinds.len(), MAX_AGGREGATES);
        assert_eq!(snapshot.fail_open_count, MAX_AGGREGATES as u64);
    }
}
