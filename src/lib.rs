//! Bounded, deterministic, observation-only event correlation engine.
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};

#[cfg(any(feature = "journal", feature = "transport"))]
pub mod capacity;
#[cfg(feature = "transport")]
pub mod capture_queue;
#[cfg(feature = "dashboard")]
pub mod collector;
#[cfg(feature = "dashboard")]
pub mod dashboard;
#[cfg(feature = "demo-lab")]
pub mod demo_lab;
pub mod evaluate;
pub mod health;
pub mod ingest;
#[cfg(all(feature = "dashboard", feature = "agent"))]
pub mod investigation_history;
#[cfg(feature = "agent")]
pub mod investigator;
#[cfg(feature = "journal")]
pub mod journal;
#[cfg(all(feature = "dashboard", feature = "agent"))]
pub mod operators;
#[cfg(feature = "journal")]
pub mod signed_policy;
pub mod signed_rules;
#[cfg(feature = "transport")]
pub mod spool;
#[cfg(all(feature = "dashboard", feature = "agent"))]
pub mod workflow;

const MAX_LABEL: usize = 256;
const MAX_SUMMARY: usize = 1024;
const MAX_WINDOW_SECONDS: i64 = 86_400;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub schema_version: u32,
    pub event_id: String,
    pub endpoint_id: String,
    pub source: String,
    pub timestamp_utc: DateTime<Utc>,
    pub event_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<health::HealthMetrics>,
}

impl Event {
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != 1
            || [
                &self.event_id,
                &self.endpoint_id,
                &self.source,
                &self.event_type,
            ]
            .iter()
            .any(|s| !valid_label(s))
        {
            return Err("evento inválido ou versão de schema não suportada".into());
        }
        if let Some(health) = &self.health {
            if self.source != "defender.agent" || self.event_type != "agent.heartbeat" {
                return Err("métricas de saúde fora de heartbeat".into());
            }
            health.validate()?;
        }
        Ok(())
    }
}

fn valid_label(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= MAX_LABEL && !s.chars().any(|c| c.is_control())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub version: String,
    pub severity: Severity,
    pub summary: String,
    pub event_type: String,
    #[serde(default)]
    pub required_event_types: Vec<String>,
    #[serde(default)]
    pub source: Option<String>,
    pub threshold: usize,
    pub window_seconds: i64,
    pub cooldown_seconds: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric_filter: Option<MetricFilter>,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MetricName {
    CpuBasisPoints,
    MemoryUsedBasisPoints,
    TaskCreationsPerSecond,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MetricFilter {
    pub metric: MetricName,
    pub at_least: u32,
}
impl MetricFilter {
    fn valid(&self) -> bool {
        self.at_least > 0
            && self.at_least
                <= match self.metric {
                    MetricName::TaskCreationsPerSecond => 1_000_000,
                    _ => 10_000,
                }
    }
    fn matches(&self, event: &Event) -> bool {
        let Some(h) = &event.health else {
            return false;
        };
        let actual = match self.metric {
            MetricName::CpuBasisPoints => h.cpu_basis_points.map(u32::from),
            MetricName::MemoryUsedBasisPoints => Some(
                ((u128::from(
                    h.memory_total_bytes
                        .saturating_sub(h.memory_available_bytes),
                ) * 10000)
                    / u128::from(h.memory_total_bytes.max(1))) as u32,
            ),
            MetricName::TaskCreationsPerSecond => h.task_creations_per_second,
        };
        actual.is_some_and(|value| value >= self.at_least)
    }
}

impl Rule {
    fn matches(&self, event: &Event) -> bool {
        self.source.as_ref().is_none_or(|s| s == &event.source)
            && (self.event_type == event.event_type
                || self.required_event_types.contains(&event.event_type))
            && self
                .metric_filter
                .as_ref()
                .is_none_or(|filter| filter.matches(event))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Alert {
    pub schema_version: u32,
    pub alert_id: String,
    pub endpoint_id: String,
    pub timestamp_utc: DateTime<Utc>,
    pub rule_id: String,
    pub rule_version: String,
    pub severity: Severity,
    pub summary: String,
    pub evidence_refs: Vec<String>,
    pub status: &'static str,
}

/// Explicit bounds: exhaustion is an error, never a silently dropped detection.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_rules: usize,
    pub max_endpoints: usize,
    pub max_seen: usize,
    pub max_states: usize,
    pub max_window_events: usize,
    pub max_total_window_events: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_rules: 128,
            max_endpoints: 256,
            max_seen: 20_000,
            max_states: 512,
            max_window_events: 2_048,
            max_total_window_events: 16_384,
        }
    }
}

#[derive(Default, Serialize, Deserialize)]
struct State {
    events: VecDeque<(DateTime<Utc>, String, String)>,
    last_alert: Option<DateTime<Utc>>,
}
impl State {
    fn prune(&mut self, now: DateTime<Utc>, rule: &Rule) {
        let window = Duration::seconds(rule.window_seconds);
        while self
            .events
            .front()
            .is_some_and(|(time, _, _)| now.signed_duration_since(*time) > window)
        {
            self.events.pop_front();
        }
        if self.last_alert.is_some_and(|time| {
            now.signed_duration_since(time) >= Duration::seconds(rule.cooldown_seconds)
        }) {
            self.last_alert = None;
        }
    }
    fn empty(&self) -> bool {
        self.events.is_empty() && self.last_alert.is_none()
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default)]
pub struct Metrics {
    pub processed: u64,
    pub duplicates: u64,
    pub alerts: u64,
    pub rejected: u64,
    pub seen_entries: usize,
    pub active_states: usize,
    pub window_events: usize,
}

/// Versioned, bounded state for atomic journal recovery. Private persistence format.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DetectorSnapshot {
    version: u32,
    watermarks: Vec<(String, DateTime<Utc>)>,
    seen: Vec<Event>,
    states: Vec<(usize, String, State)>,
    metrics: Metrics,
}
const MAX_SNAPSHOT_BYTES: usize = 32 * 1024 * 1024;
pub struct Detector {
    rules: Vec<Rule>,
    states: HashMap<(usize, String), State>,
    seen: HashMap<(String, String), Event>,
    seen_order: HashMap<String, VecDeque<(DateTime<Utc>, String)>>,
    watermarks: HashMap<String, DateTime<Utc>>,
    horizon: Duration,
    limits: Limits,
    metrics: Metrics,
}

impl Detector {
    pub fn new(rules: Vec<Rule>) -> Result<Self, String> {
        Self::with_limits(rules, Limits::default())
    }
    pub fn with_limits(rules: Vec<Rule>, limits: Limits) -> Result<Self, String> {
        let mut ids = HashSet::new();
        if rules.is_empty()
            || rules.len() > limits.max_rules
            || limits.max_endpoints == 0
            || limits.max_seen == 0
            || limits.max_states == 0
            || limits.max_window_events == 0
            || limits.max_total_window_events == 0
        {
            return Err("número de regras ou limites inválidos".into());
        }
        for rule in &rules {
            let unique_kinds: HashSet<_> = rule.required_event_types.iter().collect();
            if !valid_label(&rule.id)
                || !valid_label(&rule.version)
                || !valid_label(&rule.event_type)
                || rule.summary.trim().is_empty()
                || rule.summary.len() > MAX_SUMMARY
                || rule.source.as_ref().is_some_and(|s| !valid_label(s))
                || rule.required_event_types.len() > 16
                || unique_kinds.len() != rule.required_event_types.len()
                || rule
                    .required_event_types
                    .iter()
                    .any(|s| !valid_label(s) || s == &rule.event_type)
                || rule.threshold == 0
                || rule.threshold > limits.max_window_events
                || rule.threshold > limits.max_total_window_events
                || rule.window_seconds <= 0
                || rule.window_seconds > MAX_WINDOW_SECONDS
                || rule.cooldown_seconds < 0
                || rule.cooldown_seconds > MAX_WINDOW_SECONDS
                || rule.metric_filter.as_ref().is_some_and(|f| {
                    !f.valid()
                        || rule.event_type != "agent.heartbeat"
                        || rule.source.as_deref() != Some("defender.agent")
                        || !rule.required_event_types.is_empty()
                })
            {
                return Err(format!("regra inválida: {}", rule.id));
            }
            if !ids.insert(&rule.id) {
                return Err(format!("identificador de regra duplicado: {}", rule.id));
            }
        }
        let horizon = Duration::seconds(
            rules
                .iter()
                .map(|r| r.window_seconds.max(r.cooldown_seconds))
                .max()
                .unwrap_or(1),
        );
        Ok(Self {
            rules,
            states: HashMap::new(),
            seen: HashMap::new(),
            seen_order: HashMap::new(),
            watermarks: HashMap::new(),
            horizon,
            limits,
            metrics: Metrics::default(),
        })
    }
    pub fn snapshot_json(&self) -> Result<String, String> {
        let mut seen = Vec::new();
        for (endpoint, queue) in &self.seen_order {
            for (_, id) in queue {
                seen.push(
                    self.seen
                        .get(&(endpoint.clone(), id.clone()))
                        .cloned()
                        .ok_or("estado de deduplicação inconsistente")?,
                );
            }
        }
        let states = self
            .states
            .iter()
            .map(|((i, endpoint), state)| {
                (
                    *i,
                    endpoint.clone(),
                    State {
                        events: state.events.clone(),
                        last_alert: state.last_alert,
                    },
                )
            })
            .collect();
        let snapshot = DetectorSnapshot {
            version: 2,
            watermarks: self
                .watermarks
                .iter()
                .map(|(e, t)| (e.clone(), *t))
                .collect(),
            seen,
            states,
            metrics: self.metrics(),
        };
        let json = serde_json::to_string(&snapshot).map_err(|e| e.to_string())?;
        if json.len() > MAX_SNAPSHOT_BYTES {
            return Err("snapshot excede limite".into());
        }
        Ok(json)
    }
    pub fn restore_json(rules: Vec<Rule>, json: &str) -> Result<Self, String> {
        if json.len() > MAX_SNAPSHOT_BYTES {
            return Err("snapshot excede limite".into());
        }
        let snapshot: DetectorSnapshot =
            serde_json::from_str(json).map_err(|e| format!("snapshot inválido: {e}"))?;
        if snapshot.version != 2 {
            return Err("versão do snapshot não suportada".into());
        }
        let mut d = Self::new(rules)?;
        if snapshot.seen.len() > d.limits.max_seen || snapshot.states.len() > d.limits.max_states {
            return Err("snapshot excede limites de recursos".into());
        }
        if snapshot.watermarks.len() > d.limits.max_endpoints {
            return Err("limite de endpoints no snapshot".into());
        }
        for (endpoint, now) in snapshot.watermarks {
            if !valid_label(&endpoint) || d.watermarks.insert(endpoint, now).is_some() {
                return Err("watermark de endpoint inválido ou duplicado".into());
            }
        }
        d.metrics = snapshot.metrics;
        for event in snapshot.seen {
            event.validate()?;
            let now = *d
                .watermarks
                .get(&event.endpoint_id)
                .ok_or("evento sem watermark")?;
            let order = d.seen_order.entry(event.endpoint_id.clone()).or_default();
            if event.timestamp_utc > now
                || order.back().is_some_and(|(t, _)| event.timestamp_utc < *t)
                || now.signed_duration_since(event.timestamp_utc) > d.horizon
            {
                return Err("ordenação/idade do snapshot inválida".into());
            }
            let key = (event.endpoint_id.clone(), event.event_id.clone());
            if d.seen.insert(key, event.clone()).is_some() {
                return Err("ID repetido no snapshot".into());
            }
            order.push_back((event.timestamp_utc, event.event_id.clone()));
        }
        for (endpoint, now) in &d.watermarks {
            if d.seen_order
                .get(endpoint)
                .and_then(|q| q.back())
                .map(|(t, _)| t)
                != Some(now)
            {
                return Err(
                    "watermark do snapshot não corresponde ao último evento do endpoint".into(),
                );
            }
        }
        let mut total = 0usize;
        for (i, endpoint, state) in snapshot.states {
            let now = *d.watermarks.get(&endpoint).ok_or("estado sem watermark")?;
            let Some(rule) = d.rules.get(i) else {
                return Err("regra do snapshot desconhecida".into());
            };
            if !valid_label(&endpoint)
                || state.events.len() > d.limits.max_window_events
                || state.empty()
            {
                return Err("estado de janela inválido".into());
            }
            total = total.saturating_add(state.events.len());
            if total > d.limits.max_total_window_events {
                return Err("limite global do snapshot".into());
            }
            let mut last = None;
            let mut unique = HashSet::new();
            for (time, id, kind) in &state.events {
                let event = d
                    .seen
                    .get(&(endpoint.clone(), id.clone()))
                    .ok_or("evidência do snapshot ausente")?;
                if *time != event.timestamp_utc
                    || kind != &event.event_type
                    || !rule.matches(event)
                    || *time > now
                    || now.signed_duration_since(*time) > Duration::seconds(rule.window_seconds)
                    || last.is_some_and(|t| *time < t)
                    || !unique.insert(id)
                {
                    return Err("evidência de janela inválida".into());
                }
                last = Some(*time);
            }
            if state.last_alert.is_some_and(|t| {
                t > now || now.signed_duration_since(t) > Duration::seconds(rule.cooldown_seconds)
            }) {
                return Err("cooldown do snapshot inválido".into());
            }
            if d.states.insert((i, endpoint), state).is_some() {
                return Err("estado duplicado no snapshot".into());
            }
        }
        if d.metrics.processed < d.seen.len() as u64
            || d.metrics.seen_entries != d.seen.len()
            || d.metrics.active_states != d.states.len()
            || d.metrics.window_events != total
        {
            return Err("métricas do snapshot inconsistentes".into());
        }
        Ok(d)
    }
    pub fn metrics(&self) -> Metrics {
        Metrics {
            seen_entries: self.seen.len(),
            active_states: self.states.len(),
            window_events: self.states.values().map(|s| s.events.len()).sum(),
            ..self.metrics
        }
    }
    pub fn process(&mut self, event: Event) -> Result<Vec<Alert>, String> {
        let result = self.process_inner(event);
        if result.is_err() {
            self.metrics.rejected = self.metrics.rejected.saturating_add(1);
        }
        result
    }
    fn process_inner(&mut self, event: Event) -> Result<Vec<Alert>, String> {
        event.validate()?;
        let key = (event.endpoint_id.clone(), event.event_id.clone());
        // A retransmission must not move the clock or be counted twice.
        if let Some(previous) = self.seen.get(&key) {
            if previous != &event {
                return Err("identificador de evento reutilizado com conteúdo diferente".into());
            }
            self.metrics.duplicates = self.metrics.duplicates.saturating_add(1);
            return Ok(vec![]);
        }
        let now = event.timestamp_utc;
        let endpoint = &event.endpoint_id;
        if self
            .watermarks
            .get(endpoint)
            .is_some_and(|last| now < *last)
        {
            return Err("eventos fora de ordem cronológica no mesmo endpoint".into());
        }
        if !self.watermarks.contains_key(endpoint)
            && self.watermarks.len() >= self.limits.max_endpoints
        {
            return Err("limite de endpoints atingido; recolha degradada".into());
        }

        // Compute prospective capacity without mutating state; a rejected record
        // must not advance the watermark or discard previously committed state.
        let expired_seen = self
            .seen_order
            .get(endpoint)
            .into_iter()
            .flatten()
            .take_while(|(time, _)| now.signed_duration_since(*time) > self.horizon)
            .count();
        if self.seen.len() - expired_seen >= self.limits.max_seen {
            return Err("limite de deduplicação atingido; recolha degradada".into());
        }
        let matching: Vec<usize> = self
            .rules
            .iter()
            .enumerate()
            .filter_map(|(i, r)| r.matches(&event).then_some(i))
            .collect();
        let live_state = |index: usize, state: &State| {
            let r = &self.rules[index];
            state.events.back().is_some_and(|(t, _, _)| {
                now.signed_duration_since(*t) <= Duration::seconds(r.window_seconds)
            }) || state.last_alert.is_some_and(|t| {
                now.signed_duration_since(t) < Duration::seconds(r.cooldown_seconds)
            })
        };
        let active = self
            .states
            .iter()
            .filter(|((i, e), s)| e != endpoint || live_state(*i, s))
            .count();
        let new_states = matching
            .iter()
            .filter(|i| {
                self.states
                    .get(&(**i, event.endpoint_id.clone()))
                    .is_none_or(|s| !live_state(**i, s))
            })
            .count();
        if active + new_states > self.limits.max_states {
            return Err("limite de estados de correlação atingido; recolha degradada".into());
        }
        let total_live: usize = self
            .states
            .iter()
            .map(|((i, e), s)| {
                if e != endpoint {
                    return s.events.len();
                }
                let window = Duration::seconds(self.rules[*i].window_seconds);
                s.events
                    .iter()
                    .rev()
                    .take_while(|(t, _, _)| now.signed_duration_since(*t) <= window)
                    .count()
            })
            .sum();
        if total_live.saturating_add(matching.len()) > self.limits.max_total_window_events {
            return Err(
                "limite global de eventos de correlação atingido; recolha degradada".into(),
            );
        }
        for &i in &matching {
            if let Some(state) = self.states.get(&(i, event.endpoint_id.clone())) {
                let live_events = state
                    .events
                    .iter()
                    .rev()
                    .take_while(|(t, _, _)| {
                        now.signed_duration_since(*t)
                            <= Duration::seconds(self.rules[i].window_seconds)
                    })
                    .count();
                if live_events >= self.limits.max_window_events {
                    return Err("limite de eventos da janela atingido; recolha degradada".into());
                }
            }
        }
        let order = self.seen_order.entry(endpoint.clone()).or_default();
        for _ in 0..expired_seen {
            if let Some((_, id)) = order.pop_front() {
                self.seen.remove(&(endpoint.clone(), id));
            }
        }
        self.states.retain(|(i, e), state| {
            if e == endpoint {
                state.prune(now, &self.rules[*i]);
            }
            !state.empty()
        });
        self.watermarks.insert(endpoint.clone(), now);
        order.push_back((now, event.event_id.clone()));
        self.seen.insert(key, event.clone());
        self.metrics.processed = self.metrics.processed.saturating_add(1);
        let mut alerts = Vec::new();
        for index in matching {
            let rule = &self.rules[index];
            let state = self
                .states
                .entry((index, event.endpoint_id.clone()))
                .or_default();
            state
                .events
                .push_back((now, event.event_id.clone(), event.event_type.clone()));
            let all_signals = std::iter::once(&rule.event_type)
                .chain(&rule.required_event_types)
                .all(|kind| state.events.iter().any(|(_, _, t)| t == kind));
            if state.events.len() >= rule.threshold && all_signals && state.last_alert.is_none() {
                let alert_id = serde_json::to_string(&[
                    &rule.id,
                    &rule.version,
                    &event.endpoint_id,
                    &event.event_id,
                ])
                .expect("strings são serializáveis");
                alerts.push(Alert {
                    schema_version: 1,
                    alert_id,
                    endpoint_id: event.endpoint_id.clone(),
                    timestamp_utc: now,
                    rule_id: rule.id.clone(),
                    rule_version: rule.version.clone(),
                    severity: rule.severity.clone(),
                    summary: rule.summary.clone(),
                    evidence_refs: state.events.iter().map(|(_, id, _)| id.clone()).collect(),
                    status: "needs_investigation",
                });
                state.last_alert = Some(now);
                state.events.clear();
            }
        }
        self.metrics.alerts = self.metrics.alerts.saturating_add(alerts.len() as u64);
        Ok(alerts)
    }
}
