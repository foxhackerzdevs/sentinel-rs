use crate::event::{EventKind, SecurityEvent, Severity};
use chrono::{DateTime, Duration, Utc};
use serde_json::Value;
use std::{
    collections::{hash_map::DefaultHasher, HashMap, HashSet, VecDeque},
    hash::{Hash, Hasher},
    time::Duration as StdDuration,
};

/// Upper bound on retained history per queue. The window is time-bounded, but a burst of
/// events (for example a flood of file creations) must not be able to grow it without limit.
const MAX_RETAINED_EVENTS: usize = 50_000;

#[derive(Debug)]
pub struct CorrelationState {
    window: Duration,
    /// File events. Kept apart from the rest because a flood is almost always file events,
    /// and a flood must only ever evict older file events, never the process/network history.
    files: VecDeque<SecurityEvent>,
    /// Process and network events.
    recent: VecDeque<SecurityEvent>,
    emitted: HashSet<String>,
}

impl CorrelationState {
    pub fn new(window: StdDuration) -> Self {
        let window = Duration::from_std(window).unwrap_or_else(|_| Duration::seconds(300));
        Self {
            window,
            files: VecDeque::new(),
            recent: VecDeque::new(),
            emitted: HashSet::new(),
        }
    }

    /// Record a batch of events and return every correlation they newly complete.
    ///
    /// Correlation runs once per batch in a single linear pass. Running it per event made
    /// the cost quadratic in the batch size, so a burst of file events could stall the
    /// monitor for minutes.
    pub fn observe(&mut self, events: &[SecurityEvent]) -> Vec<SecurityEvent> {
        if events.is_empty() {
            return Vec::new();
        }
        for event in events {
            self.expire(event.timestamp);
            let queue = match event.kind {
                EventKind::FileCreated | EventKind::FileModified => &mut self.files,
                EventKind::ProcessStart
                | EventKind::FirstSeenProcess
                | EventKind::ListeningSocket
                | EventKind::FirstSeenListener
                | EventKind::FirstSeenConnection
                | EventKind::ProcessNetworkBehaviorChanged => &mut self.recent,
                _ => continue,
            };
            queue.push_back(event.clone());
            if queue.len() > MAX_RETAINED_EVENTS {
                queue.pop_front();
            }
        }
        self.correlate_window()
    }

    fn expire(&mut self, now: DateTime<Utc>) {
        let window = self.window;
        for queue in [&mut self.files, &mut self.recent] {
            while queue
                .front()
                .is_some_and(|event| now - event.timestamp > window)
            {
                queue.pop_front();
            }
        }
    }

    fn correlate_window(&mut self) -> Vec<SecurityEvent> {
        // First file event and first network event per executable identity, in window order.
        let mut file_events: HashMap<String, &SecurityEvent> = HashMap::new();
        for event in &self.files {
            if let Some(identity) =
                detail_string(event, "path").and_then(|path| normalize_process_identity(&path))
            {
                file_events.entry(identity).or_insert(event);
            }
        }
        let mut network_events: HashMap<String, &SecurityEvent> = HashMap::new();
        for event in &self.recent {
            if matches!(
                event.kind,
                EventKind::ListeningSocket
                    | EventKind::FirstSeenListener
                    | EventKind::FirstSeenConnection
                    | EventKind::ProcessNetworkBehaviorChanged
            ) {
                if let Some(identity) = detail_string(event, "process_exe")
                    .and_then(|exe| normalize_process_identity(&exe))
                {
                    network_events.entry(identity).or_insert(event);
                }
            }
        }

        let mut correlated = Vec::new();
        for process_event in &self.recent {
            if !matches!(
                process_event.kind,
                EventKind::ProcessStart | EventKind::FirstSeenProcess
            ) {
                continue;
            }
            let Some(executable) = detail_string(process_event, "exe")
                .and_then(|exe| normalize_process_identity(&exe))
            else {
                continue;
            };
            let (Some(file_event), Some(network_event)) = (
                file_events.get(&executable),
                network_events.get(&executable),
            ) else {
                continue;
            };

            let key = format!(
                "{executable}:{}:{}",
                file_event.kind_as_key(),
                network_event.kind_as_key()
            );
            // An already-reported sequence must not hide the others: keep looking.
            if !self.emitted.insert(key.clone()) {
                continue;
            }

            let mut event = SecurityEvent::new(
                EventKind::CorrelatedActivity,
                Severity::High,
                "correlation",
                format!("correlated filesystem, process, and network activity for {executable}"),
            )
            .with_detail("correlation_id", correlation_id(&key))
            .with_detail("executable", &executable)
            .with_detail("file_event", file_event.kind_as_key())
            .with_detail("process_event", process_event.kind_as_key())
            .with_detail("network_event", network_event.kind_as_key());

            if let Some(path) = file_event.details.get("path").cloned() {
                event = event.with_detail("path", path);
            }
            if let Some(remote_address) = network_event.details.get("remote_address").cloned() {
                event = event.with_detail("remote_address", remote_address);
            }
            if let Some(remote_port) = network_event.details.get("remote_port").cloned() {
                event = event.with_detail("remote_port", remote_port);
            }
            correlated.push(event);
        }
        correlated
    }
}

fn detail_string(event: &SecurityEvent, key: &str) -> Option<String> {
    event
        .details
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
}

fn normalize_process_identity(value: &str) -> Option<String> {
    let value = value.trim();
    let value = value.strip_suffix(" (deleted)").unwrap_or(value).trim();
    (!value.is_empty()).then(|| value.to_owned())
}

fn correlation_id(key: &str) -> String {
    let mut hasher = DefaultHasher::new();
    key.hash(&mut hasher);
    format!("corr-{:016x}", hasher.finish())
}

trait EventKindKey {
    fn kind_as_key(&self) -> &'static str;
}

impl EventKindKey for SecurityEvent {
    fn kind_as_key(&self) -> &'static str {
        match self.kind {
            EventKind::FileCreated => "file_created",
            EventKind::FileModified => "file_modified",
            EventKind::ProcessStart => "process_start",
            EventKind::FirstSeenProcess => "first_seen_process",
            EventKind::ListeningSocket => "listening_socket",
            EventKind::FirstSeenListener => "first_seen_listener",
            EventKind::FirstSeenConnection => "first_seen_connection",
            EventKind::ProcessNetworkBehaviorChanged => "process_network_behavior_changed",
            _ => "other",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::CorrelationState;
    use crate::event::{EventKind, SecurityEvent, Severity};
    use std::time::Duration;

    fn file(path: &str) -> SecurityEvent {
        SecurityEvent::new(
            EventKind::FileCreated,
            Severity::Low,
            "filesystem",
            "created",
        )
        .with_detail("path", path)
    }

    fn process(exe: &str) -> SecurityEvent {
        SecurityEvent::new(EventKind::ProcessStart, Severity::Low, "process", "started")
            .with_detail("exe", exe)
    }

    fn network(exe: &str) -> SecurityEvent {
        SecurityEvent::new(
            EventKind::FirstSeenConnection,
            Severity::Medium,
            "behavior",
            "connection",
        )
        .with_detail("process_exe", exe)
        .with_detail("remote_address", "203.0.113.10")
        .with_detail("remote_port", 4444)
    }

    #[test]
    fn correlates_deleted_process_with_original_file_path() {
        let mut state = CorrelationState::new(Duration::from_secs(300));
        let events = [
            file("/tmp/payload"),
            process("/tmp/payload (deleted)"),
            network("/tmp/payload (deleted)"),
        ];

        assert_eq!(state.observe(&events).len(), 1);
    }

    #[test]
    fn expires_events_outside_the_correlation_window() {
        use chrono::{Duration as ChronoDuration, Utc};

        let mut state = CorrelationState::new(Duration::from_secs(5));
        let mut old_file = file("/tmp/payload");
        old_file.timestamp = Utc::now() - ChronoDuration::seconds(10);

        assert!(state
            .observe(&[old_file, process("/tmp/payload"), network("/tmp/payload")])
            .is_empty());
    }

    #[test]
    fn correlates_file_process_and_network_sequence() {
        let mut state = CorrelationState::new(Duration::from_secs(300));
        let events = [
            file("/tmp/payload"),
            process("/tmp/payload"),
            network("/tmp/payload"),
        ];
        let correlated = state.observe(&events);

        assert_eq!(correlated.len(), 1);
        assert_eq!(correlated[0].kind, EventKind::CorrelatedActivity);
        assert_eq!(correlated[0].severity, Severity::High);
        assert_eq!(correlated[0].details["remote_port"], 4444);
    }

    #[test]
    fn correlates_when_filesystem_event_arrives_last() {
        let mut state = CorrelationState::new(Duration::from_secs(300));
        let events = [
            process("/tmp/payload"),
            network("/tmp/payload"),
            file("/tmp/payload"),
        ];

        let correlated = state.observe(&events);

        assert_eq!(correlated.len(), 1);
        assert_eq!(correlated[0].details["path"], "/tmp/payload");
    }

    #[test]
    fn deduplicates_repeated_sequences() {
        let mut state = CorrelationState::new(Duration::from_secs(300));
        let events = [
            file("/tmp/payload"),
            process("/tmp/payload"),
            network("/tmp/payload"),
        ];

        assert_eq!(state.observe(&events).len(), 1);
        assert!(state.observe(&events).is_empty());
    }

    #[test]
    fn a_new_sequence_is_not_shadowed_by_an_already_reported_one() {
        let mut state = CorrelationState::new(Duration::from_secs(300));
        let first = [file("/tmp/a"), process("/tmp/a"), network("/tmp/a")];
        assert_eq!(state.observe(&first).len(), 1);

        let second = [file("/tmp/b"), process("/tmp/b"), network("/tmp/b")];
        let correlated = state.observe(&second);

        assert_eq!(
            correlated.len(),
            1,
            "second executable was shadowed by the first"
        );
        assert_eq!(correlated[0].details["executable"], "/tmp/b");
    }

    #[test]
    fn a_flood_of_file_events_is_handled_in_bounded_time_and_still_correlates() {
        use std::time::Instant;

        let mut state = CorrelationState::new(Duration::from_secs(300));
        let mut events = vec![file("/tmp/payload")];
        events.extend((0..30_000).map(|i| file(&format!("/tmp/flood/{i}"))));
        events.push(process("/tmp/payload"));
        events.push(network("/tmp/payload"));

        let started = Instant::now();
        let correlated = state.observe(&events);

        assert_eq!(correlated.len(), 1);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "processing {} events took {:?}",
            events.len(),
            started.elapsed()
        );
    }

    #[test]
    fn retained_history_is_bounded() {
        let mut state = CorrelationState::new(Duration::from_secs(300));
        let events: Vec<_> = (0..(super::MAX_RETAINED_EVENTS + 5_000))
            .map(|i| file(&format!("/tmp/flood/{i}")))
            .collect();

        state.observe(&events);

        assert_eq!(state.files.len(), super::MAX_RETAINED_EVENTS);
    }

    #[test]
    fn a_file_flood_does_not_evict_process_and_network_history() {
        let mut state = CorrelationState::new(Duration::from_secs(300));
        assert!(state
            .observe(&[process("/tmp/payload"), network("/tmp/payload")])
            .is_empty());

        let flood: Vec<_> = (0..(super::MAX_RETAINED_EVENTS + 5_000))
            .map(|i| file(&format!("/tmp/flood/{i}")))
            .collect();
        assert!(state.observe(&flood).is_empty());

        let correlated = state.observe(&[file("/tmp/payload")]);
        assert_eq!(correlated.len(), 1);
        assert_eq!(correlated[0].details["executable"], "/tmp/payload");
    }
}
