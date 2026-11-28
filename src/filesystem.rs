use crate::{
    detection::severity_for_filesystem_path,
    event::{EventKind, SecurityEvent},
};
use anyhow::{Context, Result};
use notify::{
    Config, Event, EventKind as NotifyEventKind, RecommendedWatcher, RecursiveMode, Watcher,
};
use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc::{self, Receiver, SyncSender},
        Arc,
    },
};

/// Most watcher notifications that are queued, and drained per scan.
///
/// The watcher thread runs independently of the polling loop, so an unbounded queue lets a
/// burst of file activity (a build, `npm install`, or deliberate churn) grow memory without
/// limit between scans. Beyond this bound notifications are dropped and counted, and the
/// next drain reports the loss as a single high-severity event.
const MAX_QUEUED_NOTIFICATIONS: usize = 20_000;

pub struct FilesystemMonitor {
    _watcher: RecommendedWatcher,
    receiver: Receiver<notify::Result<Event>>,
    dropped: Arc<AtomicU64>,
}

impl FilesystemMonitor {
    pub fn new(paths: &[String], recursive: bool) -> Result<Self> {
        let (sender, receiver) = mpsc::sync_channel(MAX_QUEUED_NOTIFICATIONS);
        let dropped = Arc::new(AtomicU64::new(0));
        let dropped_by_watcher = Arc::clone(&dropped);
        let mut watcher = RecommendedWatcher::new(
            move |result: notify::Result<Event>| {
                queue_notification(&sender, &dropped_by_watcher, result)
            },
            Config::default(),
        )
        .context("failed to create filesystem watcher")?;

        let mode = if recursive {
            RecursiveMode::Recursive
        } else {
            RecursiveMode::NonRecursive
        };

        for path in paths {
            watcher
                .watch(Path::new(path), mode)
                .with_context(|| format!("failed to watch filesystem path {path}"))?;
        }

        Ok(Self {
            _watcher: watcher,
            receiver,
            dropped,
        })
    }

    pub fn drain_events(&self) -> Vec<SecurityEvent> {
        let mut events = Vec::new();
        for _ in 0..MAX_QUEUED_NOTIFICATIONS {
            let Ok(result) = self.receiver.try_recv() else {
                break;
            };
            match result {
                Ok(event) => events.extend(event_to_security_events(event)),
                Err(error) => events.push(SecurityEvent::new(
                    EventKind::MonitorStatus,
                    crate::event::Severity::Low,
                    "filesystem",
                    format!("filesystem watcher error: {error}"),
                )),
            }
        }
        let dropped = self.dropped.swap(0, Ordering::Relaxed);
        if dropped > 0 {
            events.push(overflow_event(dropped));
        }
        events
    }
}

fn queue_notification(
    sender: &SyncSender<notify::Result<Event>>,
    dropped: &AtomicU64,
    result: notify::Result<Event>,
) {
    if sender.try_send(result).is_err() {
        dropped.fetch_add(1, Ordering::Relaxed);
    }
}

fn overflow_event(dropped: u64) -> SecurityEvent {
    SecurityEvent::new(
        EventKind::MonitorStatus,
        crate::event::Severity::High,
        "filesystem",
        format!(
            "filesystem event queue overflowed: {dropped} notifications dropped; \
             activity in watched paths during the burst may be missing"
        ),
    )
    .with_detail("dropped_notifications", dropped)
}

pub fn event_to_security_events(event: Event) -> Vec<SecurityEvent> {
    let kind = match event.kind {
        NotifyEventKind::Create(_) => EventKind::FileCreated,
        NotifyEventKind::Modify(_) => EventKind::FileModified,
        NotifyEventKind::Remove(_) => EventKind::FileRemoved,
        _ => EventKind::FileOther,
    };

    event
        .paths
        .into_iter()
        .map(|path| event_for_path(kind.clone(), path))
        .collect()
}

fn event_for_path(kind: EventKind, path: PathBuf) -> SecurityEvent {
    SecurityEvent::new(
        kind,
        severity_for_filesystem_path(&path),
        "filesystem",
        format!("filesystem event for {}", path.display()),
    )
    .with_detail("path", path.to_string_lossy().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use notify::event::CreateKind;

    fn created(path: &str) -> notify::Result<Event> {
        Ok(Event::new(NotifyEventKind::Create(CreateKind::File)).add_path(PathBuf::from(path)))
    }

    /// A monitor fed by hand, so the tests do not depend on inotify timing.
    fn hand_fed(capacity: usize) -> (FilesystemMonitor, SyncSender<notify::Result<Event>>) {
        let (sender, receiver) = mpsc::sync_channel(capacity);
        let watcher = RecommendedWatcher::new(|_: notify::Result<Event>| {}, Config::default())
            .expect("watcher");
        let monitor = FilesystemMonitor {
            _watcher: watcher,
            receiver,
            dropped: Arc::new(AtomicU64::new(0)),
        };
        (monitor, sender)
    }

    #[test]
    fn notifications_that_do_not_fit_are_counted_not_queued() {
        let (monitor, sender) = hand_fed(2);
        for index in 0..5 {
            queue_notification(
                &sender,
                &monitor.dropped,
                created(&format!("/tmp/f{index}")),
            );
        }
        assert_eq!(monitor.dropped.load(Ordering::Relaxed), 3);
        assert_eq!(monitor.receiver.try_iter().count(), 2);
    }

    #[test]
    fn overflow_is_reported_once_as_a_high_severity_event() {
        let (monitor, sender) = hand_fed(2);
        for index in 0..5 {
            queue_notification(
                &sender,
                &monitor.dropped,
                created(&format!("/tmp/f{index}")),
            );
        }

        let events = monitor.drain_events();
        let overflow: Vec<_> = events
            .iter()
            .filter(|event| event.kind == EventKind::MonitorStatus)
            .collect();
        assert_eq!(
            events.len(),
            3,
            "two queued file events plus one overflow event"
        );
        assert_eq!(overflow.len(), 1);
        assert_eq!(overflow[0].severity, crate::event::Severity::High);
        assert_eq!(overflow[0].details["dropped_notifications"], 3);

        assert!(monitor.drain_events().is_empty(), "the counter must reset");
    }

    #[test]
    fn a_drain_handles_a_bounded_number_of_notifications() {
        let (monitor, sender) = hand_fed(MAX_QUEUED_NOTIFICATIONS + 10);
        for index in 0..(MAX_QUEUED_NOTIFICATIONS + 10) {
            queue_notification(
                &sender,
                &monitor.dropped,
                created(&format!("/tmp/f{index}")),
            );
        }
        assert_eq!(monitor.drain_events().len(), MAX_QUEUED_NOTIFICATIONS);
        assert_eq!(monitor.drain_events().len(), 10);
    }
}
