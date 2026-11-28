# Release Notes

## v0.5.2 - Daemon Robustness

This maintenance release fixes failures found by running the daemon under
hostile and unusual conditions. It does not change the detection-only model.

### Fixed

- Startup no longer fails on hosts without `/proc/net/tcp6` or
  `/proc/net/udp6` (IPv6 disabled at the kernel level). A missing IPv6 table is
  treated as having no sockets; a missing IPv4 table is still an error.
- `SIGTERM` and `SIGHUP` now shut the daemon down cleanly like `Ctrl-C`,
  including the stop status event. Previously `systemctl stop` killed it
  without one.
- A long `interval_seconds` no longer delays shutdown until the interval ends.
  The polling sleep wakes every 200 ms to check for a stop request, and an
  interval too large to represent as a deadline no longer risks overflow.
- Correlation runs once per batch in a single pass instead of once per event.
  A burst of file events (about 10,000 files) previously made a scan take tens
  of seconds to minutes, during which no telemetry was collected and the daemon
  ignored shutdown signals.
- A correlation that was already reported no longer hides a new, different one
  while the first is still inside the correlation window.
- The filesystem watcher queue is bounded (20,000 notifications queued and
  handled per scan). Overflow is reported as one high-severity `monitor_status`
  event. Correlation history is bounded at 50,000 events per queue, and only
  the event kinds correlation reads are retained.

### Tests

- Missing IPv6 tables, and a missing IPv4 table still failing.
- Interruptible sleep, including an unrepresentable interval.
- Correlation: an already-reported sequence does not shadow a new one, a
  30,000-event flood is processed within a time bound, retained history is
  bounded, and a file flood does not evict process and network history.
- Filesystem queue overflow counting, one-time reporting and bounded drains.

## v0.5.1 - Correlation and Behavior Hardening

This maintenance release hardens the v0.5 behavioral pipeline without adding
response actions or changing the detection-only model.

### Fixed

- Behavioral anomaly detection no longer depends on persistent baseline
  storage being enabled.
- Behavioral detection continues when process or listener snapshots are
  unavailable.
- Correlation evaluates the accumulated window for every event ordering.
- Deleted executable identities are normalized for correlation matching.
- Correlation events expire outside the configured window.

### Tests

- Runtime behavioral deduplication without a persistent baseline.
- Deleted executable correlation.
- Correlation-window expiration.
- Existing cross-domain ordering and deduplication coverage.

## v0.5.0 - Cross-Domain Security Correlation

This release adds bounded, stateful correlation across filesystem, process,
and network observations while preserving sentinel-rs's read-only model.

### Added

- Configurable correlation windows.
- Filesystem, process, and network sequence correlation.
- Structured `correlated_activity` events.
- Deterministic correlation IDs.
- Deduplication of repeated activity sequences.
- Synthetic attack-sequence correlation tests.

### Safety

Correlation identifies suspicious sequences of legitimate observations. It
does not claim that an individual observation is malware and does not
terminate processes, modify firewall or routing rules, quarantine files, or
change permissions.

### Limitations

- Correlation is bounded to the configured in-memory time window.
- File-to-process matching uses exact executable paths.
- Correlation depends on `/proc` visibility and filesystem watcher delivery.
- Historical event storage and analytics remain outside this release.

## v0.4.0 - Process-Network Behavioral Correlation

This release adds compact, stateful behavioral correlation between processes
and outbound network connections.

### Added

- Outbound TCP and UDP connection tracking from `/proc/net`.
- Process attribution through `/proc/<pid>/fd` socket inodes.
- Persistent process-network behavior identities in the JSON baseline.
- First-seen connection and process-network behavior events.
- Exact remote-address, remote-port, and process executable allowlists.
- Deduplication through baseline learning of observed behavior.
- Synthetic `/proc/net` connection parser tests.

### Safety

Behavioral detection remains read-only and detection-only. It does not block
connections, modify firewall rules, terminate processes, or call reputation
services.

### Limitations

- Connection visibility depends on `/proc` permissions and polling intervals.
- The baseline stores compact identities, not historical connection events.
- Allowlist matching is exact; regular expressions and glob patterns are not
  supported.

## v0.3.0 - Phase 3 Baseline & Anomaly Detection

This release adds persistent host baselining and stateful anomaly detection to
sentinel-rs while preserving its read-only security-monitoring model.

### Added

- Persistent JSON baseline state.
- Baseline initialization on first monitoring run.
- First-seen process detection.
- First-seen listening-socket detection.
- Listening-socket owner-change detection.
- Configurable process executable allowlists.
- Configurable listener executable allowlists.
- Configurable listener-port allowlists.
- Structured anomaly events.
- Baseline persistence with safe temporary-file replacement.
- Baseline corruption and persistence failure handling.
- Tests for baseline serialization and persistence.
- Tests for first-seen detection.
- Tests for listener owner changes.
- Tests for allowlist behavior.

### Detection Model

Persistent process identity is based on stable process metadata rather than
PID alone.

Persistent listener identity is based on protocol, local address, local port,
and process ownership metadata rather than socket inode alone.

Runtime socket identity continues to remain independent of process ownership,
allowing sentinel-rs to detect ownership changes without incorrectly treating
the socket itself as a newly created listener.

### First Run

When no baseline exists, sentinel-rs initializes the baseline from the current
host snapshot rather than generating an alert for every existing process and
listener.

Subsequent observations are compared against the persisted baseline.

### Configuration

Phase 3 adds baseline configuration for:

- baseline state path
- first-run initialization
- automatic learning of newly observed identities
- process executable allowlists
- listener executable allowlists
- listener-port allowlists

### Event Types

New structured event kinds include:

- `first_seen_process`
- `first_seen_listener`
- `listener_owner_changed`
- `baseline_initialized`

### Safety

sentinel-rs remains detection-only and read-only.

This release does not:

- terminate processes
- modify firewall rules
- modify routing
- quarantine files
- change permissions
- modify monitored system files

The only persistent state introduced by this phase is the explicitly
configured sentinel-rs baseline file.

### Compatibility

The existing `run`, `once`, `validate-config`, and `default-config` commands
remain available.

The `once` command continues to provide a stateless telemetry snapshot and
does not implicitly modify the persistent baseline.

### Limitations

- Persistent baseline identity is intentionally metadata-based rather than
  PID/inode-based.
- Short-lived processes may still be missed by polling.
- Process/socket attribution remains dependent on access to `/proc/<pid>/fd`.
- Allowlist matching is exact and does not provide regex or glob patterns.
- Baseline state is local JSON storage rather than historical event storage.
- Historical event retention and analytics are outside the scope of this
  release.

### Previous Release

See the v0.2.0 release notes for process-to-network attribution and
socket-owner context.

## v0.2.0 - Phase 2 Process-Network Attribution

Phase 2 turns network telemetry from standalone socket observations into attributed listening-socket events when Linux `/proc` exposes the owning process.

### Added

- Process-to-network attribution by matching socket inodes from `/proc/<pid>/fd` with entries from `/proc/net/tcp` and `/proc/net/tcp6`.
- Owner context on attributed listening socket events:
  - PID
  - process name
  - executable path
  - UID
  - optional command line
- High-severity detection hints for:
  - root-owned processes listening publicly
  - executables running from `/tmp`, `/var/tmp`, or `/dev/shm` that listen on sockets
  - deleted executables that continue listening on sockets
- Synthetic parser tests for `/proc/net` socket parsing, socket inode extraction, TCP attribution, and UDP preservation.
- Detection tests for attributed listener severity and event details.

### Changed

- Listening socket events now include process owner fields when attribution succeeds.
- Socket state tracking keeps socket identity stable across owner metadata changes to avoid noisy re-emission.
- README examples and limitations now describe attribution behavior and `/proc` permission constraints.

### Safety

- The monitor remains read-only.
- No processes are killed.
- No firewall, routing, permissions, or file response actions are performed.

### Limitations

- Attribution depends on permission to inspect `/proc/<pid>/fd` symlinks.
- Very short-lived processes or restricted `/proc` entries may still produce unattributed socket events.
- UDP telemetry is preserved when enabled, but UDP entries are not filtered by TCP listen state.
