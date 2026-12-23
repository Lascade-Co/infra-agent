# Local evidence, normal export and replay

The main `infra-agent run` process keeps diagnostic evidence on the node and sends only bounded,
selected evidence to the installed OneUptime destination. Replay is a manual, local, read-only dry
run. Several functions are deliberately **held** until missing proof exists; they are listed at the
end and must not be described as available.

## Data path

Every record passes the same redaction boundary before it is stored, counted or exported:

1. The loopback OTLP/HTTP receiver (`127.0.0.1:4318`, local bearer token, bounded uncompressed
   bodies) hands each batch to the in-house intake. A resource must carry `service.name` equal to the
   installed canonical service, exactly. Any other value, a missing value, or a replay marker
   (`replayed`, `replay.*`) on a resource, scope, span or log discards the item and counts it as a
   drop. Sender resource, scope, span-name, status-message and log-body values are never copied.
2. The intake rebuilds a record from the allowlist: route template, method, HTTP status,
   `infra.event` (`request.start` or `request.finish`), `infra.request_id`, trace ID, span ID,
   parent span ID and span kind (lower-case, for example `server`). Health-check routes are
   discarded.
3. Host-helper frames (container lifecycle, task samples, classified errors with their masked
   message, checked and masked again on arrival) join the
   same handoff through one helper, `pipeline.host`, which also forwards coordinator observations and
   task-loss pins.
4. Admission is a non-blocking channel of 1,024 records. When it is full the record is dropped,
   counted and the request-lifecycle tracker is told that continuity was lost. The receiver never
   waits for the disk, the analysis or the network.
5. One consumer writes each record to the local recording (it waits for the append, so a slow disk
   fills admission and then drops), counts ingress RED **before** sampling, buffers candidate spans
   and feeds lifecycle events to the stall tracker.

## Local recording

- Directory: `/var/lib/infra-agent/recordings`, the private systemd `StateDirectory` (0700). Config
  cannot move it. `local_recording.max_mb` (at most 500, decimal MB) is the total budget, including
  pin metadata. Segments are at most 5 MB, framed with CRC32 and rotated with fsync.
- Every accepted span is kept, not only sampled ones. A `request.start` is kept on its own, so a
  killed worker that never sends `request.finish` still leaves start evidence (route template,
  trace ID, request ID).
- The oldest unpinned segments go first; pinned segments go when the budget still cannot be met.
  Clock and size limits win over pins. Truncation is counted.
- Pins: a coordinator receipt `pinWindow` pins `incident`; an active `container_restart` from the
  host helper pins `task_loss` for five minutes before and two after the loss. Pins are queued (64)
  and applied off the receiver and heartbeat paths, persist across restarts, cover at most seven
  minutes, and expire one hour after onset. Retries never extend them.
- Error records include the same masked message, exception and location that are exported. If they do
  not fit in a 4 KiB record, the error is kept without its text. Recordings from versions without
  messages stay readable.
- If the directory is unavailable the agent keeps running; `local_recording` is simply not reported
  and each unrecorded record is counted as a drop.

## Normal export

Destination: `OTLP_ORIGIN` from the private `credentials.env` plus the fixed `/otlp` base, then
`/v1/traces`, `/v1/logs` or `/v1/metrics`. Requests are OTLP protobuf (`application/x-protobuf`)
with only `Content-Type` and `x-oneuptime-token`. No `Authorization` header, no proxy from the
environment, no redirects (a 3xx is a failure), responses read up to 64 KiB, one retry for network
errors, 429, 502, 503 and 504. Errors never include the destination or token. Exported resources
carry only `service.name` (the installed service) and `host.name` (the installed node).

- **Traces:** a request's root span ends, and is exported, after its children, so a slow root
  often arrives more than five seconds after the first child batch. A trace is decided five seconds
  after its first span **and** two seconds after its latest local root (a `server` or `consumer`
  span, or one without a parent). Lateness alone never drops a root, but capacity can: the sampler
  tracks at most 1,024 undecided traces, and the buffer holds at most 128 spans per trace and 4,096
  overall; a span beyond those limits is dropped and counted. Without a root, the trace is decided
  60 seconds after its first span; a root arriving later is exported as its own fragment. A child
  arriving after its root's decision point is dropped and counted. A health-probe root is never
  stored, counted or exported. The sampler releases only its direct, non-root children and ignores
  later ones for up to 60 seconds (at most 1,024 trace-ID and parent-span-ID pairs). Their local
  recording is unchanged. A shared trace ID alone never excludes a real request. The receiver
  discards probe hints first when admission is at least a quarter full. A trace is selected when it
  has an OTel error or HTTP 5xx, or lasts at least
  `traces.slow_request_seconds`. Successful fast traces are never exported. At most 20 selected
  traces are queued per tick, failures first. Span names are route templates; trace, span and parent
  IDs and the kind are preserved.
- **Logs:** only allowlisted host error classifications (`container_logs`, `gunicorn_logs`,
  `kernel`, `docker` with their closed codes). For container and Gunicorn errors the body is the
  masked log message, followed by the exception and its location when known, for example
  `ERROR shop.cart failed | ValueError: bad quantity at cart/views.py:42 in post`. Masking is best
  effort; [inputs.md](inputs.md#error-messages) lists what is sent and masked. Without a usable
  message, and for `kernel` and `docker`, the body is `"<source> <code>"`. Attributes are source,
  code, approved workload and task, or stack, a gap flag, and when known `exception.type`,
  `code.file.path`, `code.line.number` and `code.function.name`.
  Request lifecycle logs stay local.
- **Metrics:** per-route delta counters each minute, counted from every server span before sampling
  and once per request (child spans are not ingress): `infra.http.requests`, `infra.http.errors`,
  `infra.http.duration` (ms) and `infra.http.status` with `status_class` (`none`, `1xx` to `5xx`).
  At most 100 routes plus `overflow`. OTLP retries are de-duplicated by span identity.
- **One shared per-host minute:** 20 traces, 50 error records and 1 MiB across traces, logs and
  metrics. Every attempt, including the retry, is charged before it is sent; metrics pay bytes only.
  Each request is sized to what the minute has left (fewer traces or records, and within the
  remaining bytes), so earlier exports never cause a whole batch to be refused. Anything over the
  allowance is dropped and counted.

Export runs in both `shadow` and `live` mode; shadow is a coordinator setting, and the rollout
measures ingestion.

## Heartbeat

`recordingBytes` is the recording's charged size. `telemetryDrops` adds intake, admission, recording,
sampling, buffering, export and coordinator-queue losses. Features are reported only when data has
arrived recently: `traces` (an approved span or lifecycle event in the last three minutes),
`local_recording` (a successful append in the last three minutes), `host_metrics`, and the host
helper's fresh coverage.

## Host memory

With `diagnostics.host_metrics` and `checks.memory_high` enabled, the existing host-metrics receiver
also reports `system.memory.utilization`; only the `state=used` ratio is read. The agent sends one
`memory_high` observation with `workload: "host"` after the ratio stays at or above 90% for five
complete minutes of samples no more than 90 seconds apart, and one clear on a measured lower sample.
A missing or invalid sample restarts qualification and never clears or raises. Host coverage alone is
not memory evidence.

## Replay

```sh
sudo infra-agent replay --from 2026-04-01T11:50:00Z --to 2026-04-01T12:00:00Z
```

- Times are RFC 3339 in UTC (`Z`). The end must follow the start, must not be in the future, and
  the window must not exceed 30 minutes.
- Requires root on the node (local operator permission). It reads the installed public
  `config.yaml` only, never `credentials.env`, and opens no network connection.
- Read-only: shared locks, checksum validation, no repair, no unpinning, no directory creation.
  The output gives counts per record kind and the marked byte size, never record contents. A
  concurrent rotation can make it ask for a rerun. Large windows stop at 10,000 records or 1 MiB and
  ask for a narrower window.
- `--upload` is refused, as is any destination argument.

## Held functionality

These are intentionally not available. Each needs new, independently verified evidence, not a flag
or config value.

- **Replay upload.** Needs a verified signed replay configuration, an authenticated operator
  identity and proof that the receiver excludes replayed data from alerting. None exists; the
  recording library's exporter seam has no production implementation, and nothing replays
  automatically.
- **`request_stalled` paging.** The stall tracker runs on every lifecycle event, but it may raise or
  clear only with independent proof that `request.finish` delivery has been continuous. The current
  Django integration emits no such attestation, so the agent treats the completion stream as
  unproven, sends nothing and never pages from silence. Lifecycle events also carry no trusted
  workload (the receiver token is node-scoped), and the agent never guesses one; a computed
  transition is held and counted locally. Enabling it needs both a continuity attestation and a
  trusted workload attribution.
- **Senders.** Applications must set `service.name` to the canonical service in `config.yaml`;
  anything else is dropped as unapproved. The Django integration that would send these records is
  not finished.
- **Pilot limits.** Queue sizes, buffers and the 96 MiB unit limit are starting values; measure them
  on the smallest node. Linux systemd behaviour has not been exercised live.
