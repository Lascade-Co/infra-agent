# Local evidence, normal export and replay

The main `infra-agent run` process keeps diagnostic evidence on the node and sends only bounded,
selected evidence to the installed OneUptime destination. Replay is a manual, local, read-only dry
run. Several functions are deliberately **held** until missing proof exists; they are listed at the
end and must not be described as available.

## Data path

Every record passes the same redaction boundary before it is stored, counted or exported:

1. The loopback OTLP/HTTP receiver (`127.0.0.1:4318`, no token, bounded uncompressed bodies of at
   most 256 KiB) hands each batch to the in-house intake. A resource must carry `service.name` equal
   to the installed canonical service, exactly. Any other value, a missing value, or a replay marker
   (`replayed`, `replay.*`) on a resource, scope, span or log discards the item and counts it as a
   drop. The resource attribute `infra.role` (`server` or `worker`) only selects a label, below. Other
   resource and scope values, status messages and log bodies are never copied.
2. The intake rebuilds a record from the allowlist. Request lifecycle logs keep the route template,
   method, HTTP status, `infra.event` (`request.start` or `request.finish`), `infra.request_id` and
   trace ID. Spans keep those, their IDs, parent and kind, their **name**, and these attributes:

   | Attribute | Kept as |
   | --- | --- |
   | span name, `celery.task` | text, 200 bytes |
   | `db.system.name` | lower-case identifier, 32 bytes |
   | `db.query.text` | statement, 1,000 bytes; senders replace parameters with placeholders |
   | `server.address` | host or address, 253 bytes |
   | `url.path` | path without query or fragment, 500 bytes |
   | `exception.type`, `exception.message` | 128 and 500 bytes |
   | `code.file.path`, `code.line.number`, `code.function.name` | 160 bytes, a number, 100 bytes |

   The agent adds `infra.workload`, the attribute error logs also carry, so that both can be filtered
   together. It is always one of the configured `stack/service` workloads: the only one whose service
   equals `infra.role`, or else the only one configured on the node. In any other case there is no label.
   A sender cannot set it, and a recorded label that is no longer configured is dropped.

   Text is one line of valid UTF-8; `…` marks a cut or a masked value. A value with the wrong shape is
   dropped, never its span. Identifiers, emails, numbers, table and column names stay. Credentials are
   masked: the value of a secret-looking name (`password`, `token`, `api_key`, `session`, `cookie` and
   similar), bearer tokens, JWTs, `Authorization` and `Cookie` values, URL user information and query
   strings, and long opaque tokens. In SQL, string literals are hidden only when the statement mentions a
   secret-looking name. This is best effort: senders should not put credentials in span text. Any other
   attribute is dropped. Health-check routes are discarded.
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

## Containers

A container cannot reach the node's loopback address. With `traces.enabled` the agent also listens on
port 4318 of the node's own address on `docker_gwbridge`, the bridge Docker Swarm attaches to its
containers, and copies bytes to the loopback receiver. Senders use the container's default gateway on that
bridge, for example `http://172.18.0.1:4318`.

- The subnet comes from `/proc/net/route`; the node has its first address. Nothing listens on any other
  address, and a connection from outside the subnet is closed at once.
- At most 64 connections are open at a time; one more is closed at once and the sender retries. A
  connection ends after 30 seconds without data.
- The bridge is checked every ten seconds. While it is missing nothing listens, and the rest of the agent
  is unaffected. When it returns, or its subnet changes, the forwarder listens again within ten seconds.
- A host firewall must allow the bridge's subnet to reach port 4318 on the node.

## Local recording

- Directory: `/var/lib/infra-agent/recordings`, the private systemd `StateDirectory` (0700). Config
  cannot move it. `local_recording.max_mb` (at most 500, decimal MB) is the total budget, including
  pin metadata. Segments are at most 5 MB, framed with CRC32 and rotated with fsync.
- Every accepted span is kept, not only sampled ones. A `request.start` is kept on its own, so a
  killed worker that never sends `request.finish` still leaves start evidence (route template,
  trace ID, request ID).
- A record is at most 4 KiB. A larger span first shortens its statement, then its exception message, and
  loses its other readable attributes only if that is not enough. Spans recorded before names were kept
  are still readable and use their route as the name.
- The oldest unpinned segments go first; pinned segments go when the budget still cannot be met.
  Clock and size limits win over pins. Truncation is counted.
- Pins: a coordinator receipt `pinWindow` pins `incident`; an active `container_restart` from the
  host helper pins `task_loss` for five minutes before and two after the loss. Pins are queued (64)
  and applied off the receiver and heartbeat paths, persist across restarts, cover at most seven
  minutes, and expire one hour after onset. Retries never extend them.
- Error records include the same masked message, exception, location and call path that are exported. If
  they do not fit in a 4 KiB record, the call path goes first, then the rest of the text; the error stays. Recordings from versions without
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
  tracks at most 1,024 undecided traces, and the buffer holds at most 128 spans per trace, 8,192
  overall and an estimated 8 MiB, including selected traces that wait for the destination; a span beyond
  those limits is dropped and counted. Without a root, the trace is decided
  60 seconds after its first span; a root arriving later is exported as its own fragment. A child
  arriving after its root's decision point is dropped and counted. A health-probe root is never
  stored, counted or exported. The sampler releases only its direct, non-root children and ignores
  later ones for up to 60 seconds (at most 1,024 trace-ID and parent-span-ID pairs). Their local
  recording is unchanged. A shared trace ID alone never excludes a real request. The receiver
  discards probe hints first when admission is at least a quarter full. A trace is selected when it
  has an OTel error or HTTP 5xx, or lasts at least
  `traces.slow_request_seconds`. An outgoing call answered 404 does not make a
  trace failed: for a lookup, "not found" is a normal answer. Successful fast traces are never exported. At most 20 selected
  traces are queued per tick, failures first. The span name is the sender's readable name, or the route
  template when there is none; `http.route` is present only on spans that had one. The attributes listed
  above, `infra.workload`, trace, span and parent IDs and the kind are preserved. A trace above about 48 KiB has its
  statements shortened, so that twenty large traces fit in one minute.
- **Logs:** only allowlisted host error classifications (`container_logs`, `gunicorn_logs`,
  `kernel`, `docker` with their closed codes). For container and Gunicorn errors the body is the
  masked log message, followed by the exception and its location when known, for example
  `ERROR shop.cart failed | ValueError: bad quantity at cart/views.py:42 in post`. Masking is best
  effort; [inputs.md](inputs.md#error-messages) lists what is sent and masked. Without a usable
  message, and for `kernel` and `docker`, the body is `"<source> <code>"`. Attributes are source,
  code, approved workload and task, or stack, a gap flag, and when known `exception.type`,
  `exception.message`, `exception.stacktrace` (the call path in the form of a Python traceback, without
  source lines), `code.file.path`, `code.line.number` and `code.function.name`.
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
  workload (any container of the node can send them), and the agent never guesses one; a computed
  transition is held and counted locally. Enabling it needs both a continuity attestation and a
  trusted workload attribution.
- **Senders.** Applications must set `service.name` to the canonical service in `config.yaml`;
  anything else is dropped as unapproved. The Django integration that would send these records is
  not finished.
- **Pilot limits.** Queue sizes, buffers and the 96 MiB unit limit are starting values; measure them
  on the smallest node. Linux systemd behaviour has not been exercised live.
