# Selected host inputs

`infra-agent docker-events` is a second mode of the **same installed binary**, not a container, collector pipeline or updater. The installer owns both units. Enable `packaging/infra-agent-docker-events.service` only when there are exact workload selectors and a container check or diagnostic needs them. Start/restart it with the matching binary and configuration on install, upgrade, config change and rollback. Stop and disable it on removal or loss of opt-in. Never add the `infra-agent` user to the Docker or journal groups. The main service remains independent of the helper and Docker.

## Trust boundary

- Install `/etc/infra-agent/config.yaml` under root control. The helper revalidates its version, schema and hash without opening `credentials.env`. Its unit masks credentials and the main agent's private state. It has no Collector listener, IP network, deployment input, arbitrary command, path, socket or destination option.
- Docker access is root-equivalent. The root helper uses only `GET /events?since=…` and `GET /containers/<64 lowercase hex>/json` on `/run/docker.sock`. No proxy, redirects, CLI or writes. Inspect responses are capped at 256 KiB. Docker returns more than requested; the typed projection ignores environment, arguments and unrelated fields. Health check output is read only when a task dies unhealthy (see [Failed health checks](#failed-health-checks)). Never mount the engine socket in a container.
- The helper owns `/run/infra-agent-docker-events` (`root:infra-agent`, 0750) and `events.sock` (0660). It writes bounded NDJSON to one reader and never reads from that connection. The unprivileged agent rejects unknown fields, mismatched hashes, stale frames, invalid values and unapproved workloads. It can reconnect without stopping the Collector. The durable cursor is `/var/lib/infra-agent-docker-events/cursor.json` (0600, separate root-only state directory); preserve it across upgrades.
- Verify unit protections, socket ownership and denial of Docker and credential access in an isolated Linux pilot **before** enabling collection. The 64 MiB helper cap, 32 MiB Go target and 25% CPU quota are pilot limits, separate from the main unit.

## Evidence and triggers

`shop/web` requires `com.docker.stack.namespace=shop`, `com.docker.swarm.service.name=shop_web` and a valid Swarm task ID. No wildcard, host, image, name or path match. Discovery reads only Docker scope names under the systemd cgroup-v2 root and inspects candidate IDs. Only matching running tasks get samples or file readers. Nonstandard layouts and missing files are missing coverage, not zero usage.

- A nonzero `die`, confirmed OOM or unhealthy task death emits one `container_restart` with `active=true`. Normal exits and stop/termination sequences without positive failure evidence do not. No OOM diagnosis from status 137 alone. Docker reports every stopped container that has a health check as unhealthy, so a stopped task counts as unhealthy only after an unhealthy event or as many consecutive failed checks as the health check allows. Docker `oom`, inspect `OOMKilled`, or a matching kernel OOM victim can supply positive evidence; unknown is omitted. A later confirmed running start (healthy when health checks exist) or healthy transition for the same Swarm slot clears the **lost** task ID, not the replacement's ID. If inspect fails or health is still starting, the cursor remembers the pending successor and discovery retries confirmation for that exact task and slot. A missing stream never clears a failure. A start without a verifiable corresponding slot cannot clear another task. Shutdown intent follows its task through long grace periods, including a final forced kill.
- The local restart loop counts distinct task losses across the logical service's selected workloads on this node, using the resolved `restarts` and `window_minutes` (pilot: three in `(now − 60 minutes, now]`). The coordinator merges individual task observations across nodes, not a new signal. With `docker_events` enabled and both restart checks disabled, lifecycle observations stay local. Loss/clear IDs are stable per service, node, workload and task. Memory observation IDs also include the occurrence timestamp.
- Every 10 seconds a per-task `inputs.Window` samples `cpu.stat`, `memory.current` and a finite `memory.max`. `SnapshotAt` reports CPU over the preceding minute, last memory percentage, stack/service, task, image digest and container creation time (task deployment proxy). Incomplete or absent pre-crash evidence has an explicit local gap. `memory_high` requires at least 90% continuously for five complete minutes. Gaps over 15 seconds, missing limits and counter resets interrupt qualification. A measured low clears active pressure; a confirmed `die` retires that task's pressure **after** any crash event, without inventing a low reading.
- The fixed journal query includes only kernel and Docker daemon entries, at most 256 over the last minute. Preserve `host_oom` even without a selected victim; correlate `host_oom` or `kernel_oom` to a task only by exact victim cgroup. Poll again at task death, deduplicating the overlap. Daemon errors have only an enum. Missing permissions degrade coverage.
- Read only `/var/lib/docker/containers/<id>/<id>-json.log` and `/var/lib/docker/volumes/<stack>_gunicorn_logs/_data/error.log`. Gunicorn requires the verified local named volume mounted at `/var/log/gunicorn/` by the selected task; no bind mount, alternate volume, symlink, hard link or access log. Linux `openat2` rejects mount crossings below the trusted volumes directory, including bind- and network-backed local volumes. Missing syscall support or a denied open degrades coverage; there is no fallback. Tail each shared Gunicorn volume once, reporting stack identity only. Start at EOF, poll once more before removing a reader, reopen on rotation, and mark gaps on truncation/overflow. Read at most 32 KiB per file per poll, lines up to 8 KiB, at most 16 error classifications. Health checks are excluded. Only lines classified as errors are sent, each with its masked message (see [Error messages](#error-messages)).

Traces do not pass through the helper. [replay.md](replay.md#data-path) describes what the main agent accepts from applications and how containers reach it. Trace text is masked more lightly than the log messages below: only credentials are hidden.

## Error messages

A line is an error when it contains `[ERROR]` or `[CRITICAL]`, or starts with `ERROR `, or is an error in the format of [Celery, PostgreSQL or Redis](#celery-postgresql-and-redis). Everything else, including warnings, stays in the container. An error sends **text from the application's log** to the installed OneUptime destination and to the local recording:

- the message, at most 500 bytes, without its leading timestamp and process ID;
- when a Python traceback follows, the type of the final exception, its message (at most 300 bytes), and the file, line and function of the last application frame. Frames in `site-packages`, `dist-packages` or the standard library are used only when there is no other. Paths lose their `/home/<user>/`, `/app/`, `/code/` or library prefix;
- the **call path** of that traceback: the file, line and function of each call, and the exceptions it was chained from, each with its message (at most 300 bytes). Source lines, the rest of a message that spans lines and frames without a file, such as `<frozen importlib._bootstrap>`, are discarded. Here a library keeps `/site-packages/`, `/dist-packages/` or `/lib/python3.x/` in front, so that a reader can tell its calls from the application's.

A call path is at most 8 KiB. When the calls of an exception do not fit, the first five and the innermost ones stay, and one line says how many were left out. A chain keeps the final exception and the first causes, at most five. An exception that Python never finished printing has no call path.

Text is one line without control characters or colour codes; `…` marks a masked value or a cut.

**Masking is best effort.** It recognises private values by their name or shape. A person's name, a street, a username in a URL path or a secret written in plain prose can pass. Do not log what must never leave the node. The following are masked:

- email addresses, IPv4, IPv6 and MAC addresses, phone and card numbers, any run of five or more digits, UUIDs, JWTs, and long hexadecimal, base64-like or mixed letter-and-digit tokens;
- everything after `?` or `#` in a URL or path, credentials before `@` in a URL, `Bearer` and `Basic` values, and `Authorization` and `Cookie` headers;
- the value of any name that looks secret (such as `password`, `secret`, `token`, `api_key`, `key`, `auth`, `session`, `cookie`, `signature`, `credential`, `dsn`) or personal (such as `user`, `uid`, `user_id`, `email`, `phone`, `first_name`, `address`, `lat`, `lng`), written as `name=value`, `name: value`, JSON or a Python repr, also inside an escaped string;
- `user 12`, `User #12`, `/users/12` and similar; the user in `/home/<user>`; coordinate pairs;
- row values in PostgreSQL and MySQL errors, such as `Key (email)=(…) already exists`, and SQL `VALUES` and parameters.

HTTP status codes, exception types, logger names, module paths, short numbers, error codes, route paths without their query and hostnames stay readable.

The root helper masks before the text leaves its process. The unprivileged agent does not trust it: length, encoding, control characters and the shape of every field are checked and the text is masked again on arrival, before recording and before export. If any check fails, the error is still sent with only its source and code. Kernel and Docker daemon facts never carry text. The rest of a line that Docker split (over 16 KiB) is sent without text, because it can start inside a secret.

Docker writes each traceback line as its own row, and a traceback can span two polls. Each reader therefore holds at most one error: its masked text, the bounded call path and two frame locations, never a source line. Each call is masked as it is read. The error is sent when its traceback ends, another record or error starts, or the file is truncated, rotated or removed; after the file has been quiet for two seconds; or at the latest at the end of the next poll, about ten seconds later. It keeps its original time. Of chained exceptions, the last one gives the error its type, message and location. Another output stream of the same container does not end a traceback. The error that waits counts towards the 16 of the poll that read it.

### Celery, PostgreSQL and Redis

These write their own formats, recognised by the whole prefix of a line. Nothing is configured: the workload only has to be selected.

| Format | An error is | Left out |
|---|---|---|
| Celery, `[time: LEVEL/process]` | `ERROR` and `CRITICAL`, with the traceback that follows | other levels, and the task arguments Celery prints after an unknown task |
| PostgreSQL, default `log_line_prefix` | `ERROR`, `FATAL` and `PANIC`; at `LOG` level, a server process killed by a signal and a failed archive command | startup, shutdown and administrator terminations, cancelled autovacuum, and every `DETAIL`, `CONTEXT`, `QUERY`, `HINT` and `STATEMENT` line |
| Redis, `pid:role time #` | `#` lines that say something failed or crashed | the banner, `WARNING` advice, other levels, and the rest of a crash report |

The first PostgreSQL or Redis line settles what a container runs, also after a rotation. From then on no other line of it counts, because the lines around an error hold SQL statements, rows and client arguments. In a PostgreSQL error, quoted text is hidden unless a schema word such as `relation` or `constraint` introduces it.

A database repeats itself, and shares the host's export allowance with the applications. Each container's identical errors are sent once a minute, and at most 16 different ones; more is a gap.

### Failed health checks

A process that is killed because its health check failed often logs nothing. When a selected task dies unhealthy and `container_logs` is on, the output of its last failed check is sent as one `health_check` record, masked and cut like any message; of a traceback, only the final line. It never raises or changes a signal.

## Bounded degradation

The helper tracks at most 128 tasks, 256 recent losses, 256 same-timestamp cursor keys and one queued event line (64 KiB line buffer). A failed engine connection retries after five seconds. Resume overlaps the durable nanosecond cursor within the five-minute wire freshness limit. Truncated history (Docker's 256-event cache), out-of-order events, clock skew, missing readers and cursor errors degrade coverage. A checkpoint follows the local handoff, **not** a durable network receipt. The main agent uses its existing bounded, drop-counting outbound queue; delivery is best effort. Gap and restart-loop annotations stay in the local post-redaction `host`, `sample` and `log` records, never extra T1 fields. Only fresh helper capabilities are advertised; a transition into degraded coverage increments the drop counter. No recording or external log export is enabled by this helper.
