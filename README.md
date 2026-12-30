# infra-agent

A constrained OpenTelemetry Collector distribution for opted-in Linux nodes. It is one static binary
with these commands:

```sh
infra-agent validate --config <path>/config.yaml   # exit 0 when valid; field names only on failure
infra-agent run --config /etc/infra-agent/config.yaml
infra-agent replay --from <UTC> --to <UTC>         # root only; local read-only dry run, max 30 minutes
infra-agent version                                # release version from build metadata
```

This source contains only synthetic examples. Never add real hostnames, IP addresses, account IDs,
credentials or captured telemetry to source, tests, issues or CI output.

## Configuration

`config.yaml` is generated from the reviewed infrastructure data by the apply job. It contains the
canonical node, service, mode, exact agent version, workload selectors, credential generation,
complete effective settings and `configHash`. The loader rejects unknown fields, YAML aliases or tags,
extra documents, unsafe values, a hash mismatch and a version that differs from the running binary.

`credentials.env` sits beside it, is written only by the trusted deployment and must not be group
writable or world readable. It contains exactly:

```text
COORDINATOR_ORIGIN=https://<coordinator domain>
OTLP_ORIGIN=https://<telemetry domain>
COORDINATOR_TOKEN=<node-scoped token>
OTLP_TOKEN=<ingestion token>
CREDENTIAL_GENERATION=<same integer as config.yaml>
```

Origins are HTTPS domains only. Tokens are never read from `config.yaml` and are never serialized.
`RECEIVER_TOKEN`, which earlier versions required for traces, is accepted and ignored.

## Data handling

Routes stay readable: ordinary words and named placeholders are kept, and Django and REST framework
patterns such as `^ships/(?P<pk>[^/.]+)/$` become `/ships/{pk}/`. A segment that is all digits, has more
than two digits, is longer than 40 bytes or contains other characters becomes `{id}`. Values that are not
paths become `unknown`.

The OTLP/HTTP receiver is bound to `127.0.0.1:4318`, needs no token and accepts only bounded uncompressed
requests. Containers reach it through a small forwarder that listens on port 4318 of the node's own address
on the `docker_gwbridge` bridge and accepts only that bridge's subnet. Any process on the node, and any
container attached to that bridge, can therefore send traces. Every pipeline ends in an in-house intake
that rebuilds records from an allowlist before anything can be stored or exported.

Traces are meant to be read by people who already have access to the node. Span names, SQL statements,
paths, exception messages, code locations, hosts and IDs are kept. Credentials are not: query strings,
passwords, tokens, cookies, API keys, authorization values and URL user information are masked, on a best
effort basis. Headers, bodies, SQL parameters, environment variables and every attribute that is not on the
[list](docs/replay.md#data-path) are dropped.
Health-check routes are discarded. Senders must set `service.name` to the canonical service in
`config.yaml`; other resources and anything carrying replay markers are dropped and counted.

Errors in selected container logs and Gunicorn error logs are the exception: their message is sent,
with the final exception, its location and the calls that led to it, never a source line. It is masked in
the root helper, checked and masked again by the agent, cut to about 500 bytes (the call path to 8 KiB),
and only for lines already classified as errors. Masking emails,
addresses, tokens, secrets, query strings and user identifiers is **best effort**: applications must not
log what may never leave the node. See [docs/inputs.md](docs/inputs.md#error-messages).

Accepted records are written to the bounded local recording (every span, including a request start
without a finish), counted into per-route RED metrics (at most 100 active routes, then `overflow`) before sampling, and tail-sampled. Only failed
or slow traces, allowlisted errors with their masked message, and RED deltas go to the installed OTLP origin,
within one per-host minute of 20 traces, 50 error records and 1 MiB including retries. With
`memory_high` enabled the host-metrics receiver also evaluates host memory. Replay upload and
`request_stalled` paging are held. See [docs/replay.md](docs/replay.md).

Heartbeats report the binary version, config hash, boot ID, actually active features, drop totals
and recording size, never collected content. The same body is written atomically to
`/run/infra-agent/ready.json`, a systemd `RuntimeDirectory` that is removed whenever the unit stops,
crashes, is killed or fails to start. Local readiness requires an active unit plus a fresh file
whose `bootId`, `version` and `configHash` match the fresh authenticated heartbeat.

## Build

Use the installed Go toolchain declared in `go.mod`:

```sh
go test ./...
make test          # also tests the OCB-generated factories
make build-linux   # build/infra-agent-linux-{amd64,arm64}
```

`go.mod` pins the Collector Builder; `builder-config.yaml` pins every upstream component. `make generate` runs
the builder from the root module's `go.sum` into ignored `build/ocb` and builds with a Go overlay that
replaces only `cmd/infra-agent/components.go`. A plain `go build` without the overlay can validate
nothing that requires the Collector and fails closed. After changing components, run `make tidy`.

Release binaries use `VERSION=X.Y.Z make build-linux`, `CGO_ENABLED=0`, `-trimpath`, an empty build ID
and no VCS stamping. CI logs for this repository are public and unsealed, so CI must stay secret-free, and it must not
publish artifacts.

## Installation layout

```text
/opt/infra-agent/versions/<version>/infra-agent
/opt/infra-agent/current -> versions/<version>
/etc/infra-agent/config.yaml
/etc/infra-agent/credentials.env
/var/lib/infra-agent/{recordings,state}/
/run/infra-agent/ready.json
/etc/systemd/system/infra-agent.service
```

The installer creates the dedicated `infra-agent` system user and group. The pilot unit limits memory
to 96 MiB without swap and applies filesystem, namespace, capability and system-call restrictions.
These are starting limits; measure on the smallest node before accepting them.
