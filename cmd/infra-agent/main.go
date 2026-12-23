// Command infra-agent is the constrained node agent and isolated host helper.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"go.opentelemetry.io/collector/otelcol"

	"infra-agent/internal/config"
	"infra-agent/internal/heartbeat"
	"infra-agent/internal/hostevents"
)

// version is set from release build metadata with -ldflags -X main.version=X.Y.Z.
var version = "0.0.0"

// readyDir is the systemd RuntimeDirectory. systemd removes it whenever the
// unit stops, including SIGKILL, OOM and failed starts, so readiness cannot
// outlive the process that wrote it. Config cannot select host paths.
const readyDir = "/run/infra-agent"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	out := io.Writer(os.Stderr)
	if len(os.Args) == 2 && os.Args[1] == "version" || len(os.Args) > 1 && os.Args[1] == "replay" {
		out = os.Stdout
	}
	code := execute(ctx, os.Args[1:], out)
	stop()
	os.Exit(code)
}

func execute(ctx context.Context, args []string, out io.Writer) int {
	if len(args) == 1 && args[0] == "version" {
		fmt.Fprintln(out, version)
		return 0
	}
	// This mode accepts neither flags nor data from the collector. In particular
	// it cannot be directed at another config, engine, path or destination.
	if len(args) == 1 && args[0] == "docker-events" {
		if os.Geteuid() != 0 {
			fmt.Fprintln(out, "docker-events requires the installed helper unit")
			return 1
		}
		cfg, err := config.LoadPublic("/etc/infra-agent/config.yaml", time.Now)
		if err != nil || cfg.Version != version {
			fmt.Fprintln(out, "invalid host helper configuration")
			return 1
		}
		if err := hostevents.Serve(ctx, cfg); err != nil && ctx.Err() == nil {
			fmt.Fprintln(out, "host helper unavailable")
			return 1
		}
		return 0
	}
	// Manual local inspection only; it never starts the agent or uploads.
	if len(args) > 0 && args[0] == "replay" {
		return replay(ctx, args[1:], out, replayEnv{euid: os.Geteuid(), config: "/etc/infra-agent/config.yaml", recordings: recordingsDir, now: time.Now})
	}
	if len(args) == 0 || args[0] != "validate" && args[0] != "run" {
		fmt.Fprintln(out, "usage: infra-agent validate|run --config <path> | infra-agent replay --from <UTC> --to <UTC> | infra-agent version")
		return 2
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "")
	if flags.Parse(args[1:]) != nil || *path == "" || flags.NArg() != 0 {
		fmt.Fprintf(out, "usage: infra-agent %s --config <path>\n", args[0])
		return 2
	}
	if args[0] == "run" && (*path != "/etc/infra-agent/config.yaml" || os.Geteuid() == 0) {
		fmt.Fprintln(out, "run requires the installed configuration and an unprivileged user")
		return 1
	}
	return start(ctx, args[0], *path, filepath.Join(readyDir, "ready.json"), out)
}

// paths holds the fixed installed locations; only tests substitute them.
// A nil transport uses the default clients for the private destinations.
type paths struct {
	ready, recordings string
	transport         http.RoundTripper
	forward           *forwarder // nil never listens for containers
}

// start validates and, in run mode, starts the agent. The readiness path is
// fixed by execute; this split only lets tests use a temporary directory.
func start(ctx context.Context, mode, path, ready string, out io.Writer) int {
	// Invalidate any marker before reading config or starting the Collector, so
	// a reused RuntimeDirectory cannot advertise a previous boot. Only a file
	// that does not exist is acceptable; any other unlink failure is fatal.
	if mode == "run" {
		// unlink(2), unlike os.Remove, never removes an unexpected empty directory.
		if err := syscall.Unlink(ready); err != nil && !errors.Is(err, fs.ErrNotExist) {
			fmt.Fprintln(out, "readiness marker could not be removed")
			return 1
		}
	}
	cfg, err := load(ctx, path)
	if err != nil {
		fmt.Fprintln(out, "invalid:", err)
		return 1
	}
	if mode == "validate" {
		fmt.Fprintln(out, "valid")
		return 0
	}
	return run(ctx, cfg, paths{ready: ready, recordings: recordingsDir, forward: newForwarder()}, out)
}

// load validates the files, the binary/config pairing and the fixed Collector
// pipelines before anything starts. Errors name fields, never values.
func load(ctx context.Context, path string) (*config.RuntimeConfig, error) {
	cfg, err := config.Load(path, time.Now)
	if err != nil {
		return nil, err
	}
	if cfg.Version != version {
		return nil, fmt.Errorf("version does not match this binary")
	}
	col, err := newCollector(cfg, &intake{})
	if err != nil {
		return nil, fmt.Errorf("collector unavailable")
	}
	if col != nil && col.DryRun(ctx) != nil {
		return nil, fmt.Errorf("collector configuration rejected")
	}
	return cfg, nil
}

func run(ctx context.Context, cfg *config.RuntimeConfig, at paths, out io.Writer) int {
	boot, err := bootID()
	if err != nil {
		fmt.Fprintln(out, "boot id unavailable")
		return 1
	}
	var queue heartbeat.Queue
	p := newPipeline(cfg, at.recordings, &queue, at.transport)
	// Deferred first, so it runs last: after the Collector, host helper and
	// heartbeat sender stop, every admitted record and pin reaches the disk.
	defer p.close()
	col, err := newCollector(cfg, p.in)
	if err != nil {
		fmt.Fprintln(out, "collector unavailable")
		return 1
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	p.start(ctx)
	stopped := make(chan error, 1)
	if col != nil {
		go func() { stopped <- col.Run(ctx) }()
		if !started(ctx, col, stopped) {
			fmt.Fprintln(out, "collector failed to start")
			return 1
		}
	}
	defer os.Remove(at.ready)
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		queue.Run(ctx, cfg, heartbeat.Snapshot{Transport: at.transport, Pin: p.receipt})
	}()
	hostDone := make(chan struct{})
	go func() { defer close(hostDone); hostevents.Subscribe(ctx, cfg, p.host) }()
	forwarded := make(chan struct{})
	go func() {
		defer close(forwarded)
		if at.forward != nil && cfg.Settings.Diagnostics.Traces.Enabled {
			at.forward.run(ctx)
		}
	}()
	defer func() { cancel(); <-hostDone; <-drained; <-forwarded }()
	beat := func() {
		body, err := heartbeat.Build(cfg, p.snapshot(boot))
		if err == nil {
			queue.Offer(body)
		}
		if err != nil || writeReady(at.ready, body, cfg.Now()) != nil {
			fmt.Fprintln(out, "readiness unavailable")
			_ = os.Remove(at.ready)
		}
	}
	// Start reporting immediately; later beats add features as data arrives.
	beat()
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			if col != nil {
				<-stopped
			}
			return 0
		case <-stopped:
			if ctx.Err() != nil {
				return 0
			}
			fmt.Fprintln(out, "collector stopped")
			return 1
		case <-tick.C:
			beat()
		}
	}
}

// hostRecord joins the same post-redaction handoff as local OTLP. No raw
// messages, engine IDs or daemon attributes are available here; error text is
// already masked.
func hostRecord(f hostevents.Frame) record {
	attrs := map[string]string{}
	r := record{Kind: "sample", At: f.At, Route: "unknown", Attrs: attrs}
	if v := f.Evidence; v != nil {
		attrs["workload"], attrs["taskId"] = v.Workload, v.TaskID
		if v.Image != "" {
			attrs["release"] = v.Image
		}
		if v.Deployed > 0 {
			attrs["deployed"] = strconv.FormatInt(v.Deployed, 10)
		}
		if v.CPUPct != nil {
			attrs["cpuPct"] = strconv.FormatFloat(*v.CPUPct, 'f', 2, 64)
		}
		if v.MemoryPct != nil {
			attrs["memoryPct"] = strconv.FormatFloat(*v.MemoryPct, 'f', 2, 64)
		}
		if v.Gap {
			attrs["gap"] = "true"
		}
	}
	if f.Gap {
		attrs["gap"] = "true"
	}
	if f.Log != nil {
		r.Kind = "log"
		r.Status = "error"
		if f.Stack != "" {
			attrs["stack"] = f.Stack
		}
		f.Log.Put(attrs)
	}
	if e := f.Event; e != nil {
		r.Kind = "host"
		attrs["workload"], attrs["taskId"] = e.Workload, e.TaskID
		attrs["signal"], attrs["active"] = e.Signal, strconv.FormatBool(e.Active)
		if e.OOM {
			attrs["oom"] = "true"
		}
		if e.ExitCode != nil {
			attrs["exitCode"] = strconv.Itoa(*e.ExitCode)
		}
		if f.RestartLoop {
			attrs["restartLoop"] = "true"
		}
	}
	return r
}

func started(ctx context.Context, col *otelcol.Collector, stopped <-chan error) bool {
	deadline := time.NewTimer(30 * time.Second)
	defer deadline.Stop()
	for col.GetState() != otelcol.StateRunning {
		select {
		case err := <-stopped:
			_ = err
			return false
		case <-ctx.Done():
			return false
		case <-deadline.C:
			return false
		case <-time.After(20 * time.Millisecond):
		}
	}
	return true
}

// bootID identifies this process start in heartbeats and local readiness.
func bootID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}

// writeReady atomically records local readiness: the heartbeat body only.
func writeReady(path string, body []byte, now time.Time) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".ready-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err = f.Write(body); err == nil {
		err = f.Chmod(0o600)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chtimes(tmp, now, now)
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	return err
}
