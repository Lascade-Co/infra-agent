package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"infra-agent/internal/recording"
)

// recorded writes a small synthetic recording and returns its directory.
func recorded(t *testing.T, workloads []string) string {
	t.Helper()
	dir := private(t)
	r, err := recording.Open(recording.Options{Dir: dir, MaxBytes: 500_000_000, Workloads: workloads, Now: func() time.Time { return epoch }})
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []record{
		{Kind: "span", At: epoch.Add(-5 * time.Minute).UnixMilli(), Route: "/u/{id}", TraceID: "01000000000000000000000000000000", SpanID: "0100000000000000", SpanKind: "server"},
		{Kind: "span", At: epoch.Add(-4 * time.Minute).UnixMilli(), Route: "/u/{id}", TraceID: "02000000000000000000000000000000", SpanID: "0100000000000000", SpanKind: "server"},
		{Kind: "log", At: epoch.Add(-3 * time.Minute).UnixMilli(), Route: "/orders/{id}", Attrs: map[string]string{"infra.event": "request.start", "infra.request_id": "1111111111111111"}},
		{Kind: "span", At: epoch.Add(-40 * time.Minute).UnixMilli(), Route: "/", TraceID: "03000000000000000000000000000000", SpanID: "0100000000000000", SpanKind: "server"},
	} {
		if err := r.Store(v); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	return dir
}

func listing(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, e := range entries {
		info, _ := e.Info()
		fmt.Fprintf(&b, "%s %d %s\n", e.Name(), info.Size(), info.ModTime())
	}
	return b.String()
}

func TestReplayIsLocalDryRunOnly(t *testing.T) {
	cfg := synthetic(t, func() time.Time { return epoch })
	path, _ := filepath.Abs("../../testdata/config/config.yaml")
	dir := recorded(t, cfg.Workloads)
	before := listing(t, dir)
	env := replayEnv{euid: 0, config: path, recordings: dir, now: func() time.Time { return epoch }}
	window := []string{"--from", "2026-04-01T11:50:00Z", "--to", "2026-04-01T12:00:00Z"}
	var out bytes.Buffer
	if code := replay(t.Context(), window, &out, env); code != 0 {
		t.Fatalf("dry run failed %d: %s", code, out.String())
	}
	got := out.String()
	for _, want := range []string{"dry run", "nothing uploaded", "2026-04-01T11:50:00Z", "2026-04-01T12:00:00Z", "records 3", "span 2", "log 1"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in %s", want, got)
		}
	}
	if strings.Contains(got, "/u/") || strings.Contains(got, "1111111111111111") || strings.Contains(got, "0100000000000000") {
		t.Fatal("dry run printed recorded content")
	}
	if listing(t, dir) != before {
		t.Fatal("dry run changed the recording")
	}
	for name, c := range map[string]struct {
		args []string
		euid int
		code int
		say  string
	}{
		"unprivileged":   {window, 1000, 1, "operator"},
		"upload":         {append([]string{"--upload"}, window...), 0, 1, "refused"},
		"offset":         {[]string{"--from", "2026-04-01T12:50:00+01:00", "--to", "2026-04-01T12:00:00Z"}, 0, 2, "UTC"},
		"local time":     {[]string{"--from", "2026-04-01 11:50:00", "--to", "2026-04-01T12:00:00Z"}, 0, 2, "UTC"},
		"reversed":       {[]string{"--from", "2026-04-01T12:00:00Z", "--to", "2026-04-01T11:50:00Z"}, 0, 2, "window"},
		"too wide":       {[]string{"--from", "2026-04-01T11:29:59Z", "--to", "2026-04-01T12:00:00Z"}, 0, 2, "30 minutes"},
		"future":         {[]string{"--from", "2026-04-01T11:59:00Z", "--to", "2026-04-01T12:00:01Z"}, 0, 2, "future"},
		"missing":        {[]string{"--from", "2026-04-01T11:50:00Z"}, 0, 2, "usage"},
		"destination":    {append([]string{"--to-url", "https://else.example.net"}, window...), 0, 2, "usage"},
		"extra argument": {append(window, "now"), 0, 2, "usage"},
	} {
		out.Reset()
		if code := replay(t.Context(), c.args, &out, replayEnv{euid: c.euid, config: path, recordings: dir, now: env.now}); code != c.code || !strings.Contains(out.String(), c.say) {
			t.Errorf("%s: exit %d: %s", name, code, out.String())
		}
	}
	// A missing or unprivileged recording is reported, never created or repaired.
	out.Reset()
	missing := filepath.Join(t.TempDir(), "absent")
	if code := replay(t.Context(), window, &out, replayEnv{euid: 0, config: path, recordings: missing, now: env.now}); code != 1 || !strings.Contains(out.String(), "unavailable") {
		t.Fatalf("missing recording: %d %s", code, out.String())
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal("dry run created a recording directory")
	}
	if listing(t, dir) != before {
		t.Fatal("refused invocations changed the recording")
	}
}

func TestReplayCommandUsesInstalledPathsAndOperatorCheck(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the operator check is only observable as an unprivileged user")
	}
	var out bytes.Buffer
	code := execute(context.Background(), []string{"replay", "--from", "2026-04-01T11:50:00Z", "--to", "2026-04-01T12:00:00Z"}, &out)
	if code != 1 || !strings.Contains(out.String(), "operator") {
		t.Fatalf("exit %d: %s", code, out.String())
	}
}
