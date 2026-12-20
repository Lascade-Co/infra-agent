package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"infra-agent/internal/config"
	"infra-agent/internal/recording"
)

// replayEnv is the installed environment. Only tests substitute it; no flag,
// config field or environment variable can choose a path or destination.
type replayEnv struct {
	euid       int
	config     string
	recordings string
	now        func() time.Time
}

const replayUsage = "usage: infra-agent replay --from <UTC RFC 3339> --to <UTC RFC 3339>"

func utc(s string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339, s)
	return t, err == nil && strings.HasSuffix(s, "Z")
}

// replay is a manual, local, read-only inspection of the recording. Upload is
// refused: there is no verified signed replay configuration and no proof that
// the receiver excludes replayed data from alerting. Neither a flag nor config
// can supply that proof, so this command never opens a network connection.
func replay(ctx context.Context, args []string, out io.Writer, env replayEnv) int {
	flags := flag.NewFlagSet("replay", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	fromText, toText := flags.String("from", "", ""), flags.String("to", "", "")
	upload := flags.Bool("upload", false, "")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *fromText == "" || *toText == "" {
		fmt.Fprintln(out, replayUsage)
		return 2
	}
	if *upload {
		fmt.Fprintln(out, "upload refused: replay upload needs a verified signed replay configuration and proof of receiver-side replay exclusion; neither exists")
		return 1
	}
	from, okFrom := utc(*fromText)
	to, okTo := utc(*toText)
	switch now := env.now(); {
	case !okFrom || !okTo:
		fmt.Fprintln(out, "window must be RFC 3339 in UTC, for example 2026-04-01T11:50:00Z")
		return 2
	case !to.After(from):
		fmt.Fprintln(out, "window end must follow its start")
		return 2
	case to.Sub(from) > 30*time.Minute:
		fmt.Fprintln(out, "window must not exceed 30 minutes")
		return 2
	case to.After(now):
		fmt.Fprintln(out, "window must not end in the future")
		return 2
	}
	if env.euid != 0 {
		fmt.Fprintln(out, "replay requires local operator permission: run it as root on the node")
		return 1
	}
	cfg, err := config.LoadPublic(env.config, env.now)
	if err != nil {
		fmt.Fprintln(out, "installed configuration unavailable")
		return 1
	}
	local := cfg.Settings.Diagnostics.LocalRecording
	if !local.Enabled {
		fmt.Fprintln(out, "local recording is disabled for this node")
		return 1
	}
	opts := recording.Options{Dir: env.recordings, MaxBytes: int64(local.MaxMB) * 1_000_000, Workloads: cfg.Workloads, Now: env.now}
	kinds := map[string]int{}
	w := recording.TimeWindow{From: from.UnixMilli(), To: to.UnixMilli()}
	report, err := recording.Inspect(ctx, opts, w, func(v recording.RedactedRecord) error { kinds[v.Kind]++; return nil })
	if err != nil && !errors.Is(err, recording.ErrReplayLimit) {
		fmt.Fprintln(out, "recording unavailable or changed during inspection; rerun the dry run")
		return 1
	}
	parts := make([]string, 0, len(kinds))
	for _, k := range slices.Sorted(maps.Keys(kinds)) {
		parts = append(parts, fmt.Sprintf("%s %d", k, kinds[k]))
	}
	fmt.Fprintln(out, "replay dry run (local only, nothing uploaded)")
	fmt.Fprintf(out, "window %s to %s\n", from.UTC().Format(time.RFC3339), to.UTC().Format(time.RFC3339))
	fmt.Fprintf(out, "records %d (%s)\nbytes %d\n", report.Records, strings.Join(parts, ", "), report.Bytes)
	if err != nil {
		fmt.Fprintln(out, "limit reached; narrow the window")
		return 1
	}
	fmt.Fprintln(out, "upload unavailable: no verified signed replay configuration or receiver-side replay exclusion")
	return 0
}
