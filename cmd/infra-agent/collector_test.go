//go:build ocb

package main

import (
	"context"
	"testing"
	"time"

	"infra-agent/internal/config"
)

func TestRestrictedPipelines(t *testing.T) {
	for _, tracing := range []bool{false, true} {
		cfg := &config.RuntimeConfig{ReceiverToken: "synthetic-receiver-token-AAAAAAAA"}
		cfg.Settings.Diagnostics.HostMetrics = true
		cfg.Settings.Diagnostics.Traces.Enabled = tracing
		c, err := newCollector(cfg, &intake{})
		if err != nil {
			t.Fatal(err)
		}
		if err = c.DryRun(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
}
func TestHostOnlyLifecycle(t *testing.T) {
	var cfg config.RuntimeConfig
	cfg.Settings.Diagnostics.HostMetrics = true
	// The real scraper must deliver the used-memory ratio for host memory_high.
	samples := make(chan float64, 4)
	in := &intake{memory: func(_ time.Time, ratio float64) {
		select {
		case samples <- ratio:
		default:
		}
	}}
	c, err := newCollector(&cfg, in)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	if !started(ctx, c, done) {
		t.Fatal("never ready")
	}
	for len(in.features(time.Now())) == 0 {
		select {
		case <-ctx.Done():
			t.Fatal("no host coverage")
		case <-time.After(50 * time.Millisecond):
		}
	}
	select {
	case ratio := <-samples:
		if ratio <= 0 || ratio > 1 {
			t.Fatalf("implausible used-memory ratio %v", ratio)
		}
	case <-ctx.Done():
		t.Fatal("host coverage without a used-memory ratio")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
