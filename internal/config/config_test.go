package config

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixedClock() time.Time { return time.UnixMilli(1782900000000).UTC() }

const private = `COORDINATOR_ORIGIN=https://coordinator.example.invalid
OTLP_ORIGIN=https://telemetry.example.invalid
COORDINATOR_TOKEN=synthetic-node-token-AAAAAAAAAAAAAAA
OTLP_TOKEN=synthetic-ingest-key-BBBBBBBBBBBBBBB
RECEIVER_TOKEN=synthetic-local-auth-CCCCCCCCCCCCCCC
CREDENTIAL_GENERATION=0
`

func fixture(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../testdata/config/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
func files(t *testing.T, data string, protected string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range map[string]string{"config.yaml": data, "credentials.env": protected} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, "config.yaml")
}
func TestRejectsUnsafeRuntimeConfig(t *testing.T) {
	valid := fixture(t)
	for _, bad := range []string{"path: /etc/passwd", "coordinator: https://attacker.invalid", "otlp: http://attacker.invalid", "listen: 0.0.0.0:4318", "unknown: test", "token: SECRET", "node: shop.example.com", "---\n{}", "x: &alias [1,2,3]", strings.Repeat("#", 65536)} {
		badFile := files(t, valid+bad+"\n", private)
		if _, err := Load(badFile, fixedClock); err == nil {
			t.Fatal("unsafe input accepted")
		} else if strings.Contains(err.Error(), "SECRET") {
			t.Fatal("unsafe error")
		}
	}
	for old, change := range map[string]string{"shop/web": "shop/*", "shop/tasks": "shop/web", "shop.example.com": "../secret", "1.2.3": "latest", "621f": "721f", "mode: shadow": "mode: live", "max_mb: 500": "max_mb: 501", "critical": "fatal", "true": "yes"} {
		if _, err := Load(files(t, strings.Replace(valid, old, change, 1), private), fixedClock); err == nil {
			t.Errorf("accepted replacement for %s", old)
		}
	}
}
func TestPrivateDeploymentOnly(t *testing.T) {
	data := fixture(t)
	for _, unsafe := range []string{"", private + "EXTRA=SECRET\n", private + "OTLP_TOKEN=SECRET\n", strings.Replace(private, "https:", "http:", 1), strings.Replace(private, "//", "//SECRET@", 1), strings.Replace(private, ".invalid", ".invalid/redirect", 1), strings.Replace(private, ".invalid", ".invalid?SECRET", 1), strings.Replace(private, "GENERATION=0", "GENERATION=1", 1), strings.Replace(private, "RECEIVER_TOKEN", "UNKNOWN", 1)} {
		if _, err := Load(files(t, data, unsafe), fixedClock); err == nil || strings.Contains(err.Error(), "SECRET") {
			t.Error("credentials not protected")
		}
	}
	path := files(t, data, private)
	if err := os.Chmod(filepath.Join(filepath.Dir(path), "credentials.env"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, fixedClock); err == nil {
		t.Error("world-readable key accepted")
	}
	cfg, err := Load(files(t, data, private), fixedClock)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.EventsURL != "https://coordinator.example.invalid/v1/events" || cfg.OTLPBase != "https://telemetry.example.invalid/otlp" || cfg.Workloads[0] != "shop/web" || !cfg.Settings.Diagnostics.HostMetrics || cfg.Now() != fixedClock() {
		t.Fatal("mistaken deployment settings")
	}
	b, _ := json.Marshal(cfg)
	if bytes.Contains(b, []byte("synthetic")) {
		t.Error("serialized private data")
	}
}
func TestCanonicalFixtures(t *testing.T) {
	var suite struct {
		HashCases []struct {
			Input      map[string]any
			ConfigHash string
		}
		Settings         map[string]any
		RejectedSettings []map[string]any
	}
	b, err := os.ReadFile("../../testdata/events/v1.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &suite); err != nil {
		t.Fatal(err)
	}
	if len(suite.HashCases) != 2 || len(suite.RejectedSettings) == 0 {
		t.Fatal("empty golden set")
	}
	for _, tc := range suite.HashCases {
		_, digest, err := canonical(tc.Input)
		if err != nil || digest != tc.ConfigHash {
			t.Errorf("golden digest mismatch: %s %v", digest, err)
		}
	}
	if err := validateSettings(suite.Settings); err != nil {
		t.Errorf("rejected golden settings: %v", err)
	}
	for i, value := range suite.RejectedSettings {
		if err := validateSettings(value); err == nil {
			t.Errorf("accepted rejected settings %d", i)
		}
	}
	stalled := map[string]any{"enabled": true, "severity": "major", "minutes": float64(3)}
	suite.Settings["checks"].(map[string]any)["request_stalled"] = stalled
	if validateSettings(suite.Settings) == nil {
		t.Error("accepted a check outside the effective schema")
	}
}

// Traces need no local token. Files written when they did still load.
func TestReceiverTokenIsIgnored(t *testing.T) {
	const line = "RECEIVER_TOKEN=synthetic-local-auth-CCCCCCCCCCCCCCC\n"
	if !strings.Contains(private, line) {
		t.Fatal("fixture")
	}
	for _, other := range []string{line, "", "RECEIVER_TOKEN=\n", "RECEIVER_TOKEN=short\n", "RECEIVER_TOKEN=synthetic-node-token-AAAAAAAAAAAAAAA\n"} {
		cfg, err := Load(files(t, fixture(t), strings.Replace(private, line, other, 1)), fixedClock)
		if err != nil || !cfg.Settings.Diagnostics.Traces.Enabled || cfg.OTLPToken == "" {
			t.Errorf("%q: %v", other, err)
		}
	}
}
