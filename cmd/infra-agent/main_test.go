package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCLI(t *testing.T) {
	var out bytes.Buffer
	if execute(context.Background(), []string{"version"}, &out) != 0 || strings.TrimSpace(out.String()) != "0.0.0" {
		t.Fatal("missing build version")
	}
	file := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(file, []byte("token: SECRET"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"run", "--config", file}, {"validate", "--config", file}, {"--config", file}, {"validate", "--config", file, "--set", "token=SECRET"}, {"components"}, {"version", "extra"}} {
		out.Reset()
		if execute(context.Background(), args, &out) == 0 || out.Len() == 0 || strings.Contains(out.String(), "SECRET") {
			t.Fatal("invalid CLI or config not safely rejected")
		}
	}
}
func TestReadinessBelongsToCurrentUnitInvocation(t *testing.T) {
	b, err := os.ReadFile("../../packaging/infra-agent.service")
	if err != nil {
		t.Fatal(err)
	}
	// Verify the service manager owns the application's readiness directory and
	// will remove it even when SIGKILL prevents process cleanup.
	unit := map[string]string{}
	section := ""
	for line := range strings.Lines(string(b)) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			section = line
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok && section == "[Service]" {
			unit[k] = v
		}
	}
	dir := unit["RuntimeDirectory"]
	if dir == "" || filepath.Join("/run", dir) != readyDir || unit["RuntimeDirectoryMode"] != "0700" || unit["RuntimeDirectoryPreserve"] != "no" {
		t.Fatal("readiness can outlive systemd stop, failed startup, or crash")
	}
}

func TestFailedStartupInvalidatesReadiness(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "ready.json")
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("invalid: SECRET"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, []byte(`{"bootId":"old"}`), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	// Validation is read-only, even if another invocation is running.
	if start(t.Context(), "validate", path, marker, &out) == 0 {
		t.Fatal("invalid configuration accepted")
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("validation removed the live marker")
	}
	out.Reset()
	if start(t.Context(), "run", path, marker, &out) == 0 || !strings.Contains(out.String(), "invalid:") {
		t.Fatal("expected startup to fail during validation")
	}
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		t.Error("stale readiness survived failed startup")
	}
	// A missing marker is normal, including during a first installation.
	out.Reset()
	if start(t.Context(), "run", path, filepath.Join(dir, "absent"), &out) == 0 || !strings.Contains(out.String(), "invalid:") {
		t.Error("missing marker prevented configuration validation")
	}
	// An unexpected directory at the marker path must not be removed or
	// ignored, even if empty. Unlink must fail before reading the config.
	blocked := filepath.Join(dir, "blocked")
	if err := os.Mkdir(blocked, 0700); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if start(t.Context(), "run", path, blocked, &out) == 0 || !strings.Contains(out.String(), "readiness") || strings.Contains(out.String(), "invalid:") {
		t.Error("startup ignored failed readiness unlink")
	}
}

func TestBootAndReadiness(t *testing.T) {
	boot, err := bootID()
	if err != nil || len(boot) < 24 {
		t.Fatal("missing boot identity")
	}
	other, _ := bootID()
	if boot == other {
		t.Fatal("boot id reused")
	}
	path := filepath.Join(t.TempDir(), "ready.json")
	now := time.UnixMilli(1782900000000)
	body := []byte(`{"v":1,"payload":{"version":"1.2.3","features":[],"telemetryDrops":2}}`)
	if err := writeReady(path, body, now); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(body, b) {
		t.Fatal("stale readiness")
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm()&0077 != 0 {
		t.Fatal("public readiness")
	}
}
