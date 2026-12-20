package config

import (
	"errors"
	"math"
	"regexp"
	"strings"
)

var (
	domain  = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	label   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	release = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	token   = regexp.MustCompile(`^[a-zA-Z0-9_.~-]{32,256}$`)
)

func ValidVersion(s string) bool { return len(s) <= 32 && release.MatchString(s) }
func ValidDomain(s string) bool  { return len(s) <= 253 && domain.MatchString(s) }
func Workload(s string) bool {
	a, b, ok := strings.Cut(s, "/")
	return ok && label.MatchString(a) && label.MatchString(b) && a != "constructor" && a != "prototype" && b != "constructor" && b != "prototype"
}

type Settings struct {
	Checks      map[string]Check `json:"checks"`
	Diagnostics Diagnostics      `json:"diagnostics"`
	Incident    struct {
		RecoveryMinutes int `json:"recovery_minutes"`
	} `json:"incident"`
}
type Check struct {
	Enabled         bool    `json:"enabled"`
	Severity        string  `json:"severity"`
	DurationMinutes int     `json:"duration_minutes"`
	WindowMinutes   int     `json:"window_minutes"`
	MinRatio        float64 `json:"min_ratio"`
	MinErrors       int     `json:"min_errors"`
	Restarts        int     `json:"restarts"`
	Minutes         int     `json:"minutes"`
	Failures        int     `json:"failures"`
}
type Diagnostics struct {
	HostMetrics   bool `json:"host_metrics"`
	DockerEvents  bool `json:"docker_events"`
	ContainerLogs bool `json:"container_logs"`
	GunicornLogs  bool `json:"gunicorn_logs"`
	Traces        struct {
		Enabled            bool    `json:"enabled"`
		SlowRequestSeconds float64 `json:"slow_request_seconds"`
	} `json:"traces"`
	LocalRecording struct {
		Enabled bool `json:"enabled"`
		MaxMB   int  `json:"max_mb"`
	} `json:"local_recording"`
}

// Validate the effective shape, not the much more permissive override schema.
// All numerics have been normalized through JSON before this step.
func integer(v any, min, max float64) bool {
	n, ok := v.(float64)
	return ok && n >= min && n <= max && n == math.Trunc(n)
}
func positive(v any, max float64) bool { n, ok := v.(float64); return ok && n > 0 && n <= max }
func flag(v any) bool                  { _, ok := v.(bool); return ok }

var checkFields = map[string][]string{
	"http_unavailable": {"duration_minutes"}, "http_5xx": {"window_minutes", "min_ratio", "min_errors"},
	"brand_unreachable": {}, "http_4xx_spike": {}, "container_restart": {}, "memory_high": {},
	"agent_silent": {"minutes"},
	"restart_loop": {"restarts", "window_minutes"}, "flapping": {"failures", "window_minutes"},
}

func threshold(name string, v any) bool {
	switch name {
	case "minutes", "duration_minutes", "window_minutes":
		return integer(v, 1, 1440)
	case "min_ratio":
		return positive(v, 1)
	case "min_errors":
		return integer(v, 1, 1000000)
	case "restarts", "failures":
		return integer(v, 1, 120)
	}
	return false
}
func validateSettings(s map[string]any) error {
	checks, _ := s["checks"].(map[string]any)
	diag, _ := s["diagnostics"].(map[string]any)
	incident, _ := s["incident"].(map[string]any)
	if len(s) != 3 || checks == nil || diag == nil || len(incident) != 1 || !integer(incident["recovery_minutes"], 1, 1440) {
		return errors.New("invalid settings or incident.recovery_minutes")
	}
	for k, v := range checks {
		fields, ok := checkFields[k]
		check, _ := v.(map[string]any)
		if !ok || len(check) != 2+len(fields) || !flag(check["enabled"]) {
			return errors.New("invalid settings.checks")
		}
		switch check["severity"] {
		case "minor", "major", "critical":
		default:
			return errors.New("invalid checks.severity")
		}
		for _, f := range fields {
			if !threshold(f, check[f]) {
				return errors.New("invalid checks." + f)
			}
		}
	}
	for k, v := range diag {
		group, _ := v.(map[string]any)
		switch k {
		case "host_metrics", "docker_events", "container_logs", "gunicorn_logs":
			if flag(v) {
				continue
			}
		case "traces":
			if len(group) == 2 && flag(group["enabled"]) && positive(group["slow_request_seconds"], 3600) {
				continue
			}
		case "local_recording":
			if len(group) == 2 && flag(group["enabled"]) && integer(group["max_mb"], 1, 500) {
				continue
			}
		}
		return errors.New("invalid settings.diagnostics")
	}
	return nil
}
