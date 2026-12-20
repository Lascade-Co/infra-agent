// Package config loads node-local settings and separate trusted deployment data.
package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"go.yaml.in/yaml/v3"
)

type RuntimeConfig struct {
	Node                 string           `json:"node"`
	Service              string           `json:"service"`
	Mode                 string           `json:"mode"`
	Version              string           `json:"version"`
	CredentialGeneration int64            `json:"credentialGeneration"`
	Workloads            []string         `json:"workloads"`
	Settings             Settings         `json:"settings"`
	ConfigHash           string           `json:"configHash"`
	EventsURL            string           `json:"-"`
	OTLPBase             string           `json:"-"`
	NodeToken            string           `json:"-"`
	OTLPToken            string           `json:"-"`
	ReceiverToken        string           `json:"-"`
	Now                  func() time.Time `json:"-"`
}

// Load reads a staged or installed pair. Neither YAML nor the environment can
// choose a destination, listen address, token source, or path on the host.
func Load(path string, now func() time.Time) (*RuntimeConfig, error) {
	cfg, err := LoadPublic(path, now)
	if err != nil {
		return nil, err
	}
	secret, err := readFile(filepath.Join(filepath.Dir(path), "credentials.env"), 4096, 0037)
	if err != nil {
		return nil, errors.New("invalid credentials.env")
	}
	if err := cfg.credentials(secret); err != nil {
		return nil, err
	}
	return cfg, nil
}

// LoadPublic validates the non-secret, hashed configuration only. The host
// helper must never open the agent's private deployment credentials.
func LoadPublic(path string, now func() time.Time) (*RuntimeConfig, error) {
	if now == nil || !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Base(path) != "config.yaml" {
		return nil, errors.New("invalid config path")
	}
	b, err := readFile(path, 64<<10, 0022)
	if err != nil {
		return nil, errors.New("invalid config.yaml")
	}
	doc, err := decode(b)
	if err != nil {
		return nil, err
	}
	cfg := &RuntimeConfig{Now: now}
	for k := range doc {
		switch k {
		case "v", "node", "service", "mode", "credentialGeneration", "version", "configHash", "settings", "workloads":
		default:
			return nil, errors.New("unknown config field")
		}
	}
	if doc["v"] != float64(1) || !integer(doc["credentialGeneration"], 0, 9007199254740991) {
		return nil, errors.New("invalid v or credentialGeneration")
	}
	if s, _ := doc["settings"].(map[string]any); s == nil {
		return nil, errors.New("missing settings")
	} else if err := validateSettings(s); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(doc)
	if err != nil || json.Unmarshal(raw, cfg) != nil {
		return nil, errors.New("invalid config fields")
	}
	if !ValidDomain(cfg.Node) || !ValidDomain(cfg.Service) {
		return nil, errors.New("invalid node or service")
	}
	if cfg.Mode != "shadow" && cfg.Mode != "live" {
		return nil, errors.New("invalid mode")
	}
	if !ValidVersion(cfg.Version) {
		return nil, errors.New("invalid version")
	}
	if cfg.Workloads == nil || len(cfg.Workloads) > 128 {
		return nil, errors.New("invalid workloads")
	}
	sorted := slices.Sorted(slices.Values(cfg.Workloads))
	for i, w := range sorted {
		if !Workload(w) || i > 0 && sorted[i-1] == w {
			return nil, errors.New("invalid workload")
		}
	}
	delete(doc, "configHash")
	_, digest, err := canonical(doc)
	if err != nil || digest != cfg.ConfigHash {
		return nil, errors.New("invalid configHash")
	}
	return cfg, nil
}

func readFile(path string, limit int64, forbidden os.FileMode) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&forbidden != 0 || info.Size() > limit {
		return nil, errors.New("invalid file or permissions")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errors.New("invalid size")
	}
	return b, nil
}

// YAML is a data format only. Reject duplicate keys, aliases, tagged values,
// extra documents, implicit nulls and non-string keys before decoding structs.
func decode(data []byte) (map[string]any, error) {
	bad := errors.New("invalid config YAML")
	d := yaml.NewDecoder(bytes.NewReader(data))
	var root, extra yaml.Node
	if d.Decode(&root) != nil || d.Decode(&extra) != io.EOF || !plain(&root, 0) {
		return nil, bad
	}
	var values map[string]any
	if root.Decode(&values) != nil {
		return nil, bad
	}
	b, err := json.Marshal(values)
	if err != nil || json.Unmarshal(b, &values) != nil {
		return nil, bad
	}
	return values, nil
}
func plain(n *yaml.Node, depth int) bool {
	if depth > 8 || n.Anchor != "" || n.Style&yaml.TaggedStyle != 0 {
		return false
	}
	switch n.Kind {
	case yaml.DocumentNode, yaml.MappingNode, yaml.SequenceNode:
		for i, c := range n.Content {
			if n.Kind == yaml.MappingNode && i%2 == 0 && c.Tag != "!!str" || !plain(c, depth+1) {
				return false
			}
		}
		return true
	case yaml.ScalarNode:
		switch n.Tag {
		case "!!bool":
			return n.Value == "true" || n.Value == "false"
		case "!!str", "!!int", "!!float":
			return true
		}
	}
	return false
}

// encoding/json sorts map keys at every depth, keeps arrays in order and
// encodes finite float64 values using the ECMAScript thresholds. All strings
// admitted by the schema are safe ASCII, so HTML escaping never applies.
func canonical(doc map[string]any) ([]byte, string, error) {
	b, err := json.Marshal(doc)
	sum := sha256.Sum256(b)
	return b, hex.EncodeToString(sum[:]), err
}

func (cfg *RuntimeConfig) credentials(data []byte) error {
	bad := errors.New("invalid credentials.env keys or values")
	kv := map[string]string{}
	for line := range strings.SplitSeq(string(data), "\n") {
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if _, dup := kv[k]; !ok || dup || v == "" {
			return bad
		}
		switch k {
		case "COORDINATOR_ORIGIN", "OTLP_ORIGIN":
			host, ok := strings.CutPrefix(v, "https://")
			if !ok || !ValidDomain(host) {
				return errors.New("invalid HTTPS origin")
			}
		case "COORDINATOR_TOKEN", "OTLP_TOKEN", "RECEIVER_TOKEN":
			if !token.MatchString(v) {
				return bad
			}
		case "CREDENTIAL_GENERATION":
			if v != strconv.FormatInt(cfg.CredentialGeneration, 10) {
				return errors.New("invalid CREDENTIAL_GENERATION")
			}
		default:
			return bad
		}
		kv[k] = v
	}
	cfg.NodeToken, cfg.OTLPToken, cfg.ReceiverToken = kv["COORDINATOR_TOKEN"], kv["OTLP_TOKEN"], kv["RECEIVER_TOKEN"]
	if cfg.NodeToken == "" || cfg.OTLPToken == "" || cfg.NodeToken == cfg.OTLPToken || kv["COORDINATOR_ORIGIN"] == "" || kv["OTLP_ORIGIN"] == "" || kv["CREDENTIAL_GENERATION"] == "" || cfg.Settings.Diagnostics.Traces.Enabled && cfg.ReceiverToken == "" || cfg.ReceiverToken == cfg.OTLPToken || cfg.ReceiverToken == cfg.NodeToken {
		return bad
	}
	cfg.EventsURL = kv["COORDINATOR_ORIGIN"] + "/v1/events"
	cfg.OTLPBase = kv["OTLP_ORIGIN"] + "/otlp"
	return nil
}
