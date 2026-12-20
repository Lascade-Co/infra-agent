package release

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestManifestMatchesArtifacts(t *testing.T) {
	files := writeArtifacts(t)
	manifest, err := Manifest("0.12.3", files)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Version != "0.12.3" {
		t.Errorf("version = %q, want 0.12.3", manifest.Version)
	}

	want := make(map[string]string, len(files))
	for arch, path := range files {
		contents, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		want[arch] = fmt.Sprintf("%x", sha256.Sum256(contents))
	}
	if !reflect.DeepEqual(manifest.SHA256, want) {
		t.Errorf("sha256 = %v, want %v", manifest.SHA256, want)
	}
}

func TestManifestEncoding(t *testing.T) {
	manifest := ReleaseManifest{Version: "1.2.3", SHA256: map[string]string{
		"linux-arm64": strings.Repeat("2", 64),
		"linux-amd64": strings.Repeat("a", 64),
	}}
	want := map[string]any{
		"version": "1.2.3",
		"sha256": map[string]any{
			"linux-amd64": strings.Repeat("a", 64),
			"linux-arm64": strings.Repeat("2", 64),
		},
	}
	for _, codec := range []struct {
		name    string
		marshal func(any) ([]byte, error)
		decode  func([]byte, any) error
	}{
		{"json", json.Marshal, json.Unmarshal},
		{"yaml", yaml.Marshal, yaml.Unmarshal},
	} {
		t.Run(codec.name, func(t *testing.T) {
			first, err := codec.marshal(manifest)
			if err != nil {
				t.Fatal(err)
			}
			second, err := codec.marshal(manifest)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(first, second) {
				t.Errorf("nondeterministic encoding: %q != %q", first, second)
			}
			var got map[string]any
			if err := codec.decode(first, &got); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("decoded manifest = %#v, want %#v", got, want)
			}
		})
	}
}

func TestManifestRejectsInvalidVersion(t *testing.T) {
	files := writeArtifacts(t)
	for _, version := range []string{
		"", "v1.2.3", "latest", "1.2", "1.2.3-beta", "1.2.3+build", "01.2.3",
		"1.02.3", "1.2.03", "1.2.3\n", strings.Repeat("1", 29) + ".2.3",
	} {
		if _, err := Manifest(version, files); err == nil {
			t.Errorf("Manifest accepted invalid version %q", version)
		}
	}
	if _, err := Manifest(strings.Repeat("1", 28)+".2.3", files); err != nil {
		t.Errorf("Manifest rejected a valid 32-character version: %v", err)
	}
}

func TestManifestRejectsInvalidArchitectureSets(t *testing.T) {
	files := writeArtifacts(t)
	amd64, arm64 := files["linux-amd64"], files["linux-arm64"]
	for _, tc := range []struct {
		name  string
		files map[string]string
	}{
		{"none", nil},
		{"missing amd64", map[string]string{"linux-arm64": arm64}},
		{"missing arm64", map[string]string{"linux-amd64": amd64}},
		{"unknown replacement", map[string]string{"linux-amd64": amd64, "linux-386": arm64}},
		{"unknown extra", map[string]string{"linux-amd64": amd64, "linux-arm64": arm64, "linux-386": arm64}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Manifest("1.2.3", tc.files); err == nil {
				t.Error("Manifest accepted an invalid architecture set")
			}
		})
	}
}

func TestManifestRejectsInvalidArtifactPaths(t *testing.T) {
	files := writeArtifacts(t)
	dir := t.TempDir()
	link := filepath.Join(dir, "binary-link")
	if err := os.Symlink(files["linux-amd64"], link); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"directory": dir,
		"symlink":   link,
		"missing":   filepath.Join(dir, "absent"),
		"empty":     "",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Manifest("1.2.3", map[string]string{
				"linux-amd64": path,
				"linux-arm64": files["linux-arm64"],
			}); err == nil {
				t.Error("Manifest accepted an invalid artifact path")
			}
		})
	}
}

func writeArtifacts(t *testing.T) map[string]string {
	t.Helper()
	dir := t.TempDir()
	files := make(map[string]string, 2)
	for arch, contents := range map[string][]byte{
		"linux-amd64": {0xff, 'X', '8', '6', 0},
		"linux-arm64": {0, 'A', 'R', 'M', 0xff, '\n'},
	} {
		path := filepath.Join(dir, arch)
		if err := os.WriteFile(path, contents, 0o600); err != nil {
			t.Fatal(err)
		}
		files[arch] = path
	}
	return files
}
