package release

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"regexp"
)

// ReleaseManifest is the offline release record. json.Marshal and yaml.Marshal
// encode it deterministically with the version and sha256 fields.
type ReleaseManifest struct {
	Version string            `json:"version" yaml:"version"`
	SHA256  map[string]string `json:"sha256" yaml:"sha256"`
}

var stableVersion = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

// Manifest hashes the local release artifact for each required Linux architecture.
// The files map must contain exactly linux-amd64 and linux-arm64.
func Manifest(version string, files map[string]string) (ReleaseManifest, error) {
	if len(version) > 32 || !stableVersion.MatchString(version) {
		return ReleaseManifest{}, fmt.Errorf("invalid release version %q: want stable X.Y.Z of at most 32 characters", version)
	}

	arches := [...]string{"linux-amd64", "linux-arm64"}
	for arch := range files {
		if arch != arches[0] && arch != arches[1] {
			return ReleaseManifest{}, fmt.Errorf("unknown architecture %q", arch)
		}
	}
	for _, arch := range arches {
		if _, ok := files[arch]; !ok {
			return ReleaseManifest{}, fmt.Errorf("missing artifact for %s", arch)
		}
	}

	digests := make(map[string]string, len(arches))
	for _, arch := range arches {
		digest, err := hashArtifact(files[arch])
		if err != nil {
			return ReleaseManifest{}, fmt.Errorf("hash artifact for %s: %w", arch, err)
		}
		digests[arch] = digest
	}
	return ReleaseManifest{Version: version, SHA256: digests}, nil
}

func hashArtifact(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%q is not a regular non-symlink file", path)
	}

	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return "", fmt.Errorf("%q changed before it could be opened", path)
	}

	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
