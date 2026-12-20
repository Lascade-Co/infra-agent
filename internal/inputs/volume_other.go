//go:build !linux

package inputs

// This build cannot verify the backing mount. Never open the file.
func openVolume(int, string) (int, error) { return -1, unavailable }
