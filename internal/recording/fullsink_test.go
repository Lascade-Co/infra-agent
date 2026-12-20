//go:build darwin || linux

package recording

import (
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
)

// noRoomToGrow makes every file growth in this process fail with EFBIG, like a
// full disk, until the returned function restores the previous limit.
func noRoomToGrow(t *testing.T) func() {
	t.Helper()
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Skip("file size limit unavailable")
	}
	signal.Ignore(syscall.SIGXFSZ)
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: 0, Max: old.Max}); err != nil {
		signal.Reset(syscall.SIGXFSZ)
		t.Skip("cannot lower the file size limit")
	}
	restore := func() {
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
			t.Fatal(err)
		}
		signal.Reset(syscall.SIGXFSZ)
	}
	t.Cleanup(func() { _ = syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old); signal.Reset(syscall.SIGXFSZ) })
	return restore
}

func segmentFiles(t *testing.T, dir string) (names []string, empty int) {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, "*.seg"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if info.Size() == 0 {
			empty++
		}
		names = append(names, filepath.Base(p))
	}
	return names, empty
}

// childDir names the recording directory handed to a re-executed test
// process. Only that child lowers its file size limit, so the test runner's
// own files (for example -test.testlogfile) can never hit the limit.
const childDir = "INFRA_AGENT_RECORDING_FULL_DISK_DIR"

// Repeated failed appends must not leave empty segments behind: they would
// count towards the segment limit and eventually evict real history.
func TestFailedWriteLeavesNoEmptySegment(t *testing.T) {
	if dir := os.Getenv(childDir); dir != "" {
		failWrites(t, dir)
		return
	}
	dir := privateDir(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Only these flags: no test log, profile or output file reaches the child.
	cmd := exec.CommandContext(t.Context(), self, "-test.run=^TestFailedWriteLeavesNoEmptySegment$", "-test.count=1")
	cmd.Env = append(os.Environ(), childDir+"="+dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("full-disk child failed: %v\n%s", err, out)
	}
	if names, empty := segmentFiles(t, dir); len(names) != 2 || empty != 0 {
		t.Fatalf("after recovery: %v (%d empty)", names, empty)
	}
	o := options(t)
	o.Dir = dir
	var got int
	if _, err := Inspect(t.Context(), o, history(), func(RedactedRecord) error { got++; return nil }); err != nil || got != 2 {
		t.Fatalf("history lost: %d records, %v", got, err)
	}
}

// failWrites runs only in the child process.
func failWrites(t *testing.T, dir string) {
	o := options(t)
	o.Dir = dir
	r, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	store(t, r, span(clock.UnixMilli()-4))
	restore := noRoomToGrow(t)
	for i := range 3 {
		if r.Store(span(clock.UnixMilli()-3+int64(i))) == nil {
			restore()
			t.Fatal("write succeeded despite the file size limit")
		}
	}
	restore()
	if names, empty := segmentFiles(t, dir); len(names) != 1 || empty != 0 {
		t.Fatalf("after failed writes: %v (%d empty)", names, empty)
	}
	store(t, r, span(clock.UnixMilli()-1))
	if r.Metrics().Drops != 3 {
		t.Fatalf("drops %d", r.Metrics().Drops)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
}
