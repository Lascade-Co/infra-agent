package inputs

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

var now = time.Unix(1782900000, 0).UTC()
var id = strings.Repeat("a", 64)
var task = Task{Workload: "shop/web", TaskID: "task1", Image: "sha256:" + id, Deployed: now.Add(-time.Hour).UnixMilli()}

func TestSnapshotAndCompleteHighMemoryMinutes(t *testing.T) {
	w := Window{Task: task}
	if e := w.SnapshotAt(now); !e.Gap || e.MemoryPct != nil {
		t.Fatalf("invented pre-crash evidence: %+v", e)
	}
	for i := 0; i <= 30; i++ {
		at := now.Add(time.Duration(i) * 10 * time.Second)
		active, changed := w.Sample(at, Usage{CPUUsec: uint64(i) * 5_000_000, Current: 90, Limit: 100})
		if changed != (i == 30) || active != (i == 30) {
			t.Fatalf("wrong threshold at %s", at)
		}
	}
	at := now.Add(5 * time.Minute)
	e := w.SnapshotAt(at)
	if e.Gap || e.Task != task || e.MemoryPct == nil || *e.MemoryPct != 90 || e.CPUPct == nil || *e.CPUPct != 50 {
		t.Fatalf("bad last minute: %+v", e)
	}
	if !w.SnapshotAt(at.Add(time.Minute)).Gap {
		t.Fatal("stale samples")
	}
	if active, changed := w.Sample(at.Add(10*time.Second), Usage{CPUUsec: 160_000_000, Current: 89, Limit: 100}); active || !changed {
		t.Fatal("no high-memory recovery")
	}
}
func TestSkewGapsAndUnknownMemory(t *testing.T) {
	for _, skip := range []int{5, 10, 15} {
		w := Window{Task: task}
		for i := 0; i <= 30; i++ {
			if i == skip {
				continue
			}
			at := now.Add(time.Duration(i) * 10 * time.Second)
			if active, _ := w.Sample(at, Usage{Current: 95, Limit: 100}); active {
				t.Fatal("gap counted as high")
			}
		}
		if active, _ := w.Sample(now, Usage{Current: 999, Limit: 100}); active {
			t.Fatal("skew rewound evidence")
		}
		if active, _ := w.Sample(now.Add(6*time.Minute), Usage{Current: 999}); active {
			t.Fatal("missing limit counted as high")
		}
	}
}
func write(t *testing.T, root, path, data string) string {
	t.Helper()
	p := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	// Quiet for a while, so no error waits for a traceback.
	if err := os.Chtimes(p, now, now.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	return p
}
func TestCgroupFiles(t *testing.T) {
	fs := Files{root: t.TempDir()}
	dir := "sys/fs/cgroup/system.slice/docker-" + id + ".scope/"
	write(t, fs.root, dir+"memory.max", "100\n")
	write(t, fs.root, dir+"memory.current", "90\n")
	write(t, fs.root, dir+"cpu.stat", "usage_usec 12345\nuser_usec 123\n")
	ids, err := fs.Discover()
	if err != nil || len(ids) != 1 || ids[0] != id {
		t.Fatal("cannot find existing tasks")
	}
	u, err := fs.Usage(id)
	if err != nil || u.Current != 90 || u.Limit != 100 || u.CPUUsec != 12345 {
		t.Fatalf("bad stats %+v %v", u, err)
	}
	write(t, fs.root, dir+"memory.max", "max\n")
	if _, err = fs.Usage(id); err == nil {
		t.Fatal("unbounded limit misclassified")
	}
	if _, err = fs.Usage("../etc"); err == nil {
		t.Fatal("traversal")
	}
}
func TestLogRotationAndRedaction(t *testing.T) {
	fs := Files{root: t.TempDir()}
	var tail Tail
	path := "var/lib/docker/containers/" + id + "/" + id + "-json.log"
	p := write(t, fs.root, path, "")
	if _, gap := fs.Poll(&tail, id, task, nil, now); gap {
		t.Fatal("cannot open json log")
	}
	row := `{"log":"[ERROR] SECRET user_id=private","stream":"stderr","time":"2026-07-01T10:00:00Z"}` + "\n"
	write(t, fs.root, path, row+strings.Replace(row, "SECRET", "/healthcheck/", 1)+strings.Replace(row, "SECRET", "/ping/", 1))
	logs, gap := fs.Poll(&tail, id, task, nil, now)
	if gap || len(logs) != 1 || logs[0].Code != "error" {
		t.Fatalf("lost logs: %+v %t", logs, gap)
	}
	b, _ := json.Marshal(logs)
	if bytes.Contains(b, []byte("private")) || logs[0].Message != "[ERROR] SECRET user_id=…" {
		t.Fatalf("leaked or lost message: %s", b)
	}
	if logs, _ = fs.Poll(&tail, id, task, nil, now); len(logs) != 0 {
		t.Fatal("duplicate")
	}
	if err := os.Rename(p, p+".1"); err != nil {
		t.Fatal(err)
	}
	write(t, fs.root, path, row)
	if logs, gap = fs.Poll(&tail, id, task, nil, now); len(logs) != 1 || !gap {
		t.Fatal("rotation not detected")
	}
}

// G7: only the exact health paths are probes. A real route that merely starts
// with the same letters must keep its error evidence.
func TestOnlyExactHealthPathsAreDropped(t *testing.T) {
	fs := Files{root: t.TempDir()}
	var tail Tail
	path := "var/lib/docker/containers/" + id + "/" + id + "-json.log"
	write(t, fs.root, path, "")
	if _, gap := fs.Poll(&tail, id, task, nil, now); gap {
		t.Fatal("cannot open json log")
	}
	probes := []string{`GET /ping/ HTTP/1.1`, `GET /ping HTTP/1.1`, `GET /healthcheck HTTP/1.1`, `GET /healthcheck/ HTTP/1.1`, `GET /ping?x=1 HTTP/1.1`, `\"GET /healthcheck/\"`, `http://shop.example.com/ping/ failed`}
	real := []string{`GET /pingback HTTP/1.1`, `GET /ping-status HTTP/1.1`, `GET /api/ping HTTP/1.1`, `GET /healthchecks/3 HTTP/1.1`, `GET /pings/ HTTP/1.1`}
	var rows strings.Builder
	for _, msg := range append(probes, real...) {
		rows.WriteString(`{"log":"[ERROR] ` + msg + `","stream":"stderr","time":"2026-07-01T10:00:00Z"}` + "\n")
	}
	write(t, fs.root, path, rows.String())
	logs, gap := fs.Poll(&tail, id, task, nil, now)
	if gap || len(logs) != len(real) {
		t.Fatalf("kept %d of %d real error lines (gap %t)", len(logs), len(real), gap)
	}
}

func TestUnverifiableBackingFailsClosed(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("Linux uses kernel-enforced resolution")
	}
	fs := Files{root: t.TempDir()}
	mount := Mount{Type: "volume", Driver: "local", Name: "shop_gunicorn_logs", Source: "/var/lib/docker/volumes/shop_gunicorn_logs/_data", Destination: "/var/log/gunicorn"}
	write(t, fs.root, mount.Source+"/error.log", "[ERROR] private\n")
	if _, gap := fs.Poll(&Tail{}, id, task, &mount, now); !gap {
		t.Fatal("inspect alone trusted backing without mount verification")
	}
}

func TestGlobalOOMWithoutDockerVictim(t *testing.T) {
	line := `{"_TRANSPORT":"kernel","__REALTIME_TIMESTAMP":"1782900000000000","MESSAGE":"oom-kill:constraint=CONSTRAINT_NONE,global_oom,task_memcg=/system.slice/other.service,task=SECRET"}` + "\n"
	facts, err := parseJournal(strings.NewReader(line+strings.Replace(line, "global_oom", "oom_memcg=/other", 1)), now)
	if err != nil || len(facts) != 1 || facts[0].Container != "" || facts[0].Code != "host_oom" {
		t.Fatalf("missing host-level evidence: %+v, %v", facts, err)
	}
}

func TestGunicornOnlyVerifiedLocalVolume(t *testing.T) {
	fs := Files{root: t.TempDir()}
	var tail Tail
	mount := Mount{Type: "volume", Driver: "local", Name: "shop_gunicorn_logs", Source: "/var/lib/docker/volumes/shop_gunicorn_logs/_data", Destination: "/var/log/gunicorn/"}
	path := mount.Source + "/error.log"
	p := write(t, fs.root, path, "")
	// Simulate the kernel rejecting a bind-backed local volume, even though
	// its path and inspect metadata look identical to a normal local volume.
	fs.volumeOpen = func(_ int, suffix string) (int, error) {
		if suffix != "shop_gunicorn_logs/_data/error.log" {
			t.Fatalf("resolution not anchored at volume root: %q", suffix)
		}
		return -1, unix.EXDEV
	}
	if _, gap := fs.Poll(&tail, id, task, &mount, now); !gap {
		t.Fatal("mount crossing was allowed")
	}
	fs.volumeOpen = nil
	if runtime.GOOS != "linux" {
		// Positive fixture only. Production on this platform always fails closed.
		fs.volumeOpen = func(root int, suffix string) (int, error) {
			return unix.Openat(root, suffix, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		}
	}
	if _, gap := fs.Poll(&tail, id, task, &mount, now); gap {
		t.Fatal("verified mount refused")
	}
	write(t, fs.root, path, "[CRITICAL] WORKER TIMEOUT SECRET\n")
	logs, gap := fs.Poll(&tail, id, task, &mount, now)
	if gap || len(logs) != 1 || logs[0].Code != "worker_timeout" {
		t.Fatalf("expected timeout, got %+v", logs)
	}
	for _, m := range []Mount{{}, {Type: "bind", Driver: "local", Name: mount.Name, Source: mount.Source, Destination: mount.Destination}, {Type: "volume", Driver: "local", Name: "other", Source: mount.Source, Destination: mount.Destination}} {
		if _, gap = fs.Poll(&tail, id, task, &m, now); !gap {
			t.Fatal("trusted unapproved mount")
		}
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	write(t, fs.root, mount.Source+"/access.log", "[ERROR] SECRET\n")
	if err := os.Symlink("access.log", p); err != nil {
		t.Fatal(err)
	}
	if logs, gap = fs.Poll(&tail, id, task, &mount, now); !gap || len(logs) != 0 {
		t.Fatal("followed symlink")
	}
}
func TestJournalOOMIsTaskSpecific(t *testing.T) {
	text := `{"_TRANSPORT":"kernel","__REALTIME_TIMESTAMP":"1782900000000000","MESSAGE":"oom-kill:constraint=CONSTRAINT_NONE,global_oom,task_memcg=/system.slice/docker-` + id + `.scope,task=SECRET"}` + "\n"
	facts, err := parseJournal(strings.NewReader(text+strings.Replace(text, "kernel", "stdout", 1)), now)
	if err != nil || len(facts) != 1 || facts[0].Container != id || facts[0].Code != "host_oom" {
		t.Fatalf("bad OOM detection %+v", facts)
	}
	if _, err = parseJournal(strings.NewReader(strings.Repeat("x", 65537)), now); err == nil {
		t.Fatal("unbounded journal")
	}
}
