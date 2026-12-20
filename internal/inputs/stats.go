// Package inputs reads only fixed host sources, never user-supplied paths.
package inputs

import (
	"errors"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"infra-agent/internal/proc"
)

const Interval = 10 * time.Second
const stale = 15 * time.Second

var ContainerID = regexp.MustCompile(`^[0-9a-f]{64}$`)
var unavailable = errors.New("input unavailable")

type Task struct {
	Workload string `json:"workload"`
	TaskID   string `json:"taskId"`
	Image    string `json:"image,omitempty"`
	Deployed int64  `json:"deployed,omitempty"`
}
type Evidence struct {
	Task
	CPUPct    *float64 `json:"cpuPct,omitempty"`
	MemoryPct *float64 `json:"memoryPct,omitempty"`
	Gap       bool     `json:"gap,omitempty"`
}
type Usage struct{ CPUUsec, Current, Limit uint64 }
type point struct {
	at    time.Time
	usage Usage
}

// Window belongs to exactly one selected task. Keep a bounded minute of
// cgroup v2 samples; never fill a missing interval with the previous value.
type Window struct {
	Task      Task
	points    []point
	highSince time.Time
	active    bool
}

func (w *Window) Sample(at time.Time, u Usage) (active, changed bool) {
	if len(w.points) > 0 {
		last := w.points[len(w.points)-1]
		if !at.After(last.at) {
			return w.active, false
		}
		if at.Sub(last.at) > stale || u.Limit != last.usage.Limit || u.CPUUsec < last.usage.CPUUsec {
			w.points = nil
			w.highSince = time.Time{}
		}
	}
	if u.Limit == 0 {
		w.points = nil
		w.highSince = time.Time{}
		return w.active, false
	}
	if len(w.points) == 8 {
		copy(w.points, w.points[1:])
		w.points = w.points[:7]
	}
	w.points = append(w.points, point{at, u})
	was := w.active
	if u.Current >= u.Limit-u.Limit/10 {
		if w.highSince.IsZero() {
			w.highSince = at
		}
		if at.Sub(w.highSince) >= 5*time.Minute {
			w.active = true
		}
	} else {
		w.active = false
		w.highSince = time.Time{}
	}
	return w.active, w.active != was
}

// SnapshotAt averages CPU over the available pre-event interval and reports
// the last observed memory against its actual budget, not a host fallback.
func (w *Window) SnapshotAt(at time.Time) Evidence {
	e := Evidence{Task: w.Task, Gap: true}
	var first, last point
	for _, p := range w.points {
		if p.at.After(at) || at.Sub(p.at) > time.Minute {
			continue
		}
		if first.at.IsZero() {
			first = p
		}
		last = p
	}
	if last.at.IsZero() || at.Sub(last.at) > stale {
		return e
	}
	mem := min(100, 100*float64(last.usage.Current)/float64(last.usage.Limit))
	e.MemoryPct = &mem
	if dt := last.at.Sub(first.at); dt >= time.Microsecond {
		cpu := min(100000, 100*float64(last.usage.CPUUsec-first.usage.CPUUsec)/float64(dt.Microseconds()))
		e.CPUPct = &cpu
		e.Gap = at.Sub(first.at) < time.Minute-stale
	}
	return e
}

// Files has no configurable production root. Walk every component with
// O_NOFOLLOW, including mount directories; reject FIFOs and hard-linked logs.
type Files struct {
	root       string
	volumeOpen func(int, string) (int, error)
}

func (fs Files) gunicorn(m Mount) (*os.File, error) {
	root, err := fs.open("var/lib/docker/volumes", true)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	resolve := fs.volumeOpen
	if resolve == nil {
		resolve = openVolume
	}
	suffix := m.Name + "/_data/error.log"
	fd, err := resolve(int(root.Fd()), suffix)
	if err != nil {
		return nil, unavailable
	}
	return regularFile(fd, suffix)
}

func (fs Files) open(path string, dir bool) (*os.File, error) {
	root := fs.root
	if root == "" {
		root = "/"
	}
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, unavailable
	}
	parts := strings.Split(path, "/")
	for i, name := range parts {
		if name == "." || name == ".." || name == "" {
			unix.Close(fd)
			return nil, unavailable
		}
		flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
		if dir || i < len(parts)-1 {
			flags |= unix.O_DIRECTORY
		}
		next, err := unix.Openat(fd, name, flags, 0)
		unix.Close(fd)
		if err != nil {
			return nil, unavailable
		}
		fd = next
	}
	if !dir {
		return regularFile(fd, path)
	}
	return os.NewFile(uintptr(fd), path), nil
}
func regularFile(fd int, path string) (*os.File, error) {
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 {
		unix.Close(fd)
		return nil, unavailable
	}
	return os.NewFile(uintptr(fd), path), nil
}

const groups = "sys/fs/cgroup/system.slice"

// Discover uses cgroup directory names to find tasks already running before
// installation. No Docker list endpoint or container directory walk is needed.
func (fs Files) Discover() ([]string, error) {
	d, err := fs.open(groups, true)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	names, err := d.Readdirnames(2049)
	if err != nil && err != io.EOF {
		return nil, unavailable
	}
	var ids []string
	for _, name := range names {
		s, ok := strings.CutPrefix(name, "docker-")
		id, end := strings.CutSuffix(s, ".scope")
		if ok && end && ContainerID.MatchString(id) {
			if len(ids) == proc.MaxTasks {
				return ids, unavailable
			}
			ids = append(ids, id)
		}
	}
	if len(names) > 2048 {
		return ids, unavailable
	}
	return ids, nil
}
func (fs Files) value(path, key string) (uint64, error) {
	f, err := fs.open(path, false)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(b) > 4096 {
		return 0, unavailable
	}
	s := strings.TrimSpace(string(b))
	if key != "" {
		for line := range strings.SplitSeq(s, "\n") {
			if v, ok := strings.CutPrefix(line, key+" "); ok {
				s = v
				break
			}
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, unavailable
	}
	return n, nil
}
func (fs Files) Usage(id string) (Usage, error) {
	if !ContainerID.MatchString(id) {
		return Usage{}, unavailable
	}
	base := groups + "/docker-" + id + ".scope/"
	limit, err := fs.value(base+"memory.max", "")
	if err != nil || limit == 0 {
		return Usage{}, unavailable
	}
	current, err := fs.value(base+"memory.current", "")
	if err != nil {
		return Usage{}, err
	}
	cpu, err := fs.value(base+"cpu.stat", "usage_usec")
	if err != nil {
		return Usage{}, err
	}
	return Usage{cpu, current, limit}, nil
}
