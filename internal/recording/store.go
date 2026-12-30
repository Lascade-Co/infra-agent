// Package recording keeps a bounded, node-local diagnostic history. Only the
// writer repairs or removes files. Independent inspections are read-only.
package recording

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"infra-agent/internal/config"
	"infra-agent/internal/inputs"
	"infra-agent/internal/redact"
)

const (
	maxSegment  = 5_000_000
	maxSegments = 1024
	maxRecord   = 4096
	maxBudget   = 500_000_000
)

var (
	ErrClosed   = errors.New("recording closed")
	ErrBusy     = errors.New("recording busy")
	invalid     = errors.New("invalid recording input")
	corrupt     = errors.New("invalid recording frame")
	segmentName = regexp.MustCompile(`^[0-9]{19}\.seg$`)
	hexID       = regexp.MustCompile(`^[a-f0-9]+$`)
	taskID      = regexp.MustCompile(`^[a-z0-9]{1,64}$`)
	release     = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
)

type RedactedRecord struct {
	Kind         string            `json:"kind"`
	Name         string            `json:"name,omitempty"` // spans only; empty before names were kept
	At           int64             `json:"at"`
	DurationMs   float64           `json:"durationMs,omitempty"`
	Status       string            `json:"status,omitempty"`
	TraceID      string            `json:"traceId,omitempty"`
	Route        string            `json:"route"`
	Attrs        map[string]string `json:"attrs,omitempty"`
	SpanID       string            `json:"spanId,omitempty"`
	ParentSpanID string            `json:"parentSpanId,omitempty"`
	SpanKind     string            `json:"spanKind,omitempty"`
}

// Size estimates the memory one record holds: the struct, its map and every
// string. Queues that wait for a decision are bounded by it.
func (v RedactedRecord) Size() int {
	n := 640 + len(v.Name) + len(v.Status) + len(v.TraceID) + len(v.Route) + len(v.SpanID) + len(v.ParentSpanID)
	if len(v.Attrs) > 8 {
		n += 512
	}
	for _, x := range v.Attrs {
		n += len(x)
	}
	return n
}

// WorkloadAttr labels a span with the workload that sent it, as logs are. The
// agent sets it from its own configuration; a sender cannot.
const WorkloadAttr = "infra.workload"

// CleanSpan rebuilds a span from its approved fields: the route template, the
// readable name and attributes without credentials, valid identifiers, and a
// workload only if it is one of the configured ones.
func CleanSpan(v RedactedRecord, workloads []string) (RedactedRecord, error) {
	a, route, err := redact.Redact(v.Attrs, v.Route)
	if err != nil {
		return RedactedRecord{}, err
	}
	if v.DurationMs < 0 || math.IsNaN(v.DurationMs) || math.IsInf(v.DurationMs, 0) {
		return RedactedRecord{}, invalid
	}
	redact.SpanText(a, v.Attrs)
	if w := v.Attrs[WorkloadAttr]; slices.Contains(workloads, w) {
		a[WorkloadAttr] = w
	}
	r := RedactedRecord{Kind: "span", Name: redact.Text(v.Name, redact.MaxName), At: v.At, DurationMs: v.DurationMs, Route: route, Attrs: a,
		TraceID: identifier(v.TraceID, 32), SpanID: identifier(v.SpanID, 16), ParentSpanID: identifier(v.ParentSpanID, 16)}
	if v.Status == "ok" || v.Status == "error" {
		r.Status = v.Status
	}
	switch v.SpanKind {
	case "server", "client", "producer", "consumer", "internal", "unspecified":
		r.SpanKind = v.SpanKind
	}
	return r, nil
}

// Dir is the installed private recordings directory, not a config setting.
// MaxBytes is decimal MB * 1_000_000. SegmentBytes can only lower the cap.
type Options struct {
	Dir                    string
	MaxBytes, SegmentBytes int64
	Now                    func() time.Time
	Workloads              []string
}

func (o *Options) validate() error {
	if !filepath.IsAbs(o.Dir) || o.MaxBytes < 512 || o.MaxBytes > maxBudget || o.SegmentBytes < 0 || o.SegmentBytes > maxSegment || len(o.Workloads) > 128 {
		return invalid
	}
	if o.SegmentBytes == 0 {
		o.SegmentBytes = min(maxSegment, o.MaxBytes/4)
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	o.Workloads = slices.Clone(o.Workloads)
	for _, w := range o.Workloads {
		if !config.Workload(w) {
			return invalid
		}
	}
	return nil
}

func identifier(id string, size int) string {
	if len(id) == size && hexID.MatchString(id) && strings.Trim(id, "0") != "" {
		return id
	}
	return ""
}

// Rebuild from the approved fields, both on ingress and after decoding old
// frames. A span or lifecycle event can never claim a host identity.
func (o Options) clean(v RedactedRecord) (RedactedRecord, error) {
	if v.At <= 0 || v.At > 1<<53-1 || len(v.Route) > 2048 || len(v.Attrs) > 64 {
		return RedactedRecord{}, invalid
	}
	for k, x := range v.Attrs {
		limit := 2048
		if v.Kind == "log" && k == "trace" {
			limit = inputs.MaxTrace
		}
		if len(k) > 128 || len(x) > limit {
			return RedactedRecord{}, invalid
		}
	}
	if v.Kind == "span" {
		return CleanSpan(v, o.Workloads)
	}
	a, route, err := redact.Redact(v.Attrs, v.Route)
	if err != nil {
		return RedactedRecord{}, err
	}
	r := RedactedRecord{Kind: v.Kind, At: v.At, Route: route, Attrs: a}
	if v.Status == "ok" || v.Status == "error" {
		r.Status = v.Status
	}
	switch v.Kind {
	case "log":
		if a["infra.event"] == "" {
			break
		}
		r.TraceID = identifier(v.TraceID, 32)
		r.SpanID = identifier(v.SpanID, 16)
		return r, nil
	case "host", "sample":
	default:
		return RedactedRecord{}, invalid
	}
	r.Route = "unknown"
	r.Attrs, err = o.hostAttrs(v)
	return r, err
}

func (o Options) hostAttrs(v RedactedRecord) (map[string]string, error) {
	a := v.Attrs
	out := make(map[string]string)
	if a["gap"] == "true" {
		out["gap"] = "true"
	}
	if v.Kind == "log" {
		l := inputs.LogFrom(a).Clean()
		if !l.Valid() {
			return nil, invalid
		}
		l.Put(out)
		switch l.Source {
		case "gunicorn_logs":
			for _, w := range o.Workloads {
				stack, _, _ := strings.Cut(w, "/")
				if stack == a["stack"] {
					out["stack"] = stack
					return out, nil
				}
			}
			return nil, invalid
		case "docker":
			return out, nil
		case "kernel":
			if l.Code == "host_oom" && a["workload"] == "" {
				return out, nil
			}
		}
	}
	if !slices.Contains(o.Workloads, a["workload"]) || !taskID.MatchString(a["taskId"]) {
		return nil, invalid
	}
	out["workload"], out["taskId"] = a["workload"], a["taskId"]
	if release.MatchString(a["release"]) {
		out["release"] = a["release"]
	}
	if n, err := strconv.ParseInt(a["deployed"], 10, 64); err == nil && n > 0 && n <= v.At {
		out["deployed"] = strconv.FormatInt(n, 10)
	}
	for _, k := range []string{"cpuPct", "memoryPct"} {
		n, err := strconv.ParseFloat(a[k], 64)
		if err == nil && n >= 0 && n <= 100000 && (k != "memoryPct" || n <= 100) {
			out[k] = strconv.FormatFloat(n, 'f', 2, 64)
		}
	}
	if v.Kind == "host" {
		if (a["signal"] != "container_restart" && a["signal"] != "memory_high") || (a["active"] != "true" && a["active"] != "false") {
			return nil, invalid
		}
		out["signal"], out["active"] = a["signal"], a["active"]
		for _, k := range []string{"oom", "restartLoop"} {
			if a[k] == "true" {
				out[k] = "true"
			}
		}
		if n, err := strconv.ParseUint(a["exitCode"], 10, 8); err == nil {
			out["exitCode"] = strconv.FormatUint(n, 10)
		}
	}
	return out, nil
}

// Each frame is length | CRC32 | JSON. Never trust a length before checking
// it against both the remaining bytes and an independent per-record maximum.
func frame(b []byte) []byte {
	out := make([]byte, 8+len(b))
	binary.BigEndian.PutUint32(out, uint32(len(b)))
	binary.BigEndian.PutUint32(out[4:], crc32.ChecksumIEEE(b))
	copy(out[8:], b)
	return out
}

func unframe(b []byte) ([]byte, []byte, error) {
	if len(b) < 8 {
		return nil, nil, corrupt
	}
	n := binary.BigEndian.Uint32(b)
	if n == 0 || n > maxRecord || n > uint32(len(b)-8) || crc32.ChecksumIEEE(b[8:8+n]) != binary.BigEndian.Uint32(b[4:]) {
		return nil, nil, corrupt
	}
	return b[8 : 8+n], b[8+n:], nil
}

type segment struct {
	name              string
	size, first, last int64
	count             uint64
}

func (s *segment) add(at int64, n int) {
	if s.count == 0 || at < s.first {
		s.first = at
	}
	s.last = max(s.last, at)
	s.size += int64(n)
	s.count++
}

// Drops counts lost records (at least one per corrupt suffix), rejected writes
// and dropped pins. Truncated counts removed segments, suffixes and pin losses.
type Metrics struct{ Bytes, Drops, Truncated, Pins uint64 }

type Recorder struct {
	opts                             Options
	dir                              *os.File
	gate                             sync.RWMutex
	jobs                             chan func()
	done                             chan struct{}
	closed                           bool
	closeErr                         error
	drops, truncated, used, pinCount atomic.Uint64
	replayMu                         sync.Mutex
	rate                             replayRate

	// Owned exclusively by the consumer after Open returns.
	active                                *os.File
	segments                              []*segment
	serial, dataBytes, pinBytes, tmpBytes int64
	pins                                  []TimeWindow
}

func (r *Recorder) Metrics() Metrics {
	return Metrics{Bytes: r.used.Load(), Drops: r.drops.Load(), Truncated: r.truncated.Load(), Pins: r.pinCount.Load()}
}

func directory(path string) (*os.File, error) {
	d, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	info, err := d.Stat()
	if err != nil || info.Mode().Perm()&0077 != 0 {
		d.Close()
		return nil, invalid
	}
	return d, nil
}

// This directory is dedicated to the recorder. Fail closed on unexpected
// entries rather than silently exceeding the budget or deleting other data.
func inventory(d *os.File) ([]string, error) {
	entries, err := d.ReadDir(maxSegments + 3)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		switch {
		case !e.Type().IsRegular():
			return nil, invalid
		case e.Name() == "pins.tmp", e.Name() == "pins":
		case segmentName.MatchString(e.Name()):
			names = append(names, e.Name())
		default:
			return nil, invalid
		}
	}
	if len(names) > maxSegments {
		return nil, invalid
	}
	slices.Sort(names)
	return names, nil
}

func localFile(path string, flags int) (*os.File, int64, error) {
	f, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, 0, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Nlink != 1 {
		f.Close()
		return nil, 0, invalid
	}
	return f, st.Size(), nil
}

// Open obtains the sole repair/write lease. The directory must already exist.
func Open(o Options) (*Recorder, error) {
	if err := o.validate(); err != nil {
		return nil, err
	}
	d, err := directory(o.Dir)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		d.Close()
		return nil, ErrBusy
	}
	r := &Recorder{opts: o, dir: d, jobs: make(chan func(), 128), done: make(chan struct{})}
	if err := r.recover(); err != nil {
		d.Close()
		return nil, err
	}
	r.update()
	go func() {
		defer close(r.done)
		for job := range r.jobs {
			job()
		}
		r.closeErr = errors.Join(r.rotate(), d.Sync(), d.Close())
	}()
	return r, nil
}

func (r *Recorder) update() {
	r.used.Store(uint64(r.dataBytes + r.pinBytes + r.tmpBytes))
	r.pinCount.Store(uint64(len(r.pins)))
}

func (r *Recorder) lost(n uint64) { r.drops.Add(n); r.truncated.Add(1) }

func (r *Recorder) recover() error {
	names, err := inventory(r.dir)
	if err != nil {
		return err
	}
	if err := r.loadPins(); err != nil {
		return err
	}
	buf := make([]byte, maxSegment)
	for _, name := range names {
		id, err := strconv.ParseInt(name[:19], 10, 64)
		if err != nil || id == math.MaxInt64 {
			return invalid
		}
		r.serial = id
		if err := r.repair(name, buf); err != nil {
			return err
		}
	}
	if err := r.expire(r.opts.Now().UnixMilli()); err != nil {
		return err
	}
	return r.makeRoom(0, r.pinBytes, r.pins, false)
}

func (r *Recorder) repair(name string, buf []byte) error {
	path := filepath.Join(r.opts.Dir, name)
	f, n, err := localFile(path, os.O_RDWR)
	if err != nil {
		return err
	}
	defer f.Close()
	if n > maxSegment {
		return invalid
	}
	b := buf[:n]
	if _, err := io.ReadFull(f, b); err != nil {
		return err
	}
	s := &segment{name: name}
	for len(b) > 0 {
		body, rest, err := unframe(b)
		var stamp struct {
			At int64 `json:"at"`
		}
		if err != nil || json.Unmarshal(body, &stamp) != nil || stamp.At <= 0 {
			break
		}
		s.add(stamp.At, len(b)-len(rest))
		b = rest
	}
	if s.size != n || s.size == 0 {
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			return err
		}
		r.lost(1)
		if s.size == 0 {
			return os.Remove(path)
		}
		if err := f.Truncate(s.size); err != nil {
			return err
		}
		if err := f.Sync(); err != nil {
			return err
		}
	}
	r.dataBytes += s.size
	r.segments = append(r.segments, s)
	return nil
}

// Never wait for the disk or a queue slot while holding gate. In particular,
// Close racing a receiver cannot leave an offer blocked behind a disk flush.
func (r *Recorder) submit(fn func() error, wait bool) error {
	var reply chan error
	if wait {
		reply = make(chan error, 1)
	}
	job := func() {
		err := fn()
		if err != nil {
			r.drops.Add(1)
		}
		r.update()
		if wait {
			reply <- err
		}
	}
	r.gate.RLock()
	if r.closed {
		r.gate.RUnlock()
		r.drops.Add(1)
		return ErrClosed
	}
	select {
	case r.jobs <- job:
		r.gate.RUnlock()
	default:
		r.gate.RUnlock()
		r.drops.Add(1)
		return ErrBusy
	}
	if wait {
		return <-reply
	}
	return nil
}

// Offer is the non-blocking intake API. Only bounded, re-redacted serialized
// data is queued. A false result is already included in Metrics().Drops.
func (r *Recorder) Offer(v RedactedRecord) bool { return r.enqueue(v, false) == nil }

// Store waits for this append (not fsync). Use Offer on receiver paths.
func (r *Recorder) Store(v RedactedRecord) error { return r.enqueue(v, true) }

func (r *Recorder) enqueue(v RedactedRecord, wait bool) error {
	clean, err := r.opts.clean(v)
	if err != nil {
		r.drops.Add(1)
		return err
	}
	b, err := json.Marshal(clean)
	fits := func() bool { return len(b) <= maxRecord && int64(len(b)+8) <= r.opts.SegmentBytes }
	// Escaping can multiply the size. Shorten the text, never lose the record.
	for err == nil && !fits() && shrink(&clean) {
		b, err = json.Marshal(clean)
	}
	if err != nil || !fits() {
		r.drops.Add(1)
		return invalid
	}
	data, at := frame(b), clean.At
	return r.submit(func() error { return r.append(data, at) }, wait)
}

// shrink makes a record smaller by one step: a log loses its call path, then
// its text; a span first shortens its statement, then its exception message,
// then loses every other readable attribute. It reports false when nothing is left to give up.
func shrink(v *RedactedRecord) bool {
	if v.Kind == "log" && v.Attrs["message"] != "" {
		l := inputs.LogFrom(v.Attrs)
		if l.Trace != "" {
			l.Trace = ""
		} else {
			l.Text = inputs.Text{}
		}
		l.Put(v.Attrs)
		return true
	}
	if v.Kind != "span" {
		return false
	}
	if x := v.Attrs["db.query.text"]; x != "" {
		set(v.Attrs, "db.query.text", redact.SQL(x, len(x)/2))
		return true
	}
	if x := v.Attrs["exception.message"]; x != "" {
		set(v.Attrs, "exception.message", redact.Text(x, len(x)/2))
		return true
	}
	n := len(v.Attrs)
	maps.DeleteFunc(v.Attrs, func(k, _ string) bool { return redact.IsSpanText(k) })
	if n == len(v.Attrs) && v.Name != "" {
		v.Name = ""
		return true
	}
	return n != len(v.Attrs)
}

func set(attrs map[string]string, k, v string) {
	if len(v) < 32 {
		delete(attrs, k)
	} else {
		attrs[k] = v
	}
}

func (r *Recorder) rotate() error {
	if r.active == nil {
		return nil
	}
	f := r.active
	r.active = nil
	return errors.Join(f.Sync(), f.Close(), r.dir.Sync())
}

// Reserve both the current and replacement pin metadata before growing any
// file. Expiry/release can thus commit even if the ring is full.
func (r *Recorder) makeRoom(growth, nextPins int64, pins []TimeWindow, creating bool) error {
	reserve := r.tmpBytes + max(r.pinBytes+nextPins, 2*nextPins)
	if growth+reserve > r.opts.MaxBytes {
		return invalid
	}
	for r.dataBytes+growth+reserve > r.opts.MaxBytes || creating && len(r.segments) >= maxSegments {
		i := slices.IndexFunc(r.segments, func(s *segment) bool { return !pinned(s, pins) })
		if i < 0 {
			i = 0
		}
		s := r.segments[i]
		if i == len(r.segments)-1 {
			if err := r.rotate(); err != nil {
				return err
			}
		}
		path := filepath.Join(r.opts.Dir, s.name)
		f, _, err := localFile(path, os.O_RDONLY)
		if err != nil {
			return err
		}
		// An inspector holds a shared lock only while taking a bounded
		// snapshot. Never leave an unlinked segment consuming its quota.
		if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
			err = os.Remove(path)
		}
		f.Close()
		if err != nil {
			return err
		}
		r.dataBytes -= s.size
		r.segments = slices.Delete(r.segments, i, i+1)
		r.lost(s.count)
	}
	return nil
}

func (r *Recorder) append(data []byte, at int64) error {
	now := r.opts.Now().UnixMilli()
	if err := r.expire(now); err != nil {
		return err
	}
	if r.active != nil && r.segments[len(r.segments)-1].size+int64(len(data)) > r.opts.SegmentBytes {
		if err := r.rotate(); err != nil {
			return err
		}
	}
	if err := r.makeRoom(int64(len(data)), r.pinBytes, r.pins, r.active == nil); err != nil {
		return err
	}
	if r.active == nil {
		r.serial = max(now, r.serial+1)
		name := fmt.Sprintf("%019d.seg", r.serial)
		f, _, err := localFile(filepath.Join(r.opts.Dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY)
		if err != nil {
			return err
		}
		r.active = f
		r.segments = append(r.segments, &segment{name: name})
	}
	s := r.segments[len(r.segments)-1]
	n, err := r.active.Write(data)
	if err != nil {
		// Account even for a torn write if truncation also fails. Do not
		// append past it; restart recovery verifies the healthy prefix.
		if r.active.Truncate(s.size) != nil {
			s.size += int64(n)
			r.dataBytes += int64(n)
		}
		err = errors.Join(err, r.rotate())
		// A segment that never held a record would still count towards the
		// segment limit and could later force eviction of real history.
		if s.count == 0 && s.size == 0 {
			if rm := os.Remove(filepath.Join(r.opts.Dir, s.name)); rm == nil || errors.Is(rm, os.ErrNotExist) {
				r.segments = r.segments[:len(r.segments)-1]
			} else {
				err = errors.Join(err, rm)
			}
		}
		return err
	}
	s.add(at, n)
	r.dataBytes += int64(n)
	return nil
}

// Close drains accepted offers and syncs before releasing the writer lease.
func (r *Recorder) Close() error {
	r.gate.Lock()
	if !r.closed {
		r.closed = true
		close(r.jobs)
	}
	r.gate.Unlock()
	<-r.done
	return r.closeErr
}
