package recording

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"syscall"
	"time"
)

// Exporter is a privileged, replay-only seam. The caller must authenticate
// the local operator, verify the signed installed destination and independently
// attest receiver-side alert exclusion. Neither config nor flags are proof.
// ExportReplay must preserve all markers and enforce the actual on-wire cap.
type Exporter interface {
	AuthorizeReplay(context.Context) (operator string, exclusionVerified bool)
	ExportReplay(context.Context, RedactedRecord) error
}

type ReplayReport struct {
	Records   int
	Bytes     int64 // encoded, marked JSON; not a transport size estimate
	Truncated bool
}

var (
	ErrReplayLimit  = errors.New("replay limit reached; narrow the window")
	ErrUnauthorized = errors.New("replay not authorized")
	operatorName    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
)

// A rolling minute, shared by manual calls on this writer. Charge attempts
// before handoff, including failed exports. At most 70 entries can be live.
type replayCharge struct {
	at    time.Time
	span  bool
	bytes int64
}
type replayRate []replayCharge

func (q *replayRate) allow(now time.Time, span bool, n int64) bool {
	*q = slices.DeleteFunc(*q, func(c replayCharge) bool { return now.Sub(c.at) >= time.Minute })
	count, total := 0, n
	for _, c := range *q {
		total += c.bytes
		if c.span == span {
			count++
		}
	}
	if total > 1<<20 || span && count >= 20 || !span && count >= 50 {
		return false
	}
	*q = append(*q, replayCharge{now, span, n})
	return true
}

// Inspect is the read-only dry-run API for a separate local process. It
// neither opens a writer nor repairs/releases pins. No lock is held while
// calling visit. Changes during a scan can yield an error, not a repair.
// A nil visitor counts only. Do not route the visitor to a telemetry pipeline.
func Inspect(ctx context.Context, o Options, w TimeWindow, visit func(RedactedRecord) error) (ReplayReport, error) {
	if err := ctx.Err(); err != nil {
		return ReplayReport{}, err
	}
	if o.validate() != nil || !w.valid(30*minute) || w.To > o.Now().UnixMilli() {
		return ReplayReport{}, invalid
	}
	d, err := directory(o.Dir)
	if err != nil {
		return ReplayReport{}, err
	}
	names, err := inventory(d)
	d.Close()
	if err != nil {
		return ReplayReport{}, err
	}
	files := make([]segment, 0, len(names))
	for _, name := range names {
		files = append(files, segment{name: name, size: -1})
	}
	return scan(ctx, o, w, files, "local", func(v RedactedRecord, n int64) error {
		if visit != nil {
			return visit(v)
		}
		return nil
	})
}

// Replay is never invoked by intake, timers or a coordinator message. Nil
// dest is a count-only local dry run. Only a complete, successful upload can
// release windows covered in full and present when this invocation began.
func (r *Recorder) Replay(ctx context.Context, w TimeWindow, dest Exporter, now func() time.Time) (ReplayReport, error) {
	if err := ctx.Err(); err != nil {
		return ReplayReport{}, err
	}
	if now == nil || !w.valid(30*minute) || w.To > now().UnixMilli() {
		return ReplayReport{}, invalid
	}
	if !r.replayMu.TryLock() {
		return ReplayReport{}, ErrBusy
	}
	defer r.replayMu.Unlock()
	operator := "local"
	if dest != nil {
		id, ok := dest.AuthorizeReplay(ctx)
		if !ok || !operatorName.MatchString(id) {
			return ReplayReport{}, ErrUnauthorized
		}
		operator = id
	}
	// Take just the file boundaries in the consumer. Do all disk reads and
	// exporter calls outside it, including when a receiver is unavailable.
	var files []segment
	var pins []TimeWindow
	ready := make(chan struct{})
	err := r.submit(func() error {
		for _, s := range r.segments {
			if s.first < w.To && s.last >= w.From {
				files = append(files, *s)
			}
		}
		pins = slices.Clone(r.pins)
		close(ready)
		return nil
	}, false)
	if err != nil {
		return ReplayReport{}, err
	}
	select {
	case <-ctx.Done():
		return ReplayReport{}, ctx.Err()
	case <-ready:
	}
	report, err := scan(ctx, r.opts, w, files, operator, func(v RedactedRecord, n int64) error {
		if dest == nil {
			return nil
		}
		if id, ok := dest.AuthorizeReplay(ctx); !ok || id != operator {
			return ErrUnauthorized
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if !r.rate.allow(now(), v.Kind == "span", n) {
			return ErrReplayLimit
		}
		return dest.ExportReplay(ctx, v)
	})
	if err != nil || dest == nil || report.Records == 0 || len(pins) == 0 {
		return report, err
	}
	err = r.submit(func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		remaining := slices.DeleteFunc(slices.Clone(r.pins), func(p TimeWindow) bool {
			return w.From <= p.From && p.To <= w.To && slices.Contains(pins, p)
		})
		if len(remaining) == len(r.pins) {
			return nil
		}
		return r.savePins(remaining)
	}, true)
	return report, err
}

func snapshot(path string, size int64, buf []byte) ([]byte, error) {
	f, n, err := localFile(path, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		return nil, err
	}
	if size < 0 {
		size = n
	}
	if n > maxSegment || size > n {
		return nil, corrupt
	}
	if int64(cap(buf)) < size {
		buf = make([]byte, size)
	}
	_, err = io.ReadFull(f, buf[:size])
	return buf[:size], err
}

func scan(ctx context.Context, o Options, w TimeWindow, files []segment, operator string, visit func(RedactedRecord, int64) error) (report ReplayReport, err error) {
	defer func() { report.Truncated = err != nil }()
	var buf []byte
	var scanned int64
	for _, s := range files {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		buf, err = snapshot(filepath.Join(o.Dir, s.name), s.size, buf)
		if err != nil {
			return report, err
		}
		scanned += int64(len(buf))
		if scanned > o.MaxBytes {
			return report, ErrReplayLimit
		}
		for b := buf; len(b) > 0; {
			if err := ctx.Err(); err != nil {
				return report, err
			}
			body, rest, err := unframe(b)
			var v RedactedRecord
			if err != nil || json.Unmarshal(body, &v) != nil {
				return report, corrupt
			}
			b = rest
			if v.At < w.From || v.At >= w.To {
				continue
			}
			clean, err := o.clean(v)
			if err != nil {
				return report, err
			}
			clean.Attrs["replayed"] = "true"
			clean.Attrs["replay.operator"] = operator
			clean.Attrs["replay.from"] = strconv.FormatInt(w.From, 10)
			clean.Attrs["replay.to"] = strconv.FormatInt(w.To, 10)
			encoded, err := json.Marshal(clean)
			if err != nil {
				return report, invalid
			}
			n := int64(len(encoded))
			if report.Records >= 10000 || report.Bytes+n > 1<<20 {
				return report, ErrReplayLimit
			}
			if err := visit(clean, n); err != nil {
				return report, err
			}
			report.Records++
			report.Bytes += n
		}
	}
	return report, ctx.Err()
}
