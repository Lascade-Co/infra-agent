package recording

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"
)

const (
	minute  = int64(time.Minute / time.Millisecond)
	maxPins = 64
)

// TimeWindow is half-open [From,To), in UTC epoch milliseconds.
type TimeWindow struct {
	From int64 `json:"from"`
	To   int64 `json:"to"`
}

func Around(at int64) TimeWindow { return TimeWindow{From: at - 5*minute, To: at + 2*minute} }

func (w TimeWindow) valid(maxWidth int64) bool {
	return w.From >= 0 && w.To > w.From && w.To <= 1<<53-1 && w.To-w.From <= maxWidth
}

// Pinnable reports whether Pin accepts w at now (UTC epoch milliseconds):
// at most seven minutes wide, already started, ending no more than two
// minutes ahead and not yet expired. Callers that receive a window from the
// coordinator use it so that they refuse exactly what the recorder refuses.
func (w TimeWindow) Pinnable(now int64) bool { return w.live(now) }

// Anchor the lifetime to incident onset, not the most recent retry. Persist
// windows rather than file names so later (including out-of-order) appends
// also get protection, including across restarts.
func (w TimeWindow) live(now int64) bool {
	// The end is at most two minutes beyond onset, even for a shorter window.
	return w.valid(7*minute) && w.From <= now && w.To <= now+2*minute && now < w.To+58*minute
}

func pinned(s *segment, pins []TimeWindow) bool {
	for _, w := range pins {
		if s.first < w.To && s.last >= w.From {
			return true
		}
	}
	return false
}

// Pin commits the data before the metadata. Reasons are a closed vocabulary,
// never text to persist. A pin is a preference, not an exemption from quotas.
func (r *Recorder) Pin(w TimeWindow, reason string) error {
	if reason != "incident" && reason != "task_loss" {
		return invalid
	}
	return r.submit(func() error {
		now := r.opts.Now().UnixMilli()
		if !w.live(now) {
			return invalid
		}
		if err := r.expire(now); err != nil {
			return err
		}
		if slices.Contains(r.pins, w) {
			if r.active != nil {
				return r.active.Sync()
			}
			return nil
		}
		if err := r.rotate(); err != nil {
			return err
		}
		return r.savePins(append(slices.Clone(r.pins), w))
	}, true)
}

func (r *Recorder) expire(now int64) error {
	for _, w := range r.pins {
		if !w.live(now) {
			return r.savePins(slices.DeleteFunc(slices.Clone(r.pins), func(v TimeWindow) bool { return !v.live(now) }))
		}
	}
	return nil
}

func (r *Recorder) loadPins() error {
	if err := os.Remove(filepath.Join(r.opts.Dir, "pins.tmp")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	path := filepath.Join(r.opts.Dir, "pins")
	f, n, err := localFile(path, os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	b, err := io.ReadAll(io.LimitReader(f, maxRecord+8))
	f.Close()
	if err != nil {
		return err
	}
	body, tail, err := unframe(b)
	if err != nil || len(tail) != 0 || n != int64(len(b)) || json.Unmarshal(body, &r.pins) != nil || len(r.pins) > maxPins || n > r.opts.MaxBytes/8 {
		// Only a best-effort retention preference was lost. Do not discard
		// otherwise healthy data when metadata alone is damaged.
		r.pins = nil
		r.lost(1)
		return os.Remove(path)
	}
	r.pinBytes = n
	return nil
}

func (r *Recorder) savePins(next []TimeWindow) error {
	path := filepath.Join(r.opts.Dir, "pins")
	if len(next) == 0 {
		if err := os.Remove(path); err != nil {
			return err
		}
		r.pins, r.pinBytes = nil, 0
		return r.dir.Sync()
	}
	// Leave room for data even with a tiny injected budget. When reducing
	// the set, evict the oldest requested windows, not the newest evidence.
	var data []byte
	for len(next) > 0 {
		b, err := json.Marshal(next)
		if err != nil {
			return err
		}
		if len(next) <= maxPins && len(b) <= maxRecord && int64(len(b)+8) <= r.opts.MaxBytes/8 {
			data = frame(b)
			break
		}
		next = next[1:]
		r.lost(1)
	}
	if len(next) == 0 {
		return invalid
	}
	if err := r.makeRoom(0, int64(len(data)), next, false); err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, _, err := localFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY)
	if err != nil {
		return err
	}
	n, err := f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		if os.Remove(tmp) != nil {
			// This remains charged even if the active pins later expire.
			r.tmpBytes = int64(n)
		}
		return err
	}
	r.pins, r.pinBytes = next, int64(n)
	return r.dir.Sync()
}
