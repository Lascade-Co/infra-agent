package sampling

import (
	"sync"
	"time"

	"infra-agent/internal/redact"
)

const (
	stallAfter   = 3 * time.Minute
	proofTTL     = 5 * time.Minute
	requestTTL   = 10 * time.Minute
	completedTTL = time.Minute // longer than the allowed delivery skew
	maxRequests  = 8192
)

// Lifecycle is a sanitized request.start or request.finish log. At is UTC
// epoch milliseconds. Timing decisions use local receipt time, not At.
type Lifecycle struct {
	Event, RequestID string
	Route, TraceID   string
	At               int64
	Replayed         bool
}

// Stall is service-wide evidence, not a request timeout. If Known is false
// the caller must send neither an alarm nor a recovery.
type Stall struct {
	Known, Active  bool
	Route, TraceID string
}

type request struct {
	at       int64
	expires  time.Time
	finished bool
}

// Tracker's zero value tracks a single service across all routes. A matched
// pair establishes that both lifecycle events have actually been seen. Any
// completion cancels demand predating it, including orphaned worker starts.
type Tracker struct {
	mu          sync.Mutex
	requests    map[string]request
	clock       time.Time
	nextExpiry  time.Time
	lastPair    time.Time
	demandSince time.Time
	candidate   Stall
	gaps        uint64
}

// Gap invalidates continuity on intake drops, restarts or other known loss.
func (t *Tracker) Gap() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.gap()
}

func (t *Tracker) gap() {
	t.gaps++
	t.lastPair, t.demandSince, t.nextExpiry = time.Time{}, time.Time{}, time.Time{}
	t.candidate = Stall{}
	clear(t.requests)
}

// Gaps reports cumulative discontinuities, including malformed lifecycle
// traffic, capacity exhaustion and expiry of still-open requests.
func (t *Tracker) Gaps() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.gaps
}

func (t *Tracker) advance(now time.Time) bool {
	if now.Before(t.clock) {
		t.gap()
		return false
	}
	t.clock = now
	if t.nextExpiry.IsZero() || now.Before(t.nextExpiry) {
		return true
	}
	t.nextExpiry = time.Time{}
	for id, r := range t.requests {
		if now.Before(r.expires) {
			t.schedule(r.expires)
		} else if r.finished {
			delete(t.requests, id)
		} else {
			// Losing a pending start is not proof that anything finished.
			t.gap()
			break
		}
	}
	return true
}

func (t *Tracker) schedule(at time.Time) {
	if t.nextExpiry.IsZero() || at.Before(t.nextExpiry) {
		t.nextExpiry = at
	}
}

// Observe consumes only lifecycle logs, never health checks or replay data.
func (t *Tracker) Observe(now time.Time, e Lifecycle) {
	if e.Replayed {
		return
	}
	_, route, err := redact.Redact(nil, e.Route)
	if err != nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.advance(now) {
		return
	}
	age := now.Sub(time.UnixMilli(e.At))
	if age < -5*time.Second || age > 30*time.Second || len(e.RequestID) < 16 || len(e.RequestID) > 32 || !validHex(e.RequestID) ||
		(e.Event != "request.start" && e.Event != "request.finish") {
		t.gap()
		return
	}
	previous, seen := t.requests[e.RequestID]
	if seen && (previous.finished || e.Event == "request.start") {
		return // a retry cannot delay a stall or resurrect a completed request
	}
	if !seen && len(t.requests) >= maxRequests {
		t.gap()
		return
	}
	r := request{at: e.At, expires: now.Add(requestTTL)}
	if e.Event == "request.finish" {
		t.demandSince = time.Time{}
		t.candidate = Stall{}
		if !seen || e.At < previous.at {
			// A missing/reordered start cannot prove the stream works. Keep
			// all tombstones in case more than one finish outran its start.
			t.gaps++
			t.lastPair = time.Time{}
		} else {
			t.lastPair = now
		}
		r.finished = true
		r.expires = now.Add(completedTTL)
	} else if t.demandSince.IsZero() {
		t.demandSince = now
		t.candidate = Stall{Known: true, Active: true, Route: route}
		if validTraceID(e.TraceID) {
			t.candidate.TraceID = e.TraceID
		}
	}
	if t.requests == nil {
		t.requests = make(map[string]request)
	}
	t.requests[e.RequestID] = r
	t.schedule(r.expires)
}

// Check requires independent evidence that finish delivery is still working
// throughout the observation window. A prior pair, new starts, or mere absence
// of reported drops cannot establish that fact. Pass false when uncertain.
func (t *Tracker) Check(now time.Time, finishStreamOK bool) Stall {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.advance(now) {
		return Stall{}
	}
	if !finishStreamOK {
		if len(t.requests) != 0 || !t.lastPair.IsZero() {
			t.gap()
		}
		return Stall{}
	}
	if t.lastPair.IsZero() || now.Sub(t.lastPair) >= proofTTL {
		return Stall{}
	}
	if !t.demandSince.IsZero() && now.Sub(t.demandSince) >= stallAfter {
		return t.candidate
	}
	// A fresh positive completion, not idle time, is recovery evidence.
	return Stall{Known: now.Sub(t.lastPair) < stallAfter}
}
