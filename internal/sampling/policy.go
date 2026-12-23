// Package sampling reduces sanitized live telemetry to bounded per-host state.
// All clocks are supplied by the agent, never by a span being sampled.
package sampling

import (
	"errors"
	"math"
	"strconv"
	"sync"
	"time"

	"infra-agent/internal/redact"
)

type SamplingConfig struct {
	SlowRequestSeconds float64 // zero uses the pilot default of five seconds
}

type Decision uint8

const (
	Drop Decision = iota
	KeepSlow
	KeepError
)

// TraceSummary contains the longest span and the union of error indications.
// Summing overlapping child spans would inflate latency.
type TraceSummary struct {
	Route      string
	DurationMs float64
	Error      bool
	Replayed   bool
}

// ShouldExport selects a trace; it never spends quota. Charge the actual OTLP
// request to the shared Budget after encoding, immediately before transmission.
func ShouldExport(trace TraceSummary, cfg SamplingConfig) Decision {
	if trace.Replayed || !validDuration(trace.DurationMs) {
		return Drop
	}
	if _, _, err := redact.Redact(nil, trace.Route); err != nil {
		return Drop
	}
	if trace.Error {
		return KeepError
	}
	slow := cfg.SlowRequestSeconds
	if slow == 0 {
		slow = 5
	}
	if slow > 0 && trace.DurationMs >= slow*1000 {
		return KeepSlow
	}
	return Drop
}

func validDuration(ms float64) bool {
	return ms >= 0 && !math.IsInf(ms, 1)
}

// Span is the projection needed for sampling, not an OTLP payload. HTTPStatus
// is http.response.status_code, falling back to http.status_code.
type Span struct {
	TraceID, SpanID, SpanKind string
	ParentSpanID              string // empty for a local root
	Route, Status, HTTPStatus string
	DurationMs                float64
	Replayed                  bool
}

// RED is a delta. Status[1:6] counts 1xx through 5xx; Status[0] counts spans
// without an HTTP status. Errors counts 5xx or OTel errors, once per ingress.
type RED struct {
	Requests, Errors uint64
	DurationMs       float64
	Status           [6]uint64
}

func (r *RED) add(other RED) {
	r.Requests += other.Requests
	r.Errors += other.Errors
	r.DurationMs += other.DurationMs
	for i := range r.Status {
		r.Status[i] += other.Status[i]
	}
}

const (
	maxRoutes = 100
	routeTTL  = 5 * time.Minute
	maxTraces = 1024
	traceWait = 5 * time.Second
	rootGrace = 2 * time.Second  // after the latest root span arrives
	traceCap  = 60 * time.Second // hard limit from the first span, root or not
	maxRecent = 8192
	maxProbes = 1024 // remembered excluded probe traces
)

type routeStats struct {
	last time.Time
	red  RED
}

type pendingTrace struct {
	first, root time.Time // root is the latest local-root arrival, if any
	probe       bool      // only children of an excluded probe: decide Drop at once
	onlyParent  string    // shared direct parent of all pending children, empty if mixed
	summary     TraceSummary
}

// IsRoot identifies the local root for both tail decisions and payload retention:
// the request's server span, a task's consumer span, or a span without a parent.
func (s Span) IsRoot() bool {
	return s.SpanKind == "server" || s.SpanKind == "consumer" || s.ParentSpanID == ""
}

// ready: five seconds after the first span and a short grace after the latest
// root, or the hard cap when no root arrives (an in-flight or partial trace).
func (t *pendingTrace) ready(now time.Time) bool {
	if t.probe || now.Sub(t.first) >= traceCap {
		return true
	}
	return !t.root.IsZero() && now.Sub(t.first) >= traceWait && now.Sub(t.root) >= rootGrace
}

type spanKey struct{ trace, span string }

// Policy's zero value is ready for concurrent use. Share one per host. It
// retains identifiers and aggregates only; the caller bounds payload storage,
// by bytes as well as by count.
type Policy struct {
	mu       sync.Mutex
	routes   map[string]*routeStats
	overflow routeStats
	sweep    time.Time
	traces   map[string]*pendingTrace
	seen     map[spanKey]bool
	recent   []spanKey
	next     int
	drops    uint64
	probes   map[spanKey]time.Time
	probeIDs []spanKey
	probeAt  int
}

// The trace ID alone is not proof of parentage. Only decide a pending trace
// as a probe if every span is its direct child and no real root has arrived.
func (p *Policy) exclude(now time.Time, key spanKey, route string) {
	if tr := p.traces[key.trace]; tr != nil && tr.root.IsZero() && tr.onlyParent == key.span {
		tr.probe, tr.summary = true, TraceSummary{Route: route}
	}
	if p.probes == nil {
		p.probes = make(map[spanKey]time.Time)
	}
	if _, known := p.probes[key]; !known {
		if len(p.probeIDs) < maxProbes {
			p.probeIDs = append(p.probeIDs, key)
		} else {
			delete(p.probes, p.probeIDs[p.probeAt])
			p.probeIDs[p.probeAt] = key
			p.probeAt = (p.probeAt + 1) % maxProbes
		}
	}
	p.probes[key] = now
}

// IsProbeChild applies the same parent check to already-buffered spans when
// a probe root arrives after them. A client-controlled trace ID is not enough.
func (p *Policy) IsProbeChild(now time.Time, s Span) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.probed(now, s)
}

func (p *Policy) probed(now time.Time, s Span) bool {
	if s.IsRoot() {
		return false
	}
	at, ok := p.probes[spanKey{s.TraceID, s.ParentSpanID}]
	return ok && !now.Before(at) && now.Sub(at) < traceCap
}

func validHex(s string) bool {
	for i := range len(s) {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func validTraceID(s string) bool {
	return len(s) == 32 && s != "00000000000000000000000000000000" && validHex(s)
}

func validSpanID(s string) bool {
	return len(s) == 16 && s != "0000000000000000" && validHex(s)
}

// Retain a bounded FIFO of span identities across drains to absorb OTLP retries.
func (p *Policy) duplicate(key spanKey) bool {
	if p.seen[key] {
		return true
	}
	if p.seen == nil {
		p.seen = make(map[spanKey]bool)
	}
	if len(p.recent) < maxRecent {
		p.recent = append(p.recent, key)
	} else {
		delete(p.seen, p.recent[p.next])
		p.recent[p.next] = key
		p.next = (p.next + 1) % maxRecent
	}
	p.seen[key] = true
	return false
}

func (p *Policy) expireRoutes(now time.Time) {
	if now.Before(p.sweep) {
		return
	}
	p.sweep = now.Add(routeTTL)
	for label, stats := range p.routes {
		expires := stats.last.Add(routeTTL)
		if !now.Before(expires) {
			// A delayed flush must not make the request totals disappear.
			p.overflow.red.add(stats.red)
			delete(p.routes, label)
		} else if expires.Before(p.sweep) {
			p.sweep = expires
		}
	}
}

func (p *Policy) label(now time.Time, route string) (string, *routeStats) {
	p.expireRoutes(now)
	stats := p.routes[route]
	if stats == nil {
		if route == "overflow" || len(p.routes) >= maxRoutes {
			return "overflow", &p.overflow
		}
		if p.routes == nil {
			p.routes = make(map[string]*routeStats)
		}
		stats = &routeStats{}
		p.routes[route] = stats
	}
	stats.last = now
	return route, stats
}

// Observe counts live ingress BEFORE tail admission. If buffer is true the
// caller may retain a bounded sanitized span under s.TraceID until DrainTraces;
// the returned capped label is the one its metrics use. Never buffer a false.
func (p *Policy) Observe(now time.Time, s Span) (route string, buffer bool) {
	if s.Replayed {
		return "", false
	}
	_, route, err := redact.Redact(nil, s.Route)
	if err != nil {
		// A probe is never counted or buffered, but its root decides the
		// trace so that children already held are released at once.
		if errors.Is(err, redact.ErrExcluded) && s.IsRoot() && validTraceID(s.TraceID) && validSpanID(s.SpanID) {
			p.mu.Lock()
			p.exclude(now, spanKey{s.TraceID, s.SpanID}, redact.Route(s.Route))
			p.mu.Unlock()
		}
		return "", false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !validTraceID(s.TraceID) || !validSpanID(s.SpanID) || !validDuration(s.DurationMs) {
		p.drops++
		return "", false
	}
	if p.probed(now, s) {
		return "", false // part of an excluded health probe, not live traffic
	}
	if p.duplicate(spanKey{s.TraceID, s.SpanID}) {
		return "", false
	}
	route, stats := p.label(now, route)
	if s.SpanKind == "server" {
		class, failed := s.response()
		stats.red.Requests++
		stats.red.Status[class]++
		stats.red.DurationMs += s.DurationMs
		if failed {
			stats.red.Errors++
		}
	}
	tr := p.traces[s.TraceID]
	if tr == nil {
		if len(p.traces) >= maxTraces {
			p.drops++
			return route, false
		}
		if p.traces == nil {
			p.traces = make(map[string]*pendingTrace)
		}
		tr = &pendingTrace{first: now, onlyParent: s.ParentSpanID}
		p.traces[s.TraceID] = tr
	} else if tr.probe {
		// A real root or unrelated child arrived before the next drain.
		*tr = pendingTrace{first: now, onlyParent: s.ParentSpanID}
	} else if !s.IsRoot() && tr.ready(now) {
		// A child after its completed root cannot extend the decision. A late
		// root is never refused; it is decided on the next drain.
		p.drops++
		return route, false
	}
	if tr.onlyParent != s.ParentSpanID {
		tr.onlyParent = ""
	}
	if s.IsRoot() {
		tr.root = now
	}
	s.Route = route
	tr.summary.Include(s)
	return route, true
}

func (s Span) response() (class int, failed bool) {
	if n, err := strconv.Atoi(s.HTTPStatus); err == nil && n >= 100 && n <= 599 {
		class = n / 100
	}
	// Another site answering "not found" is a result, not a failure, though
	// OpenTelemetry marks the call as an error. A lookup-heavy application
	// would otherwise export most of its healthy requests.
	if s.SpanKind == "client" && s.HTTPStatus == "404" {
		return class, false
	}
	return class, s.Status == "error" || class == 5
}

// Include updates a tail decision from an admitted span with its capped route.
// This also lets the payload owner rebuild it after removing a probe child.
func (t *TraceSummary) Include(s Span) {
	if s.SpanKind == "server" || t.Route == "" {
		t.Route = s.Route
	}
	_, failed := s.response()
	t.DurationMs = max(t.DurationMs, s.DurationMs)
	t.Error = t.Error || failed
	t.Replayed = t.Replayed || s.Replayed
}

// DrainTraces removes decided summaries: at least five seconds after the first
// span and two seconds after the latest root span, or 60 seconds after the
// first span without a root. Call on a regular tick even on quiet hosts, and
// release the associated payloads on every decision.
func (p *Policy) DrainTraces(now time.Time) map[string]TraceSummary {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[string]TraceSummary)
	for id, tr := range p.traces {
		if tr.ready(now) {
			out[id] = tr.summary
			delete(p.traces, id)
		}
	}
	return out
}

// DrainRED resets only the counters; label admission survives each flush.
func (p *Policy) DrainRED(now time.Time) map[string]RED {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.expireRoutes(now)
	out := make(map[string]RED)
	for route, stats := range p.routes {
		if stats.red.Requests > 0 {
			out[route] = stats.red
			stats.red = RED{}
		}
	}
	if p.overflow.red.Requests > 0 {
		out["overflow"] = p.overflow.red
		p.overflow.red = RED{}
	}
	return out
}

// Drops reports cumulative malformed, capacity-rejected and late spans, not
// expected sampling decisions, excluded traffic or duplicate deliveries.
func (p *Policy) Drops() uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.drops
}

// Cost is for one encoded normal export. Metrics spend only Bytes.
type Cost struct{ Traces, ErrorRecords, Bytes int }

// Per-host pilot limits shared by all normal exports, including retries.
const (
	TracesPerMinute = 20
	logsPerMinute   = 50
	bytesPerMinute  = 1 << 20
)

func (c Cost) valid() bool {
	return c.Traces >= 0 && c.Traces <= TracesPerMinute && c.ErrorRecords >= 0 && c.ErrorRecords <= logsPerMinute && c.Bytes > 0 && c.Bytes <= bytesPerMinute
}

func (c *Cost) add(other Cost) {
	c.Traces += other.Traces
	c.ErrorRecords += other.ErrorRecords
	c.Bytes += other.Bytes
}

type charge struct {
	at   time.Time
	cost Cost
}

// Budget is a rolling minute shared by ALL normal exports on a host. Its zero
// value is ready for use. Charge every send attempt, including retries.
type Budget struct {
	mu     sync.Mutex
	recent []charge
}

// Remaining is what a single cost could still spend in the rolling minute,
// so callers can size a request instead of losing it whole. A clock rollback
// leaves nothing, matching Allow.
func (b *Budget) Remaining(now time.Time) Cost {
	b.mu.Lock()
	defer b.mu.Unlock()
	if n := len(b.recent); n > 0 && now.Before(b.recent[n-1].at) {
		return Cost{}
	}
	used := Cost{}
	for _, c := range b.recent {
		if now.Sub(c.at) < time.Minute {
			used.add(c.cost)
		}
	}
	return Cost{Traces: max(0, TracesPerMinute-used.Traces), ErrorRecords: max(0, logsPerMinute-used.ErrorRecords), Bytes: max(0, bytesPerMinute-used.Bytes)}
}

// Allow atomically spends the entire cost or nothing. At high request rates
// coalesce into the newest reservation, never releasing bytes or items early.
func (b *Budget) Allow(now time.Time, cost Cost) bool {
	if !cost.valid() {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if n := len(b.recent); n > 0 && now.Before(b.recent[n-1].at) {
		return false
	}
	for len(b.recent) > 0 && now.Sub(b.recent[0].at) >= time.Minute {
		b.recent = b.recent[1:]
	}
	total := cost
	for _, c := range b.recent {
		total.add(c.cost)
	}
	if !total.valid() {
		return false
	}
	if n := len(b.recent); n > 0 && (n >= 256 || now.Equal(b.recent[n-1].at)) {
		b.recent[n-1].cost.add(cost)
		b.recent[n-1].at = now
	} else {
		b.recent = append(b.recent, charge{now, cost})
	}
	return true
}
