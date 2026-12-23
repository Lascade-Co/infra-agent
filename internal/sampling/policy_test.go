package sampling

import (
	"fmt"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var epoch = time.Date(2026, 1, 1, 0, 0, 59, 500000000, time.UTC)

func TestShouldExport(t *testing.T) {
	for _, tc := range []struct {
		trace TraceSummary
		slow  float64
		want  Decision
	}{
		{TraceSummary{DurationMs: 4999.999}, 0, Drop},
		{TraceSummary{DurationMs: 5000}, 0, KeepSlow},
		{TraceSummary{DurationMs: 9999, Error: true}, 0, KeepError},
		{TraceSummary{DurationMs: 1, Error: true}, 0, KeepError},
		{TraceSummary{DurationMs: 1500}, 1.5, KeepSlow},
		{TraceSummary{DurationMs: 5000}, 6, Drop},
		{TraceSummary{DurationMs: math.Inf(1)}, 0, Drop},
		{TraceSummary{Replayed: true, Error: true}, 0, Drop},
		{TraceSummary{Route: "/ping/", Error: true}, 0, Drop},
		{TraceSummary{Route: "/healthcheck", DurationMs: 5000}, 0, Drop},
	} {
		if got := ShouldExport(tc.trace, SamplingConfig{SlowRequestSeconds: tc.slow}); got != tc.want {
			t.Errorf("trace=%+v slow=%v: got %v, want %v", tc.trace, tc.slow, got, tc.want)
		}
	}
}

func TestNotFoundFromAnotherSiteIsAnAnswer(t *testing.T) {
	for _, tc := range []struct {
		kind, http string
		want       bool
	}{
		{"client", "404", false}, // OpenTelemetry marks it as an error; for a lookup it is a normal result.
		{"client", "401", true}, {"client", "403", true}, {"client", "429", true}, {"client", "500", true}, {"client", "", true},
		{"server", "404", true}, // The application itself reported an error, whatever it answered.
	} {
		s := Span{TraceID: fmt.Sprintf("%032x", 1), SpanID: fmt.Sprintf("%016x", 1), SpanKind: tc.kind, Status: "error", HTTPStatus: tc.http, DurationMs: 1}
		var trace TraceSummary
		trace.Include(s)
		if trace.Error != tc.want {
			t.Errorf("%s %q: error %v, want %v", tc.kind, tc.http, trace.Error, tc.want)
		}
	}
}

func server(i int, route string) Span {
	return Span{TraceID: fmt.Sprintf("%032x", i), SpanID: fmt.Sprintf("%016x", i),
		SpanKind: "server", Route: route, Status: "ok", HTTPStatus: "200", DurationMs: 2.5}
}

func TestREDCountsIngressBeforeTailDecision(t *testing.T) {
	var p Policy
	ok := server(1, "/")
	if label, buffer := p.Observe(epoch, ok); label != "/" || !buffer {
		t.Fatal("lost legitimate root traffic")
	}
	if _, buffer := p.Observe(epoch, ok); buffer {
		t.Fatal("accepted duplicate span")
	}
	clientError := server(2, "/")
	clientError.HTTPStatus = "404"
	p.Observe(epoch, clientError)
	failed := server(3, "/")
	failed.HTTPStatus = "503"
	p.Observe(epoch, failed)
	child := server(4, "/")
	child.TraceID, child.SpanKind, child.Status, child.ParentSpanID = clientError.TraceID, "client", "error", clientError.SpanID
	p.Observe(epoch, child)
	internal := server(5, "/")
	internal.SpanKind = "internal"
	p.Observe(epoch, internal)
	another := server(6, "/")
	another.TraceID, another.Status, another.HTTPStatus = ok.TraceID, "error", ""
	p.Observe(epoch, another)
	got := p.DrainRED(epoch)
	want := RED{Requests: 4, Errors: 2, DurationMs: 10, Status: [6]uint64{1, 0, 1, 0, 1, 1}}
	if len(got) != 1 || got["/"] != want || len(p.DrainRED(epoch)) != 0 {
		t.Fatalf("expected one ingress per server span, got %+v", got)
	}
	if early := p.DrainTraces(epoch.Add(5*time.Second - time.Nanosecond)); len(early) != 0 {
		t.Fatal("premature tail decision")
	}
	traces := p.DrainTraces(epoch.Add(5 * time.Second))
	if len(traces) != 4 || !traces[clientError.TraceID].Error || !traces[failed.TraceID].Error ||
		!traces[ok.TraceID].Error || traces[internal.TraceID].Error || len(p.DrainTraces(epoch.Add(time.Minute))) != 0 {
		t.Fatalf("wrong trace summaries: %+v", traces)
	}
}

func TestTailUsesSlowestSpanNotSumOrLastAndDoesNotExtendWait(t *testing.T) {
	var p Policy
	s := server(1, "/orders/")
	s.DurationMs = 5000
	p.Observe(epoch, s)
	child := server(2, "unknown")
	child.TraceID, child.SpanKind, child.ParentSpanID = s.TraceID, "internal", s.SpanID
	p.Observe(epoch.Add(4*time.Second), child)
	other := server(3, "/")
	other.DurationMs, other.HTTPStatus = 3000, "404"
	p.Observe(epoch, other)
	child.SpanID, child.TraceID, child.DurationMs, child.ParentSpanID = "1111111111111111", other.TraceID, 3000, other.SpanID
	p.Observe(epoch.Add(4*time.Second), child)
	late := server(4, "/")
	late.TraceID, late.Status, late.SpanKind, late.ParentSpanID = other.TraceID, "error", "client", other.SpanID
	if _, kept := p.Observe(epoch.Add(5*time.Second), late); kept {
		t.Fatal("late child extended wait")
	}
	traces := p.DrainTraces(epoch.Add(5 * time.Second))
	if len(traces) != 2 || traces[s.TraceID].DurationMs != 5000 || traces[s.TraceID].Route != "/orders/" ||
		ShouldExport(traces[other.TraceID], SamplingConfig{}) != Drop {
		t.Fatalf("unexpected summaries: %+v", traces)
	}
}

// A request's root span ends, and is exported, after its children. A slow
// root routinely arrives more than five seconds after the first child batch.
func TestLateRootJoinsItsTraceAndRootlessTracesAreCapped(t *testing.T) {
	child := Span{TraceID: fmt.Sprintf("%032x", 7), SpanID: fmt.Sprintf("%016x", 2), ParentSpanID: fmt.Sprintf("%016x", 1),
		SpanKind: "client", Route: "unknown", DurationMs: 300}
	root := Span{TraceID: child.TraceID, SpanID: fmt.Sprintf("%016x", 1), SpanKind: "server", Route: "/orders/", HTTPStatus: "200", DurationMs: 6000}
	for _, arrival := range []time.Duration{5010 * time.Millisecond, 6 * time.Second} {
		var p Policy
		if _, kept := p.Observe(epoch, child); !kept {
			t.Fatal("child not buffered")
		}
		var early map[string]TraceSummary
		if arrival > 5500*time.Millisecond {
			early = p.DrainTraces(epoch.Add(5500 * time.Millisecond))
		}
		if _, kept := p.Observe(epoch.Add(arrival), root); !kept {
			t.Fatalf("root arriving at +%v was dropped", arrival)
		}
		if arrival < 5500*time.Millisecond {
			early = p.DrainTraces(epoch.Add(5500 * time.Millisecond))
		}
		late := p.DrainTraces(epoch.Add(11 * time.Second))
		got := late[child.TraceID]
		if len(early) != 0 || len(late) != 1 || got.DurationMs != 6000 || got.Route != "/orders/" || ShouldExport(got, SamplingConfig{}) != KeepSlow || p.Drops() != 0 {
			t.Fatalf("root at +%v: early %v late %v drops %d", arrival, early, late, p.Drops())
		}
	}
	// Without a root, a trace is still decided at the hard cap.
	var p Policy
	p.Observe(epoch, child)
	if len(p.DrainTraces(epoch.Add(time.Minute-time.Millisecond))) != 0 || len(p.DrainTraces(epoch.Add(time.Minute))) != 1 {
		t.Fatal("rootless trace not bounded by the hard cap")
	}
	// A late child cannot extend a trace whose root is already complete.
	var q Policy
	q.Observe(epoch, root)
	if _, kept := q.Observe(epoch.Add(5*time.Second), child); kept || q.Drops() != 1 {
		t.Fatal("late child extended a completed trace")
	}
}

// A late failing root also joins its earlier children.
func TestLateErrorRootKeepsItsChildren(t *testing.T) {
	var p Policy
	child := Span{TraceID: fmt.Sprintf("%032x", 11), SpanID: fmt.Sprintf("%016x", 2), ParentSpanID: fmt.Sprintf("%016x", 1), SpanKind: "client", Route: "unknown", DurationMs: 40}
	root := Span{TraceID: child.TraceID, SpanID: fmt.Sprintf("%016x", 1), SpanKind: "server", Route: "/orders/", HTTPStatus: "503", DurationMs: 200}
	p.Observe(epoch, child)
	if _, kept := p.Observe(epoch.Add(5010*time.Millisecond), root); !kept {
		t.Fatal("late failing root dropped")
	}
	if len(p.DrainTraces(epoch.Add(5500*time.Millisecond))) != 0 {
		t.Fatal("decided before the root's grace")
	}
	got := p.DrainTraces(epoch.Add(11 * time.Second))[child.TraceID]
	if !got.Error || got.Route != "/orders/" || ShouldExport(got, SamplingConfig{}) != KeepError || p.Drops() != 0 {
		t.Fatalf("summary %+v drops %d", got, p.Drops())
	}
}

// A health probe's root is excluded, but its children must not wait out the
// rootless cap: the trace is decided at once and never exported.
func TestProbeRootDecidesItsTraceAtOnce(t *testing.T) {
	child := Span{TraceID: fmt.Sprintf("%032x", 12), SpanID: fmt.Sprintf("%016x", 2), ParentSpanID: fmt.Sprintf("%016x", 1), SpanKind: "client", Route: "unknown", Status: "error", DurationMs: 3}
	probe := Span{TraceID: child.TraceID, SpanID: fmt.Sprintf("%016x", 1), SpanKind: "server", Route: "/healthcheck/", HTTPStatus: "503", DurationMs: 4}
	var p Policy
	if _, kept := p.Observe(epoch, child); !kept {
		t.Fatal("child not buffered")
	}
	if label, kept := p.Observe(epoch.Add(100*time.Millisecond), probe); kept || label != "" {
		t.Fatal("probe span buffered")
	}
	got := p.DrainTraces(epoch.Add(time.Second))
	if len(got) != 1 || ShouldExport(got[child.TraceID], SamplingConfig{}) != Drop || len(p.DrainRED(epoch.Add(time.Second))) != 0 {
		t.Fatalf("probe trace not dropped at once: %+v", got)
	}
	// Children that follow their probe root leave no pending trace or loss.
	var q Policy
	q.Observe(epoch, probe)
	if _, kept := q.Observe(epoch.Add(time.Second), child); kept || q.Drops() != 0 {
		t.Fatal("child of an excluded probe buffered or counted as lost")
	}
	if len(q.DrainTraces(epoch.Add(2*time.Minute))) != 0 || len(q.DrainRED(epoch.Add(2*time.Minute))) != 0 {
		t.Fatal("probe left live state")
	}
}

// A trace ID can be chosen by a client or reused upstream. A probe must only
// ever suppress children of the probe span itself, never real requests.
func TestProbeMarkCannotSuppressRealTrafficSharingItsTraceID(t *testing.T) {
	id := func(n int) string { return fmt.Sprintf("%016x", n) }
	trace := fmt.Sprintf("%032x", 15)
	probe := Span{TraceID: trace, SpanID: id(9), SpanKind: "server", Route: "/ping/", HTTPStatus: "200", DurationMs: 1}
	probeChild := Span{TraceID: trace, SpanID: id(8), ParentSpanID: id(9), SpanKind: "client", Route: "unknown", DurationMs: 1}
	real := Span{TraceID: trace, SpanID: id(1), SpanKind: "server", Route: "/orders/", HTTPStatus: "503", DurationMs: 30}
	child := Span{TraceID: trace, SpanID: id(2), ParentSpanID: id(1), SpanKind: "client", Route: "unknown", DurationMs: 10}
	local := Span{TraceID: trace, SpanID: id(3), SpanKind: "internal", Route: "unknown", DurationMs: 1}

	// A: the probe comes first and marks the trace ID.
	var a Policy
	a.Observe(epoch, probe)
	consumer := Span{TraceID: trace, SpanID: id(4), ParentSpanID: probe.SpanID, SpanKind: "consumer", Route: "unknown", DurationMs: 1}
	for _, s := range []Span{real, child, local, consumer} {
		if _, kept := a.Observe(epoch.Add(time.Second), s); !kept {
			t.Errorf("probe suppressed real span %s", s.SpanID)
		}
	}
	if _, kept := a.Observe(epoch.Add(time.Second), probeChild); kept || a.Drops() != 0 {
		t.Error("child of the probe span was kept or counted as lost")
	}
	if red := a.DrainRED(epoch.Add(time.Minute)); red["/orders/"].Requests != 1 || red["/orders/"].Errors != 1 {
		t.Errorf("real request missing from RED: %+v", red)
	}
	if got := a.DrainTraces(epoch.Add(time.Minute))[trace]; ShouldExport(got, SamplingConfig{}) != KeepError || got.Route != "/orders/" {
		t.Errorf("real failing trace not kept: %+v", got)
	}

	// B: a real failing trace is pending when a probe with its ID arrives.
	var b Policy
	b.Observe(epoch, child)
	b.Observe(epoch, real)
	b.Observe(epoch.Add(time.Second), probe)
	if early := b.DrainTraces(epoch.Add(1500 * time.Millisecond)); len(early) != 0 {
		t.Errorf("probe decided a real trace: %+v", early)
	}
	if got := b.DrainTraces(epoch.Add(6 * time.Second))[trace]; ShouldExport(got, SamplingConfig{}) != KeepError || got.Route != "/orders/" {
		t.Errorf("real failing trace not kept: %+v", got)
	}
	if red := b.DrainRED(epoch.Add(time.Minute)); red["/orders/"].Requests != 1 || red["/orders/"].Errors != 1 {
		t.Errorf("real request missing from RED: %+v", red)
	}

	// C: a real root reaching a probe-marked, undecided trace reclaims it.
	var c Policy
	c.Observe(epoch, probeChild)
	c.Observe(epoch, probe)
	c.Observe(epoch.Add(100*time.Millisecond), real)
	if got := c.DrainTraces(epoch.Add(6 * time.Second))[trace]; ShouldExport(got, SamplingConfig{}) != KeepError || got.Route != "/orders/" {
		t.Errorf("real root lost to a pending probe mark: %+v", got)
	}

	// D: a real child can arrive before either root and survive a drain.
	var d Policy
	d.Observe(epoch, child)
	d.Observe(epoch, probe)
	if early := d.DrainTraces(epoch.Add(time.Second)); len(early) != 0 {
		t.Errorf("probe discarded unrelated pending child: %+v", early)
	}

	// The exclusion expires even when the same trace and parent recur.
	var e Policy
	e.Observe(epoch, probe)
	if _, kept := e.Observe(epoch.Add(time.Minute), probeChild); !kept {
		t.Error("probe mark survived its 60 second lifetime")
	}
}

func TestReplayHealthAndInvalidSpansLeaveNoLiveState(t *testing.T) {
	var p Policy
	for i, change := range []func(*Span){
		func(s *Span) { s.Replayed = true },
		func(s *Span) { s.Route = "/ping" },
		func(s *Span) { s.Route = "/healthcheck/" },
		func(s *Span) { s.DurationMs = math.NaN() },
		func(s *Span) { s.DurationMs = -1 },
		func(s *Span) { s.TraceID = strings.Repeat("0", 32) },
		func(s *Span) { s.SpanID = "unbounded" },
	} {
		s := server(i+1, "/")
		s.Status = "error"
		change(&s)
		if _, buffer := p.Observe(epoch, s); buffer {
			t.Errorf("buffered rejected span %d", i)
		}
	}
	if len(p.DrainRED(epoch)) != 0 || len(p.DrainTraces(epoch.Add(time.Minute))) != 0 {
		t.Error("rejected spans produced telemetry")
	}
}

// Use combinations of reviewed literals, not raw IDs which normalize to one label.
func route(i int) string {
	r := "/api"
	for range 8 {
		r += []string{"/u", "/orders"}[i%2]
		i /= 2
	}
	return r
}

func TestRouteLimitSurvivesDrainAndExpiresWithoutLosingCounts(t *testing.T) {
	var p Policy
	for i := range 200 {
		label, _ := p.Observe(epoch, server(i+1, route(i)))
		if i < 100 && label != route(i) || i >= 100 && label != "overflow" {
			t.Fatalf("route %d assigned %q", i, label)
		}
	}
	got := p.DrainRED(epoch)
	if len(got) != 101 || got["overflow"].Requests != 100 {
		t.Fatalf("got %d labels and %d overflow requests", len(got), got["overflow"].Requests)
	}
	if label, _ := p.Observe(epoch.Add(time.Minute), server(201, route(201))); label != "overflow" {
		t.Error("flushing deltas reset label cap")
	}
	p.Observe(epoch.Add(time.Minute), server(202, route(1)))
	if label, _ := p.Observe(epoch.Add(5*time.Minute), server(203, route(203))); label != route(203) {
		t.Error("idle route labels never expired")
	}
	got = p.DrainRED(epoch.Add(5 * time.Minute))
	if got[route(1)].Requests != 1 || got["overflow"].Requests != 1 || got[route(203)].Requests != 1 {
		t.Errorf("lost live or overflow deltas on expiry: %+v", got)
	}
	p.Observe(epoch.Add(6*time.Minute), server(204, route(204)))
	p.Observe(epoch.Add(12*time.Minute), server(205, route(205)))
	got = p.DrainRED(epoch.Add(12 * time.Minute))
	if got["overflow"].Requests != 1 || got[route(205)].Requests != 1 {
		t.Errorf("expiry discarded undrained deltas: %+v", got)
	}
}

func TestTracePressureDoesNotSampleRED(t *testing.T) {
	var p Policy
	kept := 0
	for i := 1; i <= 10000; i++ {
		if _, ok := p.Observe(epoch, server(i, "/")); ok {
			kept++
		}
	}
	if kept == 0 || kept > 1024 || p.Drops() != uint64(10000-kept) || p.DrainRED(epoch)["/"].Requests != 10000 {
		t.Fatalf("trace pressure not bounded or observable: kept %d drops %d", kept, p.Drops())
	}
	if len(p.DrainTraces(epoch.Add(time.Minute))) != kept {
		t.Fatal("inconsistent payload and summary admission")
	}
	if _, ok := p.Observe(epoch.Add(time.Minute), server(10001, "/")); !ok {
		t.Fatal("capacity did not return")
	}
}

func TestBudgetEnforcesRollingMinutePerHost(t *testing.T) {
	var b Budget
	for _, c := range []Cost{{}, {Bytes: -1}, {Bytes: math.MaxInt}, {Bytes: 1, Traces: -1},
		{Bytes: 1, ErrorRecords: -1}, {Bytes: 1, Traces: 21}, {Bytes: 1, ErrorRecords: 51}} {
		if b.Allow(epoch, c) {
			t.Errorf("allowed invalid or oversized batch %+v", c)
		}
	}
	if !b.Allow(epoch, Cost{Traces: 20, Bytes: 100}) || !b.Allow(epoch, Cost{ErrorRecords: 50, Bytes: 500}) {
		t.Fatal("limits not inclusive or rejected batch spent quota")
	}
	if b.Allow(epoch.Add(time.Second), Cost{Traces: 1, Bytes: 1}) || b.Allow(epoch.Add(time.Second), Cost{ErrorRecords: 1, Bytes: 1}) {
		t.Error("wall-clock minute boundary doubled item budget")
	}
	if !b.Allow(epoch.Add(time.Second), Cost{Bytes: 1047976}) || b.Allow(epoch.Add(time.Minute-time.Nanosecond), Cost{Bytes: 1}) {
		t.Fatal("metrics did not share exactly 1 MiB with traces and error records")
	}
	if b.Allow(epoch.Add(-time.Minute), Cost{Bytes: 1}) || b.Allow(epoch.Add(time.Minute), Cost{Bytes: 601}) ||
		!b.Allow(epoch.Add(time.Minute), Cost{Traces: 20, ErrorRecords: 50, Bytes: 600}) ||
		!b.Allow(epoch.Add(61*time.Second), Cost{Bytes: 1047976}) {
		t.Fatal("old charges must expire independently, never on clock rollback")
	}
}

func TestBudgetReportsRemainingAllowance(t *testing.T) {
	var b Budget
	if got := b.Remaining(epoch); got != (Cost{Traces: 20, ErrorRecords: 50, Bytes: 1 << 20}) {
		t.Fatalf("empty budget: %+v", got)
	}
	b.Allow(epoch, Cost{Traces: 5, ErrorRecords: 10, Bytes: 100})
	if got := b.Remaining(epoch.Add(30 * time.Second)); got != (Cost{Traces: 15, ErrorRecords: 40, Bytes: 1<<20 - 100}) {
		t.Fatalf("partial budget: %+v", got)
	}
	if got := b.Remaining(epoch.Add(-time.Second)); got != (Cost{}) {
		t.Fatalf("clock rollback must leave nothing: %+v", got)
	}
	if got := b.Remaining(epoch.Add(time.Minute)); got != (Cost{Traces: 20, ErrorRecords: 50, Bytes: 1 << 20}) {
		t.Fatalf("expired charge still counted: %+v", got)
	}
}

func TestConcurrentQuotaAndIngress(t *testing.T) {
	var p Policy
	var b Budget
	var accepted atomic.Int64
	var wg sync.WaitGroup
	for i := range 100 {
		wg.Go(func() {
			p.Observe(epoch, server(i+1, "/"))
			if b.Allow(epoch, Cost{Traces: 1, Bytes: 20}) {
				accepted.Add(1)
			}
		})
	}
	wg.Wait()
	if accepted.Load() != 20 || p.DrainRED(epoch)["/"].Requests != 100 {
		t.Fatal("lost updates or non-atomic quota check")
	}
}
