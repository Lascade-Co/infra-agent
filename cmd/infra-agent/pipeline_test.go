package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"

	"infra-agent/internal/config"
	"infra-agent/internal/heartbeat"
	"infra-agent/internal/hostevents"
	"infra-agent/internal/inputs"
	"infra-agent/internal/recording"
	"infra-agent/internal/sampling"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

var epoch = time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)

// synthetic loads the checked-in example and adds synthetic private origins.
func synthetic(t *testing.T, now func() time.Time) *config.RuntimeConfig {
	t.Helper()
	path, err := filepath.Abs("../../testdata/config/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	c, err := config.LoadPublic(path, now)
	if err != nil {
		t.Fatal(err)
	}
	c.EventsURL, c.NodeToken = "https://events.example.com/v1/events", "synthetic-node-token-AAAAAAAAAAAAAAAAAAAA"
	c.OTLPBase, c.OTLPToken = "https://dest.example.com/otlp", "synthetic-otlp-token-AAAAAAAAAAAAAAAAAAAA"
	return c
}

func noHTTP(t *testing.T) roundTrip {
	return func(*http.Request) (*http.Response, error) {
		t.Error("unexpected outbound request")
		return nil, io.ErrUnexpectedEOF
	}
}

func spanBatch() ptrace.Traces {
	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", "shop.example.com")
	rs.Resource().Attributes().PutStr("host.name", "SECRET")
	ss := rs.ScopeSpans().AppendEmpty()
	ss.Scope().SetName("SECRET")
	for _, v := range []struct {
		trace, span byte
		kind        ptrace.SpanKind
		ms, code    int64
	}{
		{1, 1, ptrace.SpanKindServer, 4999, 200},
		{2, 2, ptrace.SpanKindClient, 50, 503},
		{2, 1, ptrace.SpanKindServer, 100, 503},
		{3, 1, ptrace.SpanKindServer, 5000, 200},
	} {
		s := ss.Spans().AppendEmpty()
		s.SetKind(v.kind)
		s.SetName("GET /u/{id}?token=SECRET")
		s.SetTraceID([16]byte{v.trace})
		s.SetSpanID([8]byte{v.span})
		if v.span == 2 {
			s.SetParentSpanID([8]byte{1})
		}
		s.SetStartTimestamp(pcommon.NewTimestampFromTime(epoch.Add(-time.Duration(v.ms) * time.Millisecond)))
		s.SetEndTimestamp(pcommon.NewTimestampFromTime(epoch))
		s.Status().SetMessage("SECRET")
		s.Attributes().PutStr("http.route", "/u/48213?token=SECRET")
		s.Attributes().PutInt("http.response.status_code", v.code)
		s.Attributes().PutStr("db.statement", "SECRET")
	}
	return td
}

func lifecycle(at time.Time, id, event string) plog.Logs {
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "shop.example.com")
	sl := rl.ScopeLogs().AppendEmpty()
	sl.Scope().SetName("SECRET")
	l := sl.LogRecords().AppendEmpty()
	l.SetTimestamp(pcommon.NewTimestampFromTime(at))
	l.SetTraceID([16]byte{4})
	l.Body().SetStr("SECRET")
	l.Attributes().PutStr("infra.event", event)
	l.Attributes().PutStr("infra.request_id", id)
	l.Attributes().PutStr("http.route", "/orders/48213?token=SECRET")
	return ld
}

// private is a recordings directory with the installed 0700 permissions.
func private(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

// drain runs the admission consumer inline so a test needs no timing.
func drain(p *pipeline) {
	for len(p.live) > 0 {
		p.process(<-p.live)
	}
}

func TestEveryRecordAndPinIsKeptLocally(t *testing.T) {
	cfg := synthetic(t, func() time.Time { return epoch })
	cfg.Version = version
	dir := private(t)
	var queue heartbeat.Queue
	p := newPipeline(cfg, dir, &queue, noHTTP(t))
	p.start(t.Context())
	t.Cleanup(p.close)
	if s := p.snapshot("boot"); s.RecordingBytes != 0 || len(s.Features) != 0 {
		t.Fatalf("claimed configured inputs before delivery: %+v", s)
	}
	_ = p.in.ConsumeTraces(t.Context(), spanBatch())
	// A killed worker leaves only the start; there is never a finish.
	_ = p.in.ConsumeLogs(t.Context(), lifecycle(epoch.Add(-time.Second), "1111111111111111", "request.start"))
	// A diagnostic task loss is pinned too, without blocking the caller.
	loss := epoch.Add(-10 * time.Millisecond).UnixMilli()
	p.host(hostevents.Frame{At: loss, Event: &hostevents.HostEvent{At: loss, Workload: "shop/web", TaskID: "t1", Signal: "container_restart", Active: true}})
	s := p.snapshot("boot")
	s.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != cfg.EventsURL || r.Header.Get("X-Oneuptime-Token") != "" {
			t.Error("crossed trust boundaries")
		}
		w := recording.Around(epoch.Add(-time.Minute).UnixMilli())
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(fmt.Sprintf(`{"accepted":true,"pinWindow":{"from":%d,"to":%d}}`, w.From, w.To)))}, nil
	})
	if err := heartbeat.Heartbeat(t.Context(), cfg, s); err != nil {
		t.Fatal(err)
	}
	p.close()
	s = p.snapshot("boot")
	if s.TelemetryDrops != 0 || s.RecordingBytes == 0 || !slices.Contains(s.Features, "local_recording") || !slices.Contains(s.Features, "traces") || s.Pin == nil {
		t.Fatalf("heartbeat state: %+v", s)
	}
	opts := recording.Options{Dir: dir, Workloads: cfg.Workloads, MaxBytes: 500_000_000, Now: cfg.Now}
	r, err := recording.Open(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if got := r.Metrics(); got.Pins != 2 || got.Bytes != s.RecordingBytes {
		t.Fatalf("durable pins/bytes after restart: %+v vs %d", got, s.RecordingBytes)
	}
	var spans, starts, losses int
	w := recording.TimeWindow{From: epoch.Add(-time.Minute).UnixMilli(), To: epoch.UnixMilli()}
	_, err = recording.Inspect(t.Context(), opts, w, func(v record) error {
		if b, _ := json.Marshal(v); bytes.Contains(b, []byte("SECRET")) {
			t.Error("raw data on disk")
		}
		switch {
		case v.Kind == "span" && v.SpanID != "" && v.SpanKind != "":
			spans++
		case v.Kind == "log" && v.Attrs["infra.event"] == "request.start":
			starts++
		case v.Kind == "host" && v.Attrs["signal"] == "container_restart":
			losses++
		}
		return nil
	})
	if err != nil || spans != 4 || starts != 1 || losses != 1 {
		t.Fatalf("spans %d starts %d losses %d: %v", spans, starts, losses, err)
	}
}

func TestAdmissionNeverBlocksAndCountsLoss(t *testing.T) {
	cfg := synthetic(t, func() time.Time { return epoch })
	p := newPipeline(cfg, private(t), &heartbeat.Queue{}, noHTTP(t))
	defer p.close()
	// No consumer is running, as if disk and analysis had stalled.
	done := make(chan struct{})
	go func() {
		defer close(done)
		td := spanBatch()
		for range 1000 {
			_ = p.in.ConsumeTraces(t.Context(), td)
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("receiver blocked on a full intake")
	}
	if s := p.snapshot("boot"); s.TelemetryDrops != 4000-uint64(cap(p.live)) {
		t.Fatalf("drops %d with capacity %d", s.TelemetryDrops, cap(p.live))
	}
}

func TestReplaysAndUnapprovedResourcesNeverReachLiveIntake(t *testing.T) {
	var got []record
	i := intake{service: "shop.example.com", offer: func(r record) bool { got = append(got, r); return true }}
	for _, key := range []string{"", "replayed", "replay.operator", "resource"} {
		td := spanBatch()
		rs := td.ResourceSpans().At(0)
		ld := lifecycle(epoch, "1111111111111111", "request.start")
		rl := ld.ResourceLogs().At(0)
		switch key {
		case "":
			rs.Resource().Attributes().Clear()
			rl.Resource().Attributes().Clear()
		case "resource":
			// The approved service with a replay marker is still a replay.
			rs.Resource().Attributes().PutBool("replayed", true)
			rl.Resource().Attributes().PutStr("replay.operator", "local")
		default:
			rs.ScopeSpans().At(0).Scope().Attributes().PutBool(key, true)
			rl.ScopeLogs().At(0).LogRecords().At(0).Attributes().PutBool(key, true)
		}
		_ = i.ConsumeTraces(t.Context(), td)
		_ = i.ConsumeLogs(t.Context(), ld)
	}
	if len(got) != 0 || i.drops.Load() != 20 {
		t.Fatalf("%d records crossed the boundary, %d counted", len(got), i.drops.Load())
	}
}

func TestSelectedEvidenceAndUnsampledRED(t *testing.T) {
	now := epoch
	cfg := synthetic(t, func() time.Time { return now })
	cfg.Settings.Diagnostics.LocalRecording.Enabled = false
	var mu sync.Mutex
	traces, logs, metrics, child := map[pcommon.TraceID]bool{}, 0, 0, 0
	values := map[string]float64{}
	transport := roundTrip(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Host != "dest.example.com" || r.URL.Scheme != "https" || r.Method != http.MethodPost || r.Header.Get("Authorization") != "" || r.Header.Get("x-oneuptime-token") != cfg.OTLPToken || r.Header.Get("Content-Type") != "application/x-protobuf" {
			t.Error("incorrect origin or authentication")
		}
		b, err := io.ReadAll(r.Body)
		if err != nil || bytes.Contains(b, []byte("SECRET")) || !bytes.Contains(b, []byte("shop.example.com")) {
			t.Error("unsafe or unidentified evidence")
		}
		switch r.URL.Path {
		case "/otlp/v1/traces":
			td, err := (&ptrace.ProtoUnmarshaler{}).UnmarshalTraces(b)
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().All() {
				traces[s.TraceID()] = true
				if s.TraceID()[0] == 1 || s.Name() != "GET /u/{id}?…" {
					t.Error("fast successful trace or raw name exported")
				}
				if s.Kind() == ptrace.SpanKindClient && s.ParentSpanID() == (pcommon.SpanID{1}) && s.SpanID() == (pcommon.SpanID{2}) {
					child++
				}
			}
		case "/otlp/v1/logs":
			ld, err := (&plog.ProtoUnmarshaler{}).UnmarshalLogs(b)
			if err != nil || !bytes.Contains(b, []byte("worker_timeout")) || !bytes.Contains(b, []byte("[CRITICAL] WORKER TIMEOUT token=…")) {
				t.Fatal("wrong log")
			}
			logs += ld.LogRecordCount()
		case "/otlp/v1/metrics":
			md, err := (&pmetric.ProtoUnmarshaler{}).UnmarshalMetrics(b)
			if err != nil {
				t.Fatal(err)
			}
			metrics++
			for _, m := range md.ResourceMetrics().At(0).ScopeMetrics().At(0).Metrics().All() {
				for _, pt := range m.Sum().DataPoints().All() {
					if v, _ := pt.Attributes().Get("http.route"); v.Str() != "/u/{id}" {
						t.Error("wrong route")
					}
					key := m.Name()
					if c, ok := pt.Attributes().Get("status_class"); ok {
						key += c.Str()
					}
					values[key] += pt.DoubleValue() + float64(pt.IntValue())
				}
			}
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
	})
	p := newPipeline(cfg, t.TempDir(), &heartbeat.Queue{}, transport)
	defer p.close()
	// The second copy is an OTLP retry; it must not double count.
	for range 2 {
		_ = p.in.ConsumeTraces(t.Context(), spanBatch())
	}
	_ = p.in.ConsumeLogs(t.Context(), lifecycle(now, "1111111111111111", "request.start"))
	p.host(hostevents.Frame{At: now.UnixMilli(), Stack: "shop", Log: &inputs.Log{Source: "gunicorn_logs", Code: "worker_timeout", At: now.UnixMilli(), Text: inputs.Text{Message: "[CRITICAL] WORKER TIMEOUT token=SECRET"}}})
	drain(p)
	now = now.Add(time.Minute)
	p.tick(now)
	for len(p.out) > 0 {
		p.send(context.Background(), <-p.out)
	}
	if len(traces) != 2 || logs != 1 || child != 1 || metrics != 1 || values["infra.http.requests"] != 3 || values["infra.http.errors"] != 1 || values["infra.http.duration"] != 10099 || values["infra.http.status2xx"] != 2 || values["infra.http.status5xx"] != 1 {
		t.Fatalf("traces %d logs %d child %d metrics %d RED %v", len(traces), logs, child, metrics, values)
	}
	if p.snapshot("boot").TelemetryDrops != 0 {
		t.Fatal("selected evidence counted as lost")
	}
}

type attested bool

func (a attested) Attested(time.Time) bool { return bool(a) }

func TestStallNeedsProofAndAttributedWorkload(t *testing.T) {
	// nil keeps the production default, which has no attestation source.
	for _, proof := range []finishStream{nil, attested(true)} {
		now := epoch
		cfg := synthetic(t, func() time.Time { return now })
		var queue heartbeat.Queue
		p := newPipeline(cfg, private(t), &queue, noHTTP(t))
		if proof != nil {
			p.finish = proof
		}
		// A healthy pair, then new demand with no progress for four minutes.
		_ = p.in.ConsumeLogs(t.Context(), lifecycle(now, "1111111111111111", "request.start"))
		_ = p.in.ConsumeLogs(t.Context(), lifecycle(now, "1111111111111111", "request.finish"))
		drain(p)
		now = now.Add(10 * time.Second)
		_ = p.in.ConsumeLogs(t.Context(), lifecycle(now, "2222222222222222", "request.start"))
		drain(p)
		for range 4 {
			now = now.Add(time.Minute)
			p.tick(now)
		}
		if body := queue.Pop(); body != nil {
			t.Fatalf("paged without attestation or workload: %s", body)
		}
		want := uint64(0)
		if proof == (attested(true)) {
			want = 1
		}
		if p.held.Load() != want {
			t.Fatalf("proof %v: %d held transitions", proof, p.held.Load())
		}
		p.close()
	}
}

func TestStallTransitionsFollowT1(t *testing.T) {
	cfg := synthetic(t, func() time.Time { return epoch })
	var s stallState
	steps := []struct {
		in           sampling.Stall
		change, want bool
	}{
		{sampling.Stall{}, false, false},
		{sampling.Stall{Known: true}, false, false},
		{sampling.Stall{Known: true, Active: true, Route: "/orders/{id}"}, true, true},
		{sampling.Stall{Known: true, Active: true, Route: "/orders/{id}"}, false, true},
		{sampling.Stall{}, false, true}, // unknown never clears
		{sampling.Stall{Known: true}, true, false},
	}
	for i, step := range steps {
		active, change := s.next(step.in)
		if change != step.change || active != step.want {
			t.Fatalf("step %d: change %v active %v", i, change, active)
		}
	}
	stall := sampling.Stall{Known: true, Active: true, Route: "/orders/{id}", TraceID: "04000000000000000000000000000000"}
	for _, w := range []string{"", "host", "other/web"} {
		if _, err := stallObservation(cfg, w, epoch.UnixMilli(), stall, true); err == nil {
			t.Fatalf("guessed workload %q accepted", w)
		}
	}
	body, err := stallObservation(cfg, "shop/web", epoch.UnixMilli(), stall, true)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if json.Unmarshal(body, &got) != nil || got["kind"] != "host" || got["v"] != float64(1) || got["service"] != "shop.example.com" || got["node"] != "shop.example.com" || got["at"] != float64(epoch.UnixMilli()) || !strings.HasPrefix(got["id"].(string), "host:") {
		t.Fatalf("envelope: %s", body)
	}
	payload, _ := json.Marshal(got["payload"])
	if string(payload) != `{"active":true,"route":"/orders/{id}","signal":"request_stalled","traceIds":["04000000000000000000000000000000"],"workload":"shop/web"}` {
		t.Fatalf("payload: %s", payload)
	}
	again, _ := stallObservation(cfg, "shop/web", epoch.UnixMilli(), stall, true)
	clear, _ := stallObservation(cfg, "shop/web", epoch.UnixMilli(), sampling.Stall{Known: true}, false)
	var a, c map[string]any
	_ = json.Unmarshal(again, &a)
	_ = json.Unmarshal(clear, &c)
	if a["id"] != got["id"] || c["id"] == got["id"] {
		t.Fatal("observation IDs are not stable per transition")
	}
}

func memory(ratio float64, state string) pmetric.Metrics {
	m := pmetric.NewMetrics()
	mm := m.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
	mm.SetName("system.memory.utilization")
	g := mm.SetEmptyGauge()
	for _, s := range []string{"free", state} {
		p := g.DataPoints().AppendEmpty()
		p.SetDoubleValue(ratio)
		if s == "free" {
			p.SetDoubleValue(1 - ratio)
		}
		p.Attributes().PutStr("state", s)
	}
	return m
}

func TestHostMemoryHighNeedsFiveCompleteMinutes(t *testing.T) {
	now := epoch
	cfg := synthetic(t, func() time.Time { return now })
	var queue heartbeat.Queue
	p := newPipeline(cfg, private(t), &queue, noHTTP(t))
	defer p.close()
	p.in.now = cfg.Now
	events := func() []map[string]any {
		var out []map[string]any
		for b := queue.Pop(); b != nil; b = queue.Pop() {
			var v map[string]any
			if json.Unmarshal(b, &v) != nil {
				t.Fatal("invalid observation")
			}
			out = append(out, v)
		}
		return out
	}
	feed := func(gap time.Duration, ratio float64) {
		now = now.Add(gap)
		_ = p.in.ConsumeMetrics(t.Context(), memory(ratio, "used"))
	}
	// Coverage alone, other states and a sample before a gap are not evidence.
	_ = p.in.ConsumeMetrics(t.Context(), memory(0.99, "cached"))
	feed(0, 0.95)
	feed(2*time.Minute, 0.95)
	for range 4 {
		feed(time.Minute, 0.97)
	}
	if got := events(); len(got) != 0 {
		t.Fatalf("raised before five complete minutes: %v", got)
	}
	feed(time.Minute, 0.9)
	got := events()
	if len(got) != 1 {
		t.Fatalf("expected one raise after five complete minutes, got %v", got)
	}
	if b, _ := json.Marshal(got[0]["payload"]); string(b) != `{"active":true,"memoryPct":90,"signal":"memory_high","workload":"host"}` || got[0]["kind"] != "host" || got[0]["at"] != float64(now.UnixMilli()) {
		t.Fatalf("observation: %v", got[0])
	}
	// A gap neither clears nor re-raises; a measured low value clears once.
	feed(10*time.Minute, 0.95)
	feed(time.Minute, 0.5)
	feed(time.Minute, 0.4)
	got = events()
	if b, _ := json.Marshal(got); len(got) != 1 || !strings.Contains(string(b), `"active":false`) {
		t.Fatalf("expected one clear, got %s", b)
	}
	// Disabled evaluation sends nothing.
	cfg.Settings.Checks["memory_high"] = config.Check{Enabled: false, Severity: "minor"}
	var q heartbeat.Queue
	off := newPipeline(cfg, private(t), &q, noHTTP(t))
	defer off.close()
	off.in.now = cfg.Now
	for range 8 {
		now = now.Add(time.Minute)
		_ = off.in.ConsumeMetrics(t.Context(), memory(0.99, "used"))
	}
	if q.Pop() != nil {
		t.Fatal("disabled memory_high produced an event")
	}
}

func TestRunConnectsHeartbeatReceiptToRecording(t *testing.T) {
	cfg := synthetic(t, time.Now)
	cfg.Version, cfg.Workloads = version, []string{}
	cfg.Settings.Diagnostics.HostMetrics, cfg.Settings.Diagnostics.Traces.Enabled = false, false
	dir, ready := private(t), filepath.Join(t.TempDir(), "ready.json")
	received := make(chan struct{}, 1)
	transport := roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != cfg.EventsURL {
			t.Errorf("unexpected destination %s", r.URL)
			return nil, io.ErrUnexpectedEOF
		}
		w := recording.Around(time.Now().Add(-time.Minute).UnixMilli())
		select {
		case received <- struct{}{}:
		default:
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(fmt.Sprintf(`{"accepted":true,"pinWindow":{"from":%d,"to":%d}}`, w.From, w.To)))}, nil
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	code := make(chan int, 1)
	var out bytes.Buffer
	go func() { code <- run(ctx, cfg, paths{ready: ready, recordings: dir, transport: transport}, &out) }()
	select {
	case <-received:
	case <-time.After(10 * time.Second):
		t.Fatal("no heartbeat delivered")
	}
	// Cancel at once: the pin is applied asynchronously, and shutdown must
	// still persist it after the heartbeat sender has finished.
	cancel()
	if c := <-code; c != 0 {
		t.Fatalf("run exited %d: %s", c, out.String())
	}
	r, err := recording.Open(recording.Options{Dir: dir, MaxBytes: 500_000_000, Workloads: cfg.Workloads, Now: time.Now})
	if err != nil {
		t.Fatal("recorder was not released at shutdown")
	}
	defer r.Close()
	if r.Metrics().Pins != 1 {
		t.Fatal("coordinator pinWindow never reached the recording")
	}
	if _, err := os.Stat(ready); !os.IsNotExist(err) {
		t.Fatal("readiness outlived the run")
	}
}

func TestTraceBufferAndSelectionAreBounded(t *testing.T) {
	now := epoch
	cfg := synthetic(t, func() time.Time { return now })
	cfg.Settings.Diagnostics.LocalRecording.Enabled = false
	p := newPipeline(cfg, private(t), &heartbeat.Queue{}, noHTTP(t))
	defer p.close()
	span := func(trace, id int, status string, ms float64) record {
		return record{Kind: "span", At: now.UnixMilli(), DurationMs: ms, Status: status, Route: "/", SpanKind: "server",
			TraceID: fmt.Sprintf("%032x", trace), SpanID: fmt.Sprintf("%016x", id)}
	}
	for id := 1; id <= 200; id++ {
		p.process(span(1, id, "error", 1))
	}
	if p.spans != maxTraceSpans || p.snapshot("boot").TelemetryDrops != 200-maxTraceSpans {
		t.Fatalf("one trace held %d spans", p.spans)
	}
	// Thirty slow and five failed traces compete for twenty exports.
	for trace := 2; trace <= 31; trace++ {
		p.process(span(trace, 1, "", 6000))
	}
	for trace := 32; trace <= 36; trace++ {
		p.process(span(trace, 1, "error", 1))
	}
	now = now.Add(time.Minute)
	p.tick(now)
	if p.spans != 0 || p.bytes != 0 || len(p.traces) != 0 || len(p.out) != 1 {
		t.Fatalf("payloads not released: %d spans, %d traces, %d batches", p.spans, len(p.traces), len(p.out))
	}
	b := <-p.out
	failed := 0
	for _, tr := range b.traces {
		if tr[0].Status == "error" {
			failed++
		}
	}
	if len(b.traces) != 20 || failed != 6 || p.snapshot("boot").TelemetryDrops != 200-maxTraceSpans+16 {
		t.Fatalf("selected %d traces (%d failed), drops %d", len(b.traces), failed, p.snapshot("boot").TelemetryDrops)
	}
}

// A 6 s request: its DB child is batched at t0, its server root about 5 s later.
func TestSlowTraceKeepsLateRootWithItsChildren(t *testing.T) {
	now := epoch
	cfg := synthetic(t, func() time.Time { return now })
	cfg.Settings.Diagnostics.LocalRecording.Enabled = false
	p := newPipeline(cfg, private(t), &heartbeat.Queue{}, noHTTP(t))
	defer p.close()
	trace := fmt.Sprintf("%032x", 9)
	p.process(record{Kind: "span", At: now.UnixMilli(), DurationMs: 300, Route: "unknown", SpanKind: "client", TraceID: trace, SpanID: fmt.Sprintf("%016x", 2), ParentSpanID: fmt.Sprintf("%016x", 1)})
	now = epoch.Add(5010 * time.Millisecond)
	p.process(record{Kind: "span", At: epoch.UnixMilli(), DurationMs: 6000, Route: "/orders/{id}", SpanKind: "server", TraceID: trace, SpanID: fmt.Sprintf("%016x", 1), Attrs: map[string]string{"http.response.status_code": "200"}})
	for _, at := range []time.Duration{5500 * time.Millisecond, 11 * time.Second} {
		now = epoch.Add(at)
		p.tick(now)
	}
	if len(p.out) != 1 {
		t.Fatalf("%d batches", len(p.out))
	}
	b := <-p.out
	if len(b.traces) != 1 || len(b.traces[0]) != 2 || p.snapshot("boot").TelemetryDrops != 0 {
		t.Fatalf("traces %v, drops %d", b.traces, p.snapshot("boot").TelemetryDrops)
	}
	// The parent link reaches the sampler: a child arriving after its root's
	// decision point cannot reopen the trace as if it were another root.
	other := fmt.Sprintf("%032x", 10)
	p.process(record{Kind: "span", At: now.UnixMilli(), DurationMs: 6000, Route: "/", SpanKind: "server", TraceID: other, SpanID: fmt.Sprintf("%016x", 1)})
	now = now.Add(5500 * time.Millisecond)
	p.process(record{Kind: "span", At: now.UnixMilli(), DurationMs: 1, Route: "unknown", SpanKind: "internal", TraceID: other, SpanID: fmt.Sprintf("%016x", 2), ParentSpanID: fmt.Sprintf("%016x", 1)})
	if p.snapshot("boot").TelemetryDrops != 1 {
		t.Fatal("late child treated as a new root")
	}
}

// A health probe is never stored or exported, but its children must be
// released at once instead of waiting out the 60 s rootless cap.
func TestProbeTraceIsReleasedAtOnce(t *testing.T) {
	now := epoch
	cfg := synthetic(t, func() time.Time { return now })
	cfg.Settings.Diagnostics.LocalRecording.Enabled = false
	p := newPipeline(cfg, private(t), &heartbeat.Queue{}, noHTTP(t))
	defer p.close()
	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", "shop.example.com")
	spans := rs.ScopeSpans().AppendEmpty().Spans()
	child := spans.AppendEmpty()
	child.SetKind(ptrace.SpanKindClient)
	child.SetTraceID([16]byte{13})
	child.SetSpanID([8]byte{2})
	child.SetParentSpanID([8]byte{1})
	child.SetStartTimestamp(pcommon.NewTimestampFromTime(now))
	child.SetEndTimestamp(pcommon.NewTimestampFromTime(now.Add(time.Millisecond)))
	probe := spans.AppendEmpty()
	probe.SetKind(ptrace.SpanKindServer)
	probe.SetTraceID([16]byte{13})
	probe.SetSpanID([8]byte{1})
	probe.Attributes().PutStr("http.route", "/healthcheck/")
	probe.Attributes().PutInt("http.response.status_code", 503)
	probe.SetStartTimestamp(pcommon.NewTimestampFromTime(now))
	probe.SetEndTimestamp(pcommon.NewTimestampFromTime(now.Add(2 * time.Millisecond)))
	_ = p.in.ConsumeTraces(t.Context(), td)
	drain(p)
	now = now.Add(time.Second)
	p.tick(now)
	if p.spans != 0 || len(p.traces) != 0 || len(p.out) != 0 || p.snapshot("boot").TelemetryDrops != 0 {
		t.Fatalf("probe trace held or exported: %d spans, %d traces, %d batches", p.spans, len(p.traces), len(p.out))
	}
}

// A 5xx root that arrives after its children's batch keeps them as one trace.
func TestLateErrorRootIsExportedWithItsChildren(t *testing.T) {
	now := epoch
	cfg := synthetic(t, func() time.Time { return now })
	cfg.Settings.Diagnostics.LocalRecording.Enabled = false
	p := newPipeline(cfg, private(t), &heartbeat.Queue{}, noHTTP(t))
	defer p.close()
	trace := fmt.Sprintf("%032x", 14)
	p.process(record{Kind: "span", At: now.UnixMilli(), DurationMs: 40, Route: "unknown", SpanKind: "client", TraceID: trace, SpanID: fmt.Sprintf("%016x", 2), ParentSpanID: fmt.Sprintf("%016x", 1)})
	now = epoch.Add(5010 * time.Millisecond)
	p.process(record{Kind: "span", At: epoch.UnixMilli(), DurationMs: 200, Route: "/orders/{id}", SpanKind: "server", TraceID: trace, SpanID: fmt.Sprintf("%016x", 1), Attrs: map[string]string{"http.response.status_code": "503"}})
	for _, at := range []time.Duration{5500 * time.Millisecond, 11 * time.Second} {
		now = epoch.Add(at)
		p.tick(now)
	}
	if len(p.out) != 1 {
		t.Fatalf("%d batches", len(p.out))
	}
	if b := <-p.out; len(b.traces) != 1 || len(b.traces[0]) != 2 || p.snapshot("boot").TelemetryDrops != 0 {
		t.Fatalf("traces %v", b.traces)
	}
}

// A probe sharing a trace ID with a real request cannot suppress that
// request, remove it from RED or cause its children to disappear.
func TestCollidingProbeKeepsRealRequestAndItsChildren(t *testing.T) {
	for _, probeFirst := range []bool{true, false} {
		now := epoch
		cfg := synthetic(t, func() time.Time { return now })
		cfg.Settings.Diagnostics.LocalRecording.Enabled = false
		var traceIDs []byte
		requests, failures := 0, 0
		transport := roundTrip(func(r *http.Request) (*http.Response, error) {
			b, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatal(err)
			}
			switch r.URL.Path {
			case "/otlp/v1/traces":
				td, err := (&ptrace.ProtoUnmarshaler{}).UnmarshalTraces(b)
				if err != nil {
					t.Fatal(err)
				}
				for _, s := range td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().All() {
					traceIDs = append(traceIDs, s.SpanID()[0])
				}
			case "/otlp/v1/metrics":
				md, err := (&pmetric.ProtoUnmarshaler{}).UnmarshalMetrics(b)
				if err != nil {
					t.Fatal(err)
				}
				for _, m := range md.ResourceMetrics().At(0).ScopeMetrics().At(0).Metrics().All() {
					for _, pt := range m.Sum().DataPoints().All() {
						switch m.Name() {
						case "infra.http.requests":
							requests += int(pt.IntValue())
						case "infra.http.errors":
							failures += int(pt.IntValue())
						}
					}
				}
			default:
				t.Errorf("unexpected request to %s", r.URL.Path)
			}
			return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
		})
		p := newPipeline(cfg, private(t), &heartbeat.Queue{}, transport)
		td := ptrace.NewTraces()
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("service.name", "shop.example.com")
		spans := rs.ScopeSpans().AppendEmpty().Spans()
		add := func(id, parent byte, kind ptrace.SpanKind, route string, status int64) {
			s := spans.AppendEmpty()
			s.SetKind(kind)
			s.SetTraceID([16]byte{15})
			s.SetSpanID([8]byte{id})
			s.SetParentSpanID([8]byte{parent})
			s.SetStartTimestamp(pcommon.NewTimestampFromTime(now))
			s.SetEndTimestamp(pcommon.NewTimestampFromTime(now.Add(time.Millisecond)))
			s.Attributes().PutStr("http.route", route)
			s.Attributes().PutInt("http.response.status_code", status)
		}
		// The probe's own child must not ride along on the real request.
		add(8, 9, ptrace.SpanKindClient, "unknown", 200)
		if probeFirst {
			add(9, 0, ptrace.SpanKindServer, "/ping/", 200)
		}
		add(1, 0, ptrace.SpanKindServer, "/orders/", 503)
		add(2, 1, ptrace.SpanKindClient, "unknown", 200)
		if !probeFirst {
			add(9, 0, ptrace.SpanKindServer, "/ping/", 200)
		}
		_ = p.in.ConsumeTraces(t.Context(), td)
		drain(p)
		now = now.Add(time.Minute)
		p.tick(now)
		for len(p.out) > 0 {
			p.send(t.Context(), <-p.out)
		}
		p.close()
		if !slices.Equal(traceIDs, []byte{1, 2}) || requests != 1 || failures != 1 {
			t.Errorf("probe first %v: exported spans %v, RED %d/%d", probeFirst, traceIDs, requests, failures)
		}
	}
}

// A probe can share a trace ID and consume the last slot before the real
// root arrives. Dropping its child must not erase the real root's decision.
func TestMixedTraceAtCapacityKeepsRealRoot(t *testing.T) {
	for _, tc := range []struct {
		name, code string
		duration   float64
		errors     uint64
	}{
		{"error", "503", 30, 1},
		{"slow", "200", 1500, 0},
		{"fast success", "200", 30, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := synthetic(t, func() time.Time { return epoch })
			cfg.Settings.Diagnostics.LocalRecording.Enabled = false
			cfg.Settings.Diagnostics.Traces.SlowRequestSeconds = 1.5
			p := newPipeline(cfg, private(t), &heartbeat.Queue{}, noHTTP(t))
			defer p.close()
			trace := fmt.Sprintf("%032x", 17)
			id := func(n int) string { return fmt.Sprintf("%016x", n) }
			for i := 1; i <= 127; i++ {
				p.process(record{Kind: "span", At: epoch.UnixMilli(), TraceID: trace, SpanID: id(i), ParentSpanID: id(128), SpanKind: "client", DurationMs: 1, Route: "unknown"})
			}
			probeStatus := "ok"
			if tc.name == "fast success" {
				probeStatus = "error"
			}
			p.process(record{Kind: "span", At: epoch.UnixMilli(), TraceID: trace, SpanID: id(129), ParentSpanID: id(130), SpanKind: "client", DurationMs: 2, Status: probeStatus, Route: "unknown"})
			p.process(record{Kind: "span", At: epoch.UnixMilli(), TraceID: trace, SpanID: id(128), SpanKind: "server", Route: "/orders/", DurationMs: tc.duration, Attrs: map[string]string{"http.response.status_code": tc.code}})
			if p.spans != 128 || len(p.traces[trace].spans) != 128 || p.snapshot("boot").TelemetryDrops != 1 {
				t.Fatal("buffer grew or the displaced span was not counted")
			}
			p.process(record{Kind: "probe", TraceID: trace, SpanID: id(130), SpanKind: "server", Route: "/ping/"})
			p.tick(epoch.Add(time.Minute))
			if len(p.out) != 1 || p.spans != 0 || p.bytes != 0 || len(p.traces) != 0 {
				t.Fatal("wrong batch count or unreleased payloads")
			}
			b := <-p.out
			red := b.red["/orders/"]
			if len(b.red) != 1 || red.Requests != 1 || red.Errors != tc.errors || red.DurationMs != tc.duration {
				t.Fatalf("real ingress RED: %+v", b.red)
			}
			if tc.name == "fast success" {
				if len(b.traces) != 0 {
					t.Fatal("failed probe selected a fast success at capacity")
				}
				return
			}
			if len(b.traces) != 1 {
				t.Fatalf("lost qualifying root after probe removal: %d traces", len(b.traces))
			}
			got := map[string]bool{}
			for _, s := range b.traces[0] {
				if s.SpanID == id(129) || s.SpanID == id(130) || s.Route == "/ping/" {
					t.Fatal("probe evidence in normal export")
				}
				got[s.SpanID] = true
			}
			for i := 1; i <= 128; i++ {
				if !got[id(i)] {
					t.Fatalf("missing real span %d", i)
				}
			}
		})
	}
}

func TestProbeChildErrorCannotSelectUnrelatedFastSuccess(t *testing.T) {
	cfg := synthetic(t, func() time.Time { return epoch })
	cfg.Settings.Diagnostics.LocalRecording.Enabled = false
	p := newPipeline(cfg, private(t), &heartbeat.Queue{}, noHTTP(t))
	defer p.close()
	trace := fmt.Sprintf("%032x", 16)
	id := func(n int) string { return fmt.Sprintf("%016x", n) }
	p.process(record{Kind: "span", TraceID: trace, SpanID: id(1), SpanKind: "server", Status: "ok", DurationMs: 30, Route: "/orders/"})
	p.process(record{Kind: "span", TraceID: trace, SpanID: id(8), ParentSpanID: id(9), SpanKind: "client", Status: "error", DurationMs: 6000, Route: "unknown"})
	p.process(record{Kind: "probe", TraceID: trace, SpanID: id(9), SpanKind: "server", Route: "/ping/"})
	p.tick(epoch.Add(6 * time.Second))
	if len(p.out) != 0 {
		t.Fatal("removed probe child selected an unrelated fast success for export")
	}
}

func TestProbesCannotFillAdmission(t *testing.T) {
	cfg := synthetic(t, func() time.Time { return epoch })
	cfg.Settings.Diagnostics.LocalRecording.Enabled = false
	p := newPipeline(cfg, private(t), &heartbeat.Queue{}, noHTTP(t))
	defer p.close()
	// With no consumer, probes alone may not fill the channel.
	for i := 0; i < cap(p.live)*2; i++ {
		p.in.probe(record{Kind: "probe", TraceID: fmt.Sprintf("%032x", i+1), SpanID: fmt.Sprintf("%016x", i+1), Route: "/ping/", SpanKind: "server"})
	}
	if len(p.live) > cap(p.live)/2 {
		t.Fatalf("probes occupied %d of %d admission slots", len(p.live), cap(p.live))
	}
	if !p.admit(record{Kind: "span"}) {
		t.Error("probe traffic crowded out a real span")
	}
}

// G11: a stalled disk must not starve export or the heartbeat path. Recording
// writes are handed off through a bounded buffer and dropped (and counted)
// when it is full, instead of blocking the single admission consumer.
func TestStalledRecordingNeverBlocksExport(t *testing.T) {
	cfg := synthetic(t, func() time.Time { return epoch })
	exported := make(chan struct{}, 1)
	transport := roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/otlp/v1/traces" {
			select {
			case exported <- struct{}{}:
			default:
			}
		}
		return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
	})
	p := newPipeline(cfg, private(t), &heartbeat.Queue{}, transport)
	if p.store == nil {
		t.Fatal("recording unavailable")
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	p.store = func(record) error {
		once.Do(func() { close(entered) })
		<-release
		return io.ErrUnexpectedEOF
	}
	p.start(t.Context())
	t.Cleanup(p.close)
	t.Cleanup(func() { close(release) })

	host := record{Kind: "host", At: epoch.UnixMilli()}
	done := make(chan int, 1)
	go func() {
		p.process(host)
		<-entered // the writer is now stuck on the disk
		n := 1
		for ; n < 3*liveCapacity; n++ {
			p.process(host)
		}
		done <- n
	}()
	var n int
	select {
	case n = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("admission consumer blocked on a stalled recording")
	}
	_ = p.in.ConsumeTraces(t.Context(), spanBatch())
	deadline := time.After(5 * time.Second)
	for len(p.live) > 0 {
		select {
		case <-deadline:
			t.Fatal("spans never left admission")
		case <-time.After(time.Millisecond):
		}
	}
	// The consumer may still be finishing the last span; a second tick is harmless.
	for i := 0; ; i++ {
		p.tick(epoch.Add(time.Minute))
		select {
		case <-exported:
		case <-time.After(100 * time.Millisecond):
			if i < 20 {
				continue
			}
			t.Fatal("export starved by a stalled recording")
		}
		break
	}
	s := p.snapshot("boot")
	if slices.Contains(s.Features, "local_recording") {
		t.Fatal("advertised recording without a completed write")
	}
	// One record is stuck in the writer, a bounded number wait; the rest of
	// the hosts and the four spans are dropped and counted.
	if want := uint64(n + 4 - 1 - cap(p.recs)); s.TelemetryDrops < want {
		t.Fatalf("drops %d, want at least %d", s.TelemetryDrops, want)
	}
}

// G4: a pin that cannot be applied is counted exactly once, never ignored.
func TestRejectedPinIsCountedOnce(t *testing.T) {
	cfg := synthetic(t, func() time.Time { return epoch })
	// An unusable recordings directory: recording stays configured but the
	// recorder never opened, so the coordinator's pin has nowhere to go.
	p := newPipeline(cfg, filepath.Join(t.TempDir(), "missing"), &heartbeat.Queue{}, noHTTP(t))
	defer p.close()
	if err := p.receipt(heartbeat.PinWindow(recording.Around(epoch.Add(-time.Minute).UnixMilli()))); err != nil {
		t.Fatal(err)
	}
	p.applyPin(<-p.pins)
	if d := p.snapshot("boot").TelemetryDrops; d != 1 {
		t.Fatalf("unapplied pin counted %d times", d)
	}

	// The recorder itself rejects an out-of-range window: one drop, not two.
	q := newPipeline(cfg, private(t), &heartbeat.Queue{}, noHTTP(t))
	defer q.close()
	q.applyPin(pinRequest{recording.TimeWindow{From: epoch.Add(-30 * time.Minute).UnixMilli(), To: epoch.UnixMilli()}, "incident"})
	if d := q.snapshot("boot").TelemetryDrops; d != 1 {
		t.Fatalf("rejected pin counted %d times", d)
	}
}

// Readable spans differ widely in size, so the buffer is bounded in bytes,
// and the traces that wait for a slow destination still count.
func TestTraceBufferIsBoundedInBytes(t *testing.T) {
	now := epoch
	cfg := synthetic(t, func() time.Time { return now })
	cfg.Settings.Diagnostics.LocalRecording.Enabled = false
	p := newPipeline(cfg, private(t), &heartbeat.Queue{}, roundTrip(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
	}))
	defer p.close()
	total := 0
	fill := func(first int) {
		for i := range maxBuffered {
			r := record{Kind: "span", At: now.UnixMilli(), DurationMs: 1, Status: "error", Route: "/", SpanKind: "server", Name: "GET /",
				TraceID: fmt.Sprintf("%032x", first+i/8), SpanID: fmt.Sprintf("%016x", first+i),
				Attrs: map[string]string{"db.query.text": strings.Repeat("x ", 1000), "exception.message": strings.Repeat("y ", 1000)}}
			p.process(r)
			total++
		}
	}
	fill(1)
	kept := p.spans
	if p.bytes > maxTraceBytes || p.bytes < maxTraceBytes*9/10 || kept >= maxBuffered || p.snapshot("boot").TelemetryDrops != uint64(total-kept) {
		t.Fatalf("%d spans, %d bytes, drops %d", kept, p.bytes, p.snapshot("boot").TelemetryDrops)
	}
	now = now.Add(10 * time.Second)
	p.tick(now)
	b := <-p.out
	if p.bytes != 0 || p.queued.Load() != b.bytes || b.bytes < 20*8*4000 {
		t.Fatalf("buffered %d, queued %d of %d", p.bytes, p.queued.Load(), b.bytes)
	}
	// The destination is slow: what it still holds is not available again.
	fill(1_000_000)
	if p.bytes+b.bytes > maxTraceBytes || p.spans >= kept {
		t.Fatalf("queued traces were not counted: %d + %d", p.bytes, b.bytes)
	}
	p.send(t.Context(), b)
	if p.queued.Load() != 0 {
		t.Fatalf("%d bytes never released", p.queued.Load())
	}
}

// Fifty requests a second, twenty spans each, for as long as traces wait.
func BenchmarkBufferedTraces(b *testing.B) {
	now := epoch
	var base goruntime.MemStats
	goruntime.GC()
	goruntime.ReadMemStats(&base)
	cfg, err := config.LoadPublic(filepath.Join(must(os.Getwd()), "../../testdata/config/config.yaml"), func() time.Time { return now })
	if err != nil {
		b.Fatal(err)
	}
	cfg.Settings.Diagnostics.LocalRecording.Enabled = false
	query := `SELECT "vessels_vessel"."id", "vessels_vessel"."name", "vessels_vessel"."flag", "vessels_vessel"."built", "vessels_vessel"."owner_id" FROM "vessels_vessel" INNER JOIN "ports_visit" ON ("vessels_vessel"."id" = "ports_visit"."vessel_id") WHERE ("ports_visit"."port_id" = %s AND "vessels_vessel"."flag" = %s) ORDER BY "vessels_vessel"."name" ASC LIMIT 21`
	p := newPipeline(cfg, b.TempDir(), &heartbeat.Queue{}, roundTrip(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
	}))
	defer p.close()
	second := func(n int) {
		for request := range 50 {
			trace := n*50 + request + 1
			for i := 20; i > 0; i-- {
				td := ptrace.NewTraces()
				rs := td.ResourceSpans().AppendEmpty()
				rs.Resource().Attributes().PutStr("service.name", cfg.Service)
				s := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
				s.SetTraceID([16]byte{1, 12: byte(trace >> 24), 13: byte(trace >> 16), 14: byte(trace >> 8), 15: byte(trace)})
				s.SetSpanID([8]byte{byte(i), 5: byte(trace >> 16), 6: byte(trace >> 8), 7: byte(trace)})
				s.SetStartTimestamp(pcommon.NewTimestampFromTime(now))
				s.SetEndTimestamp(pcommon.NewTimestampFromTime(now.Add(20 * time.Millisecond)))
				if i == 1 {
					s.SetKind(ptrace.SpanKindServer)
					s.SetName("GET /ports/{pk}/vessels/")
					s.Attributes().PutStr("http.route", "/ports/{pk}/vessels/")
					s.Attributes().PutStr("url.path", "/ports/7/vessels/")
					s.Attributes().PutInt("http.response.status_code", 200)
				} else {
					s.SetKind(ptrace.SpanKindClient)
					s.SetParentSpanID([8]byte{1, 5: byte(trace >> 16), 6: byte(trace >> 8), 7: byte(trace)})
					s.SetName("SELECT vessels_vessel")
					s.Attributes().PutStr("db.system.name", "postgresql")
					s.Attributes().PutStr("db.query.text", query)
					s.Attributes().PutStr("server.address", "db.example.com")
				}
				_ = p.in.ConsumeTraces(b.Context(), td)
			}
			for len(p.live) > 0 {
				p.process(<-p.live)
			}
		}
		now = now.Add(time.Second)
		p.tick(now)
		for len(p.out) > 0 {
			p.send(b.Context(), <-p.out)
		}
	}
	n := 0
	for ; n < 20; n++ {
		second(n)
	}
	var full goruntime.MemStats
	goruntime.GC()
	goruntime.ReadMemStats(&full)
	spans, estimate := p.spans, p.bytes
	b.ReportAllocs()
	for b.Loop() {
		second(n)
		n++
	}
	b.ReportMetric(float64(full.HeapAlloc-base.HeapAlloc)/(1<<20), "MiB-held")
	b.ReportMetric(float64(estimate)/(1<<20), "MiB-estimated")
	b.ReportMetric(float64(spans), "spans-held")
	b.ReportMetric(float64(p.drops.Load())/float64(n*1000), "dropped/span")
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
