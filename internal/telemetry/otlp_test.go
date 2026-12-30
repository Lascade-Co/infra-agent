package telemetry

import (
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"

	"infra-agent/internal/config"
	"infra-agent/internal/recording"
	"infra-agent/internal/sampling"
)

const token = "synthetic-otlp-token-AAAAAAAAAAAAAAAAAAAA"

var epoch = time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)

// fake is the only HTTP endpoint in these tests. It never reaches a network.
type fake struct {
	mu       sync.Mutex
	requests []*http.Request
	bodies   [][]byte
	reply    func(n int) (*http.Response, error)
}

func (f *fake) RoundTrip(r *http.Request) (*http.Response, error) {
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.requests = append(f.requests, r)
	f.bodies = append(f.bodies, b)
	n := len(f.requests)
	f.mu.Unlock()
	if f.reply != nil {
		return f.reply(n)
	}
	return status(200), nil
}

func status(code int) *http.Response {
	return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(""))}
}

func runtime(base string) *config.RuntimeConfig {
	return &config.RuntimeConfig{Service: "shop.example.com", Node: "node.example.com", Workloads: []string{"shop/web"}, OTLPBase: base, OTLPToken: token, Now: func() time.Time { return epoch }}
}

func exporter(t *testing.T, f *fake) *Exporter {
	t.Helper()
	e, err := New(runtime("https://dest.example.com/otlp"), f)
	if err != nil {
		t.Fatal(err)
	}
	e.sleep = func(context.Context, time.Duration) error { return nil }
	return e
}

func span(trace, id, parent byte, kind, route string, attrs map[string]string) recording.RedactedRecord {
	hex := func(b byte, n int) string {
		if b == 0 {
			return ""
		}
		return strings.Repeat("0", 2*n-2) + string("0123456789abcdef"[b>>4]) + string("0123456789abcdef"[b&15])
	}
	return recording.RedactedRecord{Kind: "span", At: epoch.UnixMilli() - 6000, DurationMs: 5500.5, Status: "error", TraceID: hex(trace, 16), SpanID: hex(id, 8), ParentSpanID: hex(parent, 8), SpanKind: kind, Route: route, Attrs: attrs}
}

func TestSelectedTracesUseApprovedIdentityAndFixedOrigin(t *testing.T) {
	f := &fake{}
	e := exporter(t, f)
	root := span(1, 1, 0, "server", "/u/48213?token=SECRET", map[string]string{"http.request.method": "GET", "http.response.status_code": "503", "user_id": "SECRET", "infra.request_id": "1111111111111111", "infra.event": "request.start"})
	child := span(1, 2, 1, "client", "unknown", map[string]string{"http.status_code": "504"})
	if err := e.Traces(t.Context(), [][]recording.RedactedRecord{{root, child}}); err != nil {
		t.Fatal(err)
	}
	if len(f.requests) != 1 {
		t.Fatalf("%d requests", len(f.requests))
	}
	r := f.requests[0]
	if r.Method != http.MethodPost || r.URL.String() != "https://dest.example.com/otlp/v1/traces" || r.Header.Get("x-oneuptime-token") != token || r.Header.Get("Content-Type") != "application/x-protobuf" || r.Header.Get("Authorization") != "" || len(r.Header) != 2 {
		t.Fatalf("wrong destination or headers: %s %v", r.URL, r.Header)
	}
	if bytes.Contains(f.bodies[0], []byte("SECRET")) || bytes.Contains(f.bodies[0], []byte("request.start")) {
		t.Fatal("raw or non-allowlisted value exported")
	}
	td, err := (&ptrace.ProtoUnmarshaler{}).UnmarshalTraces(f.bodies[0])
	if err != nil || td.ResourceSpans().Len() != 1 {
		t.Fatal("not OTLP protobuf")
	}
	res := td.ResourceSpans().At(0).Resource().Attributes()
	if res.Len() != 2 || res.AsRaw()["service.name"] != "shop.example.com" || res.AsRaw()["host.name"] != "node.example.com" {
		t.Fatalf("resource identity: %v", res.AsRaw())
	}
	spans := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans()
	if spans.Len() != 2 {
		t.Fatal("missing spans")
	}
	s, c := spans.At(0), spans.At(1)
	if s.TraceID() != (pcommon.TraceID{15: 1}) || s.SpanID() != (pcommon.SpanID{7: 1}) || !s.ParentSpanID().IsEmpty() || s.Kind() != ptrace.SpanKindServer || s.Name() != "/u/{id}" || s.Status().Code() != ptrace.StatusCodeError || s.Status().Message() != "" {
		t.Fatal("root identity, kind, name or status lost")
	}
	if c.ParentSpanID() != (pcommon.SpanID{7: 1}) || c.SpanID() != (pcommon.SpanID{7: 2}) || c.Kind() != ptrace.SpanKindClient || c.Name() != "unknown" {
		t.Fatal("child relationship lost")
	}
	if got := s.Attributes().AsRaw(); len(got) != 4 || got["infra.request_id"] != "1111111111111111" || got["http.route"] != "/u/{id}" || got["http.request.method"] != "GET" || got["http.response.status_code"] != int64(503) {
		t.Fatalf("span attributes: %v", got)
	}
	if got := c.Attributes().AsRaw(); len(got) != 1 || got["http.response.status_code"] != int64(504) {
		t.Fatalf("legacy status not normalised: %v", got)
	}
	if s.StartTimestamp().AsTime() != epoch.Add(-6*time.Second) || s.EndTimestamp().AsTime() != epoch.Add(-6*time.Second+5500500*time.Microsecond) {
		t.Fatal("timing lost")
	}
}

func TestUntrustedDestinationsAreRejected(t *testing.T) {
	for _, base := range []string{"", "http://dest.example.com/otlp", "https://dest.example.com/otlp/", "https://dest.example.com/other", "https://user@dest.example.com/otlp", "https://dest.example.com:8443/otlp", "https://dest.example.com/otlp?x=1", "https://127.0.0.1/otlp"} {
		if _, err := New(runtime(base), &fake{}); err == nil {
			t.Errorf("accepted %q", base)
		}
	}
	cfg := runtime("https://dest.example.com/otlp")
	cfg.OTLPToken = ""
	if _, err := New(cfg, &fake{}); err == nil {
		t.Error("accepted a missing token")
	}
	cfg = runtime("https://dest.example.com/otlp")
	cfg.Service = "SECRET"
	if _, err := New(cfg, &fake{}); err == nil {
		t.Error("accepted an unapproved service")
	}
}

func TestRetriesAndAllSignalsShareOneBudget(t *testing.T) {
	f := &fake{reply: func(n int) (*http.Response, error) {
		if n == 1 {
			return status(http.StatusServiceUnavailable), nil
		}
		return status(200), nil
	}}
	e := exporter(t, f)
	batch := make([][]recording.RedactedRecord, 10)
	for i := range batch {
		batch[i] = []recording.RedactedRecord{span(byte(i+1), 1, 0, "server", "/", nil)}
	}
	if err := e.Traces(t.Context(), batch); err != nil {
		t.Fatal(err)
	}
	if len(f.requests) != 2 {
		t.Fatalf("expected one retry, got %d requests", len(f.requests))
	}
	// Ten traces were charged twice: no trace allowance remains this minute.
	if err := e.Traces(t.Context(), [][]recording.RedactedRecord{{span(99, 1, 0, "server", "/", nil)}}); !errors.Is(err, ErrBudget) || len(f.requests) != 2 {
		t.Fatalf("retry was not charged: %v", err)
	}
	// Metrics spend only bytes; error records have their own allowance.
	if err := e.Metrics(t.Context(), epoch.Add(-time.Minute), epoch, map[string]sampling.RED{"/": {Requests: 1}}); err != nil {
		t.Fatal(err)
	}
	logs := make([]recording.RedactedRecord, 51)
	for i := range logs {
		logs[i] = recording.RedactedRecord{Kind: "log", At: epoch.UnixMilli(), Route: "unknown", Status: "error", Attrs: map[string]string{"source": "docker", "code": "daemon_error"}}
	}
	if err := e.Logs(t.Context(), logs); !errors.Is(err, ErrBudget) {
		t.Fatalf("51st error record was not limited: %v", err)
	}
	if len(f.requests) != 4 || e.Drops() != 2 {
		t.Fatalf("requests %d drops %d", len(f.requests), e.Drops())
	}
	// A minute later the allowance is available again.
	e.now = func() time.Time { return epoch.Add(time.Minute) }
	if err := e.Traces(t.Context(), [][]recording.RedactedRecord{{span(99, 1, 0, "server", "/", nil)}}); err != nil || len(f.requests) != 5 {
		t.Fatalf("budget never refilled: %v", err)
	}
}

func TestRedirectsAndFailuresCannotLeakCredentials(t *testing.T) {
	f := &fake{reply: func(int) (*http.Response, error) {
		r := status(http.StatusTemporaryRedirect)
		r.Header.Set("Location", "https://else.example.net/collect")
		return r, nil
	}}
	e := exporter(t, f)
	err := e.Traces(t.Context(), [][]recording.RedactedRecord{{span(1, 1, 0, "server", "/", nil)}})
	if err == nil || len(f.requests) != 1 || strings.Contains(err.Error(), token) || strings.Contains(err.Error(), "dest.example.com") {
		t.Fatalf("redirect followed or leaked: %v (%d)", err, len(f.requests))
	}
	f = &fake{reply: func(int) (*http.Response, error) { return nil, errors.New("dial " + token) }}
	e = exporter(t, f)
	err = e.Logs(t.Context(), []recording.RedactedRecord{{Kind: "log", At: epoch.UnixMilli(), Route: "unknown", Attrs: map[string]string{"source": "docker", "code": "daemon_error"}}})
	if err == nil || strings.Contains(err.Error(), token) || len(f.requests) != 2 || e.Drops() != 1 {
		t.Fatalf("network failure: %v %d %d", err, len(f.requests), e.Drops())
	}
	f = &fake{reply: func(int) (*http.Response, error) { return status(http.StatusBadRequest), nil }}
	e = exporter(t, f)
	if e.Metrics(t.Context(), epoch.Add(-time.Minute), epoch, map[string]sampling.RED{"/": {Requests: 1}}) == nil || len(f.requests) != 1 {
		t.Fatal("permanent rejection was retried")
	}
}

func TestOnlyAllowlistedErrorLogs(t *testing.T) {
	f := &fake{}
	e := exporter(t, f)
	at := epoch.UnixMilli()
	logs := []recording.RedactedRecord{
		{Kind: "log", At: at, Route: "unknown", Status: "error", Attrs: map[string]string{"source": "gunicorn_logs", "code": "worker_timeout", "stack": "shop"}},
		{Kind: "log", At: at, Route: "unknown", Attrs: map[string]string{"source": "container_logs", "code": "critical", "workload": "shop/web", "taskId": "t1", "gap": "true"}},
		{Kind: "log", At: at, Route: "unknown", Attrs: map[string]string{"source": "gunicorn_logs", "code": "SECRET", "stack": "shop"}},
		{Kind: "log", At: at, Route: "unknown", Attrs: map[string]string{"source": "gunicorn_logs", "code": "error", "stack": "other"}},
		{Kind: "log", At: at, Route: "unknown", Attrs: map[string]string{"source": "container_logs", "code": "error", "workload": "other/web", "taskId": "t1"}},
		{Kind: "log", At: at, Route: "/orders/{id}", Attrs: map[string]string{"infra.event": "request.start", "infra.request_id": "1111111111111111"}},
		{Kind: "host", At: at, Route: "unknown", Attrs: map[string]string{"signal": "container_restart", "workload": "shop/web", "taskId": "t1", "active": "true"}},
	}
	if err := e.Logs(t.Context(), logs); err != nil {
		t.Fatal(err)
	}
	ld, err := (&plog.ProtoUnmarshaler{}).UnmarshalLogs(f.bodies[0])
	if err != nil || f.requests[0].URL.Path != "/otlp/v1/logs" || ld.LogRecordCount() != 2 || e.Drops() != 5 || bytes.Contains(f.bodies[0], []byte("SECRET")) || bytes.Contains(f.bodies[0], []byte("other")) {
		t.Fatalf("records %d drops %d", ld.LogRecordCount(), e.Drops())
	}
	rl := ld.ResourceLogs().At(0)
	if rl.Resource().Attributes().AsRaw()["service.name"] != "shop.example.com" {
		t.Fatal("identity")
	}
	first := rl.ScopeLogs().At(0).LogRecords().At(0)
	second := rl.ScopeLogs().At(0).LogRecords().At(1)
	if first.Body().Str() != "gunicorn_logs worker_timeout" || first.SeverityNumber() != plog.SeverityNumberError || first.Timestamp().AsTime() != epoch || first.Attributes().AsRaw()["infra.stack"] != "shop" {
		t.Fatalf("first log: %v %v", first.Body().Str(), first.Attributes().AsRaw())
	}
	if got := second.Attributes().AsRaw(); second.SeverityNumber() != plog.SeverityNumberFatal || got["infra.workload"] != "shop/web" || got["infra.task_id"] != "t1" || got["infra.gap"] != true {
		t.Fatalf("second log: %v", got)
	}
}

func TestREDIsDeltaPerRoute(t *testing.T) {
	f := &fake{}
	e := exporter(t, f)
	red := map[string]sampling.RED{"/orders/{id}": {Requests: 3, Errors: 1, DurationMs: 12.5, Status: [6]uint64{1, 0, 1, 0, 0, 1}}, "overflow": {Requests: 1, Status: [6]uint64{0, 0, 1}}}
	if err := e.Metrics(t.Context(), epoch.Add(-time.Minute), epoch, red); err != nil {
		t.Fatal(err)
	}
	md, err := (&pmetric.ProtoUnmarshaler{}).UnmarshalMetrics(f.bodies[0])
	if err != nil || f.requests[0].URL.Path != "/otlp/v1/metrics" {
		t.Fatal(err)
	}
	got := map[string]float64{}
	for _, m := range md.ResourceMetrics().At(0).ScopeMetrics().At(0).Metrics().All() {
		if m.Type() != pmetric.MetricTypeSum || m.Sum().AggregationTemporality() != pmetric.AggregationTemporalityDelta || !m.Sum().IsMonotonic() {
			t.Fatal("not a delta counter")
		}
		for _, p := range m.Sum().DataPoints().All() {
			if p.StartTimestamp().AsTime() != epoch.Add(-time.Minute) || p.Timestamp().AsTime() != epoch {
				t.Fatal("window")
			}
			key := m.Name() + " " + p.Attributes().AsRaw()["http.route"].(string)
			if c, ok := p.Attributes().Get("status_class"); ok {
				key += " " + c.Str()
			}
			got[key] += p.DoubleValue() + float64(p.IntValue())
		}
	}
	want := map[string]float64{
		"infra.http.requests /orders/{id}": 3, "infra.http.errors /orders/{id}": 1, "infra.http.duration /orders/{id}": 12.5,
		"infra.http.status /orders/{id} none": 1, "infra.http.status /orders/{id} 2xx": 1, "infra.http.status /orders/{id} 5xx": 1,
		"infra.http.requests overflow": 1, "infra.http.errors overflow": 0, "infra.http.duration overflow": 0, "infra.http.status overflow 2xx": 1,
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("%s: got %v want %v (%v)", k, got[k], v, got)
		}
	}
}

// Once anything was exported in the rolling minute, the next request must use
// what is left instead of being refused whole.
func TestRequestsUseTheRemainingAllowance(t *testing.T) {
	f := &fake{}
	e := exporter(t, f)
	if err := e.Traces(t.Context(), [][]recording.RedactedRecord{{span(1, 1, 0, "server", "/", nil)}}); err != nil {
		t.Fatal(err)
	}
	batch := make([][]recording.RedactedRecord, 25)
	for i := range batch {
		batch[i] = []recording.RedactedRecord{span(byte(i+2), 1, 0, "server", "/", nil)}
	}
	err := e.Traces(t.Context(), batch)
	delivered := 0
	for _, b := range f.bodies[1:] {
		td, _ := (&ptrace.ProtoUnmarshaler{}).UnmarshalTraces(b)
		delivered += td.SpanCount()
	}
	if !errors.Is(err, ErrBudget) || delivered != 19 || e.Drops() != 6 {
		t.Fatalf("delivered %d of 25 with 19 remaining, drops %d: %v", delivered, e.Drops(), err)
	}
	logs := make([]recording.RedactedRecord, 60)
	for i := range logs {
		logs[i] = recording.RedactedRecord{Kind: "log", At: epoch.UnixMilli(), Route: "unknown", Attrs: map[string]string{"source": "docker", "code": "daemon_error"}}
	}
	if err := e.Logs(t.Context(), logs[:1]); err != nil {
		t.Fatal(err)
	}
	before := len(f.bodies)
	_ = e.Logs(t.Context(), logs)
	sent := 0
	for _, b := range f.bodies[before:] {
		ld, _ := (&plog.ProtoUnmarshaler{}).UnmarshalLogs(b)
		sent += ld.LogRecordCount()
	}
	if sent != 49 || e.Drops() != 6+11 {
		t.Fatalf("sent %d of 60 logs with 49 remaining, drops %d", sent, e.Drops())
	}
	// Bytes too: only what fits in the remaining megabyte is sent.
	g := &fake{}
	b := exporter(t, g)
	const room = 1800
	if !b.budget.Allow(epoch, sampling.Cost{Bytes: 1<<20 - room}) {
		t.Fatal("setup")
	}
	wide := make([][]recording.RedactedRecord, 3)
	for i := range wide {
		for j := range 10 {
			wide[i] = append(wide[i], span(byte(i+1), byte(j+1), 0, "server", "/", nil))
		}
	}
	_ = b.Traces(t.Context(), wide)
	bytes, kept := 0, 0
	for _, body := range g.bodies {
		bytes += len(body)
		td, _ := (&ptrace.ProtoUnmarshaler{}).UnmarshalTraces(body)
		kept += td.SpanCount()
	}
	if kept == 0 || kept == 30 || bytes > room || b.Drops() != uint64(30-kept) {
		t.Fatalf("kept %d spans in %d bytes with %d remaining, drops %d", kept, bytes, room, b.Drops())
	}
}

func TestErrorLogCarriesItsMaskedMessage(t *testing.T) {
	f := &fake{}
	e := exporter(t, f)
	attrs := map[string]string{"source": "container_logs", "code": "error", "workload": "shop/web", "taskId": "t1", "message": "ERROR cart user_id=7", "exception": "shop.errors.Empty", "detail": "for jo@example.com", "file": "cart/views.py", "line": "42", "function": "get",
		"trace": "Traceback (most recent call last):\n  File \"cart/views.py\", line 42, in get\nshop.errors.Empty: for jo@example.com"}
	logs := []recording.RedactedRecord{
		{Kind: "log", At: epoch.UnixMilli(), Attrs: attrs},
		{Kind: "log", At: epoch.UnixMilli(), Attrs: map[string]string{"source": "container_logs", "code": "error", "workload": "shop/web", "taskId": "t1", "message": "ERROR alone"}},
		{Kind: "log", At: epoch.UnixMilli(), Attrs: map[string]string{"source": "container_logs", "code": "error", "workload": "shop/web", "taskId": "t1", "message": "two\nlines"}},
		{Kind: "log", At: epoch.UnixMilli(), Attrs: map[string]string{"source": "docker", "code": "daemon_error", "message": "SECRET"}},
	}
	if err := e.Logs(t.Context(), logs); err != nil || e.Drops() != 0 {
		t.Fatal(err, e.Drops())
	}
	if attrs["message"] != "ERROR cart user_id=7" {
		t.Error("changed the caller's record")
	}
	ld, err := (&plog.ProtoUnmarshaler{}).UnmarshalLogs(f.bodies[0])
	if err != nil || ld.LogRecordCount() != 4 {
		t.Fatal(err)
	}
	records := ld.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords()
	for i, want := range []string{"ERROR cart user_id=… | shop.errors.Empty: for … at cart/views.py:42 in get", "ERROR alone", "container_logs error", "docker daemon_error"} {
		if got := records.At(i).Body().Str(); got != want {
			t.Errorf("body %q, want %q", got, want)
		}
	}
	got := records.At(0).Attributes().AsRaw()
	for k, want := range map[string]any{"infra.source": "container_logs", "infra.code": "error", "infra.workload": "shop/web", "infra.task_id": "t1", "exception.type": "shop.errors.Empty", "code.file.path": "cart/views.py", "code.line.number": int64(42), "code.function.name": "get",
		"exception.message": "for …", "exception.stacktrace": "Traceback (most recent call last):\n  File \"cart/views.py\", line 42, in get\nshop.errors.Empty: for …"} {
		if got[k] != want {
			t.Errorf("%s = %v, want %v", k, got[k], want)
		}
	}
	if len(got) != 10 || records.At(1).Attributes().Len() != 4 {
		t.Errorf("unexpected attributes: %v", got)
	}
}

func TestSpansExportReadableNamesAndAttributes(t *testing.T) {
	f := &fake{}
	e := exporter(t, f)
	query := span(1, 2, 1, "client", "unknown", map[string]string{"db.system.name": "postgresql", "db.query.text": `INSERT INTO "auth_token" ("key", "user_id") VALUES (%s, %s)`, "server.address": "db.example.com",
		"exception.type": "shop.errors.Empty", "exception.message": "token=SECRET for jo@example.com", "code.file.path": "cart/views.py", "code.line.number": "42", "code.function.name": "get", "infra.workload": "shop/web", "other": "SECRET"})
	query.Name = "INSERT auth_token"
	job := span(1, 3, 1, "consumer", "unknown", map[string]string{"celery.task": "positions.refresh", "infra.workload": "other/SECRET"})
	job.Name = "celery positions.refresh"
	if err := e.Traces(t.Context(), [][]recording.RedactedRecord{{query, job}}); err != nil || bytes.Contains(f.bodies[0], []byte("SECRET")) {
		t.Fatal("not exported or leaked", err)
	}
	td, err := (&ptrace.ProtoUnmarshaler{}).UnmarshalTraces(f.bodies[0])
	if err != nil {
		t.Fatal(err)
	}
	spans := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans()
	want := map[string]any{"db.system.name": "postgresql", "db.query.text": `INSERT INTO "auth_token" ("key", "user_id") VALUES (%s, %s)`, "server.address": "db.example.com", "exception.type": "shop.errors.Empty",
		"exception.message": "token=… for jo@example.com", "code.file.path": "cart/views.py", "code.line.number": int64(42), "code.function.name": "get", "infra.workload": "shop/web"}
	if got := spans.At(0); got.Name() != "INSERT auth_token" || !maps.Equal(got.Attributes().AsRaw(), want) {
		t.Errorf("%s %v", got.Name(), got.Attributes().AsRaw())
	}
	if got := spans.At(1); got.Name() != "celery positions.refresh" || !maps.Equal(got.Attributes().AsRaw(), map[string]any{"celery.task": "positions.refresh"}) {
		t.Errorf("%s %v", got.Name(), got.Attributes().AsRaw())
	}
}

// Twenty failing traces full of long statements still fit in one minute.
func TestLargeTracesShareTheMinute(t *testing.T) {
	f := &fake{}
	e := exporter(t, f)
	traces := make([][]recording.RedactedRecord, 20)
	for i := range traces {
		for id := range 128 {
			s := span(byte(i+1), byte(id+1), 0, "client", "unknown", map[string]string{"db.system.name": "postgresql", "db.query.text": strings.Repeat("SELECT ", 140)})
			s.Name = "SELECT vessels_vessel"
			traces[i] = append(traces[i], s)
		}
	}
	if err := e.Traces(t.Context(), traces); err != nil || e.Drops() != 0 {
		t.Fatalf("%v, drops %d", err, e.Drops())
	}
	td, err := (&ptrace.ProtoUnmarshaler{}).UnmarshalTraces(f.bodies[0])
	if err != nil || td.SpanCount() != 20*128 {
		t.Fatal(err, td.SpanCount())
	}
	if q, _ := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("db.query.text"); !strings.HasPrefix(q.Str(), "SELECT SELECT") {
		t.Fatalf("statement lost: %q", q.Str())
	}
	if len(traces[0][0].Attrs["db.query.text"]) != 980 {
		t.Fatal("changed the caller's record")
	}
}

func TestFitFindsTheLongestPrefix(t *testing.T) {
	encode := func(v []int) ([]byte, error) { return make([]byte, 10*len(v)), nil }
	for limit := range 12 {
		for room := range 130 {
			n, body, err := fit(make([]int, 10), limit, room, encode)
			if want := min(limit, 10, room/10); n != want || len(body) != 10*n || err != nil {
				t.Fatalf("limit %d room %d: %d, want %d", limit, room, n, want)
			}
		}
	}
}
