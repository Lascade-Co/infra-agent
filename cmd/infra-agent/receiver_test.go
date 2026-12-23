//go:build ocb

package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"maps"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/collector/otelcol"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"

	"infra-agent/internal/config"
	"infra-agent/internal/heartbeat"
)

func traceBody(t *testing.T, route string) []byte {
	t.Helper()
	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("process.command_line", "SECRET")
	rs.Resource().Attributes().PutStr("service.name", "shop.example.com")
	scope := rs.ScopeSpans().AppendEmpty()
	scope.Scope().SetName("SECRET")
	s := scope.Spans().AppendEmpty()
	s.SetKind(ptrace.SpanKindServer)
	s.SetParentSpanID([8]byte{2})
	s.SetName("GET /u/{id}?token=SECRET")
	s.Attributes().PutStr("http.route", route)
	s.Attributes().PutStr("user_id", "SECRET")
	s.Attributes().PutStr("http.response.status_code", "500")
	s.SetTraceID([16]byte{1})
	s.SetSpanID([8]byte{1})
	s.SetStartTimestamp(1750000000000000000)
	s.SetEndTimestamp(1750000000001000000)
	b, err := (&ptrace.ProtoMarshaler{}).MarshalTraces(td)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func logBody(t *testing.T) []byte {
	t.Helper()
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "shop.example.com")
	l := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	l.Body().SetStr("SECRET")
	l.Attributes().PutStr("http.route", "orders/<int:pk>/")
	l.Attributes().PutStr("infra.event", "request.start")
	l.Attributes().PutStr("infra.request_id", "11111111111111111111111111111111")
	l.SetTraceID([16]byte{1})
	l.SetTimestamp(1750000000000000000)
	b, err := (&plog.ProtoMarshaler{}).MarshalLogs(ld)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// isolate moves only the production loopback port to a free loopback port, so
// the test cannot collide with a local service. A different bind host fails.
func isolate(t *testing.T, set *otelcol.CollectorSettings) int {
	t.Helper()
	uris := set.ConfigProviderSettings.ResolverSettings.URIs
	if len(uris) != 1 || !strings.HasPrefix(uris[0], "yaml:") || strings.Count(uris[0], "endpoint: 127.0.0.1:4318\n") != 1 || strings.Count(uris[0], "endpoint:") != 1 {
		t.Fatal("OTLP receiver is not configured only on 127.0.0.1:4318")
	}
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}
	uris[0] = strings.Replace(uris[0], "127.0.0.1:4318", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 1)
	return port
}

// startReceiver runs the real generated Collector until the test ends.
func startReceiver(t *testing.T, cfg *config.RuntimeConfig, in *intake) int {
	t.Helper()
	set, err := collectorSettings(cfg, in)
	if err != nil {
		t.Fatal(err)
	}
	port := isolate(t, &set)
	col, err := otelcol.NewCollector(set)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	done := make(chan error, 1)
	go func() { defer close(done); done <- col.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("collector did not stop")
		}
	})
	if !started(ctx, col, done) {
		t.Fatal("receiver never started")
	}
	return port
}

func poster(t *testing.T, address string) func(path string, body []byte, header http.Header) int {
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil, DisableCompression: true}}
	t.Cleanup(client.CloseIdleConnections)
	return func(path string, body []byte, header http.Header) int {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, "http://"+address+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-protobuf")
		for k, v := range header {
			req.Header[k] = v
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
}

// TestLoopbackReceiverBoundary starts the real generated Collector on an
// isolated loopback port and checks bounds and sanitized delivery.
func TestLoopbackReceiverBoundary(t *testing.T) {
	var mu sync.Mutex
	var records []record
	in := &intake{offer: func(r record) bool { mu.Lock(); defer mu.Unlock(); records = append(records, r); return true }}
	cfg := &config.RuntimeConfig{Service: "shop.example.com"}
	cfg.Settings.Diagnostics.Traces.Enabled = true
	port := startReceiver(t, cfg, in)
	delivered := func() int { mu.Lock(); defer mu.Unlock(); return len(records) }
	post := poster(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))

	if code := post("/v1/traces", traceBody(t, "/"+strings.Repeat("a", 300<<10)), nil); code < 400 || code >= 500 {
		t.Errorf("oversized request: status %d", code)
	}
	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	if _, err := zw.Write(traceBody(t, "/u/alice")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if code := post("/v1/traces", zipped.Bytes(), http.Header{"Content-Encoding": {"gzip"}}); code < 400 || code >= 500 {
		t.Errorf("compressed request: status %d", code)
	}
	for path, body := range map[string][]byte{"/v1/traces": traceBody(t, "/"), "/v1/logs": logBody(t)} {
		for _, replacement := range []string{"else.example.com", "                "} {
			bad := bytes.ReplaceAll(body, []byte("shop.example.com"), []byte(replacement))
			if code := post(path, bad, nil); code != http.StatusOK {
				t.Errorf("unapproved resource should be discarded locally without retries: %d", code)
			}
		}
	}
	if n := delivered(); n != 0 {
		t.Fatalf("rejected requests delivered %d records", n)
	}

	// Senders configured for older versions still send a token. It is ignored.
	if code := post("/v1/traces", traceBody(t, "/u/48213?token=SECRET"), http.Header{"Authorization": {"Bearer SECRET"}}); code != http.StatusOK {
		t.Fatalf("valid trace: status %d", code)
	}
	if code := post("/v1/logs", logBody(t), nil); code != http.StatusOK {
		t.Fatalf("valid log: status %d", code)
	}
	mu.Lock()
	defer mu.Unlock()
	got, _ := json.Marshal(records)
	if len(records) != 2 || !bytes.Contains(got, []byte(`"spanId":"0100000000000000"`)) || !bytes.Contains(got, []byte(`"parentSpanId":"0200000000000000"`)) || !bytes.Contains(got, []byte(`"spanKind":"server"`)) || records[0].Route != "/u/{id}" || records[0].Name != "GET /u/{id}?…" || records[0].Attrs["http.response.status_code"] != "500" || records[1].Route != "/orders/{pk}/" || records[1].Attrs["infra.event"] != "request.start" || bytes.Contains(got, []byte("SECRET")) {
		t.Fatalf("unsafe or missing sanitized delivery: %s", got)
	}
}

// A container posts one failed request through the bridge. Its names and
// attributes arrive at the destination, readable and without credentials.
func TestContainerTraceReachesTheDestination(t *testing.T) {
	now := epoch
	cfg := synthetic(t, func() time.Time { return now })
	cfg.Settings.Diagnostics.HostMetrics = false
	cfg.Workloads = []string{"demo/server", "demo/worker"}
	bodies := map[string][]byte{}
	p := newPipeline(cfg, private(t), &heartbeat.Queue{}, roundTrip(func(r *http.Request) (*http.Response, error) {
		bodies[r.URL.Path], _ = io.ReadAll(r.Body)
		return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
	}))
	defer p.close()
	port := startReceiver(t, cfg, p.in)
	_, address := startForwarder(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), nil)
	eventually(t, "forwarder never listened", func() bool {
		c := dial(address)
		if c != nil {
			c.Close()
		}
		return c != nil
	})

	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", cfg.Service)
	rs.Resource().Attributes().PutStr("infra.role", "server")
	rs.Resource().Attributes().PutStr("telemetry.sdk.name", "SECRET")
	spans := rs.ScopeSpans().AppendEmpty().Spans()
	add := func(id, parent byte, kind ptrace.SpanKind, name string, attrs map[string]any) {
		s := spans.AppendEmpty()
		s.SetTraceID([16]byte{7})
		s.SetSpanID([8]byte{id})
		s.SetParentSpanID([8]byte{parent})
		s.SetKind(kind)
		s.SetName(name)
		s.SetStartTimestamp(pcommon.NewTimestampFromTime(now.Add(-time.Second)))
		s.SetEndTimestamp(pcommon.NewTimestampFromTime(now))
		if err := s.Attributes().FromRaw(attrs); err != nil {
			t.Fatal(err)
		}
	}
	sql := `SELECT "users_user"."email" FROM "users_user" WHERE "users_user"."id" = %s`
	add(2, 1, ptrace.SpanKindClient, "SELECT users_user", map[string]any{"db.system.name": "postgresql", "db.query.text": sql, "server.address": "db.example.com"})
	add(3, 1, ptrace.SpanKindClient, "redis GET", map[string]any{"db.system.name": "redis", "db.query.text": "GET ?"})
	add(4, 1, ptrace.SpanKindClient, "GET api.example.com", map[string]any{"server.address": "api.example.com", "url.path": "/v1/ports?key=SECRET", "http.request.method": "GET", "http.response.status_code": 503, "http.request.header.authorization": "SECRET"})
	add(1, 0, ptrace.SpanKindServer, "GET /ships/{pk}/", map[string]any{"http.route": "^ships/(?P<pk>[^/.]+)/$", "url.path": "/ships/7/", "http.request.method": "GET", "http.response.status_code": 500, "infra.request_id": "11111111111111111111111111111111",
		"exception.type": "shop.errors.Upstream", "exception.message": "ports failed for user 7, api_key=SECRET", "code.file.path": "ships/views.py", "code.line.number": 42, "code.function.name": "retrieve"})
	body, err := (&ptrace.ProtoMarshaler{}).MarshalTraces(td)
	if err != nil {
		t.Fatal(err)
	}
	if code := poster(t, address)("/v1/traces", body, nil); code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	drain(p)
	now = now.Add(time.Minute)
	p.tick(now)
	for len(p.out) > 0 {
		p.send(t.Context(), <-p.out)
	}
	sent := bodies["/otlp/v1/traces"]
	got, err := (&ptrace.ProtoUnmarshaler{}).UnmarshalTraces(sent)
	if err != nil || got.SpanCount() != 4 || bytes.Contains(sent, []byte("SECRET")) {
		t.Fatalf("%v, %d spans, leaked %t", err, got.SpanCount(), bytes.Contains(sent, []byte("SECRET")))
	}
	if md, err := (&pmetric.ProtoUnmarshaler{}).UnmarshalMetrics(bodies["/otlp/v1/metrics"]); err != nil || md.DataPointCount() == 0 || !bytes.Contains(bodies["/otlp/v1/metrics"], []byte("/ships/{pk}/")) {
		t.Fatal("RED lost its readable route")
	}
	want := map[string]map[string]any{
		"SELECT users_user":   {"db.system.name": "postgresql", "db.query.text": sql, "server.address": "db.example.com"},
		"redis GET":           {"db.system.name": "redis", "db.query.text": "GET ?"},
		"GET api.example.com": {"server.address": "api.example.com", "url.path": "/v1/ports", "http.request.method": "GET", "http.response.status_code": int64(503)},
		"GET /ships/{pk}/": {"http.route": "/ships/{pk}/", "url.path": "/ships/7/", "http.request.method": "GET", "http.response.status_code": int64(500), "infra.request_id": "11111111111111111111111111111111",
			"exception.type": "shop.errors.Upstream", "exception.message": "ports failed for user 7, api_key=…", "code.file.path": "ships/views.py", "code.line.number": int64(42), "code.function.name": "retrieve"},
	}
	for _, s := range got.ResourceSpans().At(0).ScopeSpans().At(0).Spans().All() {
		attrs, ok := want[s.Name()]
		if ok {
			attrs["infra.workload"] = "demo/server"
		}
		if !ok || !maps.Equal(s.Attributes().AsRaw(), attrs) {
			t.Errorf("%s: %v", s.Name(), s.Attributes().AsRaw())
		}
	}
}
