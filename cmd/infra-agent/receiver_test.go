//go:build ocb

package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/collector/otelcol"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/ptrace"

	"infra-agent/internal/config"
)

const receiverToken = "synthetic-receiver-token-AAAAAAAA"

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
	s.SetName("SECRET")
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

// TestLoopbackReceiverBoundary starts the real generated Collector on an
// isolated loopback port and checks auth, bounds and sanitized delivery.
func TestLoopbackReceiverBoundary(t *testing.T) {
	var mu sync.Mutex
	var records []record
	in := &intake{offer: func(r record) bool { mu.Lock(); defer mu.Unlock(); records = append(records, r); return true }}
	cfg := &config.RuntimeConfig{ReceiverToken: receiverToken, Service: "shop.example.com"}
	cfg.Settings.Diagnostics.Traces.Enabled = true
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
	delivered := func() int { mu.Lock(); defer mu.Unlock(); return len(records) }

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil, DisableCompression: true}}
	t.Cleanup(client.CloseIdleConnections)
	base := "http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	post := func(path string, body []byte, header http.Header) int {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(body))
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
	valid := http.Header{"Authorization": {"Bearer " + receiverToken}}

	for name, header := range map[string]http.Header{
		"missing":   {},
		"wrong":     {"Authorization": {"Bearer synthetic-receiver-token-BBBBBBBB"}},
		"duplicate": {"Authorization": {"Bearer " + receiverToken, "Bearer " + receiverToken}},
		"scheme":    {"Authorization": {receiverToken}},
	} {
		if code := post("/v1/traces", traceBody(t, "/u/alice"), header); code != http.StatusUnauthorized {
			t.Errorf("%s credential: status %d", name, code)
		}
	}
	if code := post("/v1/traces", traceBody(t, "/"+strings.Repeat("a", 300<<10)), valid); code < 400 || code >= 500 {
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
	if code := post("/v1/traces", zipped.Bytes(), http.Header{"Authorization": valid["Authorization"], "Content-Encoding": {"gzip"}}); code < 400 || code >= 500 {
		t.Errorf("compressed request: status %d", code)
	}
	for path, body := range map[string][]byte{"/v1/traces": traceBody(t, "/"), "/v1/logs": logBody(t)} {
		for _, replacement := range []string{"else.example.com", "                "} {
			bad := bytes.ReplaceAll(body, []byte("shop.example.com"), []byte(replacement))
			if code := post(path, bad, valid); code != http.StatusOK {
				t.Errorf("unapproved resource should be discarded locally without retries: %d", code)
			}
		}
	}
	if n := delivered(); n != 0 {
		t.Fatalf("rejected requests delivered %d records", n)
	}

	if code := post("/v1/traces", traceBody(t, "/u/alice?token=SECRET"), valid); code != http.StatusOK {
		t.Fatalf("valid trace: status %d", code)
	}
	if code := post("/v1/logs", logBody(t), valid); code != http.StatusOK {
		t.Fatalf("valid log: status %d", code)
	}
	mu.Lock()
	defer mu.Unlock()
	got, _ := json.Marshal(records)
	if len(records) != 2 || !bytes.Contains(got, []byte(`"spanId":"0100000000000000"`)) || !bytes.Contains(got, []byte(`"parentSpanId":"0200000000000000"`)) || !bytes.Contains(got, []byte(`"spanKind":"server"`)) || records[0].Route != "/u/{id}" || records[0].Attrs["http.response.status_code"] != "500" || records[1].Route != "/orders/{pk}/" || records[1].Attrs["infra.event"] != "request.start" || bytes.Contains(got, []byte("SECRET")) || bytes.Contains(got, []byte("alice")) {
		t.Fatalf("unsafe or missing sanitized delivery: %s", got)
	}
}
