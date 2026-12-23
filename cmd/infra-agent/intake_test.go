package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
)

func TestSanitizedHandoff(t *testing.T) {
	ctx := context.Background()
	var records []record
	i := intake{service: "shop.example.com", offer: func(r record) bool { records = append(records, r); return true }}
	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", i.service)
	rs.Resource().Attributes().PutStr("cmd", "SECRET")
	ss := rs.ScopeSpans().AppendEmpty()
	ss.Scope().SetName("SECRET")
	s := ss.Spans().AppendEmpty()
	s.SetName("GET /u/{id} token=SECRET")
	s.Attributes().PutStr("http.route", "/u/1?token=SECRET")
	s.Attributes().PutStr("db.query.text", "SELECT 1 WHERE token = 'SECRET'")
	s.Attributes().PutEmptyMap("exception.message").PutStr("nested", "SECRET")
	s.Attributes().PutInt("code.line.number", 42)
	s.Attributes().PutStr("user_id", "SECRET")
	s.Status().SetMessage("SECRET")
	s.SetTraceID([16]byte{1})
	s.SetSpanID([8]byte{1})
	s.SetStartTimestamp(1750000000000000000)
	s.SetEndTimestamp(1750000000000000001)
	ss.Spans().AppendEmpty().Attributes().PutStr("http.route", "/healthcheck/")
	if err := i.ConsumeTraces(ctx, td); err != nil {
		t.Fatal(err)
	}
	ld := plog.NewLogs()
	lr := ld.ResourceLogs().AppendEmpty()
	lr.Resource().Attributes().PutStr("service.name", i.service)
	ls := lr.ScopeLogs().AppendEmpty().LogRecords()
	l := ls.AppendEmpty()
	l.Body().SetStr("SECRET")
	l.Attributes().PutStr("infra.event", "request.start")
	l.Attributes().PutStr("infra.request_id", "11111111111111111111111111111111")
	l.Attributes().PutStr("db.query.text", "SECRET")
	l.SetTraceID([16]byte{1})
	l.SetTimestamp(1750000000000000000)
	ls.AppendEmpty().Body().SetStr("SECRET")
	if err := i.ConsumeLogs(ctx, ld); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(records)
	if len(records) != 2 || strings.Contains(string(b), "SECRET") || records[0].Route != "/u/{id}" || records[0].Name != "GET /u/{id} token=…" || records[0].Attrs["db.query.text"] != "SELECT 1 WHERE token = '…'" || records[0].Attrs["code.line.number"] != "42" || len(records[0].Attrs) != 2 || records[1].Attrs["infra.event"] != "request.start" {
		t.Fatal("unsafe or missing handoff")
	}
	i.offer = nil
	before := i.drops.Load()
	_ = i.ConsumeTraces(ctx, td)
	if i.drops.Load() <= before {
		t.Fatal("unconnected sink failed to count drops")
	}
}
func TestRoutesAreNormalisedAtHandoff(t *testing.T) {
	for path, want := range map[string]string{
		"ships/<int:pk>/": "/ships/{pk}/", "/abcSECRET123": "/{id}", "/u/123?id=7": "/u/{id}",
		"api/^ships/(?P<pk>[^/.]+)/$": "/api/ships/{pk}/", "api/status/": "/api/status/", "https://shop.example.com/": "unknown",
	} {
		var records []record
		i := intake{service: "shop.example.com", offer: func(r record) bool { records = append(records, r); return true }}
		td := ptrace.NewTraces()
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("service.name", i.service)
		s := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		s.Attributes().PutStr("http.route", path)
		s.SetTraceID([16]byte{1})
		s.SetSpanID([8]byte{1})
		s.SetStartTimestamp(1750000000000000000)
		s.SetEndTimestamp(1750000000000000001)
		ld := plog.NewLogs()
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("service.name", i.service)
		l := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		l.Attributes().PutStr("http.route", path)
		l.Attributes().PutStr("infra.event", "request.start")
		l.Attributes().PutStr("infra.request_id", "11111111111111111111111111111111")
		l.SetTraceID([16]byte{1})
		l.SetTimestamp(1750000000000000000)
		if err := i.ConsumeTraces(t.Context(), td); err != nil {
			t.Fatal(err)
		}
		if err := i.ConsumeLogs(t.Context(), ld); err != nil {
			t.Fatal(err)
		}
		if len(records) != 2 || records[0].Route != want || records[1].Route != want {
			t.Errorf("unsafe span/log handoff: want %s for %q", want, path)
		}
	}
}

func TestHostMetricsCoverage(t *testing.T) {
	i := &intake{}
	if len(i.features(time.Now())) != 0 {
		t.Fatal("claimed a missing input")
	}
	m := pmetric.NewMetrics()
	mm := m.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
	mm.SetName("system.memory.usage")
	p := mm.SetEmptySum().DataPoints().AppendEmpty()
	p.SetIntValue(42)
	p.Attributes().PutStr("state", "used")
	if err := i.ConsumeMetrics(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	active := i.features(time.Now())
	if len(active) != 1 || active[0] != "host_metrics" || len(i.features(time.Now().Add(5*time.Minute))) != 0 {
		t.Error("incorrect host coverage")
	}
}

// The label is always a configured workload. The role only picks between
// them, and a sender cannot set the label itself.
func TestSpansCarryTheirConfiguredWorkload(t *testing.T) {
	both, neither := []string{"demo/server", "demo/worker"}, []string{"demo/web", "demo/tasks"}
	for _, tc := range []struct {
		workloads []string
		role      any
		want      string
	}{
		{both, "server", "demo/server"},
		{both, "worker", "demo/worker"},
		{both, "demo/server", ""},
		{both, "beat", ""},
		{both, nil, ""},
		{both, 7, ""},
		{[]string{"demo/celery"}, "worker", "demo/celery"},
		{[]string{"demo/celery"}, "beat", "demo/celery"},
		{[]string{"demo/celery"}, nil, "demo/celery"},
		{neither, "server", ""},
		{neither, nil, ""},
		{[]string{"demo/server", "other/server"}, "server", ""},
		{nil, "server", ""},
	} {
		var got []record
		i := intake{service: "shop.example.com", workloads: tc.workloads, offer: func(r record) bool { got = append(got, r); return true }}
		td := ptrace.NewTraces()
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("service.name", i.service)
		rs.Resource().Attributes().PutStr("infra.workload", "SECRET")
		switch v := tc.role.(type) {
		case string:
			rs.Resource().Attributes().PutStr("infra.role", v)
		case int:
			rs.Resource().Attributes().PutInt("infra.role", int64(v))
		}
		s := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		s.Attributes().PutStr("infra.workload", "demo/server")
		s.Attributes().PutStr("infra.role", "server")
		if err := i.ConsumeTraces(t.Context(), td); err != nil || len(got) != 1 {
			t.Fatal(err, len(got))
		}
		if w, ok := got[0].Attrs["infra.workload"]; w != tc.want || ok != (tc.want != "") || len(got[0].Attrs) > 1 {
			t.Errorf("%v with role %v: %v, want %q", tc.workloads, tc.role, got[0].Attrs, tc.want)
		}
	}
}
