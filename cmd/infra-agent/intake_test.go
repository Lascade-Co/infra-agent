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

func TestOnlyApprovedLocalSenders(t *testing.T) {
	a := authenticator{token: "example"}
	for _, headers := range []map[string][]string{nil, {"Authorization": {"Bearer wrong"}}, {"Authorization": {"Bearer example", "Bearer example"}}, {"Authorization": {"Bearer example"}, "authorization": {"Bearer example"}}} {
		if _, err := a.Authenticate(context.Background(), headers); err == nil {
			t.Error("unapproved sender")
		}
	}
	if _, err := a.Authenticate(context.Background(), map[string][]string{"Authorization": {"Bearer example"}}); err != nil {
		t.Fatal(err)
	}
}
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
	s.SetName("SECRET")
	s.Attributes().PutStr("http.route", "/u/1?token=SECRET")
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
	l.SetTraceID([16]byte{1})
	l.SetTimestamp(1750000000000000000)
	ls.AppendEmpty().Body().SetStr("SECRET")
	if err := i.ConsumeLogs(ctx, ld); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(records)
	if len(records) != 2 || strings.Contains(string(b), "SECRET") || records[0].Route != "/u/{id}" || records[1].Attrs["infra.event"] != "request.start" {
		t.Fatal("unsafe or missing handoff")
	}
	i.offer = nil
	before := i.drops.Load()
	_ = i.ConsumeTraces(ctx, td)
	if i.drops.Load() <= before {
		t.Fatal("unconnected sink failed to count drops")
	}
}
func TestOpaqueRoutesNeverReachHandoff(t *testing.T) {
	for path, want := range map[string]string{
		"u/alice": "/u/{id}", "/reset/SECRET/<": "/reset/{id}/{id}", "/abcSECRET123": "/{id}",
		"/reset/{SECRET}/": "/reset/{id}/", "orders/<str:SECRET>/": "/orders/{id}/", "api/alice/{id}/": "/api/{id}/{id}/",
		"orders/<int:pk>/": "/orders/{pk}/", "/u/123?id=7": "/u/{id}",
		"/alice": "/{id}", "/orders/{alice_id}/": "/orders/{id}/", "api/status/": "/api/status/",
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
