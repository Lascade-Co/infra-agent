package main

import (
	"context"
	"encoding/hex"
	"errors"
	"math"
	"strings"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"

	"infra-agent/internal/recording"
	"infra-agent/internal/redact"
)

// record is the only shape that leaves the intake. T10 stores and samples it.
type record = recording.RedactedRecord

// intake is the terminal consumer for every Collector pipeline. It is the
// redaction boundary: no raw pdata value is retained after it returns.
// service is the installed canonical service. A resource that does not name
// exactly that service is discarded, never relabelled or forwarded.
// workloads are the configured ones, the only names a span can be labelled with.
// memory receives only the host's used-memory ratio from the fixed scraper.
type intake struct {
	offer    func(record) bool
	now      func() time.Time
	service  string
	memory   func(at time.Time, ratio float64)
	lost     func()
	probe    func(record) // excluded health-probe spans: identifiers only
	drops    atomic.Uint64
	lastHost atomic.Int64

	workloads []string
}

const hostFresh = 3 * time.Minute

func (*intake) Start(context.Context, component.Host) error { return nil }
func (*intake) Shutdown(context.Context) error              { return nil }
func (*intake) Capabilities() consumer.Capabilities         { return consumer.Capabilities{} }

func (i *intake) clock() time.Time {
	if i.now != nil {
		return i.now()
	}
	return time.Now()
}

func (i *intake) keep(r record) {
	if i.offer == nil || !i.offer(r) {
		i.drop(1)
	}
}

// drop counts loss and tells the lifecycle tracker that continuity is broken.
func (i *intake) drop(n int) {
	if n <= 0 {
		return
	}
	i.drops.Add(uint64(n))
	if i.lost != nil {
		i.lost()
	}
}

// replayed reports whether replay markers appear anywhere in a map. Replayed
// data is never live evidence, whatever path delivered it.
func replayed(m pcommon.Map) bool {
	for k := range m.All() {
		if k == "replayed" || strings.HasPrefix(k, "replay.") {
			return true
		}
	}
	return false
}

// attributes copies only allowlisted keys. Span text is read from scalars, so
// a nested value is never even formatted.
func attributes(m pcommon.Map, span bool) (map[string]string, string) {
	attrs := make(map[string]string, 4)
	route := "unknown"
	for k, v := range m.All() {
		switch k {
		case "http.route":
			route = v.AsString()
		case "http.request.method", "http.response.status_code", "http.status_code", "infra.event", "infra.request_id":
			attrs[k] = v.AsString()
		default:
			if span && redact.IsSpanText(k) && (v.Type() == pcommon.ValueTypeStr || v.Type() == pcommon.ValueTypeInt) {
				attrs[k] = v.AsString()
			}
		}
	}
	return attrs, route
}

func trace(id pcommon.TraceID) string {
	if id.IsEmpty() {
		return ""
	}
	return hex.EncodeToString(id[:])
}

func spanID(id pcommon.SpanID) string {
	if id.IsEmpty() {
		return ""
	}
	return hex.EncodeToString(id[:])
}

var kinds = map[ptrace.SpanKind]string{
	ptrace.SpanKindUnspecified: "unspecified", ptrace.SpanKindInternal: "internal", ptrace.SpanKindServer: "server",
	ptrace.SpanKindClient: "client", ptrace.SpanKindProducer: "producer", ptrace.SpanKindConsumer: "consumer",
}

// approved compares the resource identity without copying any other
// resource attribute. An empty configured service approves nothing.
func (i *intake) approved(resource pcommon.Resource) bool {
	v, ok := resource.Attributes().Get("service.name")
	return ok && i.service != "" && v.Type() == pcommon.ValueTypeStr && v.Str() == i.service
}

// workload names the configured workload a sender belongs to. infra.role only
// chooses between them: the one workload whose service has that name, or else
// the only workload on this node. Any doubt leaves the span without a label.
func (i *intake) workload(resource pcommon.Resource) string {
	role := ""
	if v, ok := resource.Attributes().Get("infra.role"); ok && v.Type() == pcommon.ValueTypeStr {
		role = v.Str()
	}
	match, n := "", 0
	for _, w := range i.workloads {
		if _, name, _ := strings.Cut(w, "/"); name == role {
			match = w
			n++
		}
	}
	switch {
	case n == 1:
		return match
	case len(i.workloads) == 1:
		return i.workloads[0]
	}
	return ""
}

func (i *intake) ConsumeTraces(_ context.Context, td ptrace.Traces) error {
	for _, rs := range td.ResourceSpans().All() {
		if !i.approved(rs.Resource()) || replayed(rs.Resource().Attributes()) {
			i.drop(countSpans(rs))
			continue
		}
		workload := i.workload(rs.Resource())
		for _, ss := range rs.ScopeSpans().All() {
			if replayed(ss.Scope().Attributes()) {
				i.drop(ss.Spans().Len())
				continue
			}
			for _, s := range ss.Spans().All() {
				if replayed(s.Attributes()) {
					i.drop(1)
					continue
				}
				raw, route := attributes(s.Attributes(), true)
				start, end := s.StartTimestamp().AsTime(), s.EndTimestamp().AsTime()
				status := map[ptrace.StatusCode]string{ptrace.StatusCodeOk: "ok", ptrace.StatusCodeError: "error"}[s.Status().Code()]
				// A clock step can end a span before it starts. The sampler
				// rejects and counts it, as it does any invalid span.
				ms := float64(end.Sub(start).Microseconds()) / 1000
				clean, err := recording.CleanSpan(record{Name: s.Name(), At: start.UnixMilli(), DurationMs: max(ms, 0), Status: status, TraceID: trace(s.TraceID()), Route: route, Attrs: raw,
					SpanID: spanID(s.SpanID()), ParentSpanID: spanID(s.ParentSpanID()), SpanKind: kinds[s.Kind()]}, nil)
				clean.DurationMs = ms
				if errors.Is(err, redact.ErrExcluded) {
					// Never stored or exported; the sampler only learns that
					// this trace is a probe so its children are released.
					if i.probe != nil {
						i.probe(record{Kind: "probe", At: s.StartTimestamp().AsTime().UnixMilli(), Route: redact.Route(route), TraceID: trace(s.TraceID()),
							SpanID: spanID(s.SpanID()), ParentSpanID: spanID(s.ParentSpanID()), SpanKind: kinds[s.Kind()]})
					}
					continue
				}
				if err != nil {
					i.drop(1)
					continue
				}
				if workload != "" {
					clean.Attrs[recording.WorkloadAttr] = workload
				}
				i.keep(clean)
			}
		}
	}
	return nil
}

func countSpans(rs ptrace.ResourceSpans) int {
	n := 0
	for _, ss := range rs.ScopeSpans().All() {
		n += ss.Spans().Len()
	}
	return n
}

// Only request lifecycle events are accepted here. Application log lines are
// allowlisted by source in a later input and are otherwise counted as drops.
func (i *intake) ConsumeLogs(_ context.Context, ld plog.Logs) error {
	for _, rl := range ld.ResourceLogs().All() {
		if !i.approved(rl.Resource()) || replayed(rl.Resource().Attributes()) {
			for _, sl := range rl.ScopeLogs().All() {
				i.drop(sl.LogRecords().Len())
			}
			continue
		}
		for _, sl := range rl.ScopeLogs().All() {
			if replayed(sl.Scope().Attributes()) {
				i.drop(sl.LogRecords().Len())
				continue
			}
			for _, l := range sl.LogRecords().All() {
				if replayed(l.Attributes()) {
					i.drop(1)
					continue
				}
				raw, route := attributes(l.Attributes(), false)
				attrs, route, err := redact.Redact(raw, route)
				if errors.Is(err, redact.ErrExcluded) {
					continue
				}
				if err != nil || attrs["infra.event"] == "" {
					i.drop(1)
					continue
				}
				at := l.Timestamp()
				if at == 0 {
					at = l.ObservedTimestamp()
				}
				i.keep(record{Kind: "log", At: at.AsTime().UnixMilli(), TraceID: trace(l.TraceID()), SpanID: spanID(l.SpanID()), Route: route, Attrs: attrs})
			}
		}
	}
	return nil
}

// Host metrics are aggregate system values. Arrival proves coverage only; the
// used-memory ratio is the sole value read, for host memory_high evaluation.
func (i *intake) ConsumeMetrics(_ context.Context, md pmetric.Metrics) error {
	if md.DataPointCount() == 0 {
		return nil
	}
	now := i.clock()
	i.lastHost.Store(now.UnixMilli())
	if i.memory == nil {
		return nil
	}
	for _, rm := range md.ResourceMetrics().All() {
		for _, sm := range rm.ScopeMetrics().All() {
			for _, m := range sm.Metrics().All() {
				if m.Name() != "system.memory.utilization" || m.Type() != pmetric.MetricTypeGauge {
					continue
				}
				for _, p := range m.Gauge().DataPoints().All() {
					state, ok := p.Attributes().Get("state")
					if ok && state.Str() == "used" && p.ValueType() == pmetric.NumberDataPointValueTypeDouble && !math.IsNaN(p.DoubleValue()) {
						i.memory(now, p.DoubleValue())
					}
				}
			}
		}
	}
	return nil
}

// features reports only inputs that delivered data recently.
func (i *intake) features(now time.Time) []string {
	last := i.lastHost.Load()
	if last == 0 || now.Sub(time.UnixMilli(last)) > hostFresh {
		return []string{}
	}
	return []string{"host_metrics"}
}
