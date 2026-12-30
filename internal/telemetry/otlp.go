// Package telemetry encodes already-redacted evidence as OTLP/HTTP protobuf
// and sends it to the single installed destination under one per-host budget.
package telemetry

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"maps"
	"math"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"

	"infra-agent/internal/config"
	"infra-agent/internal/inputs"
	"infra-agent/internal/recording"
	"infra-agent/internal/redact"
	"infra-agent/internal/sampling"
)

const (
	maxResponse = 64 << 10
	attempts    = 2
	traceShare  = 48 << 10 // about a twentieth of the shared minute's bytes
)

var (
	// ErrBudget means the shared per-host minute could not pay for an attempt.
	ErrBudget = errors.New("telemetry budget exhausted")
	// Deliberately generic: errors never carry a destination or credential.
	errUnavailable = errors.New("telemetry destination unavailable")
	errRejected    = errors.New("telemetry rejected")
	errInvalid     = errors.New("invalid telemetry configuration")
	taskID         = regexp.MustCompile(`^[a-z0-9]{1,64}$`)
)

// Exporter is the only normal outbound telemetry path. Its zero value is not
// usable; New binds it to the installed, private destination.
type Exporter struct {
	base, token   string
	service, node string
	workloads     []string
	client        *http.Client
	budget        sampling.Budget
	now           func() time.Time
	sleep         func(context.Context, time.Duration) error
	drops         atomic.Uint64
}

// New accepts only the HTTPS origin from credentials.env with the fixed /otlp
// base. Public config cannot choose a destination, and redirects are refused.
// A nil transport uses a dedicated client that ignores proxy environment.
func New(cfg *config.RuntimeConfig, transport http.RoundTripper) (*Exporter, error) {
	if cfg == nil || cfg.Now == nil || cfg.OTLPToken == "" || strings.ContainsAny(cfg.OTLPToken, "\r\n") || !config.ValidDomain(cfg.Service) || !config.ValidDomain(cfg.Node) {
		return nil, errInvalid
	}
	u, err := url.Parse(cfg.OTLPBase)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" || u.Path != "/otlp" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || !config.ValidDomain(u.Host) {
		return nil, errInvalid
	}
	if transport == nil {
		transport = &http.Transport{
			Proxy:                 nil,
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 10 * time.Second,
			MaxIdleConns:          2,
			MaxIdleConnsPerHost:   2,
			IdleConnTimeout:       90 * time.Second,
			DisableCompression:    true,
			ForceAttemptHTTP2:     true,
		}
	}
	return &Exporter{
		base: "https://" + u.Host + "/otlp", token: cfg.OTLPToken, service: cfg.Service, node: cfg.Node,
		workloads: slices.Clone(cfg.Workloads), now: cfg.Now, sleep: wait,
		client: &http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}, nil
}

func wait(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Drops counts records, spans and route series that were not delivered.
func (e *Exporter) Drops() uint64 { return e.drops.Load() }

func (e *Exporter) resource(r pcommon.Resource) {
	r.Attributes().PutStr("service.name", e.service)
	r.Attributes().PutStr("host.name", e.node)
}

// send charges the shared minute before every attempt, including the retry.
func (e *Exporter) send(ctx context.Context, signal string, body []byte, cost sampling.Cost, items int) error {
	cost.Bytes = len(body)
	for attempt := range attempts {
		if !e.budget.Allow(e.now(), cost) {
			e.drops.Add(uint64(items))
			return ErrBudget
		}
		retry, err := e.post(ctx, signal, body)
		if err == nil {
			return nil
		}
		if !retry || attempt == attempts-1 || e.sleep(ctx, time.Second) != nil {
			e.drops.Add(uint64(items))
			return err
		}
	}
	return errUnavailable
}

func (e *Exporter) post(ctx context.Context, signal string, body []byte) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.base+"/v1/"+signal, bytes.NewReader(body))
	if err != nil {
		return false, errInvalid
	}
	req.Header = http.Header{"Content-Type": {"application/x-protobuf"}, "X-Oneuptime-Token": {e.token}}
	resp, err := e.client.Do(req)
	if err != nil {
		return ctx.Err() == nil, errUnavailable
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponse))
	resp.Body.Close()
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return false, nil
	case resp.StatusCode == http.StatusTooManyRequests, resp.StatusCode == http.StatusBadGateway, resp.StatusCode == http.StatusServiceUnavailable, resp.StatusCode == http.StatusGatewayTimeout:
		return true, errUnavailable
	}
	return false, errRejected
}

func identifier(s string, n int) ([]byte, bool) {
	b, err := hex.DecodeString(s)
	return b, err == nil && len(b) == n && s == strings.ToLower(s) && strings.Trim(s, "0") != ""
}

var kinds = map[string]ptrace.SpanKind{
	"server": ptrace.SpanKindServer, "client": ptrace.SpanKindClient, "producer": ptrace.SpanKindProducer,
	"consumer": ptrace.SpanKindConsumer, "internal": ptrace.SpanKindInternal,
}

// encodeSpan writes one record that Traces has already cleaned. Records from
// before names were kept, and nameless spans, use their route as the name.
func encodeSpan(out ptrace.Span, v recording.RedactedRecord) bool {
	tid, ok1 := identifier(v.TraceID, 16)
	sid, ok2 := identifier(v.SpanID, 8)
	if v.Kind != "span" || !ok1 || !ok2 || v.At <= 0 || v.DurationMs < 0 || math.IsNaN(v.DurationMs) || v.DurationMs > 86_400_000 {
		return false
	}
	out.SetTraceID(pcommon.TraceID(tid))
	out.SetSpanID(pcommon.SpanID(sid))
	if pid, ok := identifier(v.ParentSpanID, 8); ok {
		out.SetParentSpanID(pcommon.SpanID(pid))
	}
	out.SetKind(kinds[v.SpanKind])
	out.SetName(cmp.Or(v.Name, v.Route))
	start := time.UnixMilli(v.At)
	out.SetStartTimestamp(pcommon.NewTimestampFromTime(start))
	out.SetEndTimestamp(pcommon.NewTimestampFromTime(start.Add(time.Duration(v.DurationMs * float64(time.Millisecond)))))
	switch v.Status {
	case "error":
		out.Status().SetCode(ptrace.StatusCodeError)
	case "ok":
		out.Status().SetCode(ptrace.StatusCodeOk)
	}
	a := out.Attributes()
	if v.Route != "unknown" {
		a.PutStr("http.route", v.Route)
	}
	for k, x := range v.Attrs {
		switch k {
		case "http.status_code", "http.response.status_code", "code.line.number":
			if k == "http.status_code" {
				if v.Attrs["http.response.status_code"] != "" {
					continue
				}
				k = "http.response.status_code"
			}
			if n, err := strconv.Atoi(x); err == nil {
				a.PutInt(k, int64(n))
			}
		case "infra.event":
		default:
			a.PutStr(k, x)
		}
	}
	return true
}

// slim shortens the statements of one very large trace, so that it does not
// use the bytes of every other trace in the same minute.
func slim(trace []recording.RedactedRecord) {
	for _, limit := range []int{400, 150, 0} {
		size := 0
		for _, v := range trace {
			size += 150 + len(v.Name) + len(v.Route)
			for k, x := range v.Attrs {
				size += len(k) + len(x)
			}
		}
		if size <= traceShare {
			return
		}
		for _, v := range trace {
			if q := redact.SQL(v.Attrs["db.query.text"], limit); limit > 0 && q != "" {
				v.Attrs["db.query.text"] = q
			} else {
				delete(v.Attrs, "db.query.text")
			}
		}
	}
}

// fit returns the longest prefix of at most limit items whose encoding fits
// in room bytes. Zero means not even the first item fits. More items never
// encode smaller, so it searches instead of encoding every length.
func fit[T any](items []T, limit, room int, encode func([]T) ([]byte, error)) (int, []byte, error) {
	best, body := 0, []byte(nil)
	for low, high := 1, min(limit, len(items)); low <= high; {
		// Everything fits in the usual case: try that first.
		n := high
		if best > 0 || high < min(limit, len(items)) {
			n = (low + high + 1) / 2
		}
		b, err := encode(items[:n])
		if err != nil {
			return 0, nil, err
		}
		if len(b) <= room {
			best, body, low = n, b, n+1
		} else {
			high = n - 1
		}
	}
	return best, body, nil
}

// deliver sends items in requests sized to what the shared minute has left,
// so earlier exports never cause a whole tick to be refused. Items that do
// not fit are counted as drops; weight is the record count of one item.
func deliver[T any](ctx context.Context, e *Exporter, signal string, items []T, limit func(sampling.Cost) int, cost func(int) sampling.Cost, weight func(T) int, encode func([]T) ([]byte, error)) error {
	var errs []error
	lose := func(rest []T) {
		for _, v := range rest {
			e.drops.Add(uint64(weight(v)))
		}
	}
	for len(items) > 0 {
		room := e.budget.Remaining(e.now())
		allowed := limit(room)
		n, body, err := fit(items, allowed, room.Bytes, encode)
		switch {
		case err != nil:
			lose(items[:1])
			items = items[1:]
			errs = append(errs, err)
			continue
		case n == 0 && (allowed <= 0 || room.Bytes <= 0):
			lose(items)
			return errors.Join(append(errs, ErrBudget)...)
		case n == 0:
			// This item alone exceeds the bytes left; smaller ones may fit.
			lose(items[:1])
			items = items[1:]
			errs = append(errs, ErrBudget)
			continue
		}
		records := 0
		for _, v := range items[:n] {
			records += weight(v)
		}
		errs = append(errs, e.send(ctx, signal, body, cost(n), records))
		items = items[n:]
	}
	return errors.Join(errs...)
}

func (e *Exporter) encodeTraces(traces [][]recording.RedactedRecord) ([]byte, error) {
	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	e.resource(rs.Resource())
	ss := rs.ScopeSpans().AppendEmpty()
	ss.Scope().SetName("infra-agent")
	for _, trace := range traces {
		for _, v := range trace {
			encodeSpan(ss.Spans().AppendEmpty(), v)
		}
	}
	return (&ptrace.ProtoMarshaler{}).MarshalTraces(td)
}

// Traces sends selected traces, at most 20 per request and never more than
// the minute has left. Each inner slice is the bounded payload of one trace.
func (e *Exporter) Traces(ctx context.Context, traces [][]recording.RedactedRecord) error {
	valid := make([][]recording.RedactedRecord, 0, len(traces))
	for _, trace := range traces {
		var keep []recording.RedactedRecord
		for _, v := range trace {
			clean, err := recording.CleanSpan(v, e.workloads)
			if v.Kind == "span" && err == nil && encodeSpan(ptrace.NewSpan(), clean) {
				keep = append(keep, clean)
			} else {
				e.drops.Add(1)
			}
		}
		if len(keep) > 0 {
			slim(keep)
			valid = append(valid, keep)
		}
	}
	return deliver(ctx, e, "traces", valid,
		func(room sampling.Cost) int { return room.Traces },
		func(n int) sampling.Cost { return sampling.Cost{Traces: n} },
		func(t []recording.RedactedRecord) int { return len(t) }, e.encodeTraces)
}

var severity = map[string]plog.SeverityNumber{"error": plog.SeverityNumberError, "worker_timeout": plog.SeverityNumberError, "daemon_error": plog.SeverityNumberError, "check_failed": plog.SeverityNumberError, "critical": plog.SeverityNumberFatal, "host_oom": plog.SeverityNumberFatal, "kernel_oom": plog.SeverityNumberFatal}

// logRecord accepts only allowlisted host error facts. The body is the masked
// message, or the closed source and code vocabulary when there is none. Logs
// has already cleaned the text.
func (e *Exporter) logRecord(out plog.LogRecord, v recording.RedactedRecord) bool {
	a := v.Attrs
	l := inputs.LogFrom(a)
	if v.Kind != "log" || v.At <= 0 || a["infra.event"] != "" || !l.Valid() {
		return false
	}
	attrs := map[string]string{}
	switch {
	case l.Source == "gunicorn_logs":
		if !slices.ContainsFunc(e.workloads, func(w string) bool { s, _, _ := strings.Cut(w, "/"); return s == a["stack"] }) {
			return false
		}
		attrs["infra.stack"] = a["stack"]
	case l.Source == "docker", l.Source == "kernel" && l.Code == "host_oom" && a["workload"] == "":
	default:
		if !slices.Contains(e.workloads, a["workload"]) || !taskID.MatchString(a["taskId"]) {
			return false
		}
		attrs["infra.workload"], attrs["infra.task_id"] = a["workload"], a["taskId"]
	}
	out.SetTimestamp(pcommon.NewTimestampFromTime(time.UnixMilli(v.At)))
	out.SetSeverityNumber(severity[l.Code])
	out.SetSeverityText("ERROR")
	if out.SeverityNumber() == plog.SeverityNumberFatal {
		out.SetSeverityText("FATAL")
	}
	out.Body().SetStr(l.Body())
	out.Attributes().PutStr("infra.source", l.Source)
	out.Attributes().PutStr("infra.code", l.Code)
	attrs["exception.type"], attrs["exception.message"], attrs["exception.stacktrace"] = l.Exception, l.Detail, l.Trace
	attrs["code.file.path"], attrs["code.function.name"] = l.File, l.Function
	for k, x := range attrs {
		if x != "" {
			out.Attributes().PutStr(k, x)
		}
	}
	if l.Line > 0 {
		out.Attributes().PutInt("code.line.number", int64(l.Line))
	}
	if a["gap"] == "true" {
		out.Attributes().PutBool("infra.gap", true)
	}
	return true
}

func (e *Exporter) encodeLogs(logs []recording.RedactedRecord) ([]byte, error) {
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	e.resource(rl.Resource())
	sl := rl.ScopeLogs().AppendEmpty()
	sl.Scope().SetName("infra-agent")
	for _, v := range logs {
		e.logRecord(sl.LogRecords().AppendEmpty(), v)
	}
	return (&plog.ProtoMarshaler{}).MarshalLogs(ld)
}

// Logs sends allowlisted error records, at most 50 per request and never more
// than the minute has left.
func (e *Exporter) Logs(ctx context.Context, logs []recording.RedactedRecord) error {
	valid := make([]recording.RedactedRecord, 0, len(logs))
	for _, v := range logs {
		// Mask once more here: nothing after this reads the text as untrusted.
		v.Attrs = maps.Clone(v.Attrs)
		if v.Attrs != nil {
			inputs.LogFrom(v.Attrs).Clean().Put(v.Attrs)
		}
		if e.logRecord(plog.NewLogRecord(), v) {
			valid = append(valid, v)
		} else {
			e.drops.Add(1)
		}
	}
	return deliver(ctx, e, "logs", valid,
		func(room sampling.Cost) int { return room.ErrorRecords },
		func(n int) sampling.Cost { return sampling.Cost{ErrorRecords: n} },
		func(recording.RedactedRecord) int { return 1 }, e.encodeLogs)
}

func count(n uint64) int64 { return int64(min(n, math.MaxInt64)) }

// Metrics sends aggregate RED deltas for [from,to). They pay only bytes.
func (e *Exporter) Metrics(ctx context.Context, from, to time.Time, red map[string]sampling.RED) error {
	merged := map[string]sampling.RED{}
	for route, v := range red {
		_, label, err := redact.Redact(nil, route)
		if err != nil {
			e.drops.Add(1)
			continue
		}
		m := merged[label]
		m.Requests += v.Requests
		m.Errors += v.Errors
		m.DurationMs += v.DurationMs
		for i := range m.Status {
			m.Status[i] += v.Status[i]
		}
		merged[label] = m
	}
	if len(merged) == 0 || !to.After(from) {
		return nil
	}
	md := pmetric.NewMetrics()
	rm := md.ResourceMetrics().AppendEmpty()
	e.resource(rm.Resource())
	sm := rm.ScopeMetrics().AppendEmpty()
	sm.Scope().SetName("infra-agent")
	sum := func(name, unit string) pmetric.NumberDataPointSlice {
		m := sm.Metrics().AppendEmpty()
		m.SetName(name)
		m.SetUnit(unit)
		s := m.SetEmptySum()
		s.SetIsMonotonic(true)
		s.SetAggregationTemporality(pmetric.AggregationTemporalityDelta)
		return s.DataPoints()
	}
	requests, failures, duration, status := sum("infra.http.requests", "{request}"), sum("infra.http.errors", "{request}"), sum("infra.http.duration", "ms"), sum("infra.http.status", "{request}")
	point := func(s pmetric.NumberDataPointSlice, route string) pmetric.NumberDataPoint {
		p := s.AppendEmpty()
		p.SetStartTimestamp(pcommon.NewTimestampFromTime(from))
		p.SetTimestamp(pcommon.NewTimestampFromTime(to))
		p.Attributes().PutStr("http.route", route)
		return p
	}
	classes := [6]string{"none", "1xx", "2xx", "3xx", "4xx", "5xx"}
	for _, route := range slices.Sorted(maps.Keys(merged)) {
		v := merged[route]
		point(requests, route).SetIntValue(count(v.Requests))
		point(failures, route).SetIntValue(count(v.Errors))
		point(duration, route).SetDoubleValue(v.DurationMs)
		for i, n := range v.Status {
			if n > 0 {
				p := point(status, route)
				p.SetIntValue(count(n))
				p.Attributes().PutStr("status_class", classes[i])
			}
		}
	}
	body, err := (&pmetric.ProtoMarshaler{}).MarshalMetrics(md)
	if err != nil {
		e.drops.Add(uint64(len(merged)))
		return err
	}
	return e.send(ctx, "metrics", body, sampling.Cost{}, len(merged))
}
