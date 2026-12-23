package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"infra-agent/internal/config"
	"infra-agent/internal/heartbeat"
	"infra-agent/internal/hostevents"
	"infra-agent/internal/recording"
	"infra-agent/internal/redact"
	"infra-agent/internal/sampling"
	"infra-agent/internal/telemetry"
)

// recordingsDir is the private systemd StateDirectory. Config cannot move it.
const recordingsDir = "/var/lib/infra-agent/recordings"

const (
	liveCapacity  = 1024 // admitted records awaiting the single consumer
	recCapacity   = 1024 // records awaiting the local recording writer
	pinCapacity   = 64
	outCapacity   = 4
	maxBuffered   = 8192 // spans awaiting a sampling decision, all traces
	maxTraceSpans = 128
	maxTraceBytes = 8 << 20 // spans awaiting a decision or an export, estimated
	maxErrorLogs  = 100
	maxSelected   = sampling.TracesPerMinute
	bufferTTL     = 2 * time.Minute // safety net beyond the sampler's 60 s hard cap
	coverageFresh = 30 * time.Second
	memoryGap     = 90 * time.Second // host_metrics scrapes every 60 s
	memoryHigh    = 0.9
	memoryHold    = 5 * time.Minute
)

var errUnattributed = errors.New("no trusted workload attribution")

// finishStream is the only source of proof that request.finish delivery has
// been continuous. Tracker.Check must never be told true on any other basis.
type finishStream interface{ Attested(now time.Time) bool }

// unattested is the production finishStream. The application currently emits
// no independent continuity attestation for its completion events, so a
// silent completion stream cannot be distinguished from lost telemetry.
type unattested struct{}

func (unattested) Attested(time.Time) bool { return false }

// lifecycleWorkload is empty: request lifecycle logs arrive over the node's
// shared receiver and carry no trusted workload. A stall transition is
// therefore held locally rather than attributed to a guessed workload.
const lifecycleWorkload = ""

type pinRequest struct {
	window recording.TimeWindow
	reason string
}

type batch struct {
	traces   [][]record
	logs     []record
	red      map[string]sampling.RED
	from, to time.Time
	bytes    int64 // charged to pipeline.queued until sent or dropped
}

func (b batch) items() uint64 {
	n := len(b.logs) + len(b.red)
	for _, t := range b.traces {
		n += len(t)
	}
	return uint64(n)
}

type buffered struct {
	first    time.Time
	spans    []record
	bytes    int64
	filtered bool // a probe child was removed from a mixed trace
}

func samplingSpan(r record) sampling.Span {
	status := r.Attrs["http.response.status_code"]
	if status == "" {
		status = r.Attrs["http.status_code"]
	}
	return sampling.Span{TraceID: r.TraceID, SpanID: r.SpanID, ParentSpanID: r.ParentSpanID, SpanKind: r.SpanKind, Route: r.Route, Status: r.Status, HTTPStatus: status, DurationMs: r.DurationMs}
}

// pipeline forks the redacted intake into all-span local recording, ingress
// RED before sampling, bounded tail selection and lifecycle tracking.
type pipeline struct {
	cfg       *config.RuntimeConfig
	in        *intake
	queue     *heartbeat.Queue
	rec       *recording.Recorder
	store     func(record) error // appends to rec; replaced in tests
	recording bool
	exp       *telemetry.Exporter
	finish    finishStream
	policy    sampling.Policy
	tracker   sampling.Tracker

	live chan record
	recs chan record // bounded hand-off to the recording writer
	pins chan pinRequest
	out  chan batch

	mu      sync.Mutex // guards the fields below
	traces  map[string]*buffered
	spans   int
	bytes   int64 // estimated size of all buffered spans
	errs    []record
	redFrom time.Time
	stall   stallState
	memMu   sync.Mutex
	mem     hostMemory

	coverage              atomic.Pointer[hostevents.Frame]
	lastTrace, lastStored atomic.Int64
	drops, held           atomic.Uint64
	queued                atomic.Int64 // bytes of selected traces not yet sent
	closing               atomic.Bool  // close writes synchronously

	stop      context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once
}

// newPipeline never fails: an unavailable recording or destination is
// reported by missing features and drop counts, while host events continue.
func newPipeline(cfg *config.RuntimeConfig, dir string, queue *heartbeat.Queue, transport http.RoundTripper) *pipeline {
	p := &pipeline{
		cfg: cfg, queue: queue, finish: unattested{},
		live: make(chan record, liveCapacity), recs: make(chan record, recCapacity), pins: make(chan pinRequest, pinCapacity), out: make(chan batch, outCapacity),
		traces: map[string]*buffered{}, redFrom: cfg.Now(),
	}
	p.in = &intake{service: cfg.Service, workloads: cfg.Workloads, offer: p.admit, lost: p.tracker.Gap, probe: p.admitProbe}
	diag := cfg.Settings.Diagnostics
	if diag.HostMetrics && cfg.Settings.Checks["memory_high"].Enabled {
		p.in.memory = p.hostMemory
	}
	if local := diag.LocalRecording; local.Enabled {
		p.recording = true
		p.rec, _ = recording.Open(recording.Options{Dir: dir, MaxBytes: int64(local.MaxMB) * 1_000_000, Workloads: cfg.Workloads, Now: cfg.Now})
		if p.rec != nil {
			p.store = p.rec.Store
		}
	}
	p.exp, _ = telemetry.New(cfg, transport)
	return p
}

// Probe hints are best effort. Keep them in arrival order with real spans,
// but discard them first at a low high-water mark during a backlog.
func (p *pipeline) admitProbe(r record) {
	if len(p.live) < cap(p.live)/4 {
		p.admit(r)
	}
}

// admit is the receiver-side handoff. It never waits for disk or network.
func (p *pipeline) admit(r record) bool {
	select {
	case p.live <- r:
		return true
	default:
		return false
	}
}

func (p *pipeline) start(ctx context.Context) {
	ctx, p.stop = context.WithCancel(ctx)
	loop := func(fn func()) {
		p.wg.Add(1)
		go func() { defer p.wg.Done(); fn() }()
	}
	loop(func() {
		for {
			select {
			case <-ctx.Done():
				return
			case r := <-p.live:
				p.process(r)
			}
		}
	})
	loop(func() {
		for {
			select {
			case <-ctx.Done():
				return
			case r := <-p.recs:
				p.write(r)
			}
		}
	})
	loop(func() {
		for {
			select {
			case <-ctx.Done():
				return
			case q := <-p.pins:
				p.applyPin(q)
			}
		}
	})
	loop(func() {
		for {
			select {
			case <-ctx.Done():
				return
			case b := <-p.out:
				p.send(ctx, b)
			}
		}
	})
	loop(func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				p.tick(p.cfg.Now())
			}
		}
	})
}

// close writes every admitted record and pin, then syncs the recording.
// Unsent normal exports are counted, never retried after shutdown.
func (p *pipeline) close() {
	p.closeOnce.Do(func() {
		if p.stop != nil {
			p.stop()
		}
		p.wg.Wait()
		p.closing.Store(true)
		for len(p.recs) > 0 {
			p.write(<-p.recs)
		}
		for len(p.live) > 0 {
			p.process(<-p.live)
		}
		for len(p.pins) > 0 {
			p.applyPin(<-p.pins)
		}
		for len(p.out) > 0 {
			p.drops.Add((<-p.out).items())
		}
		if p.rec != nil {
			_ = p.rec.Close()
		}
	})
}

// process runs on one consumer. It never waits for the disk: recording is a
// bounded hand-off to its own writer, and a record that does not fit is
// dropped and counted, so a stalled disk cannot starve export or heartbeats.
func (p *pipeline) process(r record) {
	now := p.cfg.Now()
	if r.Kind == "probe" {
		// Identifiers only: never recorded, counted in RED or exported.
		p.mu.Lock()
		defer p.mu.Unlock()
		p.policy.Observe(now, samplingSpan(r))
		// Earlier children have already been recorded locally. Remove only
		// the probe's own children from normal export, not the whole trace.
		if b := p.traces[r.TraceID]; b != nil {
			n := len(b.spans)
			b.spans = slices.DeleteFunc(b.spans, func(v record) bool {
				if !p.policy.IsProbeChild(now, samplingSpan(v)) {
					return false
				}
				b.bytes -= int64(v.Size())
				p.bytes -= int64(v.Size())
				return true
			})
			b.filtered = b.filtered || n != len(b.spans)
			p.spans -= n - len(b.spans)
			if len(b.spans) == 0 {
				delete(p.traces, r.TraceID)
			}
		}
		return
	}
	if p.recording {
		switch {
		case p.store == nil:
			p.drops.Add(1)
		case p.closing.Load():
			p.write(r)
		default:
			select {
			case p.recs <- r:
			default:
				p.drops.Add(1)
			}
		}
	}
	switch {
	case r.Kind == "span":
		p.lastTrace.Store(now.UnixMilli())
		// A decision and its payload must never be separated by a drain.
		p.mu.Lock()
		defer p.mu.Unlock()
		// The capped label is for metrics. A trace keeps its own route.
		if _, keep := p.policy.Observe(now, samplingSpan(r)); keep {
			p.buffer(now, r)
		}
	case r.Kind == "log" && r.Attrs["infra.event"] != "":
		p.lastTrace.Store(now.UnixMilli())
		p.tracker.Observe(now, sampling.Lifecycle{Event: r.Attrs["infra.event"], RequestID: r.Attrs["infra.request_id"], Route: r.Route, TraceID: r.TraceID, At: r.At})
	case r.Kind == "log":
		p.mu.Lock()
		if len(p.errs) < maxErrorLogs {
			p.errs = append(p.errs, r)
		} else {
			p.drops.Add(1)
		}
		p.mu.Unlock()
	}
}

// write appends one record. Only a completed append counts as recording
// activity; a failure is already counted by the recorder.
func (p *pipeline) write(r record) {
	if p.store(r) == nil {
		p.lastStored.Store(p.cfg.Now().UnixMilli())
	}
}

// buffer is called under p.mu, together with the sampling decision.
func (p *pipeline) buffer(now time.Time, r record) {
	buf := p.traces[r.TraceID]
	size := int64(r.Size())
	if p.spans >= maxBuffered || p.bytes+p.queued.Load()+size > maxTraceBytes || buf != nil && len(buf.spans) >= maxTraceSpans {
		// Exactly one payload is lost. Keep a qualifying root in this trace
		// so filtering out a probe later cannot erase the root's decision.
		p.drops.Add(1)
		if buf != nil {
			p.bytes += buf.preferRoot(r, sampling.SamplingConfig{SlowRequestSeconds: p.cfg.Settings.Diagnostics.Traces.SlowRequestSeconds})
		}
		return
	}
	if buf == nil {
		buf = &buffered{first: now}
		p.traces[r.TraceID] = buf
	}
	buf.spans = append(buf.spans, r)
	buf.bytes += size
	p.bytes += size
	p.spans++
}

// release is called under p.mu when a trace leaves the buffer.
func (p *pipeline) release(id string, buf *buffered) {
	delete(p.traces, id)
	p.spans -= len(buf.spans)
	p.bytes -= buf.bytes
}

// preferRoot replaces a child in place, never another root. Prefer keeping
// the incoming root's direct children together when the trace ID is shared.
// It returns the change in size.
func (b *buffered) preferRoot(r record, cfg sampling.SamplingConfig) int64 {
	root := samplingSpan(r)
	if !root.IsRoot() {
		return 0
	}
	var summary sampling.TraceSummary
	summary.Include(root)
	if sampling.ShouldExport(summary, cfg) == sampling.Drop {
		return 0
	}
	child := -1
	for i, v := range b.spans {
		if samplingSpan(v).IsRoot() {
			continue
		}
		child = i
		if v.ParentSpanID != r.SpanID {
			break
		}
	}
	if child < 0 {
		return 0
	}
	change := int64(r.Size() - b.spans[child].Size())
	b.spans[child] = r
	b.bytes += change
	return change
}

// tick releases every decided payload, flushes RED once a minute and checks
// the stall boundary. It runs on its own ticker, separate from admission.
func (p *pipeline) tick(now time.Time) {
	var b batch
	slow := sampling.SamplingConfig{SlowRequestSeconds: p.cfg.Settings.Diagnostics.Traces.SlowRequestSeconds}
	var failed, slowed [][]record
	p.mu.Lock()
	decided := p.policy.DrainTraces(now)
	for id, summary := range decided {
		buf := p.traces[id]
		if buf == nil {
			continue
		}
		p.release(id, buf)
		if buf.filtered {
			// A removed probe child must not qualify the remaining spans as slow or failed.
			summary = sampling.TraceSummary{}
			for _, v := range buf.spans {
				summary.Include(samplingSpan(v))
			}
		}
		switch sampling.ShouldExport(summary, slow) {
		case sampling.KeepError:
			failed = append(failed, buf.spans)
		case sampling.KeepSlow:
			slowed = append(slowed, buf.spans)
		}
	}
	// Never queue more than one minute's allowance; failures go first.
	for i, tr := range append(failed, slowed...) {
		if i < maxSelected {
			b.traces = append(b.traces, tr)
			for _, v := range tr {
				b.bytes += int64(v.Size())
			}
		} else {
			p.drops.Add(uint64(len(tr)))
		}
	}
	for id, buf := range p.traces {
		if now.Sub(buf.first) >= bufferTTL || now.Before(buf.first) {
			p.release(id, buf)
			p.drops.Add(uint64(len(buf.spans)))
		}
	}
	b.logs, p.errs = p.errs, nil
	if now.Sub(p.redFrom) >= time.Minute {
		b.red, b.from, b.to = p.policy.DrainRED(now), p.redFrom, now
		p.redFrom = now
	} else if now.Before(p.redFrom) {
		p.redFrom = now
	}
	stall := p.tracker.Check(now, p.finish.Attested(now))
	active, changed := p.stall.next(stall)
	p.mu.Unlock()
	if changed {
		if body, err := stallObservation(p.cfg, lifecycleWorkload, now.UnixMilli(), stall, active); err != nil {
			p.held.Add(1)
		} else {
			p.queue.Offer(body)
		}
	}
	if b.items() > 0 {
		p.queued.Add(b.bytes)
		select {
		case p.out <- b:
		default:
			p.queued.Add(-b.bytes)
			p.drops.Add(b.items())
		}
	}
}

// send delivers aggregate RED first, then error logs and selected traces.
func (p *pipeline) send(ctx context.Context, b batch) {
	defer p.queued.Add(-b.bytes)
	if p.exp == nil {
		p.drops.Add(b.items())
		return
	}
	if len(b.red) > 0 {
		_ = p.exp.Metrics(ctx, b.from, b.to, b.red)
	}
	if len(b.logs) > 0 {
		_ = p.exp.Logs(ctx, b.logs)
	}
	if len(b.traces) > 0 {
		_ = p.exp.Traces(ctx, b.traces)
	}
}

// pin queues a retention request away from intake and the heartbeat sender.
func (p *pipeline) pin(w recording.TimeWindow, reason string) bool {
	if !p.recording {
		return true
	}
	select {
	case p.pins <- pinRequest{w, reason}:
		return true
	default:
		return false
	}
}

// applyPin counts every pin that is not applied exactly once: the recorder
// counts its own refusals (Metrics().Drops), and a recording that never
// opened is counted here.
func (p *pipeline) applyPin(q pinRequest) {
	if p.rec == nil {
		p.drops.Add(1)
		return
	}
	if err := p.rec.Pin(q.window, q.reason); err != nil {
		return // already in the recorder's drop count, reported by the heartbeat
	}
}

// receipt handles a coordinator pinWindow. It never waits for the disk.
func (p *pipeline) receipt(w heartbeat.PinWindow) error {
	if !p.pin(recording.TimeWindow{From: w.From, To: w.To}, "incident") {
		return errors.New("recording pin queue full")
	}
	return nil
}

// host is the single handoff for the host helper: coverage, coordinator
// observations, task-loss pins and local evidence through the same intake.
func (p *pipeline) host(f hostevents.Frame) {
	if f.Coverage != nil {
		last := p.coverage.Swap(&f)
		if f.Coverage.Degraded && (last == nil || !last.Coverage.Degraded) {
			p.drops.Add(1)
		}
		return
	}
	if e := f.Event; e != nil {
		body, err := hostevents.Observation(p.cfg, *e)
		if err != nil {
			p.drops.Add(1)
		} else if body != nil {
			p.queue.Offer(body)
		}
		if e.Signal == "container_restart" && e.Active && !p.pin(recording.Around(e.At), "task_loss") {
			p.drops.Add(1)
		}
	}
	p.in.keep(hostRecord(f))
}

func fresh(last *atomic.Int64, now time.Time) bool {
	at := last.Load()
	age := now.Sub(time.UnixMilli(at))
	return at != 0 && age >= 0 && age <= hostFresh
}

// snapshot reports only inputs that delivered recently and every loss counter.
func (p *pipeline) snapshot(boot string) heartbeat.Snapshot {
	now := p.cfg.Now()
	features := p.in.features(now)
	if fresh(&p.lastTrace, now) {
		features = append(features, "traces")
	}
	if fresh(&p.lastStored, now) {
		features = append(features, "local_recording")
	}
	if last := p.coverage.Load(); last != nil {
		if age := now.Sub(time.UnixMilli(last.At)); age >= 0 && age <= coverageFresh {
			features = append(features, last.Coverage.Features()...)
		}
	}
	drops := p.in.drops.Load() + p.queue.Drops() + p.drops.Load() + p.policy.Drops()
	var bytes uint64
	if p.rec != nil {
		m := p.rec.Metrics()
		drops, bytes = drops+m.Drops, m.Bytes
	}
	if p.exp != nil {
		drops += p.exp.Drops()
	}
	return heartbeat.Snapshot{Version: version, BootID: boot, Features: features, TelemetryDrops: drops, RecordingBytes: bytes, Pin: p.receipt}
}

// stallState applies T1 transitions: one event per change, and an unknown
// result neither raises nor clears.
type stallState struct{ active bool }

func (s *stallState) next(v sampling.Stall) (active, changed bool) {
	if !v.Known || v.Active == s.active {
		return s.active, false
	}
	s.active = v.Active
	return s.active, true
}

type observation struct {
	V       int    `json:"v"`
	ID      string `json:"id"`
	Service string `json:"service"`
	Node    string `json:"node"`
	At      int64  `json:"at"`
	Kind    string `json:"kind"`
	Payload any    `json:"payload"`
}

func hostObservation(cfg *config.RuntimeConfig, at int64, key string, payload any) ([]byte, error) {
	b, err := json.Marshal(observation{1, fmt.Sprintf("host:%x", sha256.Sum256([]byte(key))), cfg.Service, cfg.Node, at, "host", payload})
	if err != nil || len(b) > heartbeat.MaxEvent || at <= 0 {
		return nil, errors.New("invalid host observation")
	}
	return b, nil
}

type stallPayload struct {
	Signal   string   `json:"signal"`
	Active   bool     `json:"active"`
	Workload string   `json:"workload"`
	Route    string   `json:"route,omitempty"`
	TraceIDs []string `json:"traceIds,omitempty"`
}

// stallObservation needs an exact configured workload. It never substitutes
// "host", the node or a single configured workload for a missing attribution.
func stallObservation(cfg *config.RuntimeConfig, workload string, at int64, s sampling.Stall, active bool) ([]byte, error) {
	if !config.Workload(workload) || !slices.Contains(cfg.Workloads, workload) {
		return nil, errUnattributed
	}
	v := stallPayload{Signal: "request_stalled", Active: active, Workload: workload}
	if active {
		if redact.Route(s.Route) == s.Route && s.Route != "" {
			v.Route = s.Route
		}
		if len(s.TraceID) == 32 {
			v.TraceIDs = []string{s.TraceID}
		}
	}
	return hostObservation(cfg, at, fmt.Sprintf("%s:%s:%s:request_stalled:%t:%d", cfg.Service, cfg.Node, workload, active, at), v)
}

// hostMemory raises after five complete minutes of continuous samples at or
// above 90%, and clears only on a measured lower sample. Gaps do neither.
type hostMemory struct {
	last, since time.Time
	active      bool
}

func (h *hostMemory) observe(now time.Time, ratio float64) (changed, active bool) {
	valid := ratio >= 0 && ratio <= 1
	if !valid || h.last.IsZero() || now.Sub(h.last) > memoryGap || !now.After(h.last) {
		h.since = time.Time{}
	}
	if !valid {
		h.last = time.Time{}
		return false, h.active
	}
	h.last = now
	if ratio < memoryHigh {
		h.since = time.Time{}
		if h.active {
			h.active = false
			return true, false
		}
		return false, false
	}
	if h.since.IsZero() {
		h.since = now
	}
	if !h.active && now.Sub(h.since) >= memoryHold {
		h.active = true
		return true, true
	}
	return false, h.active
}

type memoryPayload struct {
	Signal    string  `json:"signal"`
	Active    bool    `json:"active"`
	Workload  string  `json:"workload"`
	MemoryPct float64 `json:"memoryPct"`
}

func (p *pipeline) hostMemory(now time.Time, ratio float64) {
	p.memMu.Lock()
	changed, active := p.mem.observe(now, ratio)
	p.memMu.Unlock()
	if !changed {
		return
	}
	at := now.UnixMilli()
	pct := math.Round(min(max(ratio, 0), 1)*10000) / 100
	body, err := hostObservation(p.cfg, at, fmt.Sprintf("%s:%s:host:memory_high:%t:%d", p.cfg.Service, p.cfg.Node, active, at), memoryPayload{"memory_high", active, "host", pct})
	if err != nil {
		p.drops.Add(1)
		return
	}
	p.queue.Offer(body)
}
