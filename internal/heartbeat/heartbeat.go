// Package heartbeat sends the bounded T1 heartbeat and keeps outbound events bounded.
package heartbeat

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"slices"
	"sync"
	"time"

	"infra-agent/internal/config"
	"infra-agent/internal/recording"
)

type RuntimeConfig = config.RuntimeConfig

const (
	MaxEvent   = 64 << 10
	MaxQueue   = 8 << 20
	MaxItems   = 1024
	maxReceipt = 1024

	// Freshness is the coordinator's replay window: an event older than this
	// is rejected, so retrying it any longer is pointless.
	Freshness  = 5 * time.Minute
	maxBackoff = 30 * time.Second
)

// Features in the order of the T1 enum. Only features that are actually active
// may be reported; configuration alone is not evidence of collection.
var Features = []string{"host_metrics", "docker_events", "container_logs", "gunicorn_logs", "traces", "local_recording"}

var (
	opaqueID  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	hexDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Snapshot is local state only: version, hash inputs, boot ID and counters.
type Snapshot struct {
	Version        string
	BootID         string
	Features       []string
	TelemetryDrops uint64
	RecordingBytes uint64
	Transport      http.RoundTripper
	Pin            func(PinWindow) error
}

type PinWindow struct{ From, To int64 }

type event struct {
	V       int     `json:"v"`
	ID      string  `json:"id"`
	Service string  `json:"service"`
	Node    string  `json:"node"`
	At      int64   `json:"at"`
	Kind    string  `json:"kind"`
	Payload payload `json:"payload"`
}

type payload struct {
	Version        string   `json:"version"`
	ConfigHash     string   `json:"configHash"`
	BootID         string   `json:"bootId"`
	Features       []string `json:"features"`
	TelemetryDrops uint64   `json:"telemetryDrops"`
	RecordingBytes uint64   `json:"recordingBytes"`
}

type receipt struct {
	Accepted  bool `json:"accepted"`
	PinWindow *struct {
		From *int64 `json:"from"`
		To   *int64 `json:"to"`
	} `json:"pinWindow"`
}

// Build returns the bounded heartbeat body. Its ID is stable for one boot and
// minute, so a retry is deduplicated by the coordinator.
func Build(cfg *RuntimeConfig, state Snapshot) ([]byte, error) {
	if cfg == nil || cfg.Now == nil || !config.ValidDomain(cfg.Service) || !config.ValidDomain(cfg.Node) || !hexDigest.MatchString(cfg.ConfigHash) || !config.ValidVersion(state.Version) || state.Version != cfg.Version || !opaqueID.MatchString(state.BootID) {
		return nil, errors.New("invalid heartbeat identity")
	}
	if state.TelemetryDrops > 1<<53-1 || state.RecordingBytes > 1<<53-1 {
		return nil, errors.New("invalid heartbeat counter")
	}
	features := make([]string, 0, len(state.Features))
	for _, f := range state.Features {
		if !slices.Contains(Features, f) || slices.Contains(features, f) {
			return nil, errors.New("invalid heartbeat feature")
		}
		features = append(features, f)
	}
	slices.SortFunc(features, func(a, b string) int { return slices.Index(Features, a) - slices.Index(Features, b) })
	at := cfg.Now().UnixMilli()
	if at < 0 || at > 8640000000000000 {
		return nil, errors.New("invalid heartbeat time")
	}
	id := fmt.Sprintf("heartbeat:%s:%d", state.BootID, at/60000)
	if len(id) > 128 {
		return nil, errors.New("invalid heartbeat id")
	}
	body, err := json.Marshal(event{V: 1, ID: id, Service: cfg.Service, Node: cfg.Node, At: at, Kind: "heartbeat", Payload: payload{state.Version, cfg.ConfigHash, state.BootID, features, state.TelemetryDrops, state.RecordingBytes}})
	if err != nil || len(body) > MaxEvent {
		return nil, errors.New("heartbeat too large")
	}
	return body, nil
}

// Heartbeat posts once. It returns success only for a durable coordinator
// receipt and accepts at most a bounded recording window, never a command.
func Heartbeat(ctx context.Context, cfg *RuntimeConfig, state Snapshot) error {
	body, err := Build(cfg, state)
	if err != nil {
		return err
	}
	_, err = post(ctx, cfg, state, body)
	return err
}

// outcome classifies one delivery attempt for the retry policy.
type outcome int

const (
	delivered outcome = iota
	pinLost           // durably accepted, but its recording window was refused
	retry             // not known to be accepted; resending the same bytes is safe
	rejected          // definitely refused; resending cannot help
)

func post(ctx context.Context, cfg *RuntimeConfig, state Snapshot, body []byte) (outcome, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.EventsURL, bytes.NewReader(body))
	if err != nil || req.URL.Scheme != "https" {
		return rejected, errors.New("invalid coordinator endpoint")
	}
	req.Header.Set("Authorization", "Bearer "+cfg.NodeToken)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Transport: transportFor(state), Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return retry, errors.New("coordinator unavailable")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxReceipt+1))
	if resp.StatusCode != http.StatusOK || err != nil || len(raw) > maxReceipt {
		err = fmt.Errorf("coordinator rejected heartbeat: status %d", resp.StatusCode)
		switch code := resp.StatusCode; {
		case code == http.StatusOK, code == http.StatusRequestTimeout, code == http.StatusTooManyRequests, code >= 500:
			return retry, err
		}
		// 400 malformed or stale, 401/403 unauthorised, 409 not accepted by
		// any slot, 413 too large: the same bytes will be refused again.
		return rejected, err
	}
	var r receipt
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&r) != nil || dec.More() || !r.Accepted {
		return retry, errors.New("invalid coordinator receipt")
	}
	if _, err := dec.Token(); err != io.EOF {
		return retry, errors.New("invalid coordinator receipt")
	}
	if r.PinWindow == nil {
		return delivered, nil
	}
	// Accept exactly the windows the recorder would pin, so a refusal is
	// visible here instead of being lost later on the recording side.
	if r.PinWindow.From == nil || r.PinWindow.To == nil || !(recording.TimeWindow{From: *r.PinWindow.From, To: *r.PinWindow.To}).Pinnable(cfg.Now().UnixMilli()) {
		return pinLost, errors.New("invalid recording window")
	}
	if state.Pin != nil {
		if err := state.Pin(PinWindow{*r.PinWindow.From, *r.PinWindow.To}); err != nil {
			return pinLost, err
		}
	}
	return delivered, nil
}

// defaultTransport is shared by every post. Like the telemetry exporter, it
// never consults proxy environment variables: the coordinator is a fixed
// trusted endpoint and node credentials must not traverse a proxy.
var defaultTransport http.RoundTripper = &http.Transport{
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

func transportFor(state Snapshot) http.RoundTripper {
	if state.Transport != nil {
		return state.Transport
	}
	return defaultTransport
}

// Queue is a byte-bounded outbound buffer with drop accounting. The zero
// value is ready to use and never blocks producers. Host events are delivered
// in their original order; the newest heartbeat may overtake an event that is
// waiting to be retried, so a failing event cannot hold liveness back. An item
// being delivered or retried stays in the queue, and counts against its
// bounds, until it is settled.
type Queue struct {
	mu    sync.Mutex
	items []*item
	bytes int
	drops uint64
	sleep func(context.Context, time.Duration) error
}

// item fields other than body, heartbeat and at are owned by Run.
type item struct {
	body      []byte
	heartbeat bool
	at        int64 // the event's own "at" (epoch ms), or 0 if unknown

	seen, tried bool
	deadline    time.Time     // wall clock: at + Freshness
	first, due  time.Duration // first attempt and next attempt, on Run's retry clock
	backoff     time.Duration
}

func (q *Queue) Offer(b []byte) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(b) == 0 || len(b) > MaxEvent || len(q.items) >= MaxItems || q.bytes+len(b) > MaxQueue {
		q.drops++
		return false
	}
	var head struct {
		At   *int64 `json:"at"`
		Kind string `json:"kind"`
	}
	it := &item{body: bytes.Clone(b)}
	if json.Unmarshal(b, &head) == nil {
		it.heartbeat = head.Kind == "heartbeat"
		if head.At != nil {
			it.at = *head.At
		}
	}
	q.items = append(q.items, it)
	q.bytes += len(b)
	return true
}

// Pop removes the oldest item. It must not be used while Run is delivering.
func (q *Queue) Pop() []byte {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.items) == 0 {
		return nil
	}
	it := q.items[0]
	q.items[0] = nil
	q.items = q.items[1:]
	q.bytes -= len(it.body)
	return it.body
}

func (q *Queue) Drops() uint64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.drops
}

// removeLocked keeps the items for which keep is true and counts the others
// as drops when lost is set.
func (q *Queue) removeLocked(keep func(int, *item) bool, lost bool) {
	kept := q.items[:0]
	for i, it := range q.items {
		if keep(i, it) {
			kept = append(kept, it)
			continue
		}
		q.bytes -= len(it.body)
		if lost {
			q.drops++
		}
	}
	clear(q.items[len(kept):])
	q.items = kept
}

func (q *Queue) settle(done *item, lost bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.removeLocked(func(_ int, it *item) bool { return it != done }, lost)
}

// next drops superseded heartbeats and expired events, then returns the item
// to attempt now: the newest heartbeat if due, else the oldest host event if
// due. Otherwise it reports how long until one is due (empty: nothing queued).
func (q *Queue) next(now time.Time, clock time.Duration) (due *item, wait time.Duration, empty bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	newest := -1
	for i, it := range q.items {
		if it.heartbeat {
			newest = i
		}
	}
	// A newer heartbeat carries the same counters, so the older one is
	// superseded rather than lost.
	q.removeLocked(func(i int, it *item) bool { return !it.heartbeat || i == newest }, false)
	q.removeLocked(func(_ int, it *item) bool {
		if !it.seen {
			it.seen, it.due = true, clock
			it.deadline = now.Add(Freshness)
			if it.at != 0 {
				it.deadline = time.UnixMilli(it.at).Add(Freshness)
			}
		}
		// The retry clock also bounds an event if the wall clock jumps back.
		return now.Before(it.deadline) && (!it.tried || clock-it.first < Freshness)
	}, true)
	if len(q.items) == 0 {
		return nil, 0, true
	}
	var beat, event *item
	for _, it := range q.items {
		if it.heartbeat {
			beat = it
		} else if event == nil {
			event = it
		}
	}
	wait = time.Second // wake often enough to send a newly queued heartbeat
	for _, it := range []*item{beat, event} {
		if it == nil {
			continue
		}
		if it.due <= clock {
			return it, 0, false
		}
		wait = min(wait, it.due-clock)
	}
	return nil, wait, false
}

// Run delivers queued events until ctx ends. A failed delivery is retried
// with the same bytes, so the coordinator deduplicates it by ID, with a
// bounded backoff until the event leaves the coordinator's freshness window.
// Host events stay in order; heartbeats go ahead of an event in backoff, and
// a failing heartbeat is superseded by the next one. Expired, definitely
// rejected and abandoned events are dropped and counted, so a broken
// coordinator cannot grow memory beyond the queue bounds.
func (q *Queue) Run(ctx context.Context, cfg *RuntimeConfig, state Snapshot) {
	sleep := q.sleep
	if sleep == nil {
		sleep = wait
	}
	// clock advances only while items wait for a retry. It schedules
	// backoff independently of wall-clock jumps.
	var clock time.Duration
	defer func() {
		// Shutdown abandons events that already failed: count them.
		q.mu.Lock()
		defer q.mu.Unlock()
		q.removeLocked(func(_ int, it *item) bool { return it.backoff == 0 }, true)
	}()
	for ctx.Err() == nil {
		it, d, empty := q.next(cfg.Now(), clock)
		switch {
		case empty:
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
			continue
		case it == nil:
			if sleep(ctx, d) == nil {
				clock += d
			}
			continue
		}
		if !it.tried {
			it.tried, it.first = true, clock
		}
		switch o, _ := post(ctx, cfg, state, it.body); o {
		case delivered:
			q.settle(it, false)
		case pinLost, rejected:
			q.settle(it, true)
		default:
			it.backoff = min(max(2*it.backoff, time.Second), maxBackoff)
			it.due = clock + it.backoff
		}
	}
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
