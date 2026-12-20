package heartbeat

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func fixture() (*RuntimeConfig, Snapshot) {
	return &RuntimeConfig{Node: "shop.example.com", Service: "shop.example.com", ConfigHash: "621fb2bd443c2a6da77eeb2b1e888ae2e191b3f7c09ce19adc56114ad16b41ae", Version: "1.2.3", Now: func() time.Time { return time.UnixMilli(1782900000000) }, EventsURL: "https://coordinator.example.invalid/v1/events", NodeToken: "synthetic-only"}, Snapshot{Version: "1.2.3", BootID: "00000000-0000-4000-8000-000000000001", Features: []string{"host_metrics", "docker_events"}, RecordingBytes: 1048576}
}
func TestHeartbeatHash(t *testing.T) {
	b, err := os.ReadFile("../../testdata/events/v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var suite struct {
		Events struct {
			Accepted []struct{ Event map[string]any }
		}
	}
	if err = json.Unmarshal(b, &suite); err != nil {
		t.Fatal(err)
	}
	cfg, s := fixture()
	expected := suite.Events.Accepted[0].Event
	var lastID string
	calls := 0
	var pin PinWindow
	s.Pin = func(w PinWindow) error { pin = w; return nil }
	s.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "POST" || r.URL.String() != cfg.EventsURL || r.Header.Get("Authorization") != "Bearer synthetic-only" || r.Header.Get("Content-Type") != "application/json" {
			t.Fatal("incorrect wire request")
		}
		b, err := io.ReadAll(r.Body)
		if err != nil || len(b) > 65536 || bytes.Contains(b, []byte("synthetic-only")) {
			t.Fatal("unbounded or secret content")
		}
		var event map[string]any
		if json.Unmarshal(b, &event) != nil {
			t.Fatal("invalid json")
		}
		id, _ := event["id"].(string)
		if id == "" || len(id) > 128 || lastID != "" && lastID != id {
			t.Fatal("unstable id")
		}
		lastID = id
		expected["id"] = id
		if !reflect.DeepEqual(expected, event) {
			t.Error("heartbeat differs from T1 contract")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"accepted":true,"pinWindow":{"from":1782899700000,"to":1782900120000}}`))}, nil
	})
	for range 2 {
		if err := Heartbeat(context.Background(), cfg, s); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 2 || pin.From != 1782899700000 || pin.To != 1782900120000 {
		t.Fatal("missing durable receipt or pin")
	}
}
func TestReceiptIsBoundedAndNotACommand(t *testing.T) {
	cfg, s := fixture()
	for _, body := range []string{`{"accepted":false}`, `{"accepted":true,"command":"SECRET"}`, `{"accepted":true}true`, `{"accepted":true,"pinWindow":{"from":3,"to":1}}`, `{"accepted":true,"pinWindow":{"from":1,"to":1782900120000}}`, `{"accepted":true}` + strings.Repeat(" ", 4096)} {
		s.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})
		if err := Heartbeat(context.Background(), cfg, s); err == nil || strings.Contains(err.Error(), "SECRET") {
			t.Error("unsafe receipt accepted or leaked")
		}
	}
	calls := 0
	s.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 307, Header: http.Header{"Location": {"https://untrusted.example.invalid"}}, Body: http.NoBody}, nil
	})
	if err := Heartbeat(context.Background(), cfg, s); err == nil || calls != 1 {
		t.Error("followed redirect")
	}
	for _, f := range [][]string{{"shell"}, {"host_metrics", "host_metrics"}} {
		s.Features = f
		if Heartbeat(context.Background(), cfg, s) == nil || calls != 1 {
			t.Error("advertised invalid features")
		}
	}
}
func TestQueueDeliveryIsBounded(t *testing.T) {
	var q Queue
	if q.Offer(nil) {
		t.Fatal("empty item")
	}
	for range 1024 {
		if !q.Offer([]byte{1}) {
			t.Fatal("empty queue filled early")
		}
	}
	if q.Offer([]byte{1}) {
		t.Fatal("no item cap")
	}
	cfg, s := fixture()
	var sent Queue
	body, err := Build(cfg, s)
	if err != nil || !sent.Offer(body) {
		t.Fatal("cannot enqueue")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	s.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		if !bytes.Equal(b, body) {
			t.Error("queue rewrote event")
		}
		cancel()
		return &http.Response{StatusCode: 503, Body: http.NoBody}, nil
	})
	sent.Run(ctx, cfg, s)
	if sent.Drops() != 1 || sent.Pop() != nil {
		t.Fatal("delivery failure was silent")
	}
}
func TestImpossibleHeartbeat(t *testing.T) {
	cfg, s := fixture()
	cfg.Now = func() time.Time { return time.UnixMilli(-1) }
	if _, err := Build(cfg, s); err == nil {
		t.Fatal("invalid clock")
	}
	cfg, s = fixture()
	s.Version = "1.2.4"
	if _, err := Build(cfg, s); err == nil {
		t.Fatal("mismatched pin")
	}
}
func TestQueueBoundAndAccounting(t *testing.T) {
	var q Queue
	payload := make([]byte, 65536)
	for range 128 {
		if !q.Offer(payload) {
			t.Fatal("queue filled early")
		}
	}
	if q.Offer([]byte{1}) || q.Offer(make([]byte, 65537)) || q.Drops() != 2 {
		t.Fatal("queue is unbounded")
	}
	payload[0] = 1
	if b := q.Pop(); len(b) != 65536 || b[0] != 0 || !q.Offer(payload) {
		t.Fatal("data were aliased or queue never recovered")
	}
}

// clocked returns a fixture whose clock advances only through the queue's
// injected sleep, so retry timing needs no real waiting.
func clocked(q *Queue) (*RuntimeConfig, Snapshot, *time.Time, *[]time.Duration) {
	cfg, s := fixture()
	clock := time.UnixMilli(1782900000000)
	cfg.Now = func() time.Time { return clock }
	var waits []time.Duration
	q.sleep = func(ctx context.Context, d time.Duration) error {
		waits = append(waits, d)
		clock = clock.Add(d)
		return ctx.Err()
	}
	return cfg, s, &clock, &waits
}

func accepted(body string) *http.Response {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}
}

// runUntil runs the queue until n requests were seen, then stops it.
func runUntil(t *testing.T, q *Queue, cfg *RuntimeConfig, s Snapshot, n int, reply func(i int, body []byte) (*http.Response, error)) [][]byte {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var got [][]byte
	seen := make(chan struct{})
	s.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, b)
		if len(got) == n {
			close(seen)
		}
		return reply(len(got), b)
	})
	stopped := make(chan struct{})
	go func() { defer close(stopped); q.Run(ctx, cfg, s) }()
	if n > 0 {
		select {
		case <-seen:
		case <-time.After(5 * time.Second):
			t.Error("queue stopped delivering")
		}
	}
	// Let the last reply settle before stopping; an empty queue idles.
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		q.mu.Lock()
		empty := len(q.items) == 0
		q.mu.Unlock()
		if empty {
			break
		}
	}
	cancel()
	<-stopped
	return got
}

// G2: one failed POST must not lose an event. Retries reuse the exact bytes
// (same ID, so the coordinator deduplicates) with a bounded, growing backoff.
func TestQueueRetriesSameEventUntilDelivered(t *testing.T) {
	var q Queue
	cfg, s, clock, _ := clocked(&q)
	first := hostEvent(1, *clock)
	*clock = clock.Add(time.Minute)
	second := hostEvent(2, *clock)
	if !q.Offer(first) || !q.Offer(second) {
		t.Fatal("cannot enqueue")
	}
	var tried []time.Time
	got := runUntil(t, &q, cfg, s, 5, func(i int, _ []byte) (*http.Response, error) {
		tried = append(tried, *clock)
		switch i {
		case 1:
			return &http.Response{StatusCode: 503, Body: http.NoBody}, nil
		case 2:
			return nil, errors.New("synthetic timeout")
		case 3:
			return &http.Response{StatusCode: 429, Body: http.NoBody}, nil
		}
		return accepted(`{"accepted":true}`), nil
	})
	if len(got) != 5 || q.Drops() != 0 {
		t.Fatalf("%d posts, %d drops", len(got), q.Drops())
	}
	for i, b := range got {
		want := first
		if i == 4 {
			want = second
		}
		if !bytes.Equal(b, want) {
			t.Fatalf("post %d was not the same event", i)
		}
	}
	// Bounded, growing backoff between attempts of the same event.
	g1, g2, g3 := tried[1].Sub(tried[0]), tried[2].Sub(tried[1]), tried[3].Sub(tried[2])
	if g1 <= 0 || g2 <= g1 || g3 <= g2 || g3 > maxBackoff {
		t.Fatalf("backoff %v %v %v", g1, g2, g3)
	}
}

// G2: retries end when the coordinator would reject the event as stale, and
// a newer event is then delivered rather than waiting behind it forever.
func TestQueueRetriesOnlyWithinFreshness(t *testing.T) {
	var q Queue
	cfg, s, clock, waits := clocked(&q)
	start := *clock
	stale, old, newer := hostEvent(1, start.Add(-6*time.Minute)), hostEvent(2, start), hostEvent(3, start.Add(4*time.Minute))
	for _, b := range [][]byte{stale, old, newer} {
		if !q.Offer(b) {
			t.Fatal("cannot enqueue")
		}
	}
	var lastOld time.Time
	got := runUntil(t, &q, cfg, s, -1, func(_ int, b []byte) (*http.Response, error) {
		if bytes.Equal(b, newer) {
			return accepted(`{"accepted":true}`), nil
		}
		lastOld = *clock
		return &http.Response{StatusCode: 502, Body: http.NoBody}, nil
	})
	var olds, newers int
	for _, b := range got {
		switch {
		case bytes.Equal(b, stale):
			t.Fatal("posted an event the coordinator must reject as stale")
		case bytes.Equal(b, old):
			olds++
		case bytes.Equal(b, newer):
			newers++
		}
	}
	var waited time.Duration
	for _, w := range *waits {
		waited += w
	}
	if olds < 3 || newers != 1 || q.Drops() != 2 || !lastOld.Before(start.Add(Freshness)) || waited > Freshness {
		t.Fatalf("old %d newer %d drops %d last %v waited %v", olds, newers, q.Drops(), lastOld.Sub(start), waited)
	}
}

// G2: a definite rejection is not retried; it is dropped and counted at once.
func TestQueueDropsDefiniteRejections(t *testing.T) {
	for _, code := range []int{400, 401, 403, 409, 413} {
		var q Queue
		cfg, s, _, _ := clocked(&q)
		body, _ := Build(cfg, s)
		q.Offer(body)
		got := runUntil(t, &q, cfg, s, 1, func(int, []byte) (*http.Response, error) {
			return &http.Response{StatusCode: code, Body: http.NoBody}, nil
		})
		if len(got) != 1 || q.Drops() != 1 {
			t.Fatalf("status %d: %d posts, %d drops", code, len(got), q.Drops())
		}
	}
}

// G4: the heartbeat accepts exactly the windows the recorder can pin. Today
// the recorder rejects windows wider than 7 minutes or ending more than two
// minutes ahead, so those must be refused (and counted) at the receipt.
func TestPinWindowMatchesRecorderLimits(t *testing.T) {
	cfg, s := fixture()
	now := cfg.Now().UnixMilli()
	minute := int64(60000)
	var pinned []PinWindow
	s.Pin = func(w PinWindow) error { pinned = append(pinned, w); return nil }
	for _, w := range []PinWindow{{now - 30*minute, now}, {now + 5*minute, now + 10*minute}, {now - minute, now + 10*minute}} {
		s.Transport = roundTrip(func(*http.Request) (*http.Response, error) {
			return accepted(fmt.Sprintf(`{"accepted":true,"pinWindow":{"from":%d,"to":%d}}`, w.From, w.To)), nil
		})
		if Heartbeat(context.Background(), cfg, s) == nil {
			t.Errorf("accepted a window the recorder rejects: %+v", w)
		}
	}
	ok := PinWindow{now - 6*minute, now + minute}
	s.Transport = roundTrip(func(*http.Request) (*http.Response, error) {
		return accepted(fmt.Sprintf(`{"accepted":true,"pinWindow":{"from":%d,"to":%d}}`, ok.From, ok.To)), nil
	})
	if err := Heartbeat(context.Background(), cfg, s); err != nil || len(pinned) != 1 || pinned[0] != ok {
		t.Fatalf("valid window: %v %v", err, pinned)
	}
}

// G2/G4: an accepted event whose pin cannot be applied is delivered; the
// lost pin is counted once and the event is not posted again.
func TestQueueCountsRejectedPinWithoutRetry(t *testing.T) {
	for _, tc := range []struct {
		receipt string
		pin     error
	}{
		{`{"accepted":true,"pinWindow":{"from":1,"to":1782900120000}}`, nil},
		{`{"accepted":true,"pinWindow":{"from":1782899640000,"to":1782900060000}}`, errors.New("pin queue full")},
	} {
		var q Queue
		cfg, s, _, _ := clocked(&q)
		s.Pin = func(PinWindow) error { return tc.pin }
		body, _ := Build(cfg, s)
		q.Offer(body)
		got := runUntil(t, &q, cfg, s, 1, func(int, []byte) (*http.Response, error) { return accepted(tc.receipt), nil })
		if len(got) != 1 || q.Drops() != 1 {
			t.Fatalf("%s: %d posts, %d drops", tc.receipt, len(got), q.Drops())
		}
	}
}

// G10: the coordinator client ignores proxy environment variables, like the
// telemetry exporter, and shares one transport across posts.
func TestDefaultTransportIgnoresProxyEnvironment(t *testing.T) {
	rt := transportFor(Snapshot{})
	tr, ok := rt.(*http.Transport)
	if !ok || rt == http.DefaultTransport || tr.Proxy != nil || tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Fatal("coordinator transport may use a proxy or weak TLS")
	}
	if transportFor(Snapshot{}) != rt {
		t.Fatal("transport is not shared")
	}
}

func hostEvent(id int, at time.Time) []byte {
	return []byte(fmt.Sprintf(`{"v":1,"id":"host:%064x","service":"shop.example.com","node":"shop.example.com","at":%d,"kind":"host","payload":{"signal":"memory_high","active":true,"workload":"host"}}`, id, at.UnixMilli()))
}

// minutely wraps the fake sleep like the agent's minute ticker: every minute
// of the fake clock queues a fresh heartbeat. It returns the queued beats.
func minutely(q *Queue, cfg *RuntimeConfig, s Snapshot, clock *time.Time) *[][]byte {
	var beats [][]byte
	next := clock.Add(time.Minute)
	inner := q.sleep
	q.sleep = func(ctx context.Context, d time.Duration) error {
		err := inner(ctx, d)
		for !clock.Before(next) {
			b, _ := Build(cfg, s)
			q.Offer(b)
			beats = append(beats, b)
			next = next.Add(time.Minute)
		}
		return err
	}
	return &beats
}

// A host event in retry must never hold heartbeats back long enough to raise
// a false agent_silent (5-minute default): heartbeats overtake it.
func TestHeartbeatsOvertakeAFailingHostEvent(t *testing.T) {
	var q Queue
	cfg, s, clock, _ := clocked(&q)
	start := *clock
	event := hostEvent(1, start)
	beat, _ := Build(cfg, s)
	q.Offer(event)
	q.Offer(beat)
	minutely(&q, cfg, s, clock)
	var delivered []time.Time
	posts := 0
	runUntil(t, &q, cfg, s, -1, func(_ int, b []byte) (*http.Response, error) {
		if bytes.Equal(b, event) {
			posts++
			return &http.Response{StatusCode: 503, Body: http.NoBody}, nil
		}
		delivered = append(delivered, *clock)
		return accepted(`{"accepted":true}`), nil
	})
	prev, gap := start, time.Duration(0)
	for _, at := range delivered {
		gap = max(gap, at.Sub(prev))
		prev = at
	}
	if posts < 3 || q.Drops() != 1 || len(delivered) < 5 || gap > 90*time.Second || prev.Before(start.Add(4*time.Minute)) {
		t.Fatalf("host posts %d drops %d beats %d max gap %v last %v", posts, q.Drops(), len(delivered), gap, prev.Sub(start))
	}
}

// A failing heartbeat is retried only until a newer one is queued; the newer
// one supersedes it (it carries the same counters), so it is not a loss.
func TestNewerHeartbeatSupersedesAFailingOne(t *testing.T) {
	var q Queue
	cfg, s, clock, _ := clocked(&q)
	first, _ := Build(cfg, s)
	q.Offer(first)
	beats := minutely(&q, cfg, s, clock)
	var order []string
	runUntil(t, &q, cfg, s, -1, func(_ int, b []byte) (*http.Response, error) {
		if bytes.Equal(b, first) {
			order = append(order, "first")
			return &http.Response{StatusCode: 503, Body: http.NoBody}, nil
		}
		order = append(order, "newer")
		return accepted(`{"accepted":true}`), nil
	})
	if len(*beats) == 0 || len(order) < 2 || order[len(order)-1] != "newer" || slices.Index(order, "newer") != len(order)-1 || q.Drops() != 0 {
		t.Fatalf("order %v drops %d", order, q.Drops())
	}
}

// Host events keep their order relative to each other: a later event waits
// for an earlier one that is being retried.
func TestHostEventsStayInOrder(t *testing.T) {
	var q Queue
	cfg, s, clock, _ := clocked(&q)
	a, b := hostEvent(1, *clock), hostEvent(2, *clock)
	q.Offer(a)
	q.Offer(b)
	tries := 0
	got := runUntil(t, &q, cfg, s, 4, func(_ int, body []byte) (*http.Response, error) {
		if bytes.Equal(body, a) {
			if tries++; tries < 3 {
				return &http.Response{StatusCode: 503, Body: http.NoBody}, nil
			}
		}
		return accepted(`{"accepted":true}`), nil
	})
	if len(got) != 4 || !bytes.Equal(got[0], a) || !bytes.Equal(got[1], a) || !bytes.Equal(got[2], a) || !bytes.Equal(got[3], b) || q.Drops() != 0 {
		t.Fatalf("%d posts, drops %d", len(got), q.Drops())
	}
}
