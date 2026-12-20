package recording

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

type receiver struct {
	operator string
	verified bool
	got      []RedactedRecord
	fail     error
}

func (d *receiver) AuthorizeReplay(context.Context) (operator string, exclusionVerified bool) {
	return d.operator, d.verified
}
func (d *receiver) ExportReplay(_ context.Context, r RedactedRecord) error {
	d.got = append(d.got, r)
	return d.fail
}

func TestReplayCannotAlert(t *testing.T) {
	o := options(t)
	r := open(t, o)
	w := Around(clock.Add(-3 * time.Minute).UnixMilli())
	store(t, r, span(w.From-1))
	store(t, r, span(w.From))
	store(t, r, RedactedRecord{Kind: "host", At: w.To - 1, Attrs: map[string]string{"workload": "shop/web", "taskId": "abc", "signal": "container_restart", "active": "true"}})
	store(t, r, span(w.To))
	pin(t, r, w)
	ctx := context.Background()
	for _, dest := range []*receiver{{operator: "operator"}, {verified: true}, {operator: "a-secret?", verified: true}} {
		if _, err := r.Replay(ctx, w, dest, o.Now); err == nil || len(dest.got) != 0 {
			t.Fatal("ungated upload")
		}
	}
	dry, err := r.Replay(ctx, w, nil, o.Now)
	if err != nil || dry.Records != 2 || dry.Bytes == 0 || r.Metrics().Pins != 1 {
		t.Fatal(dry, err, r.Metrics())
	}
	bad := &receiver{operator: "operator", verified: true, fail: errors.New("down")}
	if _, err := r.Replay(ctx, w, bad, o.Now); err == nil || r.Metrics().Pins != 1 {
		t.Fatal("release after failed upload")
	}
	d := &receiver{operator: "operator", verified: true}
	report, err := r.Replay(ctx, w, d, o.Now)
	if err != nil || report.Records != 2 || len(d.got) != 2 || report.Truncated || r.Metrics().Pins != 0 {
		t.Fatal(report, err, r.Metrics())
	}
	for _, v := range d.got {
		a := v.Attrs
		if a["replayed"] != "true" || a["replay.operator"] != "operator" || a["replay.from"] != strconv.FormatInt(w.From, 10) || a["replay.to"] != strconv.FormatInt(w.To, 10) {
			t.Fatal("unmarked record", v)
		}
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if open(t, o).Metrics().Pins != 0 {
		t.Fatal("pin release lost")
	}
}

type cancelAuth struct {
	receiver
	cancel context.CancelFunc
	checks int
}

func (d *cancelAuth) AuthorizeReplay(context.Context) (string, bool) {
	d.checks++
	if d.checks == 2 {
		d.cancel()
	}
	return "operator", true
}

func TestCancellationDuringAuthorization(t *testing.T) {
	o := options(t)
	r := open(t, o)
	store(t, r, span(clock.UnixMilli()-1))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d := &cancelAuth{cancel: cancel}
	if _, err := r.Replay(ctx, history(), d, o.Now); !errors.Is(err, context.Canceled) || len(d.got) != 0 {
		t.Fatal("exported after cancellation")
	}
}

func TestLocalByteAndReplayItemCaps(t *testing.T) {
	o := options(t)
	o.MaxBytes, o.SegmentBytes = 2_000_000, 1_500_000
	r := open(t, o)
	v := RedactedRecord{Kind: "log", At: clock.UnixMilli() - 1, Route: "/orders/{id}", Attrs: map[string]string{"infra.event": "request.start", "infra.request_id": "0123456789abcdef"}}
	store(t, r, v)
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	path := segments(t, o)[0]
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, bytes.Repeat(b, 6000), 0600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	dry, err := Inspect(ctx, o, history(), nil)
	if !errors.Is(err, ErrReplayLimit) || !dry.Truncated || dry.Bytes > 1<<20 || dry.Bytes < 1_000_000 {
		t.Fatal(dry, err)
	}
	r = open(t, o)
	d := &receiver{operator: "operator", verified: true}
	report, err := r.Replay(ctx, history(), d, o.Now)
	if !errors.Is(err, ErrReplayLimit) || report.Records != 50 || len(d.got) != 50 {
		t.Fatal(report, err)
	}
}

func TestReplayReappliesRedaction(t *testing.T) {
	o := options(t)
	r := open(t, o)
	v := span(clock.UnixMilli() - 1)
	store(t, r, v)
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	// Simulate older data with a valid frame checksum but a weaker allowlist.
	v.Attrs = map[string]string{"replayed": "false", "replay.operator": "a-secret", "body": "a-secret", "db.statement": "a-secret", "http.status_code": "401"}
	v.Route = "/orders/a-secret?id=a-secret"
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(segments(t, o)[0], frame(b), 0600); err != nil {
		t.Fatal(err)
	}
	r = open(t, o)
	d := &receiver{operator: "operator", verified: true}
	if _, err := r.Replay(context.Background(), history(), d, o.Now); err != nil {
		t.Fatal(err)
	}
	b, err = json.Marshal(d.got)
	if err != nil || len(d.got) != 1 || strings.Contains(string(b), "a-secret") || d.got[0].Route != "/orders/{id}" || d.got[0].Attrs["replayed"] != "true" || d.got[0].Attrs["http.status_code"] != "401" {
		t.Fatalf("unsafe replay: %s", b)
	}
}

func TestReplayBoundsAndCancellation(t *testing.T) {
	o := options(t)
	o.MaxBytes, o.SegmentBytes = 64_000, 2000
	r := open(t, o)
	w := history()
	for i := int64(50); i > 0; i-- {
		store(t, r, span(w.To-i))
	}
	d := &receiver{operator: "operator", verified: true}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := r.Replay(ctx, w, d, o.Now); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	ctx = context.Background()
	for _, bad := range []TimeWindow{{From: w.From - 1, To: w.To}, {From: w.To, To: w.From}, {From: w.To, To: w.To + 1}} {
		if _, err := r.Replay(ctx, bad, d, o.Now); err == nil {
			t.Fatal("invalid window allowed")
		}
	}
	report, err := r.Replay(ctx, w, d, o.Now)
	if !errors.Is(err, ErrReplayLimit) || !report.Truncated || report.Records != 20 || len(d.got) != 20 {
		t.Fatal("unbounded replay", report, err)
	}
	if _, err := r.Replay(ctx, w, d, o.Now); !errors.Is(err, ErrReplayLimit) || len(d.got) != 20 {
		t.Fatal("new invocation bypasses cap")
	}
	later := func() time.Time { return clock.Add(time.Minute) }
	if _, err := r.Replay(ctx, w, d, later); !errors.Is(err, ErrReplayLimit) || len(d.got) != 40 {
		t.Fatal("rate didn't reset")
	}
	ctx, cancel = context.WithCancel(ctx)
	defer cancel()
	n := 0
	_, err = Inspect(ctx, o, w, func(RedactedRecord) error { n++; cancel(); return nil })
	if !errors.Is(err, context.Canceled) || n != 1 {
		t.Fatal("inspection ignored cancellation", n, err)
	}
}
