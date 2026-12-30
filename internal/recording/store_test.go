package recording

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

var clock = time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)

func privateDir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	if err := os.Chmod(d, 0700); err != nil {
		t.Fatal(err)
	}
	return d
}

func options(t *testing.T) Options {
	t.Helper()
	return Options{Dir: privateDir(t), MaxBytes: 2048, SegmentBytes: 512, Now: func() time.Time { return clock }, Workloads: []string{"shop/web"}}
}

func open(t *testing.T, o Options) *Recorder {
	t.Helper()
	r, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := r.Close(); err != nil {
			t.Error(err)
		}
	})
	return r
}

func span(at int64) RedactedRecord {
	return RedactedRecord{Kind: "span", At: at, Route: "/orders/{id}", DurationMs: 123.5, Status: "ok", TraceID: strings.Repeat("a", 32), SpanID: strings.Repeat("b", 16), ParentSpanID: strings.Repeat("c", 16), SpanKind: "server"}
}

func store(t *testing.T, r *Recorder, v RedactedRecord) {
	t.Helper()
	if err := r.Store(v); err != nil {
		t.Fatal(err)
	}
}

func history() TimeWindow {
	return TimeWindow{From: clock.Add(-30 * time.Minute).UnixMilli(), To: clock.UnixMilli()}
}

func inspect(t *testing.T, o Options, w TimeWindow) []RedactedRecord {
	t.Helper()
	var got []RedactedRecord
	report, err := Inspect(context.Background(), o, w, func(r RedactedRecord) error { got = append(got, r); return nil })
	if err != nil || report.Records != len(got) || report.Truncated {
		t.Fatalf("%+v %v", report, err)
	}
	return got
}

func checkDisk(t *testing.T, o Options, r *Recorder) {
	t.Helper()
	files, err := os.ReadDir(o.Dir)
	if err != nil {
		t.Fatal(err)
	}
	var used int64
	for _, f := range files {
		info, err := f.Info()
		if err != nil {
			t.Fatal(err)
		}
		if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || strings.HasSuffix(f.Name(), ".tmp") {
			t.Fatal("unsafe recording file", f.Name())
		}
		if strings.HasSuffix(f.Name(), ".seg") && (info.Size() > o.SegmentBytes || info.Size() > 5_000_000) {
			t.Fatal("oversized segment")
		}
		used += info.Size()
	}
	if used > o.MaxBytes || r.Metrics().Bytes != uint64(used) {
		t.Fatalf("disk=%d budget=%d stats=%+v", used, o.MaxBytes, r.Metrics())
	}
}

func TestRecordingNeverExceedsBudget(t *testing.T) {
	o := options(t)
	r := open(t, o)
	for i := int64(100); i > 0; i-- {
		store(t, r, span(clock.UnixMilli()-i))
		checkDisk(t, o, r)
	}
	got := inspect(t, o, history())
	m := r.Metrics()
	if len(got) < 2 || got[len(got)-1].At != clock.UnixMilli()-1 || m.Drops == 0 || m.Truncated == 0 || int(m.Drops)+len(got) != 100 {
		t.Fatalf("unbounded recording or silent loss: %+v, retained=%d", m, len(got))
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	o.MaxBytes = 1024
	r = open(t, o)
	checkDisk(t, o, r)
	if r.Metrics().Drops == 0 {
		t.Fatal("restart ignored smaller budget")
	}
}

func TestHardLimitsAndIsolation(t *testing.T) {
	o := options(t)
	for _, lim := range [][2]int64{{0, 0}, {500_000_001, 0}, {500_000_000, 5_000_001}} {
		bad := o
		bad.MaxBytes, bad.SegmentBytes = lim[0], lim[1]
		if r, err := Open(bad); err == nil {
			r.Close()
			t.Fatal("unsafe limits accepted")
		}
	}
	r := open(t, o)
	if other, err := Open(o); err == nil {
		other.Close()
		t.Fatal("two writers")
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if err := r.Store(span(clock.UnixMilli())); err == nil || r.Offer(span(clock.UnixMilli())) {
		t.Fatal("accepted after close")
	}
	link := filepath.Join(o.Dir, "0000000000000000001.seg")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	if _, err := Inspect(context.Background(), o, history(), nil); err == nil {
		t.Fatal("followed symlink")
	}
	if other, err := Open(o); err == nil {
		other.Close()
		t.Fatal("repaired unsafe file")
	}
}

func TestKilledRequestStillAppears(t *testing.T) {
	o := options(t)
	r := open(t, o)
	v := RedactedRecord{Kind: "log", Route: "/orders/48213?user_id=a-secret", At: clock.UnixMilli() - 1, Attrs: map[string]string{"infra.event": "request.start", "infra.request_id": "0123456789abcdef", "http.request.method": "GET", "cookie": "a-secret", "body": "a-secret"}}
	if !r.Offer(v) {
		t.Fatal("not accepted")
	}
	v.Attrs["infra.event"] = "request.finish"
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	got := inspect(t, o, history())
	if len(got) != 1 || got[0].Route != "/orders/{id}" || got[0].Attrs["infra.event"] != "request.start" || got[0].Attrs["infra.request_id"] != "0123456789abcdef" || got[0].Attrs["http.request.method"] != "GET" {
		t.Fatalf("lost start: %+v", got)
	}
	assertNoSecret(t, o)
}

func assertNoSecret(t *testing.T, o Options) {
	t.Helper()
	files, err := os.ReadDir(o.Dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(o.Dir, f.Name()))
		if err != nil || bytes.Contains(b, []byte("a-secret")) {
			t.Fatal("sensitive data on disk or unreadable file", err)
		}
	}
}

func TestRecordingAllowlist(t *testing.T) {
	o := options(t)
	o.MaxBytes, o.SegmentBytes = 8192, 2048
	r := open(t, o)
	at := clock.UnixMilli() - 10
	v := span(at)
	v.Attrs = map[string]string{"query": "a-secret", "user_id": "a-secret", "db.statement": "a-secret", "stack": "a-secret", "http.status_code": "200", "infra.event": "a-secret", "replayed": "false"}
	store(t, r, v)
	bad := v
	bad.Status, bad.SpanKind, bad.SpanID, bad.ParentSpanID, bad.TraceID = "a-secret", "a-secret", "a-secret", strings.Repeat("0", 16), strings.Repeat("0", 32)
	store(t, r, bad)
	bad.Route = "/ping/?a-secret"
	if err := r.Store(bad); err == nil {
		t.Fatal("healthcheck recorded")
	}
	host := map[string]string{"workload": "shop/web", "taskId": "task12", "release": "sha256:" + strings.Repeat("a", 64), "deployed": "1768020000000", "cpuPct": "503.25", "memoryPct": "92.00", "gap": "true", "oom": "true", "signal": "container_restart", "active": "true", "restartLoop": "true", "exitCode": "137"}
	logs := map[string]string{"source": "gunicorn_logs", "code": "worker_timeout", "stack": "shop"}
	for _, row := range []RedactedRecord{{Kind: "host", At: at, Attrs: host}, {Kind: "log", At: at, Status: "error", Attrs: logs}, {Kind: "sample", At: at, Attrs: map[string]string{"workload": "shop/web", "taskId": "task12", "gap": "true"}}} {
		store(t, r, row)
	}
	for _, attrs := range []map[string]string{{"source": "gunicorn_logs", "code": "a-secret", "stack": "shop"}, {"source": "gunicorn_logs", "code": "critical", "stack": "a-secret"}, {"source": "container_logs", "code": "critical", "workload": "other/web", "taskId": "task12"}, {"body": "a-secret"}} {
		if err := r.Store(RedactedRecord{Kind: "log", At: at, Attrs: attrs}); err == nil {
			t.Fatalf("unexpected log accepted: %v", attrs)
		}
	}
	got := inspect(t, o, history())
	if len(got) != 5 || got[0].TraceID != v.TraceID || got[0].SpanID != v.SpanID || got[0].ParentSpanID != v.ParentSpanID || got[0].SpanKind != "server" || got[0].Attrs["http.status_code"] != "200" || got[1].TraceID != "" || got[1].ParentSpanID != "" || got[1].SpanID != "" {
		t.Fatalf("unexpected spans: %+v", got)
	}
	for i, attrs := range []map[string]string{host, logs} {
		for k, v := range attrs {
			if got[2+i].Attrs[k] != v {
				t.Errorf("missing %s on %s", k, got[2+i].Kind)
			}
		}
	}
	assertNoSecret(t, o)
}

func segments(t *testing.T, o Options) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(o.Dir, "*.seg"))
	if err != nil || len(files) == 0 {
		t.Fatal("no segments", err)
	}
	return files
}

func TestCorruptTailAndChecksumRecovery(t *testing.T) {
	for _, damaged := range []string{"short", "checksum"} {
		t.Run(damaged, func(t *testing.T) {
			o := options(t)
			o.SegmentBytes = 1024
			r := open(t, o)
			store(t, r, span(clock.UnixMilli()-2))
			store(t, r, span(clock.UnixMilli()-1))
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			path := segments(t, o)[0]
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if damaged == "short" {
				b = b[:len(b)-3]
			} else {
				b[bytes.LastIndex(b, []byte("orders"))] = 'O'
			}
			if err := os.WriteFile(path, b, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := Inspect(context.Background(), o, history(), nil); err == nil {
				t.Fatal("corruption silently accepted")
			}
			unchanged, err := os.ReadFile(path)
			if err != nil || !reflect.DeepEqual(b, unchanged) {
				t.Fatal("inspection modified a segment")
			}
			r = open(t, o)
			checkDisk(t, o, r)
			got := inspect(t, o, history())
			if len(got) != 1 || got[0].At != clock.UnixMilli()-2 || r.Metrics().Truncated == 0 || r.Metrics().Drops == 0 {
				t.Fatal("damaged record replayed or healthy prefix lost")
			}
		})
	}
}

func TestBackpressureAndConcurrentClose(t *testing.T) {
	o := options(t)
	locked, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	o.Now = func() time.Time { once.Do(func() { close(locked); <-release }); return clock }
	// Install the clock gate after opening: the writer must not hold an intake
	// lock while it is stalled in a rotation or pin.
	var active bool
	gate := o.Now
	o.Now = func() time.Time {
		if active {
			return gate()
		}
		return clock
	}
	r := open(t, o)
	active = true
	var unblock sync.Once
	defer unblock.Do(func() { close(release) })
	v := span(clock.UnixMilli() - 1)
	if !r.Offer(v) {
		t.Fatal("first offer")
	}
	select {
	case <-locked:
	case <-time.After(time.Second):
		t.Fatal("writer didn't start")
	}
	for i := 0; i < 300; i++ {
		r.Offer(v)
	}
	if r.Metrics().Drops == 0 {
		t.Fatal("intake remained unbounded")
	}
	unblock.Do(func() { close(release) })
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := 0; i < 200; i++ {
			r.Offer(v)
			_ = r.Metrics()
		}
	})
	wg.Go(func() { _ = r.Close() })
	wg.Wait()
	if err := r.Store(v); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	checkDisk(t, o, r)
}

func TestLogTextIsMaskedAgainAndNeverCostsTheError(t *testing.T) {
	o := options(t)
	o.MaxBytes, o.SegmentBytes = 64_000, 16_000
	r := open(t, o)
	at := clock.UnixMilli() - 10
	put := func(more map[string]string) {
		attrs := map[string]string{"source": "container_logs", "code": "error", "workload": "shop/web", "taskId": "task12"}
		for k, v := range more {
			attrs[k] = v
		}
		store(t, r, RedactedRecord{Kind: "log", At: at, Status: "error", Attrs: attrs})
	}
	put(nil) // as written by v0.1.1
	put(map[string]string{"message": "ERROR for jo@example.com token=a-secret", "exception": "KeyError", "detail": "'x'", "file": "shop/a.py", "line": "7", "function": "get", "other": "a-secret"})
	put(map[string]string{"message": "two\nlines a-secret"})
	// Escaping can multiply the size. The error stays, without its text.
	put(map[string]string{"message": strings.Repeat("<", 500), "exception": "KeyError", "detail": strings.Repeat("&", 300)})
	put(map[string]string{"message": "ERROR", "exception": "KeyError", "detail": strings.Repeat("é", 150), "file": "a.py", "line": "x"})
	trace := "Traceback (most recent call last):\n  File \"shop/a.py\", line 7, in get\nKeyError: 'x'"
	put(map[string]string{"message": "ERROR", "exception": "KeyError", "trace": trace})
	// A call path too long for a record goes first; the rest stays.
	put(map[string]string{"message": "ERROR", "exception": "KeyError", "trace": strings.Replace(trace, "\n  File", strings.Repeat("\n  File \"shop/a.py\", line 7, in get", 100)+"\n  File", 1)})
	got := inspect(t, o, history())
	if len(got) != 7 {
		t.Fatalf("%d records", len(got))
	}
	if a := got[1].Attrs; a["message"] != "ERROR for … token=…" || a["exception"] != "KeyError" || a["detail"] != "'x'" || a["file"] != "shop/a.py" || a["line"] != "7" || a["function"] != "get" || a["other"] != "" {
		t.Errorf("lost or unmasked text: %v", a)
	}
	for _, i := range []int{0, 2, 3, 4} {
		if a := got[i].Attrs; a["source"] != "container_logs" || a["code"] != "error" || a["taskId"] != "task12" || a["message"]+a["exception"]+a["detail"]+a["file"]+a["line"] != "" {
			t.Errorf("record %d: %v", i, a)
		}
	}
	for i, want := range []string{trace, ""} {
		if a := got[5+i].Attrs; a["message"] != "ERROR" || a["exception"] != "KeyError" || a["trace"] != want {
			t.Errorf("call path %d: %v", i, a)
		}
	}
	assertNoSecret(t, o)
}

func TestReadableSpansSurviveTheRecording(t *testing.T) {
	o := options(t)
	o.MaxBytes, o.SegmentBytes = 64_000, 16_000
	r := open(t, o)
	attrs := map[string]string{"http.request.method": "GET", "http.response.status_code": "500", "db.system.name": "postgresql", "db.query.text": `SELECT "a" WHERE "id" > %s`, "server.address": "db.example.com",
		"url.path": "/orders/7/", "exception.type": "shop.errors.Empty", "exception.message": "no cart for jo@example.com", "code.file.path": "cart/views.py", "code.line.number": "42", "code.function.name": "get"}
	v := span(clock.UnixMilli() - 10)
	v.Name, v.Attrs = "GET /orders/{id}", attrs
	attrs["infra.workload"] = "shop/web"
	store(t, r, v)
	old := span(clock.UnixMilli() - 9) // as written before names were kept
	store(t, r, old)
	// The largest texts, in characters that JSON writes as six bytes.
	big := v
	big.Attrs = maps.Clone(attrs)
	big.Attrs["db.query.text"], big.Attrs["exception.message"] = "SELECT "+strings.Repeat("<", 900), strings.Repeat(">", 400)
	store(t, r, big)
	big.Name, big.Attrs["db.query.text"] = strings.Repeat("&", 200), strings.Repeat("<", 1000)
	big.Attrs["exception.message"], big.Attrs["celery.task"], big.Attrs["url.path"] = strings.Repeat(">", 500), strings.Repeat("&", 200), "/"+strings.Repeat("&", 499)
	store(t, r, big)
	got := inspect(t, o, history())
	if len(got) != 4 || got[0].Name != v.Name || got[1].Name != "" || got[1].Route != "/orders/{id}" {
		t.Fatalf("lost spans or names: %+v", got)
	}
	for k, want := range attrs {
		if got[0].Attrs[k] != want {
			t.Errorf("%s = %q, want %q", k, got[0].Attrs[k], want)
		}
	}
	if a := got[2].Attrs; !strings.HasPrefix(a["db.query.text"], "SELECT <") || len(a["db.query.text"]) >= 907 || a["exception.message"] != strings.Repeat(">", 400) || a["code.line.number"] != "42" {
		t.Errorf("the statement gives way first: %v", a)
	}
	if a := got[3].Attrs; got[3].TraceID != v.TraceID || a["infra.workload"] != "shop/web" || a["db.query.text"] != "" || a["http.response.status_code"] != "500" {
		t.Errorf("an extreme span keeps its identity: %+v", got[3])
	}
	if r.Metrics().Drops != 0 {
		t.Error("a large span was dropped")
	}
	// A workload that is no longer configured is not a label any more.
	o.Workloads = []string{"shop/other"}
	if got := inspect(t, o, history()); len(got) != 4 || got[0].Attrs["infra.workload"] != "" || got[0].Name != v.Name {
		t.Errorf("unconfigured workload kept: %+v", got[0])
	}
}
