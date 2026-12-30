package inputs

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"infra-agent/internal/redact"
)

// container appends rows like Docker's json-file driver. The file was just
// written, so its last error may still wait for a traceback.
type container struct {
	t    *testing.T
	fs   Files
	tail Tail
	path string
	now  time.Time
}

func newContainer(t *testing.T) *container {
	c := &container{t: t, fs: Files{root: t.TempDir()}, now: now}
	c.path = write(t, c.fs.root, "var/lib/docker/containers/"+id+"/"+id+"-json.log", "")
	if logs, gap := c.poll(); gap || len(logs) != 0 {
		t.Fatal("cannot attach")
	}
	return c
}

func rows(at time.Time, stream, text string) string {
	var b strings.Builder
	for _, line := range strings.SplitAfter(text, "\n") {
		if line != "" {
			row, _ := json.Marshal(map[string]string{"log": line, "stream": stream, "time": at.Format(time.RFC3339Nano)})
			// Docker writes log, stream and time in this order; so does Marshal.
			b.Write(append(row, '\n'))
		}
	}
	return b.String()
}

func (c *container) raw(data string) {
	c.t.Helper()
	f, err := os.OpenFile(c.path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0600)
	if err != nil {
		c.t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(data); err != nil {
		c.t.Fatal(err)
	}
	if err := os.Chtimes(c.path, c.now, c.now); err != nil {
		c.t.Fatal(err)
	}
}
func (c *container) stderr(text string) { c.t.Helper(); c.raw(rows(c.now, "stderr", text)) }
func (c *container) poll() ([]Log, bool) {
	logs, gap := c.fs.Poll(&c.tail, id, task, nil, c.now)
	c.now = c.now.Add(Interval)
	return logs, gap
}
func (c *container) want(bodies ...string) []Log {
	c.t.Helper()
	logs, _ := c.poll()
	var got []string
	for _, l := range logs {
		if l != l.Clean() || !l.Valid() {
			c.t.Errorf("not clean: %+v", l)
		}
		got = append(got, l.Body())
	}
	if strings.Join(got, "\n") != strings.Join(bodies, "\n") {
		c.t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(bodies, "\n"))
	}
	return logs
}

const chain = `ERROR django.request Internal Server Error: /signup/?next=/cart
Traceback (most recent call last):
  File "/usr/local/lib/python3.12/site-packages/django/db/backends/utils.py", line 105, in _execute
    return self.cursor.execute(sql, params)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
psycopg.errors.UniqueViolation: duplicate key value violates unique constraint "accounts_user_email_key"
DETAIL:  Key (email)=(jo@example.com) already exists.

The above exception was the direct cause of the following exception:

Traceback (most recent call last):
  File "/usr/local/lib/python3.12/site-packages/django/core/handlers/exception.py", line 55, in inner
    response = get_response(request)
  File "/home/jo/shop/accounts/views.py", line 42, in post
    raise ValueError("[ERROR] user_id=7")
  File "/usr/local/lib/python3.12/site-packages/django/db/models/query.py", line 679, in create
    obj.save(force_insert=True, using=self.db)
django.db.utils.IntegrityError: duplicate key for jo@example.com
`

// The same calls without source lines, private values and the row that failed.
const chainTrace = `Traceback (most recent call last):
  File "/site-packages/django/db/backends/utils.py", line 105, in _execute
psycopg.errors.UniqueViolation: duplicate key value violates unique constraint "accounts_user_email_key"

The above exception was the direct cause of the following exception:

Traceback (most recent call last):
  File "/site-packages/django/core/handlers/exception.py", line 55, in inner
  File "shop/accounts/views.py", line 42, in post
  File "/site-packages/django/db/models/query.py", line 679, in create
django.db.utils.IntegrityError: duplicate key for …`

const chainBody = `ERROR django.request Internal Server Error: /signup/?… | django.db.utils.IntegrityError: duplicate key for … at shop/accounts/views.py:42 in post`

func TestTracebackBecomesOneError(t *testing.T) {
	c := newContainer(t)
	at := c.now
	c.stderr(chain + "WARNING shop.cart slow\nINFO shop.cart ok\n")
	logs := c.want(chainBody)
	l := logs[0]
	if l.At != at.UnixMilli() || l.Exception != "django.db.utils.IntegrityError" || l.File != "shop/accounts/views.py" || l.Line != 42 || l.Function != "post" {
		t.Fatalf("lost evidence: %+v", l)
	}
	if l.Trace != chainTrace {
		t.Fatalf("call path:\n%s", l.Trace)
	}
	c.want()
}

func TestTracebackAcrossPolls(t *testing.T) {
	lines := strings.SplitAfter(chain, "\n")
	for cut := 1; cut < len(lines); cut++ {
		c := newContainer(t)
		at := c.now
		c.stderr(strings.Join(lines[:cut], ""))
		c.want()
		c.stderr(strings.Join(lines[cut:], "") + "INFO next\n")
		if logs := c.want(chainBody); logs[0].At != at.UnixMilli() || logs[0].Trace != chainTrace {
			t.Fatal("event time replaced by the time it was sent, or lost calls")
		}
	}
}

func TestWaitIsBounded(t *testing.T) {
	c := newContainer(t)
	c.stderr("ERROR shop.cart failed\n")
	c.want()
	c.want("ERROR shop.cart failed")
	c.want()
	// A traceback that never ends still gives its location, once.
	c.stderr("ERROR shop.cart failed\nTraceback (most recent call last):\n  File \"/app/cart/tasks.py\", line 9, in <lambda>\n")
	c.want()
	c.stderr("    run()\n")
	c.want("ERROR shop.cart failed | at cart/tasks.py:9 in <lambda>")
	c.stderr("ValueError: late\n")
	c.want()
	// No wait at all when the file has been quiet.
	c.stderr("ERROR shop.cart failed\n")
	c.now = c.now.Add(settled)
	c.want("ERROR shop.cart failed")
	// Discarding the reader does not discard the error.
	c.stderr("ERROR shop.cart last words\n")
	c.want()
	if l := c.fs.Flush(&c.tail); len(l) != 1 || l[0].Message != "ERROR shop.cart last words" || c.fs.Flush(&c.tail) != nil {
		t.Fatalf("lost final error: %+v", l)
	}
	c.stderr("ERROR shop.cart rotated\n")
	c.want()
	if err := os.Rename(c.path, c.path+".1"); err != nil {
		t.Fatal(err)
	}
	c.stderr("ERROR shop.cart new file\n")
	c.want("ERROR shop.cart rotated")
	if err := os.Remove(c.path); err != nil {
		t.Fatal(err)
	}
	c.want("ERROR shop.cart new file")
}

// Only lines that were errors before are errors now, and none is swallowed.
func TestTracebackLinesDoNotChangeWhatIsAnError(t *testing.T) {
	c := newContainer(t)
	c.stderr("Traceback (most recent call last):\n  File \"/app/a.py\", line 1, in f\nKeyError: 'x'\nWARNING a\nshop.errors.Bad: no\n")
	c.want()
	c.stderr("ERROR one\nERROR two\nshop [ERROR] three\nplain text\nTraceback (most recent call last):\nKeyError: 'x'\n[CRITICAL] four\nTraceback (most recent call last):\n  File \"a.py\", line 1, in f\nshop [ERROR] five\nINFO end\n")
	c.want("ERROR one", "ERROR two", "shop [ERROR] three", "[CRITICAL] four | at a.py:1 in f", "shop [ERROR] five")
	c.stderr("ERROR a\nTraceback (most recent call last):\n  File \"a.py\", line 1, in f\nKeyError: 'x'\nmore\nshop [ERROR] b\nERROR GET /healthcheck/ failed\nTraceback (most recent call last):\n  File \"b.py\", line 1, in f\nOSError\nERROR c\nINFO end\n")
	c.want("ERROR a | KeyError: 'x' at a.py:1 in f", "shop [ERROR] b", "ERROR c")
	// The other stream neither ends nor extends a traceback.
	c.raw(rows(c.now, "stderr", "ERROR a\nTraceback (most recent call last):\n") + rows(c.now, "stdout", "\"GET / HTTP/1.1\" 500\nOSError: no\n") + rows(c.now, "stderr", "  File \"a.py\", line 1, in f\nKeyError\nINFO end\n"))
	c.want("ERROR a | KeyError at a.py:1 in f")
	// Sixteen per poll are read, and the one that waits is still one of them.
	c.stderr(strings.Repeat("ERROR many\n", 16))
	if logs, gap := c.poll(); len(logs) != 15 || gap {
		t.Fatalf("%d errors, gap %t", len(logs), gap)
	}
	c.stderr(strings.Repeat("ERROR many\n", 20))
	if logs, gap := c.poll(); len(logs) != 17 || !gap {
		t.Fatalf("%d errors, gap %t", len(logs), gap)
	}
	c.want()
}

func TestGunicornFormatAndLocations(t *testing.T) {
	c := newContainer(t)
	c.stderr(`[2026-07-01 10:00:00 +0000] [12] [ERROR] Error handling request /cart/?token=abc
Traceback (most recent call last):
  File "/usr/local/lib/python3.12/site-packages/gunicorn/workers/sync.py", line 134, in handle
    self.handle_request(listener, req, client, addr)
  File "/usr/local/lib/python3.12/socket.py", line 720, in readinto
TimeoutError
[2026-07-01 10:00:01 +0000] [1] [CRITICAL] WORKER TIMEOUT (pid:12)
[2026-07-01 10:00:01 +0000] [12] [INFO] Worker exiting (pid: 12)
ERROR 2026-07-01 10:00:01,123 cart failed
Traceback (most recent call last):
  File "/app/releases/20260701100000/cart/views.py", line 7, in get
  File "<frozen importlib._bootstrap>", line 1, in _load
requests.exceptions.HTTPError: 503 Server Error for url: https://jo:pw@api.example.com/v1?key=abc
INFO end
`)
	c.want("[ERROR] Error handling request /cart/?… | TimeoutError at socket.py:720 in readinto",
		"[CRITICAL] WORKER TIMEOUT (pid:12)",
		"ERROR cart failed | requests.exceptions.HTTPError: 503 Server Error for url: https://…@api.example.com/v1?… at releases/…/cart/views.py:7 in get")
	c.stderr("ERROR a\nTraceback (most recent call last):\n  File \"/srv/" + strings.Repeat("deep/", 60) + "end.py\", line 3, in f\nbad\x1b[0m\x00 line\nINFO\n")
	logs, _ := c.poll()
	if len(logs) != 1 || len(logs[0].File) > redact.MaxFile || !strings.HasSuffix(logs[0].File, "/deep/end.py") {
		t.Fatalf("long path: %+v", logs)
	}
}

// Docker splits long lines. The second part can start inside a secret.
func TestSplitLinesSendNoText(t *testing.T) {
	c := newContainer(t)
	c.raw(rows(c.now, "stderr", strings.Repeat("x", 9000)) + rows(c.now, "stderr", "hunter2 [ERROR] tail\nERROR whole\nINFO\n"))
	c.want("container_logs error", "ERROR whole")
	c = newContainer(t)
	c.raw(rows(c.now, "stderr", "ERROR password=\"hun") + rows(c.now, "stdout", "ERROR other\n") + rows(c.now, "stderr", "ter2 [ERROR] tail\nINFO\n"))
	c.want(`ERROR password="…`, "ERROR other", "container_logs error")
}

func TestPendingMemoryIsBounded(t *testing.T) {
	c := newContainer(t)
	c.stderr("ERROR " + strings.Repeat("a b ", 1000) + "\nTraceback (most recent call last):\n" + strings.Repeat("  File \"/app/a.py\", line 1, in f\n    "+strings.Repeat("y", 500)+"\n", 30))
	c.poll()
	p := c.tail.pending
	if p == nil || len(p.log.Message) > maxText || len(p.app.file)+len(p.last.file)+len(p.app.function)+len(p.last.function) > 4*maxRaw || p.calls.size > maxFrames || len(p.calls.calls) > 100 {
		t.Fatalf("unbounded: %+v", p)
	}
}

func TestCleanFallsBackToTheCode(t *testing.T) {
	good := Text{Message: "ERROR failed", Exception: "a.B", Detail: "why", File: "a/b.py", Line: 3, Function: "f", Trace: chainTrace}
	base := Log{At: 5, Source: "container_logs", Code: "error", Text: good}
	if base.Clean() != base || base.Body() != "ERROR failed | a.B: why at a/b.py:3 in f" {
		t.Fatalf("changed valid text: %+v", base.Clean())
	}
	attrs := map[string]string{"line": "9", "detail": "old", "stack": "shop"}
	base.Put(attrs)
	if back := LogFrom(attrs); back.Text != good || attrs["stack"] != "shop" {
		t.Fatalf("record form: %+v", back)
	}
	for name, change := range map[string]func(*Log){
		"long":       func(l *Log) { l.Message = strings.Repeat("x", maxText+1) },
		"newline":    func(l *Log) { l.Message = "a\nb" },
		"escape":     func(l *Log) { l.Detail = "a\x1b[31mb" },
		"utf-8":      func(l *Log) { l.Message = "a\xff" },
		"type":       func(l *Log) { l.Exception = "not a type" },
		"path":       func(l *Log) { l.File = "a\"b.py" },
		"function":   func(l *Log) { l.Function = "f()" },
		"line":       func(l *Log) { l.Line = -1 },
		"trace":      func(l *Log) { l.Trace += "\n    raise ValueError(password)" },
		"trace path": func(l *Log) { l.Trace = tracebackStart + "\n  File \"/a?b=c.py\", line 1, in f\nE" },
		"trace line": func(l *Log) { l.Trace = tracebackStart + "\n  File \"a.py\", line 0, in f\nE" },
		"long trace": func(l *Log) { l.Trace = strings.Repeat("a\n", MaxTrace) },
		"only trace": func(l *Log) { l.Exception, l.Detail = "", "" },
		"no message": func(l *Log) { l.Message = "" },
		"kernel":     func(l *Log) { l.Source, l.Code = "kernel", "host_oom" },
	} {
		l := base
		change(&l)
		got := l.Clean()
		if got.Text != (Text{}) || got.At != 5 || !got.Valid() || got.Body() != l.Source+" "+l.Code {
			t.Errorf("%s: %+v", name, got)
		}
	}
	unmasked := base
	unmasked.Message, unmasked.Detail = "mail jo@example.com", "password=abc"
	unmasked.Trace = tracebackStart + "\n  File \"/home/jo/a.py\", line 1, in f\nE: password=abc"
	if got := unmasked.Clean(); got.Message != "mail …" || got.Detail != "password=…" || got.Trace != tracebackStart+"\n  File \"/home/…/a.py\", line 1, in f\nE: password=…" {
		t.Errorf("not masked again: %+v", got)
	}
}

// 32 KiB is the most one poll reads, whatever the container writes.
func BenchmarkPollNoisyTracebacks(b *testing.B) {
	fs := Files{root: b.TempDir()}
	path := filepath.Join(fs.root, "var/lib/docker/containers", id, id+"-json.log")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		b.Fatal(err)
	}
	// Ten seconds at 30 errors a second.
	if err := os.WriteFile(path, []byte(strings.Repeat(rows(now, "stderr", chain), 300)), 0600); err != nil {
		b.Fatal(err)
	}
	var tail Tail
	fs.Poll(&tail, id, task, nil, now)
	size := tail.offset
	n := 0
	b.ReportAllocs()
	for b.Loop() {
		tail.offset = 0
		logs, _ := fs.Poll(&tail, id, task, nil, now)
		n = len(logs)
	}
	b.ReportMetric(float64(n), "errors/poll")
	if tail.offset != size {
		b.Fatal(fmt.Sprint("did not catch up: ", tail.offset))
	}
}

// Whatever a container prints, a sent error is valid, clean and stable.
func FuzzTraceback(f *testing.F) {
	f.Add(chain)
	f.Add("ERROR a\n" + tracebackStart + "\n  File \"/usr/lib64/python3.12/a.py\", line 7, in f\n  [Previous line repeated 9 more times]\n  File \"<frozen a>\", line 1, in b\nE: x=1\n" + cause + "\n" + tracebackStart + "\n  File \"b\", line 1\nF\n")
	f.Add("[ERROR] a\n" + tracebackStart + "\n  File \"\\\", line 0\nA\n\x1b[0m\n" + handling + "\n")
	f.Fuzz(func(t *testing.T, text string) {
		var p *pending
		for line := range strings.SplitSeq(text, "\n") {
			if p != nil && p.follow(line, strings.HasPrefix(line, "ERROR ")) {
				continue
			}
			if p != nil {
				if l := p.done(); l != l.Clean() || !l.Valid() || l.Message == "" && l.Text != (Text{}) {
					t.Fatalf("unclean %+v", l)
				}
			}
			p = newPending(1, "container_logs", "error", "stderr", line, true)
		}
	})
}
