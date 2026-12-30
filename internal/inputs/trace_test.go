package inputs

import (
	"fmt"
	"strings"
	"testing"
)

func traceOf(t *testing.T, text string) string {
	t.Helper()
	c := newContainer(t)
	c.stderr("ERROR failed\n" + text + "INFO end\n")
	logs, _ := c.poll()
	if len(logs) != 1 {
		t.Fatalf("%d errors", len(logs))
	}
	if logs[0] != logs[0].Clean() || len(logs[0].Trace) > MaxTrace {
		t.Fatalf("not clean or too long: %d", len(logs[0].Trace))
	}
	return logs[0].Trace
}

func TestCallPathKeepsOnlyCalls(t *testing.T) {
	got := traceOf(t, `Traceback (most recent call last):
  File "/usr/local/lib/python3.12/site-packages/celery/app/trace.py", line 453, in trace_task
    R = retval = fun(*args, **kwargs)
                 ^^^^^^^^^^^^^^^^^^^^
  File "/app/ports/tasks.py", line 22, in refresh
    client.get(url, headers={"X-Key": "hunter2"})
  File "/app/ports/tasks.py", line 30, in <lambda>
  [Previous line repeated 993 more times]
  File "/usr/lib64/python3.12/json/decoder.py", line 355, in raw_decode
  File "<frozen importlib._bootstrap>", line 1331, in _find_and_load
  File "<string>", line 1, in <module>
  File "/app/bad"
  File "/app/what?.py", line 9, in f(x)
  File "/app/bad.json", line 3
    {hunter2
ports.errors.Bad: no reply for jo@example.com
second line with hunter2
`)
	want := `Traceback (most recent call last):
  File "/site-packages/celery/app/trace.py", line 453, in trace_task
  File "ports/tasks.py", line 22, in refresh
  File "ports/tasks.py", line 30, in <lambda>
  [Previous line repeated 993 more times]
  File "/lib/python3.12/json/decoder.py", line 355, in raw_decode
  File "…", line 9, in …
  File "bad.json", line 3
ports.errors.Bad: no reply for …`
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	// Without an exception or a call there is nothing to show.
	for _, text := range []string{"Traceback (most recent call last):\nKeyError: 'x'\n", "Traceback (most recent call last):\n  File \"/app/a.py\", line 1, in f\n"} {
		if got := traceOf(t, text); got != "" {
			t.Errorf("%q", got)
		}
	}
}

func calls(n int, dir string) string {
	var b strings.Builder
	b.WriteString("Traceback (most recent call last):\n")
	for i := range n {
		fmt.Fprintf(&b, "  File \"/app/%s/mod.py\", line %d, in f\n", dir, i+1)
	}
	return b.String()
}

func TestDeepCallPathLosesItsMiddle(t *testing.T) {
	got := strings.Split(traceOf(t, calls(200, strings.Repeat("deep/", 12))+"ValueError: end\n"), "\n")
	n := len(got)
	if !strings.HasSuffix(got[1], "line 1, in f") || !strings.HasSuffix(got[5], "line 5, in f") || !strings.HasPrefix(got[6], "  [… ") || !strings.HasSuffix(got[6], " calls left out]") {
		t.Fatalf("outermost calls: %q", got[:8])
	}
	if !strings.HasSuffix(got[n-2], "line 200, in f") || got[n-1] != "ValueError: end" || n < 50 {
		t.Fatalf("innermost calls: %q", got[n-3:])
	}
	var left int
	if fmt.Sscanf(got[6], "  [… %d calls left out]", &left); left+n-3 != 200 {
		t.Fatalf("%d left out of %d lines", left, n)
	}
}

func TestLongChainKeepsItsFirstCauseAndItsEnd(t *testing.T) {
	var b strings.Builder
	for i := range 7 {
		b.WriteString(calls(20, fmt.Sprintf("m%d/%s", i, strings.Repeat("deep/", 8))) + fmt.Sprintf("E%d: why\n\n", i))
		b.WriteString([]string{handled, caused}[i%2] + "\n\n")
	}
	got := traceOf(t, b.String()+calls(20, "last")+"ValueError: end\n")
	first, last := strings.Index(got, "\nE0: why\n\n"+handled+"\n\n"), strings.Index(got, " exceptions left out]\n\nTraceback")
	if first < 0 || last < first || strings.Contains(got, "E4") || strings.Count(got, `File "last/mod.py"`) != 20 || !strings.HasSuffix(got, "\nValueError: end") {
		t.Fatalf("wrong end of the chain left out:\n%s", got)
	}
}
