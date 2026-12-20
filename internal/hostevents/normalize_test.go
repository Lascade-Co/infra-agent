package hostevents

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var when = time.Unix(1782900000, 0).UTC()
var approved = WorkloadSelector{"shop/web"}
var cid = strings.Repeat("a", 64)

func raw(action, task string, at time.Time) string {
	return fmt.Sprintf(`{"Type":"container","Action":%q,"Actor":{"ID":%q,"Attributes":{"com.docker.stack.namespace":"shop","com.docker.swarm.service.name":"shop_web","com.docker.swarm.task.id":%[3]q,"com.docker.swarm.task.name":"shop_web.1.%[3]s","name":"SECRET","image":"SECRET","exitCode":"137","signal":"15"}},"timeNano":%d}`+"\n", action, cid, task, at.UnixNano())
}

func runBatch(t *testing.T, path string, now time.Time, rows string) []HostEvent {
	t.Helper()
	var got []HostEvent
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	src := EventSource{Selector: approved, CursorPath: path, Now: func() time.Time { return now }, Open: func(context.Context, time.Time) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(rows)), nil
	}, wait: func(context.Context) { cancel() }}
	err := Collect(ctx, src, func(e HostEvent) error { got = append(got, e); return nil })
	if err != nil {
		t.Fatal(err)
	}
	return got
}
func TestNormalizesFatalLifecycle(t *testing.T) {
	rows := raw("health_status: unhealthy", "task1", when.Add(-2*time.Second)) + raw("oom", "task1", when.Add(-time.Second)) + raw("die", "task1", when)
	events := runBatch(t, filepath.Join(t.TempDir(), "cursor"), when, rows)
	if len(events) != 1 {
		t.Fatalf("expected one loss: %+v", events)
	}
	got := events[0]
	if got.Deaths != 1 || !got.OOM {
		t.Fatalf("wrong diagnosis: %+v", got)
	}
	if !got.Gap || got.At != when.UnixMilli() || got.TaskID != "task1" {
		t.Fatalf("missing gap, identity or event time: %+v", got)
	}
	b, _ := json.Marshal(got)
	if string(b) != `{"signal":"container_restart","active":true,"workload":"shop/web","taskId":"task1","exitCode":137,"oom":true}` {
		t.Fatalf("unsafe payload %s", b)
	}
	events = runBatch(t, filepath.Join(t.TempDir(), "cursor"), when, raw("die", "task2", when))
	if len(events) != 1 {
		t.Fatal("missing loss")
	}
	b, _ = json.Marshal(events[0])
	if bytes.Contains(b, []byte("oom")) {
		t.Fatal("exit code alone cannot diagnose OOM")
	}
}
func TestFiltersUnrelatedContainers(t *testing.T) {
	event := raw("die", "task1", when)
	for _, v := range []string{`{"Type":"container","Action":"die"}`, strings.Replace(event, "shop_web", "shop_worker", 1), strings.Replace(event, "shop_web", "web", 1), strings.Replace(event, `"shop"`, `"other"`, 1), strings.Replace(event, "task1", "../x", 1), strings.Replace(event, cid, "../x", 1), strings.Replace(event, "container", "service", 1)} {
		if e, ok, _ := NormalizeDockerEvent([]byte(v), approved); ok || e != nil {
			t.Fatalf("accepted unrelated task %+v", e)
		}
	}
	if _, ok, err := NormalizeDockerEvent(bytes.Repeat([]byte("x"), 65537), approved); ok || err == nil {
		t.Fatal("oversize")
	}
	if e, ok, _ := NormalizeDockerEvent([]byte(event), WorkloadSelector{"*"}); ok || e != nil {
		t.Fatal("wildcard")
	}
}
func TestGracefulShutdownBeyondOneMinute(t *testing.T) {
	kill := raw("kill", "task1", when.Add(-65*time.Second))
	forced := strings.Replace(raw("kill", "task1", when.Add(-time.Second)), `"signal":"15"`, `"signal":"9"`, 1)
	terminal := forced + raw("die", "task1", when) + raw("stop", "task1", when)
	for _, action := range []string{"", "oom", "health_status: unhealthy"} {
		t.Run("evidence_"+action, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "cursor")
			runBatch(t, path, when.Add(-65*time.Second), kill)
			rows := terminal
			if action != "" {
				rows = raw(action, "task1", when.Add(-2*time.Second)) + rows
			}
			got := runBatch(t, path, when, rows)
			if action == "" && len(got) != 0 {
				t.Fatalf("long grace escalated to crash: %+v", got)
			}
			if action != "" && (len(got) != 1 || got[0].OOM != (action == "oom")) {
				t.Fatalf("suppressed genuine failure: %+v", got)
			}
		})
	}
}

func TestOldWorkerOOMDoesNotConvertPlannedRetirement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cursor")
	rows := raw("oom", "task1", when.Add(-3*time.Minute)) + raw("kill", "task1", when.Add(-65*time.Second)) + raw("die", "task1", when)
	if got := runBatch(t, path, when, rows); len(got) != 0 {
		t.Fatal("stale worker OOM overrode a later planned retirement")
	}
}
func TestPlannedReplacement(t *testing.T) {
	stop := raw("kill", "task1", when.Add(-time.Second))
	die := raw("die", "task1", when)
	for _, rows := range []string{stop + die, stop + strings.Replace(die, "137", "143", 1), strings.Replace(die, "137", "0", 1), raw("restart", "task1", when)} {
		if got := runBatch(t, filepath.Join(t.TempDir(), "cursor"), when, rows); len(got) != 0 {
			t.Fatalf("planned stop became crash: %+v", got)
		}
	}
	if got := runBatch(t, filepath.Join(t.TempDir(), "cursor"), when, raw("health_status: unhealthy", "task1", when.Add(-2*time.Second))+stop+die); len(got) != 1 {
		t.Fatal("unhealthy task was not a planned replacement")
	}
}
func TestTaskPressureRetiresAfterLoss(t *testing.T) {
	cfg := publicConfig(t)
	for _, planned := range []bool{true, false} {
		path := filepath.Join(t.TempDir(), "cursor")
		var c cursor
		var events []HostEvent
		sink := func(e HostEvent) error { events = append(events, e); return nil }
		high := 95.0
		p := HostEvent{At: when.Add(-time.Second).UnixMilli(), Workload: "shop/web", TaskID: "task1", Signal: "memory_high", Active: true, MemoryPct: &high}
		if err := c.apply(p, sink); err != nil {
			t.Fatal(err)
		}
		p.TaskID = "task2"
		if err := c.apply(p, sink); err != nil {
			t.Fatal(err)
		}
		if err := c.save(path); err != nil {
			t.Fatal(err)
		}
		rows := raw("die", "task1", when)
		if planned {
			rows = strings.Replace(rows, "137", "0", 1)
		}
		got := runBatch(t, path, when, rows)
		if len(events) != 2 || len(got) == 0 || (!planned && (len(got) != 2 || got[0].Signal != "container_restart")) || planned && len(got) != 1 {
			t.Fatalf("incorrect overlaps: %+v %+v", events, got)
		}
		last := got[len(got)-1]
		if last.Signal != "memory_high" || last.Active || last.TaskID != "task1" || last.MemoryPct != nil {
			t.Fatalf("retirement invented a reading or cleared another task: %+v", last)
		}
		if _, err := Observation(cfg, last); err != nil {
			t.Fatal(err)
		}
		id := func(e HostEvent) string {
			b, err := Observation(cfg, e)
			if err != nil {
				t.Fatal(err)
			}
			var w struct{ ID string }
			if json.Unmarshal(b, &w) != nil || w.ID == "" {
				t.Fatal("missing id")
			}
			return w.ID
		}
		a := id(p)
		if a != id(p) {
			t.Fatal("retry")
		}
		p.At++
		if a == id(p) {
			t.Fatal("recurrence collapsed")
		}
	}
}

func TestRecoveryNeedsMatchingConfirmedSlot(t *testing.T) {
	var c cursor
	var got []HostEvent
	accept := func(row string, confirmed bool) {
		e, ok, err := NormalizeDockerEvent([]byte(row), approved)
		if !ok || err != nil {
			t.Fatal("invalid fixture")
		}
		e.unconfirmed = !confirmed
		if err := c.apply(*e, func(h HostEvent) error { got = append(got, h); return nil }); err != nil {
			t.Fatal(err)
		}
	}
	accept(raw("die", "old", when), true)
	successor := raw("start", "new", when.Add(time.Second))
	accept(strings.Replace(successor, "shop_web.1.new", "shop_web.2.new", 1), true)
	accept(successor, false)
	if len(got) != 1 {
		t.Fatalf("other slot or missing telemetry reported recovery: %+v", got)
	}
	accept(raw("health_status: healthy", "new", when.Add(2*time.Second)), true)
	if len(got) != 2 || got[1].Active || got[1].TaskID != "old" {
		t.Fatalf("clear must address old task: %+v", got)
	}
}

func TestRestartLoopAndRecovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cursor")
	for i, offset := range []time.Duration{-61 * time.Minute, -59 * time.Minute, -time.Minute, 0} {
		at := when.Add(offset)
		got := runBatch(t, path, at, raw("die", fmt.Sprintf("task%d", i), at))
		if len(got) != 1 || got[0].RestartLoop != (i == 3) {
			t.Fatalf("loss %d: %+v", i, got)
		}
	}
	got := runBatch(t, path, when.Add(time.Second), raw("start", "task4", when.Add(time.Second)))
	if len(got) != 4 {
		t.Fatalf("missing recoveries %+v", got)
	}
	for i, e := range got {
		if e.Active || e.Deaths != 0 || e.TaskID != fmt.Sprintf("task%d", i) {
			t.Fatalf("wrong recovery %+v", e)
		}
	}
}
