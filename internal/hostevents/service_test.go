package hostevents

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"infra-agent/internal/config"
	"infra-agent/internal/inputs"
)

func publicConfig(t *testing.T) *config.RuntimeConfig {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	b, err := os.ReadFile("../../testdata/config/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return when }
	if _, err = config.Load(path, clock); err == nil {
		t.Fatal("missing credentials not rejected")
	}
	cfg, err := config.LoadPublic(path, clock)
	if err != nil || cfg.NodeToken != "" || len(cfg.Workloads) != 2 {
		t.Fatalf("helper config: %v", err)
	}
	if err = os.WriteFile(path, bytes.ReplaceAll(b, []byte("shop/web"), []byte("other/worker")), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = config.LoadPublic(path, clock); err == nil {
		t.Fatal("ignored hash")
	}
	return cfg
}
func TestPrivateChannelAndWire(t *testing.T) {
	cfg := publicConfig(t)
	e := HostEvent{Signal: "container_restart", Active: true, Workload: "shop/web", TaskID: "task1", At: when.UnixMilli(), Gap: true, Deaths: 1}
	var buf bytes.Buffer
	if err := writeFrame(&buf, cfg, Frame{At: e.At, Event: &e, Gap: true}); err != nil {
		t.Fatal(err)
	}
	var got []Frame
	consume := func(f Frame) { got = append(got, f) }
	data := buf.String()
	if err := readFrames(&buf, cfg, consume); err != io.EOF || len(got) != 1 || got[0].Event.At != when.UnixMilli() || !got[0].Gap {
		t.Fatalf("handoff %v %+v", err, got)
	}
	a, err := Observation(cfg, *got[0].Event)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Observation(cfg, e)
	if !bytes.Equal(a, b) {
		t.Fatal("retry id unstable")
	}
	var wire map[string]any
	if json.Unmarshal(a, &wire) != nil || len(wire) != 7 || wire["v"] != float64(1) || wire["kind"] != "host" || wire["at"] != float64(when.UnixMilli()) || wire["node"] != cfg.Node || wire["service"] != cfg.Service || len(wire["payload"].(map[string]any)) != 4 {
		t.Fatalf("invalid observation: %s", a)
	}
	for _, bad := range []string{strings.Replace(data, `"active":true,`, "", 1), strings.Replace(data, `"active":true`, `"active":null`, 1), strings.Replace(data, "shop/web", "other/web", 1), strings.Replace(data, "container_restart", "request_stalled", 1), strings.Replace(data, "task1", "private/value", 1), strings.Replace(data, cfg.ConfigHash, strings.Repeat("0", 64), 1), strings.Replace(data, "{", `{"credentials":"SECRET",`, 1), strings.Repeat("x", 65537)} {
		if readFrames(strings.NewReader(bad), cfg, consume) == io.EOF || len(got) != 1 {
			t.Fatal("unsafe local frame accepted")
		}
	}
}

type fakeFiles struct {
	usage   inputs.Usage
	missing bool
}

func (fs *fakeFiles) Discover() ([]string, error) { return []string{cid}, nil }
func (fs *fakeFiles) Usage(id string) (inputs.Usage, error) {
	if id != cid || fs.missing {
		return inputs.Usage{}, os.ErrNotExist
	}
	return fs.usage, nil
}
func (fs *fakeFiles) Poll(*inputs.Tail, string, inputs.Task, *inputs.Mount, time.Time) ([]inputs.Log, bool) {
	return nil, false
}

func (fs *fakeFiles) Flush(*inputs.Tail) []inputs.Log { return nil }

func offlineObserver(t *testing.T, out *bytes.Buffer) *observer {
	t.Helper()
	return &observer{cfg: publicConfig(t), files: &fakeFiles{missing: true}, out: out, state: &cursor{}, path: filepath.Join(t.TempDir(), "cursor"), api: engine(transport(func(*http.Request) (*http.Response, error) { return nil, os.ErrNotExist })), journal: func(context.Context, time.Time) ([]inputs.Fact, error) { return nil, nil }}
}
func frames(t *testing.T, o *observer, out *bytes.Buffer) []Frame {
	t.Helper()
	var results []Frame
	if err := readFrames(out, o.cfg, func(f Frame) { results = append(results, f) }); err != io.EOF {
		t.Fatalf("invalid private frame: %v", err)
	}
	return results
}
func TestRetryUnconfirmedSuccessor(t *testing.T) {
	var out bytes.Buffer
	o := offlineObserver(t, &out)
	for _, row := range []string{raw("die", "lost", when.Add(-time.Second)), raw("start", "replacement", when)} {
		e, ok, err := NormalizeDockerEvent([]byte(row), approved)
		if err != nil || !ok || !o.state.accept(e) {
			t.Fatal("fixture")
		}
		if err := o.enrich(t.Context(), e); err != nil {
			t.Fatal(err)
		}
		if err := o.state.apply(*e, o.emit); err != nil {
			t.Fatal(err)
		}
	}
	if got := frames(t, o, &out); len(got) != 1 || got[0].Event == nil || !got[0].Event.Active {
		t.Fatal("unconfirmed recovery")
	}
	if err := o.state.save(o.path); err != nil {
		t.Fatal(err)
	}
	saved, err := loadCursor(o.path)
	if err != nil {
		t.Fatal(err)
	}
	o.state = &saved
	status := "starting"
	o.api = engine(transport(func(*http.Request) (*http.Response, error) {
		doc := `{"Id":"` + cid + `","State":{"Running":true,"Health":{"Status":"` + status + `"}},"Config":{"Labels":{"com.docker.stack.namespace":"shop","com.docker.swarm.service.name":"shop_web","com.docker.swarm.task.id":"replacement","com.docker.swarm.task.name":"shop_web.1.replacement"}}}`
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(doc))}, nil
	}))
	var clears []HostEvent
	for i := 1; i <= 3; i++ {
		at := when.Add(time.Duration(i) * time.Minute)
		o.cfg.Now = func() time.Time { return at }
		if err := o.sample(t.Context(), at, true); err != nil {
			t.Fatal(err)
		}
		for _, f := range frames(t, o, &out) {
			if f.Event != nil {
				clears = append(clears, *f.Event)
			}
		}
		if i == 1 && len(clears) != 0 {
			t.Fatal("cleared on health starting")
		}
		status = "healthy"
	}
	if len(clears) != 1 || clears[0].TaskID != "lost" || clears[0].Active || clears[0].At != when.Add(2*time.Minute).UnixMilli() {
		t.Fatalf("expected one confirmed clear for lost task; got %+v", clears)
	}
	saved, err = loadCursor(o.path)
	if err != nil || !saved.Losses[0].Recovered {
		t.Fatal("clear not checkpointed")
	}
}

// Docker reports every stopped container that has a health check as unhealthy. Only its count of failed checks tells a
// deploy from a failure when the unhealthy event itself was missed.
func TestStoppedContainerIsNotUnhealthyByItself(t *testing.T) {
	kill, forced := raw("kill", "task1", when.Add(-10*time.Second)), strings.Replace(raw("kill", "task1", when.Add(-time.Second)), `"signal":"15"`, `"signal":"9"`, 1)
	clean := strings.Replace(raw("die", "task1", when), "137", "0", 1)
	for _, tc := range []struct {
		name, rows, health, check string
		losses                    int
	}{
		{"clean stop", kill + clean, `{"Status":"unhealthy","FailingStreak":0}`, `{"Retries":3}`, 0},
		{"stopped by force after the grace period", kill + forced + raw("die", "task1", when), `{"Status":"unhealthy","FailingStreak":0}`, `{"Retries":3}`, 0},
		{"one failed check is not unhealthy yet", kill + clean, `{"Status":"unhealthy","FailingStreak":2}`, `{"Retries":3}`, 0},
		{"replaced because its checks failed", kill + raw("die", "task1", when), `{"Status":"unhealthy","FailingStreak":3}`, `{"Retries":3}`, 1},
		{"fewer retries configured", kill + clean, `{"Status":"unhealthy","FailingStreak":2}`, `{"Retries":2}`, 1},
		{"default retries", kill + clean, `{"Status":"unhealthy","FailingStreak":3}`, `{}`, 1},
		{"crash with a passing check", raw("die", "task1", when), `{"Status":"unhealthy","FailingStreak":0}`, `{"Retries":3}`, 1},
		{"no health check", kill + clean, `null`, `null`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			o := offlineObserver(t, &out)
			doc := `{"Id":"` + cid + `","State":{"Running":false,"Health":` + tc.health + `},"Config":{"Healthcheck":` + tc.check + `,"Labels":{"com.docker.stack.namespace":"shop","com.docker.swarm.service.name":"shop_web","com.docker.swarm.task.id":"task1","com.docker.swarm.task.name":"shop_web.1.task1"}}}`
			o.api = engine(transport(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(doc))}, nil
			}))
			for row := range strings.SplitAfterSeq(tc.rows, "\n") {
				if row == "" {
					continue
				}
				e, ok, err := NormalizeDockerEvent([]byte(row), approved)
				if err != nil || !ok || !o.state.accept(e) {
					t.Fatalf("fixture %q: %v", row, err)
				}
				if err := o.enrich(t.Context(), e); err != nil {
					t.Fatal(err)
				}
				if err := o.state.apply(*e, o.emit); err != nil {
					t.Fatal(err)
				}
			}
			losses := 0
			for _, f := range frames(t, o, &out) {
				if f.Event != nil && f.Event.Signal == "container_restart" {
					losses++
				}
			}
			if losses != tc.losses || len(o.state.Losses) != tc.losses {
				t.Fatalf("got %d losses, want %d", losses, tc.losses)
			}
		})
	}
}

func TestDiagnosticsWithoutRestartAlerts(t *testing.T) {
	var out bytes.Buffer
	o := offlineObserver(t, &out)
	for _, key := range []string{"container_restart", "restart_loop"} {
		delete(o.cfg.Settings.Checks, key)
	}
	e, _, _ := NormalizeDockerEvent([]byte(raw("die", "task1", when)), approved)
	if err := o.state.apply(*e, o.emit); err != nil {
		t.Fatal(err)
	}
	got := frames(t, o, &out)
	if len(got) != 1 || got[0].Event == nil || !got[0].Event.Active {
		t.Fatal("local-only loss discarded")
	}
	if body, err := Observation(o.cfg, *got[0].Event); err != nil || len(body) != 0 {
		t.Fatal("disabled check sent or counted as drop")
	}
}
func TestServiceScopedLoopUsesResolvedThreshold(t *testing.T) {
	for _, tc := range []struct {
		name          string
		count, window int
		second, third bool
	}{{"pilot", 3, 60, false, true}, {"custom", 2, 5, true, true}, {"short", 2, 1, false, false}, {"higher", 4, 60, false, false}} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			o := offlineObserver(t, &out)
			o.cfg.Settings.Checks["restart_loop"] = config.Check{Enabled: true, Restarts: tc.count, WindowMinutes: tc.window}
			rows := raw("die", "a", when.Add(-4*time.Minute)) + raw("die", "b", when.Add(-2*time.Minute)) + strings.ReplaceAll(raw("die", "c", when), "shop_web", "shop_tasks")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			src := EventSource{Selector: o.cfg.Workloads, CursorPath: o.path, Now: o.cfg.Now, obs: o, Open: func(context.Context, time.Time) (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader(rows)), nil
			}, wait: func(context.Context) { cancel() }}
			if err := Collect(ctx, src, o.emit); err != nil {
				t.Fatal(err)
			}
			var got []bool
			for _, f := range frames(t, o, &out) {
				if f.Event != nil {
					got = append(got, f.RestartLoop)
				}
			}
			if len(got) != 3 || got[0] || got[1] != tc.second || got[2] != tc.third {
				t.Fatalf("loop flags %+v", got)
			}
		})
	}
}

type replicaFiles struct {
	fakeFiles
	offsets    map[*inputs.Tail]int
	generation int
}

func (fs *replicaFiles) Poll(tail *inputs.Tail, id string, _ inputs.Task, m *inputs.Mount, at time.Time) ([]inputs.Log, bool) {
	prev, seen := fs.offsets[tail]
	fs.offsets[tail] = fs.generation
	if !seen || prev == fs.generation {
		return nil, false
	}
	if m != nil {
		return []inputs.Log{{Source: "gunicorn_logs", Code: "worker_timeout", At: at.UnixMilli()}}, false
	}
	if id == cid && fs.generation == 2 {
		return []inputs.Log{{Source: "container_logs", Code: "error", At: at.UnixMilli()}}, false
	}
	return nil, false
}
func TestSharedTailAndFinalDrain(t *testing.T) {
	var out bytes.Buffer
	o := offlineObserver(t, &out)
	fs := &replicaFiles{offsets: map[*inputs.Tail]int{}}
	o.files = fs
	mount := inputs.Mount{Type: "volume", Driver: "local", Name: "shop_gunicorn_logs", Source: "/var/lib/docker/volumes/shop_gunicorn_logs/_data", Destination: "/var/log/gunicorn"}
	for _, id := range []string{cid, strings.Repeat("b", 64)} {
		o.track(id, &tracked{window: inputs.Window{Task: inputs.Task{Workload: "shop/web", TaskID: id[:1]}}, mount: &mount})
	}
	for i := 0; i < 2; i++ {
		fs.generation = i
		if err := o.sample(t.Context(), when, false); err != nil {
			t.Fatal(err)
		}
	}
	shared := 0
	for _, f := range frames(t, o, &out) {
		if f.Log != nil && f.Log.Source == "gunicorn_logs" {
			shared++
			if f.Stack != "shop" || f.Evidence != nil {
				t.Error("shared log must identify only its stack")
			}
		}
	}
	if shared != 1 {
		t.Errorf("shared line delivered %d times", shared)
	}
	fs.generation = 2
	e, _, _ := NormalizeDockerEvent([]byte(raw("die", "a", when)), approved)
	if err := o.enrich(t.Context(), e); err != nil {
		t.Fatal(err)
	}
	container, shared := 0, 0
	for _, f := range frames(t, o, &out) {
		if f.Log == nil {
			continue
		}
		if f.Log.Source == "container_logs" && f.Evidence != nil && f.Evidence.TaskID == "a" {
			container++
		}
		if f.Log.Source == "gunicorn_logs" {
			shared++
		}
	}
	if shared != 1 || container != 1 {
		t.Fatalf("final lines missing: shared=%d container=%d", shared, container)
	}
}

type vanishedFiles struct{ fakeFiles }

func (*vanishedFiles) Discover() ([]string, error) { return nil, nil }

func kernelFact(id string, at time.Time) inputs.Fact {
	return inputs.Fact{Log: inputs.Log{Source: "kernel", Code: "kernel_oom", At: at.UnixMilli()}, Container: id}
}

func TestDelayedKernelOOMAfterRetirement(t *testing.T) {
	for _, scenario := range []string{"empty_death", "failed_death", "discovery"} {
		t.Run(scenario, func(t *testing.T) {
			var out bytes.Buffer
			o := offlineObserver(t, &out)
			o.files = &vanishedFiles{}
			at := when
			o.cfg.Now = func() time.Time { return at }
			task := inputs.Task{Workload: "shop/web", TaskID: "task1", Deployed: when.Add(-20 * time.Second).UnixMilli()}
			o.track(cid, &tracked{window: inputs.Window{Task: task}})
			if scenario != "discovery" {
				o.journal = func(context.Context, time.Time) ([]inputs.Fact, error) {
					if scenario == "failed_death" {
						return nil, os.ErrPermission
					}
					return nil, nil
				}
				e, _, _ := NormalizeDockerEvent([]byte(raw("die", "task1", when)), approved)
				if err := o.enrich(t.Context(), e); err != nil || e.OOM {
					t.Fatal("invented an immediate diagnosis")
				}
				at = when.Add(10 * time.Second)
			}
			victim := kernelFact(cid, when.Add(-time.Second))
			other := strings.Repeat("b", 64)
			var logs []Frame
			for i := 0; i < 4; i++ {
				o.journal = func(context.Context, time.Time) ([]inputs.Fact, error) {
					if i == 2 {
						return nil, nil
					} // An empty overlap must not discard dedup state.
					facts := []inputs.Fact{victim, kernelFact(other, when.Add(-time.Second)), kernelFact(cid, when.Add(-30*time.Second))}
					if at.After(when) {
						facts = append(facts, kernelFact(cid, when.Add(time.Second)))
					}
					return facts, nil
				}
				if err := o.sample(t.Context(), at, scenario == "discovery"); err != nil {
					t.Fatal(err)
				}
				if strings.Contains(out.String(), cid) || strings.Contains(out.String(), other) {
					t.Fatal("leaked private victim identity")
				}
				for _, f := range frames(t, o, &out) {
					if f.Event != nil {
						t.Fatal("late evidence triggered a second observation")
					}
					if f.Log != nil {
						logs = append(logs, f)
					}
				}
				if len(logs) != 1 || logs[0].At != victim.At || logs[0].Log.Code != "kernel_oom" || logs[0].Evidence == nil || logs[0].Evidence.TaskID != "task1" || logs[0].Evidence.Workload != "shop/web" || !logs[0].Evidence.Gap {
					t.Fatalf("poll %d: expected one task-scoped pre-death OOM, got %+v", i, logs)
				}
				at = at.Add(10 * time.Second)
			}
		})
	}
}

func TestRetiredVictimBoundAndExpiry(t *testing.T) {
	var out bytes.Buffer
	o := offlineObserver(t, &out)
	at := when
	o.cfg.Now = func() time.Time { return at }
	for i := 0; i < 129; i++ {
		at = when.Add(time.Duration(i) * time.Millisecond)
		id := fmt.Sprintf("%064x", i)
		name := fmt.Sprintf("task%d", i)
		o.track(id, &tracked{window: inputs.Window{Task: inputs.Task{Workload: "shop/web", TaskID: name}}})
		e, _, _ := NormalizeDockerEvent([]byte(strings.Replace(raw("die", name, at), cid, id, 1)), approved)
		if err := o.enrich(t.Context(), e); err != nil {
			t.Fatal(err)
		}
	}
	o.journal = func(context.Context, time.Time) ([]inputs.Fact, error) {
		return []inputs.Fact{kernelFact(fmt.Sprintf("%064x", 0), when), kernelFact(fmt.Sprintf("%064x", 128), when)}, nil
	}
	if err := o.journalEvidence(t.Context(), at, nil); err != nil {
		t.Fatal(err)
	}
	got := frames(t, o, &out)
	if len(got) != 1 || got[0].Evidence == nil || got[0].Evidence.TaskID != "task128" {
		t.Fatalf("wanted only newest victim, got %+v", got)
	}
	at = when.Add(61 * time.Second)
	o.journal = func(context.Context, time.Time) ([]inputs.Fact, error) {
		return []inputs.Fact{kernelFact(fmt.Sprintf("%064x", 128), when.Add(time.Millisecond))}, nil
	}
	if err := o.journalEvidence(t.Context(), at, nil); err != nil || out.Len() != 0 {
		t.Fatal("expired victim survived journal overlap")
	}
}

func TestJournalOnDeathAndUnrelatedVictims(t *testing.T) {
	var out bytes.Buffer
	o := offlineObserver(t, &out)
	o.track(cid, &tracked{window: inputs.Window{Task: inputs.Task{Workload: "shop/web", TaskID: "task1"}}})
	other := strings.Repeat("b", 64)
	o.journal = func(context.Context, time.Time) ([]inputs.Fact, error) {
		var facts []inputs.Fact
		for i, pair := range [][2]string{{"kernel_oom", cid}, {"host_oom", other}, {"kernel_oom", other}, {"host_oom", ""}} {
			facts = append(facts, inputs.Fact{Log: inputs.Log{Source: "kernel", Code: pair[0], At: when.UnixMilli() - int64(i)}, Container: pair[1]})
		}
		return facts, nil
	}
	e, _, _ := NormalizeDockerEvent([]byte(raw("die", "task1", when)), approved)
	if err := o.enrich(t.Context(), e); err != nil {
		t.Fatal(err)
	}
	if !e.OOM {
		t.Fatal("selected kernel victim not correlated")
	}
	if err := o.sample(t.Context(), when, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), other) {
		t.Fatal("leaked unrelated identity")
	}
	scoped, host := 0, 0
	for _, f := range frames(t, o, &out) {
		if f.Log == nil {
			continue
		}
		if f.Log.Code == "host_oom" && f.Evidence == nil {
			host++
		} else if f.Log.Code == "kernel_oom" && f.Evidence != nil && f.Evidence.TaskID == "task1" {
			scoped++
		} else {
			t.Fatalf("wrong OOM attribution: %+v", f)
		}
	}
	if scoped != 1 || host != 2 {
		t.Fatalf("lost or duplicated OOM evidence: scoped=%d host=%d", scoped, host)
	}
}

func TestRealPressureFramesAndGaps(t *testing.T) {
	cfg := publicConfig(t)
	at := when
	cfg.Now = func() time.Time { return at }
	fs := &fakeFiles{usage: inputs.Usage{Current: 90, Limit: 100}}
	var out bytes.Buffer
	obs := observer{cfg: cfg, files: fs, out: &out, journal: func(context.Context, time.Time) ([]inputs.Fact, error) { return nil, nil }, state: &cursor{}, path: filepath.Join(t.TempDir(), "cursor")}
	obs.track(cid, &tracked{window: inputs.Window{Task: inputs.Task{TaskID: "task1", Workload: "shop/web"}}})
	var events []HostEvent
	step := func() {
		t.Helper()
		if err := obs.sample(t.Context(), at, true); err != nil {
			t.Fatal(err)
		}
		if err := readFrames(&out, cfg, func(f Frame) {
			if f.Event != nil {
				events = append(events, *f.Event)
			}
		}); err != io.EOF {
			t.Fatal(err)
		}
		at = at.Add(10 * time.Second)
	}
	for range 31 {
		step()
	}
	if len(events) != 1 || events[0].Signal != "memory_high" || !events[0].Active || events[0].TaskID != "task1" {
		t.Fatalf("pressure frames: %+v", events)
	}
	fs.missing = true
	step()
	if len(events) != 1 {
		t.Fatal("data gap reported recovery")
	}
	// A fresh low reading must also clear persisted pressure after a restart.
	saved, err := loadCursor(obs.path)
	if err != nil {
		t.Fatal(err)
	}
	obs.state = &saved
	obs.tasks[cid].window = inputs.Window{Task: inputs.Task{TaskID: "task1", Workload: "shop/web"}}
	fs.missing = false
	fs.usage.Current = 89
	step()
	if len(events) != 2 || events[1].Active || events[1].Signal != "memory_high" || events[1].TaskID != "task1" {
		t.Fatal("missing clear")
	}
}

func TestInspectSanitizesAndMissingJournalDegrades(t *testing.T) {
	cfg := publicConfig(t)
	doc := `{"Id":"` + cid + `","Image":"sha256:` + cid + `","Created":"2026-06-29T01:00:00Z","Config":{"Env":["SECRET"],"Labels":{"com.docker.stack.namespace":"shop","com.docker.swarm.service.name":"shop_web","com.docker.swarm.task.id":"task1","other":"SECRET"}},"State":{"OOMKilled":true,"Running":false},"Mounts":[]}`
	api := engine(transport(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(doc))}, nil
	}))
	var out bytes.Buffer
	obs := observer{cfg: cfg, api: api, out: &out, journal: func(context.Context, time.Time) ([]inputs.Fact, error) { return nil, os.ErrPermission }}
	e, ok, err := NormalizeDockerEvent([]byte(raw("die", "task1", when)), approved)
	if err != nil || !ok {
		t.Fatal("unselected")
	}
	if err := obs.enrich(t.Context(), e); err != nil {
		t.Fatal(err)
	}
	if !e.OOM || e.Release != "sha256:"+cid || !e.Gap {
		t.Fatalf("missing typed inspect evidence: %+v", e)
	}
	if err := obs.emit(*e); err != nil || strings.Contains(out.String(), "SECRET") {
		t.Fatal("raw inspect reached channel")
	}
	doc = strings.Replace(doc, "shop_web", "shop_wrong", 1)
	e, _, _ = NormalizeDockerEvent([]byte(raw("die", "task1", when)), approved)
	if err := obs.enrich(t.Context(), e); err != nil {
		t.Fatal(err)
	}
	if e.OOM || e.Release != "" {
		t.Fatal("metadata from unrelated task")
	}
	var state cursor
	out.Reset()
	if err := state.apply(*e, obs.emit); err != nil || out.Len() != 0 {
		t.Fatal("conflicting labels must fail closed, not report a crash")
	}
	if err := obs.sample(t.Context(), when, false); err != nil && !errors.Is(err, os.ErrPermission) {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"degraded":true`) {
		t.Fatal("journal failure not exposed")
	}
}

// The agent masks and checks the helper's text again. Bad text costs only the
// text: the frame, and the error it carries, survive.
func TestLogTextIsNotTrusted(t *testing.T) {
	cfg := publicConfig(t)
	send := func(text inputs.Text) inputs.Log {
		t.Helper()
		l := inputs.Log{At: when.UnixMilli(), Source: "gunicorn_logs", Code: "error", Text: text}
		var buf bytes.Buffer
		if err := writeFrame(&buf, cfg, Frame{At: l.At, Log: &l, Stack: "shop"}); err != nil {
			t.Fatal(err)
		}
		var got []Frame
		if err := readFrames(&buf, cfg, func(f Frame) { got = append(got, f) }); err != io.EOF || len(got) != 1 || got[0].Log.Code != "error" || got[0].Log.At != l.At {
			t.Fatalf("lost error: %v %+v", err, got)
		}
		return *got[0].Log
	}
	good := inputs.Text{Message: "[ERROR] <a> & 'b' …", Exception: "KeyError", Detail: "'x'", File: "a.py", Line: 1, Function: "<module>",
		Trace: "Traceback (most recent call last):\n  File \"a.py\", line 1, in <module>\nKeyError: 'x'"}
	if got := send(good); got.Text != good {
		t.Fatalf("changed: %+v", got)
	}
	if got := send(inputs.Text{Message: "mail jo@example.com", Exception: "KeyError"}); got.Message != "mail …" || got.Exception != "KeyError" {
		t.Fatalf("not masked again: %+v", got)
	}
	for _, bad := range []inputs.Text{{Message: strings.Repeat("x", 501)}, {Message: "a\nb"}, {Message: "ok", Exception: "a b"}, {Message: "ok", Exception: "KeyError", Trace: "a = b"}, {Exception: "KeyError"}} {
		if got := send(bad); got.Text != (inputs.Text{}) {
			t.Errorf("accepted %+v", got)
		}
	}
	// v0.1.1 frames have no text.
	if got := send(inputs.Text{}); got.Body() != "gunicorn_logs error" {
		t.Errorf("old frame: %+v", got)
	}
}

// waitingFiles holds one error per reader, as if its traceback could follow.
type waitingFiles struct {
	fakeFiles
	waiting map[*inputs.Tail]inputs.Log
	gone    bool
}

func (fs *waitingFiles) Discover() ([]string, error) {
	if fs.gone {
		return nil, nil
	}
	return fs.fakeFiles.Discover()
}

func (fs *waitingFiles) Poll(tail *inputs.Tail, _ string, _ inputs.Task, m *inputs.Mount, at time.Time) ([]inputs.Log, bool) {
	l := inputs.Log{Source: "container_logs", Code: "error", At: at.UnixMilli(), Text: inputs.Text{Message: "ERROR last"}}
	if m != nil {
		l.Source = "gunicorn_logs"
	}
	fs.waiting[tail] = l
	return nil, false
}
func (fs *waitingFiles) Flush(tail *inputs.Tail) []inputs.Log {
	l, ok := fs.waiting[tail]
	delete(fs.waiting, tail)
	if !ok {
		return nil
	}
	return []inputs.Log{l}
}

func TestWaitingErrorsOutliveTheirReader(t *testing.T) {
	mount := inputs.Mount{Type: "volume", Driver: "local", Name: "shop_gunicorn_logs", Source: "/var/lib/docker/volumes/shop_gunicorn_logs/_data", Destination: "/var/log/gunicorn"}
	for name, end := range map[string]func(*observer) error{
		"death": func(o *observer) error {
			e, _, _ := NormalizeDockerEvent([]byte(raw("die", "task1", when)), approved)
			return o.enrich(t.Context(), e)
		},
		"removal": func(o *observer) error {
			o.files.(*waitingFiles).gone = true
			o.nextDiscovery = time.Time{}
			return o.discover(t.Context(), when)
		},
		"disconnect": func(o *observer) error { o.drain(); return nil },
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			o := offlineObserver(t, &out)
			o.files = &waitingFiles{waiting: map[*inputs.Tail]inputs.Log{}}
			o.track(cid, &tracked{window: inputs.Window{Task: inputs.Task{Workload: "shop/web", TaskID: "task1"}}, mount: &mount})
			if err := o.sample(t.Context(), when, false); err != nil {
				t.Fatal(err)
			}
			for _, f := range frames(t, o, &out) {
				if f.Log != nil {
					t.Fatal("did not wait")
				}
			}
			if err := end(o); err != nil {
				t.Fatal(err)
			}
			got := map[string]int{}
			for _, f := range frames(t, o, &out) {
				if f.Log != nil {
					got[f.Log.Source+" "+f.Log.Message+" "+f.Stack]++
				}
			}
			if len(got) != 2 || got["container_logs ERROR last "] != 1 || got["gunicorn_logs ERROR last shop"] != 1 {
				t.Fatalf("lost or repeated: %v", got)
			}
		})
	}
}

// Docker kills a process that fails its health check, so the process may log
// nothing. The last failed check is the explanation.
func TestFailedCheckExplainsAnUnhealthyDeath(t *testing.T) {
	failed := func(end time.Time, code int, output string) string {
		b, _ := json.Marshal(map[string]any{"End": end, "ExitCode": code, "Output": output})
		return string(b)
	}
	checks := `[` + failed(when.Add(-3*time.Minute), 1, "older") + `,` + failed(when.Add(-20*time.Second), -1, "Health check exceeded timeout (30s) for jo@example.com") + `]`
	for _, tc := range []struct{ name, health, want string }{
		{"unhealthy", `{"Status":"unhealthy","FailingStreak":3,"Log":` + checks + `}`, "Health check exceeded timeout (30s) for …"},
		{"cancelled by the stop", `{"Status":"unhealthy","FailingStreak":4,"Log":` + strings.TrimSuffix(checks, "]") + `,` + failed(when, 137, "") + `]}`, "Health check exceeded timeout (30s) for …"},
		{"no output", `{"Status":"unhealthy","FailingStreak":3,"Log":[` + failed(when, 1, "") + `]}`, "health_check check_failed"},
		{"old check", `{"Status":"unhealthy","FailingStreak":3,"Log":[` + failed(when.Add(-time.Hour), 1, "gone") + `]}`, "gone"},
		{"stopped by a deploy", `{"Status":"unhealthy","FailingStreak":1,"Log":` + checks + `}`, ""},
		{"no checks kept", `{"Status":"unhealthy","FailingStreak":3}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			o := offlineObserver(t, &out)
			doc := `{"Id":"` + cid + `","State":{"Running":false,"Health":` + tc.health + `},"Config":{"Healthcheck":{"Retries":3},"Labels":{"com.docker.stack.namespace":"shop","com.docker.swarm.service.name":"shop_web","com.docker.swarm.task.id":"task1","com.docker.swarm.task.name":"shop_web.1.task1"}}}`
			o.api = engine(transport(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(doc))}, nil
			}))
			e, _, err := NormalizeDockerEvent([]byte(raw("die", "task1", when)), approved)
			if err != nil || o.enrich(t.Context(), e) != nil {
				t.Fatal("death not read")
			}
			var got []string
			for _, f := range frames(t, o, &out) {
				if f.Log != nil && f.Log.Source == "health_check" {
					if f.Evidence == nil || f.Evidence.TaskID != "task1" || f.Log.Valid() != true {
						t.Fatalf("not tied to its task: %+v", f)
					}
					got = append(got, f.Log.Body())
				}
			}
			if strings.Join(got, "\n") != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}
