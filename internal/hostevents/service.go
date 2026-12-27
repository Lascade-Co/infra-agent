package hostevents

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"infra-agent/internal/config"
	"infra-agent/internal/inputs"
	"infra-agent/internal/proc"
)

const socket = "/run/infra-agent-docker-events/events.sock"
const checkpoint = "/var/lib/infra-agent-docker-events/cursor.json"

func Needed(cfg *config.RuntimeConfig) bool {
	d := cfg.Settings.Diagnostics
	c := cfg.Settings.Checks
	return len(cfg.Workloads) > 0 && (d.DockerEvents || d.ContainerLogs || d.GunicornLogs || c["container_restart"].Enabled || c["restart_loop"].Enabled || c["memory_high"].Enabled)
}

// Coverage is local and temporary. Only confirmed, fresh capabilities are
// advertised in the heartbeat, never guesses based on configuration.
type Coverage struct {
	DockerEvents  bool `json:"dockerEvents"`
	ContainerLogs bool `json:"containerLogs"`
	GunicornLogs  bool `json:"gunicornLogs"`
	Degraded      bool `json:"degraded"`
}

func (c Coverage) Features() []string {
	var f []string
	if c.DockerEvents {
		f = append(f, "docker_events")
	}
	if c.ContainerLogs {
		f = append(f, "container_logs")
	}
	if c.GunicornLogs {
		f = append(f, "gunicorn_logs")
	}
	return f
}

// Frame is the entire one-way protocol. Evidence, gaps and local diagnoses
// are deliberately outside the host payload sent to the coordinator.
type Frame struct {
	Hash        string           `json:"hash"`
	At          int64            `json:"at"`
	Event       *HostEvent       `json:"event,omitempty"`
	Evidence    *inputs.Evidence `json:"evidence,omitempty"`
	Log         *inputs.Log      `json:"log,omitempty"`
	Stack       string           `json:"stack,omitempty"`
	Coverage    *Coverage        `json:"coverage,omitempty"`
	Gap         bool             `json:"gap,omitempty"`
	RestartLoop bool             `json:"restartLoop,omitempty"`
}

func (f Frame) valid(cfg *config.RuntimeConfig) bool {
	now := cfg.Now()
	at := time.UnixMilli(f.At)
	if f.Hash != cfg.ConfigHash || at.After(now) || now.Sub(at) > history {
		return false
	}
	d := cfg.Settings.Diagnostics
	if f.Stack != "" {
		// Shared Gunicorn logs identify only the selected stack; even a single
		// reader has no proof of the writer's service, task or image.
		if f.Event != nil || f.Evidence != nil || f.Coverage != nil || f.Log == nil || f.Log.At != f.At || !f.Log.Valid() || f.Log.Source != "gunicorn_logs" || !d.GunicornLogs {
			return false
		}
		return slices.ContainsFunc(cfg.Workloads, func(w string) bool { stack, _, _ := strings.Cut(w, "/"); return stack == f.Stack })
	}
	if f.Coverage != nil {
		return f.Event == nil && f.Evidence == nil && f.Log == nil && (!f.Coverage.DockerEvents || d.DockerEvents) && (!f.Coverage.ContainerLogs || d.ContainerLogs) && (!f.Coverage.GunicornLogs || d.GunicornLogs)
	}
	if v := f.Evidence; v != nil {
		if !slices.Contains(cfg.Workloads, v.Workload) || !taskID.MatchString(v.TaskID) || v.Image != "" && !imageID.MatchString(v.Image) || v.Deployed < 0 || v.Deployed > f.At || !percentages(v.CPUPct, v.MemoryPct) {
			return false
		}
		if f.Event != nil && (f.Event.TaskID != v.TaskID || f.Event.Workload != v.Workload) {
			return false
		}
	}
	if f.Log != nil {
		l := f.Log
		if f.Event != nil || l.At != f.At || !l.Valid() {
			return false
		}
		switch l.Source {
		case "docker":
			return f.Evidence == nil
		case "kernel":
			return l.Code == "host_oom" || f.Evidence != nil
		case "container_logs", "health_check":
			return f.Evidence != nil && d.ContainerLogs
		}
		return false
	}
	if f.Event != nil {
		return f.Event.valid(cfg)
	}
	return f.Evidence != nil
}
func writeFrame(w io.Writer, cfg *config.RuntimeConfig, f Frame) error {
	f.Hash = cfg.ConfigHash
	if !f.valid(cfg) {
		return invalid
	}
	b, err := json.Marshal(f)
	if err != nil || len(b) >= proc.MaxRecord {
		return invalid
	}
	if c, ok := w.(net.Conn); ok {
		if err = c.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
			return err
		}
	}
	_, err = w.Write(append(b, '\n'))
	return err
}
func readFrames(r io.Reader, cfg *config.RuntimeConfig, consume func(Frame)) error {
	lines := proc.NewLines(r)
	for {
		b, err := lines.Next()
		if err != nil {
			return err
		}
		var f Frame
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if dec.Decode(&f) != nil || dec.Decode(new(any)) != io.EOF {
			return invalid
		}
		if f.Event != nil {
			// A missing or null active flag is not a confirmed recovery.
			var required struct{ Event struct{ Active *bool } }
			if json.Unmarshal(b, &required) != nil || required.Event.Active == nil {
				return invalid
			}
			f.Event.At = f.At
			f.Event.Gap = f.Gap
			f.Event.RestartLoop = f.RestartLoop
			if f.Event.Signal == "container_restart" && f.Event.Active {
				f.Event.Deaths = 1
			}
		}
		if f.Log != nil {
			// Mask and check the helper's text again before anything uses it.
			clean := f.Log.Clean()
			f.Log = &clean
		}
		if !f.valid(cfg) {
			return invalid
		}
		consume(f)
	}
}

// Subscribe runs as the collector user. It has no Docker transport and writes
// nothing to the helper. A broken or unavailable socket never stops the agent.
func Subscribe(ctx context.Context, cfg *config.RuntimeConfig, consume func(Frame)) {
	if !Needed(cfg) {
		return
	}
	for ctx.Err() == nil {
		c, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", socket)
		if err == nil {
			stop := context.AfterFunc(ctx, func() { _ = c.Close() })
			_ = readFrames(c, cfg, consume)
			stop()
			_ = c.Close()
		}
		if ctx.Err() != nil {
			return
		}
		consume(Frame{At: cfg.Now().UnixMilli(), Coverage: &Coverage{Degraded: true}})
		pause(ctx)
	}
}

// Serve runs only in the separate helper unit. systemd owns both parent
// directories. Only the helper can replace the socket or modify the cursor.
func Serve(ctx context.Context, cfg *config.RuntimeConfig) error {
	if !Needed(cfg) {
		return nil
	}
	if err := syscall.Unlink(socket); err != nil && err != syscall.ENOENT {
		return err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		return err
	}
	defer listener.Close()
	if err = os.Chmod(socket, 0660); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()
	api := engine(nil)
	defer api.client.CloseIdleConnections()
	for ctx.Err() == nil {
		conn, err := listener.AcceptUnix()
		if err != nil {
			return ctx.Err()
		}
		obs := &observer{cfg: cfg, api: api, out: conn, files: inputs.Files{}, journal: inputs.Journal}
		src := EventSource{Selector: cfg.Workloads, CursorPath: checkpoint, Now: cfg.Now, Open: api.events, obs: obs, gap: func() { obs.degraded = true }}
		_ = Collect(ctx, src, obs.emit)
		obs.drain()
		_ = conn.Close()
	}
	return nil
}

type tracked struct {
	window    inputs.Window
	mount     *inputs.Mount
	container inputs.Tail
	slot      string
}

// A journal record can become visible after the task's final poll. Keep only
// selected metadata, not its file readers, mounts or a synthetic metric sample.
type retiredTask struct {
	task inputs.Task
	at   int64
}

type observer struct {
	cfg   *config.RuntimeConfig
	api   docker
	out   io.Writer
	files interface {
		Discover() ([]string, error)
		Usage(string) (inputs.Usage, error)
		Poll(*inputs.Tail, string, inputs.Task, *inputs.Mount, time.Time) ([]inputs.Log, bool)
		Flush(*inputs.Tail) []inputs.Log
	}
	journal       func(context.Context, time.Time) ([]inputs.Fact, error)
	tasks         map[string]*tracked
	retired       map[string]retiredTask
	degraded      bool
	nextDiscovery time.Time
	journalSeen   map[inputs.Fact]bool
	shared        map[string]*inputs.Tail
	state         *cursor
	path          string
}

func (o *observer) selected(m metadata) *tracked {
	w, task, slot, ok := WorkloadSelector(o.cfg.Workloads).match(m.Config.Labels)
	if !ok {
		return nil
	}
	t := &tracked{slot: slot}
	t.window.Task = inputs.Task{Workload: w, TaskID: task}
	if imageID.MatchString(m.Image) {
		t.window.Task.Image = m.Image
	}
	if !m.Created.IsZero() && !m.Created.After(o.cfg.Now()) {
		t.window.Task.Deployed = m.Created.UnixMilli()
	}
	for _, mount := range m.Mounts {
		if mount.Approved(w) {
			t.mount = &mount
			break
		}
	}
	return t
}
func (o *observer) track(id string, t *tracked) {
	if o.tasks == nil {
		o.tasks = map[string]*tracked{}
	}
	if o.tasks[id] != nil {
		return
	}
	if len(o.tasks) >= proc.MaxTasks {
		o.degraded = true
		return
	}
	delete(o.retired, id)
	o.tasks[id] = t
}

const journalWindowMS = int64(time.Minute / time.Millisecond)

func (o *observer) retire(id string, task inputs.Task, at, now int64) {
	o.forget(id)
	if at > now || now-at > journalWindowMS || task.Deployed > at {
		return
	}
	if o.retired == nil {
		o.retired = make(map[string]retiredTask)
	}
	if len(o.retired) >= proc.MaxTasks {
		var oldest string
		for key, r := range o.retired {
			if oldest == "" || r.at < o.retired[oldest].at {
				oldest = key
			}
		}
		delete(o.retired, oldest)
		o.degraded = true
	}
	o.retired[id] = retiredTask{task: task, at: at}
}

func (o *observer) enrich(ctx context.Context, e *HostEvent) error {
	if e.action != "die" && e.action != "start" && e.action != "health_status: healthy" {
		return nil
	}
	t := o.tasks[e.id]
	var check *inputs.Log
	m, err := o.api.inspect(ctx, e.id)
	if err == nil {
		selected := o.selected(m)
		if selected == nil || selected.window.Task.TaskID != e.TaskID || selected.window.Task.Workload != e.Workload || selected.slot != "" && e.slot != "" && selected.slot != e.slot {
			e.rejected = true
			o.degraded = true
			o.forget(e.id)
			return nil
		}
		if t == nil {
			t = selected
		}
		e.OOM = m.State.OOMKilled
		e.unhealthy = m.failedChecks()
		if l, ok := m.lastFailure(e.At, o.cfg.Now().UnixMilli()); ok && e.action == "die" && o.cfg.Settings.Diagnostics.ContainerLogs {
			check = &l
		}
		e.unconfirmed = !m.State.Running || m.State.Health != nil && m.State.Health.Status != "healthy"
		if m.State.Running && e.action != "die" && o.tasks[e.id] == nil {
			o.track(e.id, t)
			// Establish offsets at attach, not after the first ten-second poll.
			if o.tasks[e.id] != nil {
				if err := o.pollLogs(t, e.id, o.cfg.Now(), nil, nil); err != nil {
					return err
				}
			}
		}
	} else {
		e.unconfirmed = true
		o.degraded = true
	}
	if e.action != "die" {
		return nil
	}
	now := o.cfg.Now()
	if t != nil {
		v := t.window.SnapshotAt(time.UnixMilli(e.At))
		e.evidence = &v
		e.Gap = v.Gap
		e.Release = v.Image
		e.CPUPct = v.CPUPct
		e.MemoryPct = v.MemoryPct
	}
	if current := o.tasks[e.id]; current != nil {
		if err := o.finishLogs(current, e.id, now); err != nil {
			return err
		}
	}
	if check != nil {
		// Killed by its health check, a process often logs nothing itself.
		if err := writeFrame(o.out, o.cfg, Frame{At: check.At, Log: check, Evidence: e.evidence}); err != nil {
			return err
		}
	}
	task := inputs.Task{Workload: e.Workload, TaskID: e.TaskID}
	if t != nil {
		task = t.window.Task
	} else if prev, ok := o.retired[e.id]; ok && prev.task.TaskID == e.TaskID && prev.task.Workload == e.Workload {
		task = prev.task
	}
	o.retire(e.id, task, e.At, now.UnixMilli())
	return o.journalEvidence(ctx, now, e)
}

// The journal query overlaps regular polls and the final death read. Correlate
// every time, but emit each sanitized fact once. A delayed match is only local
// evidence; it cannot reopen an incident or change a later task's diagnosis.
func (o *observer) journalEvidence(ctx context.Context, now time.Time, die *HostEvent) error {
	at := now.UnixMilli()
	for id, r := range o.retired {
		if r.at > at || at-r.at > journalWindowMS {
			delete(o.retired, id)
		}
	}
	facts, err := o.journal(ctx, now)
	if err != nil {
		o.degraded = true
		return nil
	}
	seen := make(map[inputs.Fact]bool, len(facts))
	for _, fact := range facts {
		if fact.At > at || at-fact.At > journalWindowMS {
			continue
		}
		f := Frame{At: fact.At, Log: &fact.Log}
		if t := o.tasks[fact.Container]; t != nil && fact.At >= t.window.Task.Deployed {
			v := t.window.SnapshotAt(time.UnixMilli(f.At))
			f.Evidence = &v
		} else if r, ok := o.retired[fact.Container]; ok && fact.At >= r.task.Deployed && fact.At <= r.at {
			f.Evidence = &inputs.Evidence{Task: r.task, Gap: true}
			if die != nil && die.id == fact.Container && die.TaskID == r.task.TaskID && die.Workload == r.task.Workload {
				die.OOM = true
			}
		} else if fact.Code == "kernel_oom" {
			continue
		}
		if !seen[fact] && !o.journalSeen[fact] {
			if err := writeFrame(o.out, o.cfg, f); err != nil {
				return err
			}
		}
		seen[fact] = true
	}
	// Keep deduplication across incomplete/empty reads, prioritizing the most
	// recent successful query and never exceeding the journal's 256-row cap.
	for fact := range o.journalSeen {
		if len(seen) >= 256 {
			break
		}
		if fact.At <= at && at-fact.At <= journalWindowMS {
			seen[fact] = true
		}
	}
	o.journalSeen = seen
	return nil
}
func (o *observer) emit(e HostEvent) error {
	if !e.valid(o.cfg) {
		return nil
	}
	return writeFrame(o.out, o.cfg, Frame{At: e.At, Event: &e, Evidence: e.evidence, Gap: e.Gap, RestartLoop: e.RestartLoop})
}

// Discover existing tasks as well as watching live starts. Only read cgroup
// values or logs after inspect matches the exact configured labels.
func (o *observer) discover(ctx context.Context, now time.Time) error {
	if now.Before(o.nextDiscovery) {
		return nil
	}
	o.nextDiscovery = now.Add(time.Minute)
	ids, err := o.files.Discover()
	if err != nil {
		o.degraded = true
	} else {
		for id, t := range o.tasks {
			if !slices.Contains(ids, id) {
				if err := o.finishLogs(t, id, now); err != nil {
					return err
				}
				o.retire(id, t.window.Task, now.UnixMilli(), now.UnixMilli())
			}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	confirmed := false
	for _, id := range ids {
		if t := o.tasks[id]; t != nil && !slices.ContainsFunc(o.state.Losses, func(l loss) bool { return l.Confirm == t.window.Task.TaskID }) {
			continue
		}
		m, err := o.api.inspect(ctx, id)
		if err != nil {
			o.degraded = true
			if ctx.Err() != nil {
				break
			}
			continue
		}
		t := o.selected(m)
		if t == nil || !m.State.Running {
			continue
		}
		o.track(id, t)
		if m.State.Health != nil && m.State.Health.Status != "healthy" {
			continue
		}
		// An inspect can fail on the only start/healthy event. The cursor
		// remembers that particular successor, not a generic healthy replica.
		for i := range o.state.Losses {
			l := &o.state.Losses[i]
			if l.Recovered || l.Confirm != t.window.Task.TaskID || l.Workload != t.window.Task.Workload || l.At >= now.UnixMilli() {
				continue
			}
			if l.Task != l.Confirm && (l.Slot == "" || l.Slot != t.slot) {
				continue
			}
			if err := l.clear(now.UnixMilli(), o.emit); err != nil {
				return err
			}
			confirmed = true
		}
	}
	if confirmed && o.state.save(o.path) != nil {
		o.degraded = true
	}
	return nil
}

func (o *observer) forget(id string) {
	delete(o.retired, id)
	t := o.tasks[id]
	delete(o.tasks, id)
	if t == nil || t.mount == nil {
		return
	}
	for _, other := range o.tasks {
		if other.mount != nil && other.mount.Name == t.mount.Name {
			return
		}
	}
	delete(o.shared, t.mount.Name)
}

// One offset per verified shared volume and one per container. At attach and
// removal we also poll outside the periodic cycle, using the same offsets.
func (o *observer) pollLogs(t *tracked, id string, now time.Time, visited map[string]bool, coverage *Coverage) error {
	d := o.cfg.Settings.Diagnostics
	if d.ContainerLogs {
		ok, err := o.logs(t, id, now, &t.container, nil)
		if err != nil {
			return err
		}
		if coverage != nil {
			coverage.ContainerLogs = coverage.ContainerLogs || ok
		}
		o.degraded = o.degraded || !ok
	}
	if d.GunicornLogs && t.mount != nil && !visited[t.mount.Name] {
		name := t.mount.Name
		if visited != nil {
			visited[name] = true
		}
		if o.shared == nil {
			o.shared = map[string]*inputs.Tail{}
		}
		if o.shared[name] == nil {
			o.shared[name] = &inputs.Tail{}
		}
		ok, err := o.logs(t, id, now, o.shared[name], t.mount)
		if err != nil {
			return err
		}
		if coverage != nil {
			coverage.GunicornLogs = coverage.GunicornLogs || ok
		}
		o.degraded = o.degraded || !ok
	}
	return nil
}

// finishLogs reads a task's logs for the last time. An error still waiting for
// its traceback is sent as it is; in a shared volume that is merely early.
func (o *observer) finishLogs(t *tracked, id string, now time.Time) error {
	if err := o.pollLogs(t, id, now, nil, nil); err != nil {
		return err
	}
	if err := o.send(t, o.files.Flush(&t.container), nil, false); err != nil {
		return err
	}
	if t.mount == nil || o.shared[t.mount.Name] == nil {
		return nil
	}
	return o.send(t, o.files.Flush(o.shared[t.mount.Name]), t.mount, false)
}

// drain sends every waiting error before the connection closes.
func (o *observer) drain() {
	for _, t := range o.tasks {
		if o.send(t, o.files.Flush(&t.container), nil, false) != nil {
			return
		}
		if t.mount != nil && o.shared[t.mount.Name] != nil && o.send(t, o.files.Flush(o.shared[t.mount.Name]), t.mount, false) != nil {
			return
		}
	}
}
func (o *observer) logs(t *tracked, id string, now time.Time, tail *inputs.Tail, mount *inputs.Mount) (bool, error) {
	logs, gap := o.files.Poll(tail, id, t.window.Task, mount, now)
	return !gap, o.send(t, logs, mount, gap)
}
func (o *observer) send(t *tracked, logs []inputs.Log, mount *inputs.Mount, gap bool) error {
	for _, l := range logs {
		f := Frame{At: l.At, Log: &l, Gap: gap}
		if mount != nil {
			f.Stack, _, _ = strings.Cut(t.window.Task.Workload, "/")
		} else {
			e := t.window.SnapshotAt(time.UnixMilli(l.At))
			f.Evidence = &e
		}
		if err := writeFrame(o.out, o.cfg, f); err != nil {
			return err
		}
	}
	return nil
}
func (o *observer) sample(ctx context.Context, now time.Time, connected bool) error {
	d := o.cfg.Settings.Diagnostics
	coverage := Coverage{DockerEvents: connected && d.DockerEvents, Degraded: !connected || o.degraded}
	o.degraded = false
	if connected {
		if err := o.discover(ctx, now); err != nil {
			return err
		}
	}
	if err := o.journalEvidence(ctx, now, nil); err != nil {
		return err
	}
	visited := map[string]bool{}
	for id, t := range o.tasks {
		u, err := o.files.Usage(id)
		if err != nil {
			coverage.Degraded = true
		}
		active, changed := t.window.Sample(now, u)
		v := t.window.SnapshotAt(now)
		if err == nil {
			f := Frame{At: now.UnixMilli(), Evidence: &v, Gap: v.Gap}
			_, wasHigh := o.state.Pressure[v.Workload+":"+v.TaskID]
			// On restart a confirmed low reading can retire persisted pressure;
			// a missing sample (or simply restarting) must never do so.
			if o.cfg.Settings.Checks["memory_high"].Enabled && (changed || wasHigh && v.MemoryPct != nil && *v.MemoryPct < 90) && wasHigh != active {
				e := HostEvent{Signal: "memory_high", Active: active, Workload: v.Workload, TaskID: v.TaskID, At: f.At, CPUPct: v.CPUPct, MemoryPct: v.MemoryPct, Release: v.Image, evidence: &v, Gap: v.Gap}
				if err := o.state.apply(e, o.emit); err != nil {
					return err
				}
				if err := o.state.save(o.path); err != nil {
					coverage.Degraded = true
				}
			} else if err := writeFrame(o.out, o.cfg, f); err != nil {
				return err
			}
		}
		if err := o.pollLogs(t, id, now, visited, &coverage); err != nil {
			return err
		}
	}
	coverage.Degraded = coverage.Degraded || o.degraded || d.GunicornLogs && !coverage.GunicornLogs || d.ContainerLogs && !coverage.ContainerLogs
	return writeFrame(o.out, o.cfg, Frame{At: now.UnixMilli(), Coverage: &coverage})
}
