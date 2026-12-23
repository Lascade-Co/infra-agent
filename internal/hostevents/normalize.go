// Package hostevents separates a fixed, local privileged reader from the
// unprivileged agent. Only positive-list facts and masked error messages can
// cross that boundary.
package hostevents

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"infra-agent/internal/config"
	"infra-agent/internal/inputs"
	"infra-agent/internal/proc"
)

var invalid = errors.New("invalid host evidence")
var taskID = regexp.MustCompile(`^[a-z0-9]{1,64}$`)
var imageID = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

type WorkloadSelector []string

func (s WorkloadSelector) match(labels map[string]string) (workload, task, slot string, ok bool) {
	stack := labels["com.docker.stack.namespace"]
	name := labels["com.docker.swarm.service.name"]
	service, prefix := strings.CutPrefix(name, stack+"_")
	workload = stack + "/" + service
	task = labels["com.docker.swarm.task.id"]
	if !prefix || !config.Workload(workload) || !slices.Contains(s, workload) || !taskID.MatchString(task) {
		return "", "", "", false
	}
	// Replicated services use a slot number, global services a node ID. Never
	// retain the container name or guess which replica recovered.
	parts := strings.Split(labels["com.docker.swarm.task.name"], ".")
	if len(parts) == 3 && parts[0] == name && parts[2] == task && taskID.MatchString(parts[1]) {
		slot = parts[1]
	}
	return workload, task, slot, true
}

// HostEvent serializes as exactly the T1 payload. Missing OOM evidence is
// unknown (omitted), never inferred from an exit status. All other bookkeeping
// is local, including the service's configured restart-loop diagnosis.
type HostEvent struct {
	Signal                                    string   `json:"signal"`
	Active                                    bool     `json:"active"`
	Workload                                  string   `json:"workload"`
	TaskID                                    string   `json:"taskId,omitempty"`
	ExitCode                                  *int     `json:"exitCode,omitempty"`
	OOM                                       bool     `json:"oom,omitempty"`
	CPUPct                                    *float64 `json:"cpuPct,omitempty"`
	MemoryPct                                 *float64 `json:"memoryPct,omitempty"`
	Release                                   string   `json:"release,omitempty"`
	At                                        int64    `json:"-"`
	Deaths                                    int      `json:"-"`
	RestartLoop                               bool     `json:"-"`
	Gap                                       bool     `json:"-"`
	action, id, slot                          string
	nano                                      int64
	planned, unhealthy, unconfirmed, rejected bool
	evidence                                  *inputs.Evidence
}

// NormalizeDockerEvent admits lifecycle facts, not arbitrary Docker metadata.
// Collect then folds the task's precursor facts into a single death observation.
func NormalizeDockerEvent(raw []byte, selector WorkloadSelector) (*HostEvent, bool, error) {
	var row struct {
		Type, Action   string
		Time, TimeNano int64
		Actor          struct {
			ID         string
			Attributes map[string]string
		}
	}
	if len(raw) > proc.MaxRecord || json.Unmarshal(raw, &row) != nil {
		return nil, false, invalid
	}
	if row.Type != "container" {
		return nil, false, nil
	}
	a := row.Actor.Attributes
	w, task, slot, ok := selector.match(a)
	if !ok || !inputs.ContainerID.MatchString(row.Actor.ID) {
		return nil, false, nil
	}
	if row.TimeNano == 0 && row.Time > 0 && row.Time < 1<<33 {
		row.TimeNano = row.Time * 1e9
	}
	if row.TimeNano <= 0 {
		return nil, false, invalid
	}
	e := &HostEvent{Signal: "container_restart", Workload: w, TaskID: task, At: row.TimeNano / 1e6, action: row.Action, id: row.Actor.ID, nano: row.TimeNano, slot: slot}
	switch e.action {
	case "die":
		e.Gap = true
		e.Active = true
		if v, ok := a["exitCode"]; ok {
			code, err := strconv.Atoi(v)
			if err != nil || code < 0 || code > 255 {
				return nil, false, invalid
			}
			e.ExitCode = &code
		}
	case "oom":
		e.OOM = true
	case "kill":
		e.planned = a["signal"] == "15" || a["signal"] == "2" || a["signal"] == "SIGTERM" || a["signal"] == "SIGINT"
	case "stop", "restart":
		e.planned = true
	case "health_status: unhealthy":
		e.unhealthy = true
	case "start", "health_status: healthy":
	default:
		return nil, false, nil
	}
	return e, true, nil
}

// Include only compact typed facts in the bounded durable cursor. The event
// timestamp is in nanoseconds to preserve equal-millisecond engine ordering.
type precursor struct {
	At                 int64
	Planned, Unhealthy bool
	OOMAt              int64 `json:",omitempty"`
}
type loss struct {
	At                   int64
	Workload, Task, Slot string
	Recovered            bool
	// Pending successor ID, never a Docker ID. Bounded by the loss history.
	Confirm string `json:",omitempty"`
}
type cursor struct {
	Service  string
	loop     config.Check
	Nano     int64
	Seen     []string
	Pending  map[string]precursor
	Losses   []loss
	Pressure map[string]int64
}

func (c *cursor) accept(e *HostEvent) bool {
	if e.nano < c.Nano {
		return false
	}
	if e.nano > c.Nano {
		c.Seen = nil
		c.Nano = e.nano
	}
	key := e.Workload + ":" + e.TaskID + ":" + e.action
	if slices.Contains(c.Seen, key) || len(c.Seen) >= 256 {
		return false
	}
	c.Seen = append(c.Seen, key)
	return true
}

// Announce a loss before retiring the task's pressure signal. A confirmed
// die (including normal scale-down) is a clear, not a synthetic 0% sample.
func (c *cursor) apply(e HostEvent, sink func(HostEvent) error) error {
	if e.rejected {
		return nil
	}
	key := e.Workload + ":" + e.TaskID
	since, high := c.Pressure[key]
	if e.Signal != "memory_high" {
		if err := c.lifecycle(e, sink); err != nil {
			return err
		}
		if e.action != "die" || !high || e.At < since {
			return nil
		}
		e = HostEvent{Signal: "memory_high", Workload: e.Workload, TaskID: e.TaskID, At: e.At}
	}
	if high == e.Active || e.At < since {
		return nil
	}
	if e.Active && len(c.Pressure) >= proc.MaxTasks {
		return invalid
	}
	if err := sink(e); err != nil {
		return err
	}
	if e.Active {
		if c.Pressure == nil {
			c.Pressure = map[string]int64{}
		}
		c.Pressure[key] = e.At
	} else {
		delete(c.Pressure, key)
	}
	return nil
}

// A shutdown requested before die is a planned stop unless there is positive
// failure evidence. A die with no exit status and no evidence is not a crash.
func (c *cursor) lifecycle(e HostEvent, sink func(HostEvent) error) error {
	key := e.Workload + ":" + e.TaskID
	p := c.Pending[key]
	switch e.action {
	case "start", "health_status: healthy":
		if e.action == "start" {
			delete(c.Pending, key)
		} else if p.Unhealthy {
			p.Unhealthy = false
			c.Pending[key] = p
		}
		for i := range c.Losses {
			l := &c.Losses[i]
			if l.Recovered || l.Workload != e.Workload || l.At >= e.At || l.Task != e.TaskID && (l.Slot == "" || l.Slot != e.slot) {
				continue
			}
			if e.unconfirmed {
				l.Confirm = e.TaskID
				continue
			}
			if err := l.clear(e.At, sink); err != nil {
				return err
			}
		}
	case "die":
		delete(c.Pending, key)
		for i := range c.Losses {
			if c.Losses[i].Confirm == e.TaskID {
				c.Losses[i].Confirm = ""
			}
		}
		// A worker can be killed without its container dying. Keep the OOM
		// correlation window separate from persistent shutdown intent.
		e.OOM = e.OOM || p.OOMAt > 0 && p.OOMAt <= e.At && e.At-p.OOMAt <= time.Minute.Milliseconds()
		if !e.OOM && !p.Unhealthy && !e.unhealthy && (p.Planned || e.ExitCode == nil || *e.ExitCode == 0) {
			return nil
		}
		// Every selected workload on this node belongs to the same logical
		// service. The coordinator merges identities across nodes.
		count := 1
		cutoff := e.At - int64(c.loop.WindowMinutes)*time.Minute.Milliseconds()
		for _, l := range c.Losses {
			if l.Task == e.TaskID {
				return nil
			}
			if l.At > cutoff {
				count++
			}
		}
		e.Deaths = 1
		e.RestartLoop = c.loop.Enabled && c.loop.Restarts > 0 && count >= c.loop.Restarts
		if err := sink(e); err != nil {
			return err
		}
		if len(c.Losses) >= 256 {
			c.Losses = c.Losses[1:]
		}
		c.Losses = append(c.Losses, loss{At: e.At, Workload: e.Workload, Task: e.TaskID, Slot: e.slot})
	default:
		if c.Pending == nil {
			c.Pending = map[string]precursor{}
		}
		// A grace period can exceed a minute. Keep shutdown intent until the
		// matching die or new start, even when a subsequent SIGKILL arrives.
		if len(c.Pending) >= proc.MaxTasks && p.At == 0 {
			var oldest string
			for k, v := range c.Pending {
				if oldest == "" || v.At < c.Pending[oldest].At {
					oldest = k
				}
			}
			delete(c.Pending, oldest)
		}
		p.At = e.At
		p.Planned = p.Planned || e.planned
		p.Unhealthy = p.Unhealthy || e.unhealthy
		if e.OOM {
			p.OOMAt = e.At
		}
		c.Pending[key] = p
	}
	return nil
}

func (l *loss) clear(at int64, sink func(HostEvent) error) error {
	// A clear addresses the lost task, never the successor's identity.
	if err := sink(HostEvent{Signal: "container_restart", Workload: l.Workload, TaskID: l.Task, At: at}); err != nil {
		return err
	}
	l.Recovered = true
	l.Confirm = ""
	return nil
}

func percentages(cpu, mem *float64) bool {
	return (cpu == nil || *cpu >= 0 && *cpu <= 100000) && (mem == nil || *mem >= 0 && *mem <= 100)
}
func (e HostEvent) valid(cfg *config.RuntimeConfig) bool {
	if !slices.Contains(cfg.Workloads, e.Workload) || !config.Workload(e.Workload) || !taskID.MatchString(e.TaskID) || e.Release != "" && !imageID.MatchString(e.Release) || !percentages(e.CPUPct, e.MemoryPct) || e.At <= 0 {
		return false
	}
	checks := cfg.Settings.Checks
	switch e.Signal {
	case "container_restart":
		return (cfg.Settings.Diagnostics.DockerEvents || checks["container_restart"].Enabled || checks["restart_loop"].Enabled) && (e.ExitCode == nil || *e.ExitCode >= 0 && *e.ExitCode <= 255)
	case "memory_high":
		return checks["memory_high"].Enabled && (!e.Active || e.MemoryPct != nil && *e.MemoryPct >= 90) && e.ExitCode == nil && !e.OOM
	}
	return false
}

// Observation provides stable task-level IDs across replay, including stable
// but distinct IDs for the loss and clear. Pressure can recur on the same task.
func Observation(cfg *config.RuntimeConfig, e HostEvent) ([]byte, error) {
	if !e.valid(cfg) || !config.ValidDomain(cfg.Service) || !config.ValidDomain(cfg.Node) {
		return nil, invalid
	}
	// A diagnostic-only lifecycle observation belongs in local evidence but
	// produces neither a coordinator request nor a telemetry drop.
	checks := cfg.Settings.Checks
	if e.Signal == "container_restart" && !checks["container_restart"].Enabled && !checks["restart_loop"].Enabled {
		return nil, nil
	}
	key := fmt.Sprintf("%s:%s:%s:%s:%s:%t", cfg.Service, cfg.Node, e.Workload, e.TaskID, e.Signal, e.Active)
	if e.Signal == "memory_high" {
		key += strconv.FormatInt(e.At, 10)
	}
	return json.Marshal(map[string]any{"v": 1, "kind": "host", "id": fmt.Sprintf("host:%x", sha256.Sum256([]byte(key))), "node": cfg.Node, "service": cfg.Service, "at": e.At, "payload": e})
}
