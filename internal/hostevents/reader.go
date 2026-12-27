package hostevents

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"infra-agent/internal/config"
	"infra-agent/internal/inputs"
	"infra-agent/internal/proc"
)

const history = 5 * time.Minute

var offline = errors.New("docker unavailable")

type docker struct{ client *http.Client }

func engine(rt http.RoundTripper) docker {
	if rt == nil {
		rt = &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 2 * time.Second}
			return d.DialContext(ctx, "unix", "/run/docker.sock")
		}, ResponseHeaderTimeout: 3 * time.Second, MaxResponseHeaderBytes: 16 << 10, MaxIdleConns: 1, IdleConnTimeout: 30 * time.Second, DisableCompression: true}
	}
	return docker{&http.Client{Transport: rt, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// No method, URL, proxy or command input. Only two GET paths can be built;
// both return untrusted streams, never copied to logs or the local channel.
func (d docker) get(ctx context.Context, id string, since time.Time) (io.ReadCloser, error) {
	var path string
	switch {
	case id == "" && !since.IsZero():
		path = fmt.Sprintf("/events?since=%d.%09d", since.Unix(), since.Nanosecond())
	case inputs.ContainerID.MatchString(id) && since.IsZero():
		path = "/containers/" + id + "/json"
	default:
		return nil, invalid
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
	if err != nil {
		return nil, invalid
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, offline
	}
	if resp.StatusCode != 200 {
		resp.Body.Close()
		return nil, offline
	}
	return resp.Body, nil
}
func (d docker) events(ctx context.Context, since time.Time) (io.ReadCloser, error) {
	return d.get(ctx, "", since)
}

// Do not decode Config.Env, Args, paths, command, health logs or any other
// inspect fields. Even the selected labels and mounts stay inside the helper.
type metadata struct {
	ID, Image string
	Created   time.Time
	Config    struct {
		Labels      map[string]string
		Healthcheck *struct{ Retries int }
	}
	State struct {
		Running, OOMKilled bool
		Health             *struct {
			Status        string
			FailingStreak int
			Log           []struct {
				End      time.Time
				ExitCode int
				Output   string
			}
		}
	}
	Mounts []inputs.Mount
}

// failedChecks reports that a container's own checks found it unhealthy.
// Docker calls every stopped container with a health check unhealthy, so the
// status alone says nothing once it has stopped: a deploy would look like a
// crash. The count of consecutive failed checks is kept.
func (m metadata) failedChecks() bool {
	retries := 3 // Docker's default
	if c := m.Config.Healthcheck; c != nil && c.Retries > 0 {
		retries = c.Retries
	}
	h := m.State.Health
	return h != nil && h.Status == "unhealthy" && h.FailingStreak >= retries
}

// lastFailure is what the latest failed check printed and when it ended. Docker
// also cancels the check that is running when it stops the container, and that
// one prints nothing. An unusable time falls back to the death itself.
func (m metadata) lastFailure(death, now int64) (inputs.Log, bool) {
	if !m.failedChecks() {
		return inputs.Log{}, false
	}
	last := -1
	for i, c := range m.State.Health.Log {
		if c.ExitCode != 0 && (last < 0 || strings.TrimSpace(c.Output) != "") {
			last = i
		}
	}
	if last < 0 {
		return inputs.Log{}, false
	}
	c := m.State.Health.Log[last]
	at := c.End.UnixMilli()
	if at < m.Created.UnixMilli() || at > now || now-at > history.Milliseconds()/2 {
		at = death
	}
	return inputs.FailedCheck(at, c.Output), true
}

func (d docker) inspect(ctx context.Context, id string) (metadata, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	body, err := d.get(ctx, id, time.Time{})
	if err != nil {
		return metadata{}, err
	}
	defer body.Close()
	const limit = 256 << 10
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	var m metadata
	if err != nil || len(data) > limit || json.Unmarshal(data, &m) != nil || m.ID != id {
		return metadata{}, invalid
	}
	return m, nil
}

type EventSource struct {
	Selector   WorkloadSelector
	CursorPath string
	Now        func() time.Time
	Open       func(context.Context, time.Time) (io.ReadCloser, error)
	obs        *observer
	gap        func()
	wait       func(context.Context)
}

func (src EventSource) missing() {
	if src.gap != nil {
		src.gap()
	}
}
func pause(ctx context.Context) {
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
	}
}

func loadCursor(path string) (cursor, error) {
	var c cursor
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	defer f.Close()
	const max = 256 << 10
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > max {
		return c, invalid
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || len(b) > max || json.Unmarshal(b, &c) != nil || len(c.Seen) > 256 || len(c.Losses) > 256 || len(c.Pending) > proc.MaxTasks || len(c.Pressure) > proc.MaxTasks {
		return cursor{}, invalid
	}
	return c, nil
}
func (c *cursor) save(path string) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".cursor-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = json.NewEncoder(f).Encode(c); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	parent, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer parent.Close()
	return parent.Sync()
}

// Collect retries an unavailable daemon without stopping the main agent.
// Checkpoint after handoff only: on write failure retry the same stable ID.
func Collect(ctx context.Context, src EventSource, sink func(HostEvent) error) error {
	if src.Now == nil || src.Open == nil || sink == nil || src.CursorPath == "" {
		return invalid
	}
	if src.wait == nil {
		src.wait = pause
	}
	state, err := loadCursor(src.CursorPath)
	// Standalone event sources use the pilot defaults. The installed helper
	// always uses the resolved service policy, including explicit disablement.
	state.loop = config.Check{Enabled: true, Restarts: 3, WindowMinutes: 60}
	if src.obs != nil {
		cfg := src.obs.cfg
		if state.Service != "" && state.Service != cfg.Service {
			state = cursor{Nano: state.Nano, Seen: state.Seen}
		}
		state.Service = cfg.Service
		state.loop = cfg.Settings.Checks["restart_loop"]
		state.Losses = slices.DeleteFunc(state.Losses, func(l loss) bool { return !slices.Contains(cfg.Workloads, l.Workload) })
		src.obs.state = &state
		src.obs.path = src.CursorPath
	}
	if err != nil {
		src.missing()
	}
	for ctx.Err() == nil {
		now := src.Now()
		since := time.Unix(0, state.Nano)
		if since.After(now) {
			src.missing()
			src.wait(ctx)
			continue
		}
		if since.Before(now.Add(-history)) {
			if state.Nano != 0 {
				src.missing()
			}
			since = now.Add(-history)
		}
		reader, err := src.Open(ctx, since)
		if err == nil {
			if err = src.stream(ctx, reader, &state, sink, now); err != nil {
				return err
			}
		}
		if ctx.Err() != nil {
			break
		}
		src.missing()
		if src.obs != nil {
			if err := src.obs.sample(ctx, src.Now(), false); err != nil {
				return err
			}
		}
		src.wait(ctx)
	}
	return nil
}
func (src EventSource) stream(ctx context.Context, r io.ReadCloser, c *cursor, sink func(HostEvent) error, opened time.Time) error {
	ctx, cancel := context.WithCancel(ctx)
	rows := make(chan []byte, 1)
	done := make(chan struct{})
	go func() { defer close(done); defer close(rows); _ = proc.Pump(ctx, r, rows) }()
	defer func() { cancel(); _ = r.Close(); <-done }()
	tick := time.NewTicker(inputs.Interval)
	defer tick.Stop()
	if src.obs != nil {
		if err := src.obs.sample(ctx, src.Now(), true); err != nil {
			return err
		}
	}
	backlog := 0
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
			if src.obs != nil {
				if err := src.obs.sample(ctx, src.Now(), true); err != nil {
					return err
				}
			}
		case row, ok := <-rows:
			if !ok {
				return nil
			}
			// Docker retains just 256 daemon-wide events; count before filtering.
			// Stop counting when a live record newer than the connection arrives.
			if backlog >= 0 {
				var stamp struct{ TimeNano int64 }
				_ = json.Unmarshal(row, &stamp)
				if stamp.TimeNano > opened.UnixNano() {
					backlog = -1
				} else {
					backlog++
					if backlog == 256 {
						src.missing()
					}
				}
			}
			e, selected, err := NormalizeDockerEvent(row, src.Selector)
			if err != nil {
				src.missing()
				continue
			}
			if !selected {
				continue
			}
			at := time.Unix(0, e.nano)
			now := src.Now()
			if at.After(now) || now.Sub(at) > history || e.nano < c.Nano {
				src.missing()
				continue
			}
			if !c.accept(e) {
				continue
			}
			if src.obs != nil {
				if err := src.obs.enrich(ctx, e); err != nil {
					return err
				}
			}
			if err := c.apply(*e, sink); err != nil {
				return err
			}
			if err := c.save(src.CursorPath); err != nil {
				src.missing()
			}
		}
	}
}
