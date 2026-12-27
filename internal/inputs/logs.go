package inputs

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"infra-agent/internal/config"
	"infra-agent/internal/proc"
)

// Mount is the only volume metadata consumed from an approved inspect.
type Mount struct{ Type, Driver, Name, Source, Destination string }

func (m Mount) Approved(workload string) bool {
	stack, _, _ := strings.Cut(workload, "/")
	return config.Workload(workload) && m.Type == "volume" && m.Driver == "local" && m.Name == stack+"_gunicorn_logs" && m.Source == "/var/lib/docker/volumes/"+m.Name+"/_data" && strings.TrimSuffix(m.Destination, "/") == "/var/log/gunicorn"
}

type Log struct {
	At     int64  `json:"at"`
	Source string `json:"source"`
	Code   string `json:"code"`
	Text
}

func (l Log) Valid() bool {
	switch l.Source {
	case "container_logs", "gunicorn_logs":
		return l.Code == "error" || l.Code == "worker_timeout" || l.Code == "critical"
	case "health_check":
		return l.Code == "check_failed"
	case "kernel":
		return l.Code == "host_oom" || l.Code == "kernel_oom"
	case "docker":
		return l.Code == "daemon_error"
	}
	return false
}

// Retain only file identity, position and at most one masked error, never the
// bytes of a partial line.
type Tail struct {
	info    os.FileInfo
	offset  int64
	skip    bool
	partial [2]bool // the previous stderr or stdout row was not a whole line
	pending *pending
	format  format
	recent  map[uint64]int64 // hashes of a database's latest errors
}

// Flush gives up waiting for a traceback, before the reader is discarded.
func (Files) Flush(t *Tail) []Log { return t.flush() }

func (t *Tail) flush() []Log {
	if t.pending == nil {
		return nil
	}
	l := t.pending.done()
	t.pending = nil
	return []Log{l}
}

const readBudget = 32 << 10

// Docker splits a very long line into rows; only the last one ends the line.
var lineEnd = []byte(`\n","stream":`)

// settled is how long a file must be quiet before a traceback that is not
// there yet is no longer expected.
const settled = 2 * time.Second

// Poll follows only a selected container's JSON log or its explicitly verified
// Gunicorn volume. On initial attach, start at EOF. Never follow rotated names.
// The newest error can wait for its traceback until the end of the next poll.
func (fs Files) Poll(t *Tail, id string, task Task, mount *Mount, now time.Time) ([]Log, bool) {
	logs, gap := fs.poll(t, id, task, mount, now)
	if p := t.pending; p != nil {
		if p.held || now.Sub(t.info.ModTime()) >= settled {
			logs = append(logs, t.flush()...)
		} else {
			p.held = true
		}
	}
	return logs, gap
}

func (fs Files) poll(t *Tail, id string, task Task, mount *Mount, now time.Time) ([]Log, bool) {
	if !ContainerID.MatchString(id) || !config.Workload(task.Workload) || task.TaskID == "" {
		return nil, true
	}
	var f *os.File
	var err error
	source := "container_logs"
	if mount != nil {
		if !mount.Approved(task.Workload) {
			return nil, true
		}
		f, err = fs.gunicorn(*mount)
		source = "gunicorn_logs"
	} else {
		f, err = fs.open("var/lib/docker/containers/"+id+"/"+id+"-json.log", false)
	}
	if err != nil {
		return nil, true
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, true
	}
	if t.info == nil {
		t.info = info
		t.offset = info.Size()
		return nil, false
	}
	var logs []Log
	gap := !os.SameFile(t.info, info) || info.Size() < t.offset
	if gap {
		logs = t.flush()
		*t = Tail{info: info, format: t.format, recent: t.recent}
	}
	t.info = info
	if info.Size()-t.offset > readBudget {
		logs = append(logs, t.flush()...)
		t.offset = info.Size() - readBudget
		t.skip = true
		gap = true
	}
	if info.Size() == t.offset {
		return logs, gap
	}
	b, err := io.ReadAll(io.NewSectionReader(f, t.offset, info.Size()-t.offset))
	if err != nil {
		return logs, true
	}
	seen := 0
	for len(b) > 0 {
		line, rest, ok := bytes.Cut(b, []byte{'\n'})
		if !ok {
			if len(b) >= readBudget {
				t.offset += int64(len(b))
				t.skip = true
				gap = true
			}
			break
		}
		t.offset += int64(len(line) + 1)
		b = rest
		if t.skip || len(line) > 8192 {
			gap = gap || !t.skip
			t.skip = false
			if mount == nil && !bytes.Contains(line, lineEnd) {
				t.partial = [2]bool{true, true}
			}
			continue
		}
		at := now
		msg := string(line)
		stream := ""
		whole := true
		if mount == nil {
			var row struct {
				Log, Stream string
				Time        time.Time
			}
			if json.Unmarshal(line, &row) != nil || row.Time.After(now) || now.Sub(row.Time) > time.Minute {
				gap = true
				continue
			}
			if row.Stream != "stderr" && row.Stream != "stdout" {
				continue
			}
			msg = row.Log
			at = row.Time
			stream = row.Stream
			// The rest of a split line can begin inside a value, so its text
			// can be neither masked nor followed.
			partial := &t.partial[0]
			if stream == "stdout" {
				partial = &t.partial[1]
			}
			whole = !*partial
			*partial = !strings.HasSuffix(msg, "\n")
		}
		code, text, service := applicationError(msg), msg, false
		if mount == nil {
			code, text, service = t.classify(msg, whole)
		}
		if p := t.pending; p != nil && p.stream == stream && whole {
			if p.follow(msg, code != "") {
				continue
			}
			logs = append(logs, t.flush()...)
		}
		if code == "" || healthPath.MatchString(msg) {
			continue
		}
		logs = append(logs, t.flush()...)
		if seen >= 16 {
			gap = true
			continue
		}
		p := newPending(at.UnixMilli(), source, code, stream, text, whole)
		if service {
			same, over := t.repeat(p.log.Message, p.log.At)
			gap = gap || over
			if same || over {
				continue
			}
		}
		seen++
		t.pending = p
	}
	return logs, gap
}

// healthPath matches only the exact excluded health paths (/healthcheck and
// /ping, with or without a trailing slash or query) as a whole path, so
// /pingback, /api/ping or /healthchecks/3 keep their error evidence.
var healthPath = regexp.MustCompile(`(?:^|[\s"'=(]|https?://[^/\s"']+)/(?:healthcheck|ping)/?(?:[?#\s"')]|$)`)

// Fact is for local correlation only. Neither the journal line nor the container
// ID crosses the privilege boundary. Global pressure is a host fact even when
// the victim is not a Docker task; cgroup pressure requires a specific victim.
type Fact struct {
	Log
	Container string
}

var victim = regexp.MustCompile(`(?:^|[, ])task_memcg=/system.slice/docker-([a-f0-9]{64})\.scope(?:,| |$)`)

func parseJournal(r io.Reader, now time.Time) ([]Fact, error) {
	lines := proc.NewLines(io.LimitReader(r, 1<<20))
	var facts []Fact
	for i := 0; ; i++ {
		line, err := lines.Next()
		if err == io.EOF {
			return facts, nil
		}
		if err != nil || i >= 256 {
			return nil, unavailable
		}
		var row struct {
			Transport string `json:"_TRANSPORT"`
			Unit      string `json:"_SYSTEMD_UNIT"`
			Timestamp string `json:"__REALTIME_TIMESTAMP"`
			Message   string `json:"MESSAGE"`
			Priority  string `json:"PRIORITY"`
		}
		if json.Unmarshal(line, &row) != nil {
			continue
		}
		ts, err := strconv.ParseInt(row.Timestamp, 10, 64)
		at := time.UnixMicro(ts)
		if err != nil || at.After(now) || now.Sub(at) > time.Minute {
			continue
		}
		if row.Transport == "kernel" && strings.Contains(row.Message, "oom-kill:") {
			var container string
			if match := victim.FindStringSubmatch(row.Message); match != nil {
				// The overlap cache must not retain the underlying journal message.
				container = strings.Clone(match[1])
			}
			code := "kernel_oom"
			if strings.Contains(row.Message, "global_oom") {
				code = "host_oom"
			} else if container == "" {
				continue
			}
			facts = append(facts, Fact{Log{At: at.UnixMilli(), Source: "kernel", Code: code}, container})
		} else if row.Unit == "docker.service" && len(row.Priority) == 1 && row.Priority >= "0" && row.Priority <= "3" {
			facts = append(facts, Fact{Log: Log{At: at.UnixMilli(), Source: "docker", Code: "daemon_error"}})
		}
	}
}

// Journal has no path, unit, filter or command input. Bound both the query and
// its output, and reap the child even on malformed or overlong input.
func Journal(ctx context.Context, now time.Time) ([]Fact, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/journalctl", "--no-pager", "--quiet", "--output=json", "--output-fields=MESSAGE,PRIORITY,_TRANSPORT,_SYSTEMD_UNIT", "--since=@"+strconv.FormatInt(now.Add(-time.Minute).Unix(), 10), "-n", "256", "_TRANSPORT=kernel", "+", "_SYSTEMD_UNIT=docker.service")
	cmd.Env = []string{"LC_ALL=C"}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, unavailable
	}
	if cmd.Start() != nil {
		return nil, unavailable
	}
	facts, err := parseJournal(stdout, now)
	_ = stdout.Close()
	if cmd.Wait() != nil || err != nil {
		return nil, unavailable
	}
	return facts, nil
}
