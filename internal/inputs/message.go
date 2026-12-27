package inputs

import (
	"regexp"
	"strconv"
	"strings"

	"infra-agent/internal/redact"
)

const (
	maxText   = 500
	maxDetail = 300
)

// Text is the masked, bounded explanation of an application error. The root
// helper masks before anything else sees it; every later step masks again.
type Text struct {
	Message   string `json:"message,omitempty"`
	Exception string `json:"exception,omitempty"`
	Detail    string `json:"detail,omitempty"`
	File      string `json:"file,omitempty"`
	Line      int    `json:"line,omitempty"`
	Function  string `json:"function,omitempty"`
}

// Clean trusts nothing it is given. One invalid field discards the whole text
// but never the error: its source, code and time remain.
func (l Log) Clean() Log {
	t := l.Text
	l.Text = Text{}
	if l.Source != "container_logs" && l.Source != "gunicorn_logs" && l.Source != "health_check" || t == (Text{}) {
		return l
	}
	for _, f := range []struct {
		s     *string
		limit int
		shape func(string) bool
	}{{&t.Message, maxText, nil}, {&t.Exception, redact.MaxType, redact.IsExceptionType}, {&t.Detail, maxDetail, nil}, {&t.File, redact.MaxFile, redact.IsFilePath}, {&t.Function, redact.MaxFunction, redact.IsFunction}} {
		if *f.s == "" {
			continue
		}
		if !redact.IsMessage(*f.s, f.limit) {
			return l
		}
		*f.s = redact.Message(*f.s, f.limit)
		if *f.s == "" || f.shape != nil && !f.shape(*f.s) {
			return l
		}
	}
	if t.Message == "" || t.Exception == "" && t.Detail != "" || t.File == "" && (t.Line != 0 || t.Function != "") || t.File != "" && (t.Line < 1 || t.Line > redact.MaxLine) {
		return l
	}
	l.Text = t
	return l
}

// Body is what an operator reads: the message, then the exception and where
// it was raised. Without a message it names only the source and code.
func (l Log) Body() string {
	if l.Message == "" {
		return l.Source + " " + l.Code
	}
	var b strings.Builder
	b.WriteString(l.Message)
	if l.Exception != "" || l.File != "" {
		b.WriteString(" |")
	}
	if l.Exception != "" {
		b.WriteString(" " + l.Exception)
		if l.Detail != "" {
			b.WriteString(": " + l.Detail)
		}
	}
	if l.File != "" {
		b.WriteString(" at " + l.File + ":" + strconv.Itoa(l.Line))
		if l.Function != "" {
			b.WriteString(" in " + l.Function)
		}
	}
	return b.String()
}

// FailedCheck explains why Docker found a container unhealthy: what its last
// failed check printed. A traceback is reduced to its final line, because the
// rest quotes source code.
func FailedCheck(at int64, output string) Log {
	if strings.Contains(output, tracebackStart) {
		lines := strings.Split(strings.TrimSpace(output), "\n")
		output = lines[len(lines)-1]
	}
	l := Log{At: at, Source: "health_check", Code: "check_failed"}
	l.Message = redact.Message(colour.ReplaceAllString(output, ""), maxText)
	return l.Clean()
}

// LogFrom and Put are the record form of a log, shared by the recording and
// the exporter. Records written before messages existed have no text.
func LogFrom(attrs map[string]string) Log {
	line, _ := strconv.Atoi(attrs["line"])
	return Log{Source: attrs["source"], Code: attrs["code"], Text: Text{
		Message: attrs["message"], Exception: attrs["exception"], Detail: attrs["detail"],
		File: attrs["file"], Line: line, Function: attrs["function"],
	}}
}

func (l Log) Put(attrs map[string]string) {
	attrs["source"], attrs["code"] = l.Source, l.Code
	for k, v := range map[string]string{"message": l.Message, "exception": l.Exception, "detail": l.Detail, "file": l.File, "function": l.Function} {
		if v != "" {
			attrs[k] = v
		} else {
			delete(attrs, k)
		}
	}
	delete(attrs, "line")
	if l.Line > 0 {
		attrs["line"] = strconv.Itoa(l.Line)
	}
}

var (
	// The event has its own time, and a process ID explains nothing.
	stamp = regexp.MustCompile(`^((?:\[?(?:ERROR|CRITICAL)\]?[:,]? +)?)\[?\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d{1,9})?(?: ?(?:Z|UTC|[+-]\d\d:?\d\d))?\]?[ :,-]*(?:\[\d+\] *)?`)
	// These begin another record, so they cannot belong to a traceback.
	record = regexp.MustCompile(`^(?:\[|\d+[.:-]\d|"|(?:DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|CRITICAL|FATAL)\b)`)
	frame  = regexp.MustCompile(`^\s+File "([^"]+)", line (\d{1,7})(?:, in (\S+))?`)
	raised = regexp.MustCompile(`^([A-Za-z_][\w.]*)(?:: ?(.*))?$`)
	colour = regexp.MustCompile("\x1b\\[[0-9;]*m")

	library = regexp.MustCompile(`^.*/(?:site-packages|dist-packages|lib(?:64)?/python\d[\d.]*|python\d+\.zip)/`)
	root    = regexp.MustCompile(`^/(?:(?:home|Users)/[^/]+|root|usr/src/app|app|code)/`)
)

const (
	tracebackStart = "Traceback (most recent call last):"
	handling       = "During handling of the above exception"
	cause          = "The above exception was the direct cause"
	maxRaw         = 1024 // held file or function name, before masking
	// A multi-line exception message may separate two chained tracebacks.
	maxUnknown = 16
)

type stage int

const (
	logged   stage = iota // only the error line so far
	tracing               // inside a traceback
	finished              // its exception line was read
	chained               // another traceback was announced
)

type location struct {
	file, function string
	line           int
}

// pending is the one error whose traceback may still arrive. It holds masked
// text and the location of two frames, never the traceback or a source line.
type pending struct {
	log       Log
	stream    string
	stage     stage
	app, last location
	unknown   int
	held      bool // it already waited for one poll
}

func newPending(at int64, source, code, stream, msg string, whole bool) *pending {
	p := &pending{log: Log{At: at, Source: source, Code: code}, stream: stream}
	if whole {
		msg = strings.TrimSpace(colour.ReplaceAllString(msg, ""))
		p.log.Message = redact.Message(stamp.ReplaceAllString(msg, "$1"), maxText)
	}
	return p
}

// follow reads one more line of the same stream. It reports false when the
// line cannot belong to this error, which is then complete. A line that is an
// error by itself always starts a new one, except as source inside a frame.
func (p *pending) follow(line string, isError bool) bool {
	line = strings.TrimRight(colour.ReplaceAllString(line, ""), " \t\r\n")
	if line == "" {
		return true
	}
	if line == tracebackStart {
		if p.stage == finished {
			return false
		}
		p.stage, p.app, p.last = tracing, location{}, location{}
		return true
	}
	if p.stage == logged {
		return false
	}
	if p.stage == tracing && (line[0] == ' ' || line[0] == '\t') {
		if m := frame.FindStringSubmatch(line); m != nil && len(m[1]) <= maxRaw && len(m[3]) <= maxRaw {
			p.last = location{file: strings.Clone(m[1]), function: strings.Clone(m[3])}
			p.last.line, _ = strconv.Atoi(m[2])
			if !library.MatchString(m[1]) && m[1][0] != '<' {
				p.app = p.last
			}
		}
		return true
	}
	if isError || record.MatchString(line) {
		return false
	}
	if p.stage == tracing {
		if m := raised.FindStringSubmatch(line); m != nil {
			p.raise(m[1], m[2])
			p.stage = finished
			return true
		}
	} else if strings.HasPrefix(line, handling) || strings.HasPrefix(line, cause) {
		p.stage = chained
		return true
	}
	p.unknown++
	return p.unknown <= maxUnknown
}

// raise replaces the exception and its location together, so a chain reports
// its last complete member.
func (p *pending) raise(name, detail string) {
	p.log.Exception, p.log.Detail = "", ""
	if redact.Message(name, redact.MaxType) == name {
		p.log.Exception, p.log.Detail = strings.Clone(name), redact.Message(detail, maxDetail)
	}
	p.locate()
}

// locate prefers the last application frame. Paths are relative to the
// application or the library, and masked like any other text.
func (p *pending) locate() {
	at := p.app
	if at.file == "" {
		at = p.last
	}
	p.log.File, p.log.Line, p.log.Function = "", 0, ""
	file := redact.Message(root.ReplaceAllString(library.ReplaceAllString(at.file, ""), ""), 4*redact.MaxFile)
	if n := len(file) - redact.MaxFile + len(redact.Hidden); len(file) > redact.MaxFile {
		// The end of a path names the module.
		file = redact.Message(redact.Hidden+strings.ToValidUTF8(file[n:], ""), redact.MaxFile)
	}
	if at.line < 1 || !redact.IsFilePath(file) {
		return
	}
	p.log.File, p.log.Line = file, at.line
	if f := redact.Message(at.function, redact.MaxFunction); redact.IsFunction(f) {
		p.log.Function = f
	}
}

// done ends the wait. An unfinished traceback still has a useful frame.
func (p *pending) done() Log {
	if p.log.Exception == "" {
		p.locate()
	}
	return p.log.Clean()
}
