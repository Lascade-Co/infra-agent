package inputs

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"infra-agent/internal/redact"
)

// A call path is a Python traceback without its source lines: the file, line
// and function of each call, then the exception. Everything in it is masked.
const (
	MaxTrace  = 8 << 10 // the whole call path
	maxFrames = 6 << 10 // the calls of the final exception
	maxCause  = 2 << 10 // the calls of one earlier exception of the chain
	maxCauses = 5
	keepFirst = 5 // outermost calls that stay when the middle is left out

	handled = handling + ", another exception occurred:"
	caused  = cause + " of the following exception:"
)

var (
	sentFrame = regexp.MustCompile(`^  File "([^"]+)", line (\d{1,8})(?:, in (\S+))?$`)
	// Python folds a recursion itself.
	repeated = regexp.MustCompile(`^  \[Previous line repeated \d{1,9} more times?\]$`)
	leftOut  = regexp.MustCompile(`^(?:  )?\[… \d{1,9} (?:calls|exceptions) left out\]$`)
	sentType = regexp.MustCompile(`^([A-Za-z_][\w.]*)(?:: (.+))?$`)
)

// traceback holds the masked calls of one exception within a byte limit.
type traceback struct {
	calls   []string
	size    int
	omitted int
	raised  string
	link    string // how the next exception of the chain relates to this one
}

func (t *traceback) add(call string, limit int) {
	t.calls = append(t.calls, call)
	t.size += len(call) + 1
	t.fit(limit)
}

// fit leaves out calls from the middle: the first ones name the entry point
// and the last ones the fault.
func (t *traceback) fit(limit int) {
	for t.size > limit && len(t.calls) > keepFirst+1 {
		t.size -= len(t.calls[keepFirst]) + 1
		t.calls = slices.Delete(t.calls, keepFirst, keepFirst+1)
		t.omitted++
	}
}

func (t *traceback) write(b *strings.Builder) {
	b.WriteString(tracebackStart + "\n")
	for i, call := range t.calls {
		if i == keepFirst && t.omitted > 0 {
			b.WriteString("  [… " + strconv.Itoa(t.omitted) + " calls left out]\n")
		}
		b.WriteString(call + "\n")
	}
	b.WriteString(t.raised)
}

// callPath joins the chain, the first cause first like Python. The causes next
// to the final exception give way when all of them do not fit.
func callPath(causes []traceback, skipped int, last traceback) string {
	if len(last.calls) == 0 {
		return ""
	}
	for {
		var b strings.Builder
		for _, t := range causes {
			t.write(&b)
			b.WriteString("\n\n" + t.link + "\n\n")
		}
		if skipped > 0 {
			b.WriteString("[… " + strconv.Itoa(skipped) + " exceptions left out]\n\n")
		}
		last.write(&b)
		if b.Len() <= MaxTrace || len(causes) == 0 {
			return b.String()
		}
		causes, skipped = causes[:len(causes)-1], skipped+1
	}
}

// call formats one frame. Unlike an error's own location it keeps where a
// library was installed, because that tells its calls from the application's.
// Code without a file, such as <frozen importlib._bootstrap>, has no location.
func call(file, line, function string) string {
	if file[0] == '<' {
		return ""
	}
	prefix := ""
	if m := library.FindStringSubmatch(file); m != nil {
		prefix = "/" + strings.Replace(m[1], "lib64/", "lib/", 1) + "/"
	}
	path, ok := maskedPath(file, redact.MaxFile-len(prefix))
	if path = redact.Message(prefix+path, redact.MaxFile); !ok || !redact.IsFilePath(path) {
		path = redact.Hidden
	}
	s := `  File "` + path + `", line ` + line
	if function == "" {
		return s
	}
	if function = redact.Message(function, redact.MaxFunction); !redact.IsFunction(function) {
		function = redact.Hidden
	}
	return s + ", in " + function
}

// maskedPath returns a path relative to the application or the library.
func maskedPath(file string, limit int) (string, bool) {
	file = redact.Message(root.ReplaceAllString(library.ReplaceAllString(file, ""), ""), 4*redact.MaxFile)
	if n := len(file) - limit + len(redact.Hidden); len(file) > limit {
		// The end of a path names the module.
		file = redact.Message(redact.Hidden+strings.ToValidUTF8(file[n:], ""), limit)
	}
	return file, redact.IsFilePath(file)
}

// cleanTrace checks every line of a call path and masks it again.
func cleanTrace(s string) (string, bool) {
	if len(s) > MaxTrace {
		return "", false
	}
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		switch {
		case line == "", line == tracebackStart, line == handled, line == caused, leftOut.MatchString(line), repeated.MatchString(line):
			continue
		}
		if m := sentFrame.FindStringSubmatch(line); m != nil {
			n, _ := strconv.Atoi(m[2])
			file, ok1 := cleanText(m[1], redact.MaxFile, redact.IsFilePath)
			function, ok2 := cleanText(m[3], redact.MaxFunction, redact.IsFunction)
			if !ok1 || !ok2 && m[3] != "" || n < 1 || n > redact.MaxLine {
				return "", false
			}
			lines[i] = `  File "` + file + `", line ` + m[2]
			if function != "" {
				lines[i] += ", in " + function
			}
			continue
		}
		m := sentType.FindStringSubmatch(line)
		if m == nil {
			return "", false
		}
		name, ok := cleanText(m[1], redact.MaxType, redact.IsExceptionType)
		if !ok {
			return "", false
		}
		if lines[i] = name; m[2] != "" {
			detail, ok := cleanText(m[2], maxDetail, nil)
			if !ok {
				return "", false
			}
			lines[i] += ": " + detail
		}
	}
	s = strings.Join(lines, "\n")
	return s, len(s) <= MaxTrace
}

// cleanText masks one value again. It reports false when the value never had
// the shape that masking gives, or is empty.
func cleanText(s string, limit int, shape func(string) bool) (string, bool) {
	if !redact.IsMessage(s, limit) {
		return "", false
	}
	s = redact.Message(s, limit)
	return s, s != "" && (shape == nil || shape(s))
}
