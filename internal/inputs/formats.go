package inputs

import (
	"hash/maphash"
	"regexp"
	"strings"
)

// Celery, PostgreSQL and Redis write their own log lines, whatever the
// application's log format is. Each is recognised by its whole prefix, so
// ordinary text that mentions an error is never mistaken for one.
var (
	celeryLine   = regexp.MustCompile(`^\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3}: (ERROR|CRITICAL)/[^\]\s]{1,64}\] ?`)
	postgresLine = regexp.MustCompile(`^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d{1,6})? (?:[A-Za-z]{2,5}|[+-]\d\d(?::?\d\d)?) \[\d+\] (DEBUG\d?|INFO|NOTICE|WARNING|LOG|ERROR|FATAL|PANIC|DETAIL|HINT|QUERY|CONTEXT|LOCATION|STATEMENT):  `)
	redisLine    = regexp.MustCompile(`^\d+:[XCSM] \d\d [A-Z][a-z]{2} \d{4} \d\d:\d\d:\d\d\.\d{3} ([.*#-]) `)
)

type format int

const (
	application format = iota
	postgres
	redis
)

var (
	// PostgreSQL reports these at LOG level only.
	postgresLoss = regexp.MustCompile(`^(?:[a-z ]+ \(PID \d+\) was terminated by (?:signal|exception)|archive command (?:failed|was terminated))`)
	// A restart, a deploy or a routine cancellation, not a fault.
	postgresRoutine = regexp.MustCompile(`^(?:the database system is (?:starting up|shutting down|not yet accepting connections|in recovery mode)|terminating (?:connection|background worker|autovacuum process|walreceiver process|logical replication worker).* due to administrator command|canceling autovacuum task)`)
	// Schema names explain an error. Any other quoted text can be a value.
	schemaName = regexp.MustCompile(`(?:^|[\s(])(?:constraint|relation|table|column|index|database|role|type|function|schema|sequence|encoding|extension|parameter|view|tablespace|language|trigger) $`)

	// Redis has no error level: "#" covers its banner and advice as well.
	redisFailure = regexp.MustCompile(`(?i)\b(?:errors?|fail(?:ed|ure|ing)?|can't|cannot|couldn't|unable|denied|out of memory|crashed by|corrupt(?:ed|ion)?|abort(?:ed|ing)|fatal|unrecoverable|attack|terminated by signal|panicked|guru meditation)\b`)
	redisLoss    = regexp.MustCompile(`(?i)crashed by|out of memory|guru meditation`)
)

// classify names the error in a line, or returns no code for anything else,
// with the text to mask. Only lines of a database are marked as repeating.
//
// The first line in the format of PostgreSQL or Redis settles what the
// container runs. From then on nothing else counts, because the lines around
// an error hold SQL statements, rows or client arguments.
func (t *Tail) classify(msg string, whole bool) (code, text string, service bool) {
	if t.format == application && !whole {
		return applicationError(msg), msg, false
	}
	if m := postgresLine.FindStringSubmatch(msg); m != nil && whole && t.format != redis {
		t.format = postgres
		code, text = postgresError(m[1], strings.TrimSpace(msg[len(m[0]):]))
		return code, text, true
	}
	if m := redisLine.FindStringSubmatch(msg); m != nil && whole && t.format != postgres {
		t.format = redis
		code, text = redisError(m[1], strings.TrimSpace(msg[len(m[0]):]))
		return code, text, true
	}
	if t.format != application {
		return "", "", true
	}
	if m := celeryLine.FindStringSubmatch(msg); m != nil {
		return strings.ToLower(m[1]), m[1] + " " + msg[len(m[0]):], false
	}
	return applicationError(msg), msg, false
}

func applicationError(msg string) string {
	switch {
	case strings.Contains(msg, "[CRITICAL] WORKER TIMEOUT"):
		return "worker_timeout"
	case strings.Contains(msg, "[CRITICAL]"):
		return "critical"
	case strings.Contains(msg, "[ERROR]"), strings.HasPrefix(msg, "ERROR "):
		return "error"
	}
	return ""
}

func postgresError(level, text string) (code, masked string) {
	switch level {
	case "PANIC":
		code = "critical"
	case "ERROR", "FATAL":
		if postgresRoutine.MatchString(text) {
			return "", ""
		}
		code = "error"
	case "LOG":
		if !postgresLoss.MatchString(text) {
			return "", ""
		}
		code = "error"
		if !strings.HasPrefix(text, "archive") {
			code = "critical"
		}
	default:
		return "", ""
	}
	return code, level + ": " + hideQuoted(text)
}

// hideQuoted keeps quoted schema names. PostgreSQL does not escape a quote
// inside a value, so the first other quote hides everything up to the last.
func hideQuoted(s string) string {
	for from := 0; ; {
		open := strings.IndexByte(s[from:], '"')
		if open < 0 {
			return s
		}
		open += from
		end := strings.IndexByte(s[open+1:], '"')
		if end >= 0 && schemaName.MatchString(s[:open]) {
			from = open + end + 2
			continue
		}
		if last := strings.LastIndexByte(s, '"'); last > open {
			return s[:open] + `"…"` + s[last+1:]
		}
		return s[:open] + `"…"`
	}
}

func redisError(level, text string) (code, masked string) {
	if level != "#" || len(text) >= 7 && strings.EqualFold(text[:7], "warning") || !redisFailure.MatchString(text) {
		return "", ""
	}
	if redisLoss.MatchString(text) {
		return "critical", text
	}
	return "error", text
}

// maxRecent bounds the different errors one database can report in a minute.
// The host's applications share the same export allowance.
const maxRecent = 16

const repeatWindowMS = 60_000

var recentSeed = maphash.MakeSeed()

// repeat reports whether this reader sent the same masked text in the last
// minute, and whether a new one is over the limit. It holds only hashes.
func (t *Tail) repeat(text string, at int64) (same, over bool) {
	for k, seen := range t.recent {
		if at-seen >= repeatWindowMS {
			delete(t.recent, k)
		}
	}
	k := maphash.String(recentSeed, text)
	if _, ok := t.recent[k]; ok {
		return true, false
	}
	if len(t.recent) >= maxRecent {
		return false, true
	}
	if t.recent == nil {
		t.recent = map[uint64]int64{}
	}
	t.recent[k] = at
	return false, false
}
