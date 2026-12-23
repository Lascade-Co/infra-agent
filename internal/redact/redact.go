// Package redact applies the allowlists and masks used before storage, metrics, notes and export.
package redact

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
)

// ErrExcluded marks health traffic that must not be retained at all.
var ErrExcluded = errors.New("excluded route")

var requestID = regexp.MustCompile(`^[0-9a-f]{16,32}$`)

var methods = map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "OPTIONS": true, "CONNECT": true, "TRACE": true, "_OTHER": true}

// Redact keeps only allowlisted, validated attributes and returns a bounded
// route template. Unknown or raw URL data is replaced, never forwarded.
func Redact(attrs map[string]string, route string) (map[string]string, string, error) {
	tmpl := Route(route)
	path := cutQuery(route)
	// A query that looks like a pattern must not hide a health path.
	if excluded(tmpl) || excluded(path) || path != route && !isPattern(path) && excluded(Route(path)) {
		return nil, "", ErrExcluded
	}
	out := map[string]string{}
	for k, v := range attrs {
		switch k {
		case "http.request.method":
			if methods[v] {
				out[k] = v
			}
		case "http.response.status_code", "http.status_code":
			if n, err := strconv.Atoi(v); err == nil && n >= 100 && n <= 599 && strconv.Itoa(n) == v {
				out[k] = v
			}
		case "infra.event":
			if v == "request.start" || v == "request.finish" {
				out[k] = v
			}
		case "infra.request_id":
			if requestID.MatchString(v) {
				out[k] = v
			}
		}
	}
	return out, tmpl, nil
}

func excluded(path string) bool {
	switch path {
	case "/healthcheck", "/healthcheck/", "/ping", "/ping/":
		return true
	}
	return false
}

const (
	maxRoute   = 200
	maxSegment = 40
)

// Route returns a bounded, readable template. Ordinary words and named
// placeholders stay; a segment that looks like a value becomes {id}. Django
// and REST framework patterns, including regular expressions, are normalised.
// It is linear, and its result maps to itself.
func Route(route string) string {
	if route == "unknown" || route == "overflow" {
		return route
	}
	if len(route) > 2048 {
		return "unknown"
	}
	path := route
	pattern := isPattern(route)
	if pattern {
		path = unpattern(route)
	} else {
		path = cutQuery(route)
	}
	if !strings.HasPrefix(path, "/") {
		// Django ResolverMatch.route omits the leading slash. Anything else
		// without one, such as another URL scheme, is not a route.
		first, _, _ := strings.Cut(path, "/")
		if first == "" && !pattern || first != "" && !templated(first) {
			return "unknown"
		}
		path = "/" + path
	}
	if path == "/" {
		return "/"
	}
	var out strings.Builder
	for rest := path[1:]; ; {
		s, next, more := strings.Cut(rest, "/")
		if s != "" || !more {
			out.WriteByte('/')
			out.WriteString(segment(s))
		}
		if out.Len() > maxRoute {
			return "overflow"
		}
		if !more {
			return out.String()
		}
		rest = next
	}
}

func cutQuery(s string) string {
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		return s[:i]
	}
	return s
}

func isPattern(s string) bool {
	return strings.Contains(s, "^") || strings.Contains(s, "(?P<") || strings.HasSuffix(s, "$")
}

func templated(s string) bool { _, ok := template(s); return ok }

func segment(s string) string {
	if s == "" {
		return ""
	}
	if t, ok := template(s); ok {
		return t
	}
	return "{id}"
}

// template accepts words, placeholders and both together, such as
// "{pk}.json". The words may not look like an identifier.
func template(s string) (string, bool) {
	var out strings.Builder
	letters, digits := 0, 0
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			digits++
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '_', c == '.', c == '~', c == '-':
			letters++
		case c == '{' || c == '<':
			closing := byte('}')
			if c == '<' {
				closing = '>'
			}
			end := strings.IndexByte(s[i:], closing)
			if end < 0 {
				return "", false
			}
			name := s[i+1 : i+end]
			if converter, after, ok := strings.Cut(name, ":"); ok && c == '<' && identifier(converter) {
				name = after
			}
			if !identifier(name) {
				return "", false
			}
			out.WriteString("{" + name + "}")
			i += end + 1
			continue
		default:
			return "", false
		}
		out.WriteByte(c)
		i++
	}
	literal := letters + digits
	if literal > maxSegment || digits > 2 || digits > 0 && letters == 0 {
		return "", false
	}
	return out.String(), true
}

func identifier(s string) bool {
	if s == "" || len(s) > maxSegment || s[0] >= '0' && s[0] <= '9' {
		return false
	}
	for i := range len(s) {
		if c := s[i]; c != '_' && (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			return false
		}
	}
	return true
}

// unpattern turns a URL regular expression into a template: a named group
// becomes its name, and any other matching part {id}.
func unpattern(s string) string {
	var out strings.Builder
	id := func() {
		if !strings.HasSuffix(out.String(), "{id}") {
			out.WriteString("{id}")
		}
	}
	for i := 0; i < len(s); {
		c := s[i]
		i++
		atom := false
		switch c {
		case '^', '$', '*', '+':
		case '#':
			return out.String()
		case '\\':
			if i == len(s) {
				break
			}
			switch e := s[i]; {
			case strings.IndexByte("AZzbB", e) >= 0:
			case strings.IndexByte("dDwWsS", e) >= 0:
				id()
			default:
				out.WriteByte(e)
			}
			i++
			atom = true
		case '[':
			i = class(s, i)
			id()
			atom = true
		case '(':
			end := group(s, i)
			body := s[i:end]
			switch {
			case strings.HasPrefix(body, "?P<"), strings.HasPrefix(body, "?<") && !strings.HasPrefix(body, "?<=") && !strings.HasPrefix(body, "?<!"):
				name, _, _ := strings.Cut(body[strings.IndexByte(body, '<')+1:], ">")
				if identifier(name) {
					out.WriteString("{" + name + "}")
				} else {
					id()
				}
			case strings.HasPrefix(body, "?") && !strings.HasPrefix(body, "?:"): // lookaround or flags
			default:
				id()
			}
			i = min(end+1, len(s))
			atom = true
		case '.':
			if i < len(s) && (s[i] == '*' || s[i] == '+') {
				id()
			} else {
				out.WriteByte(c)
			}
		case '?':
			// An optional / or letter, unless a query string follows.
			if i < len(s) && strings.IndexByte("/$^(\\", s[i]) < 0 {
				return out.String()
			}
		default:
			out.WriteByte(c)
		}
		if atom {
			for i < len(s) && strings.IndexByte("*+?", s[i]) >= 0 {
				i++
			}
			if i+1 < len(s) && s[i] == '{' && s[i+1] >= '0' && s[i+1] <= '9' {
				if end := strings.IndexByte(s[i:], '}'); end >= 0 {
					i += end + 1
				}
			}
		}
	}
	return out.String()
}

// class returns the position after the character class that starts before i.
func class(s string, i int) int {
	if i < len(s) && s[i] == '^' {
		i++
	}
	for first := true; i < len(s); first = false {
		switch {
		case s[i] == '\\':
			i++
		case s[i] == ']' && !first:
			return i + 1
		}
		i++
	}
	return len(s)
}

// group returns the position of the parenthesis that closes the group.
func group(s string, i int) int {
	for depth := 1; i < len(s); {
		switch s[i] {
		case '\\':
			i++
		case '[':
			i = class(s, i+1)
			continue
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return i
			}
		}
		i++
	}
	return len(s)
}
