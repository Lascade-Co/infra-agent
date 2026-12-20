// Package redact applies the allowlist used before storage, metrics, notes and export.
package redact

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
)

// ErrExcluded marks health traffic that must not be retained at all.
var ErrExcluded = errors.New("excluded route")

var (
	// Neither sender-supplied route literals nor placeholder names are trusted.
	literal     = regexp.MustCompile(`^(?:u|orders|reset|api|status|healthcheck|ping)$`)
	placeholder = regexp.MustCompile(`^(?:\{(id|pk|order_id|user_id)\}|<(?:(?:int|str|slug|uuid|path):)?(id|pk|order_id|user_id)>)$`)
	requestID   = regexp.MustCompile(`^[0-9a-f]{16,32}$`)
)

var methods = map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "OPTIONS": true, "CONNECT": true, "TRACE": true, "_OTHER": true}

// Redact keeps only allowlisted, validated attributes and returns a bounded
// route template. Unknown or raw URL data is replaced, never forwarded.
func Redact(attrs map[string]string, route string) (map[string]string, string, error) {
	tmpl := Route(route)
	if path, _, _ := strings.Cut(strings.SplitN(route, "#", 2)[0], "?"); excluded(tmpl) || excluded(path) {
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

// Route returns a bounded template without trusting sender-supplied labels.
// Only reviewed literals and placeholders survive, even in a framework template.
func Route(route string) string {
	if route == "unknown" || route == "overflow" {
		return route
	}
	path, _, _ := strings.Cut(strings.SplitN(route, "#", 2)[0], "?")
	if !strings.HasPrefix(path, "/") {
		// Django ResolverMatch.route omits the leading slash.
		if !literal.MatchString(strings.SplitN(path, "/", 2)[0]) {
			return "unknown"
		}
		path = "/" + path
	}
	if len(path) > 2048 {
		return "unknown"
	}
	if path == "/" {
		return "/"
	}
	raw := strings.Split(path[1:], "/")
	segments := make([]string, 0, len(raw))
	for i, s := range raw {
		if s == "" {
			if i == len(raw)-1 {
				segments = append(segments, "")
			}
			continue
		}
		if m := placeholder.FindStringSubmatch(s); m != nil {
			s = "{" + m[1] + m[2] + "}"
		} else if !literal.MatchString(s) {
			s = "{id}"
		}
		segments = append(segments, s)
	}
	out := "/" + strings.Join(segments, "/")
	if len(out) > 200 {
		return "overflow"
	}
	return out
}
