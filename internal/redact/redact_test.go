package redact

import (
	"maps"
	"regexp"
	"strings"
	"testing"
)

func TestRedactsBeforeAnyStorage(t *testing.T) {
	attrs := map[string]string{"http.request.method": "GET", "http.response.status_code": "503", "infra.event": "request.start"}
	for _, k := range []string{"url.query", "http.request.header.cookie", "Authorization", "http.response.body", "http.request.body", "user_id", "db.statement", "db.query.parameter.0", "process.environment", "error.message", "exception.stacktrace", "url.full", "http.route", "service.name", "custom"} {
		attrs[k] = "SECRET"
	}
	got, route, err := Redact(attrs, "/u/123?id=7")
	if err != nil || route != "/u/{id}" || !maps.Equal(got, map[string]string{"http.request.method": "GET", "http.response.status_code": "503", "infra.event": "request.start"}) {
		t.Errorf("unsafe attributes or route: %v", err)
	}
	for path, want := range map[string]string{"/": "/", "/orders/{order_id}/": "/orders/{order_id}/", "/orders/<int:pk>/": "/orders/{pk}/", "/u/a%40example.com": "/u/{id}", "/u/alice#SECRET": "/u/alice", "/u/alice?SECRET": "/u/alice", "/reset/ABC_secret-123/": "/reset/{id}/", "unknown": "unknown", "https://example.invalid/?token=SECRET": "unknown", "/abcSECRET123": "/{id}", "/orders/<path:pk>/": "/orders/{pk}/", "orders/<int:pk>/": "/orders/{pk}/", "": "unknown", "mailto:SECRET": "unknown", strings.Repeat("/abc", 100): "overflow"} {
		clean, r, err := Redact(map[string]string{"http.request.method": "SECRET", "infra.event": "SECRET", "infra.request_id": "SECRET", "http.status_code": "SECRET", "db.query.text": "SECRET"}, path)
		if err != nil || r != want || len(clean) != 0 {
			t.Errorf("wrong redaction for route: want %s, got %s", want, r)
		}
	}
	for _, path := range []string{"/ping/", "/healthcheck/?x=SECRET"} {
		if _, _, err := Redact(nil, path); err == nil {
			t.Error("health traffic leaked")
		}
	}
}

func TestRoutesStayReadable(t *testing.T) {
	for in, want := range map[string]string{
		"/ships/{pk}/":                          "/ships/{pk}/",
		"/api/v3/ships/{ship_id}/ports":         "/api/v3/ships/{ship_id}/ports",
		"/Orders/v10/a_b-c.d~e/":                "/Orders/v10/a_b-c.d~e/",
		"ships/<int:pk>/":                       "/ships/{pk}/",
		"ships/<pk>/<slug:port>.json":           "/ships/{pk}/{port}.json",
		"ships<drf_format_suffix:format>":       "/ships{format}",
		"/ships/7/2048/4821a/":                  "/ships/{id}/{id}/{id}/",
		"/ships/a1b2c3/v3":                      "/ships/{id}/v3",
		"/x/" + strings.Repeat("a", 40):         "/x/" + strings.Repeat("a", 40),
		"/x/" + strings.Repeat("a", 41):         "/x/{id}",
		"/ships/{bad name}/{}/<a:b:c>/<x":       "/ships/{id}/{id}/{id}/{id}",
		"/ships/é/a b/a=b/":                     "/ships/{id}/{id}/{id}/",
		"//ships///ports//":                     "/ships/ports/",
		"^ships/(?P<pk>[^/.]+)/$":               "/ships/{pk}/",
		"api/^ships/(?P<pk>[^/.]+)/$":           "/api/ships/{pk}/",
		"api/^ships\\.(?P<format>[a-z0-9]+)/?$": "/api/ships.{format}/",
		"^ships/(?P<pk>\\d+)/ports/?$":          "/ships/{pk}/ports/",
		"^(?P<lang>(?:en|de))/a/(\\d{4})/$":     "/{lang}/a/{id}/",
		"^files/(?P<path>.*)$":                  "/files/{path}",
		"^x/[0-9]{2,4}/.+/\\w+-\\d+$":           "/x/{id}/{id}/{id}-{id}",
		"^a(?=b)/(?!c)d\\Z":                     "/a/d",
		"^$":                                    "/",
		"^ships/(?P<pk>[^/.]+)/$?token=abc":     "/ships/{pk}/",
		"^ships/(?P<pk>unclosed":                "/ships/{pk}",
	} {
		got := Route(in)
		if got != want {
			t.Errorf("%s: got %s, want %s", in, got, want)
		}
		if again := Route(got); again != got {
			t.Errorf("%s: not stable, %s became %s", in, got, again)
		}
	}
}

// oldExcluded is the health check rule before routes became readable.
func oldExcluded(route string) bool {
	literal := regexp.MustCompile(`^(?:u|orders|reset|api|status|healthcheck|ping)$`)
	if route == "unknown" || route == "overflow" {
		return false
	}
	path, _, _ := strings.Cut(strings.SplitN(route, "#", 2)[0], "?")
	if excluded(path) {
		return true
	}
	if !strings.HasPrefix(path, "/") {
		if !literal.MatchString(strings.SplitN(path, "/", 2)[0]) {
			return false
		}
		path = "/" + path
	}
	if len(path) > 2048 {
		return false
	}
	var words []string
	parts := strings.Split(path[1:], "/")
	for _, s := range parts {
		if s != "" {
			words = append(words, s)
		}
	}
	return len(words) == 1 && (words[0] == "ping" || words[0] == "healthcheck")
}

func FuzzRoute(f *testing.F) {
	for _, s := range []string{"/ping/", "ping", "//ping//", "/ping?x", "healthcheck/#a", "/ping/a", "^ping/$", "/healthchecks", "/ships/(?P<pk>[^/.]+)/$", "a/<int:pk>/{x}", "\\", "^[", "^(\\", "/ping/^", "ping?^^x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := Route(s)
		if len(got) > maxRoute || Route(got) != got {
			t.Fatalf("%q: %q then %q", s, got, Route(got))
		}
		if got != "unknown" && got != "overflow" && !regexp.MustCompile(`^(?:/|(?:/[A-Za-z0-9_.~{}-]+)+/?)$`).MatchString(got) {
			t.Fatalf("%q: unsafe %q", s, got)
		}
		_, _, err := Redact(nil, s)
		// A pattern for exactly a health path is new; nothing else changed.
		pattern := strings.Contains(s, "^") || strings.Contains(s, "(?P<") || strings.HasSuffix(s, "$")
		if old := oldExcluded(s); old && err == nil || !old && err != nil && !pattern {
			t.Fatalf("%q: excluded %t, before %t", s, err != nil, old)
		}
	})
}
