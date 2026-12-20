package redact

import (
	"maps"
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
	for path, want := range map[string]string{"/": "/", "/orders/{order_id}/": "/orders/{order_id}/", "/orders/<int:pk>/": "/orders/{pk}/", "/u/alice": "/u/{id}", "/reset/ABC_secret-123/": "/reset/{id}/", "/u/a%40example.com": "/u/{id}", "/u/alice#SECRET": "/u/{id}", "unknown": "unknown", "https://example.invalid/?token=SECRET": "unknown", "api/status/": "/api/status/", "u/alice": "/u/{id}", "/reset/SECRET/<": "/reset/{id}/{id}", "/abcSECRET123": "/{id}", "/reset/{SECRET}/": "/reset/{id}/", "/orders/<path:pk>/": "/orders/{pk}/", "/Orders/": "/{id}/", "/orders/{order_id}/{user_id}/": "/orders/{order_id}/{user_id}/", "orders/<int:pk>/": "/orders/{pk}/", "": "unknown", "//example.invalid/x": "/{id}/{id}", "mailto:SECRET": "unknown", strings.Repeat("/id", 100): "overflow"} {
		clean, r, err := Redact(map[string]string{"http.request.method": "SECRET", "infra.event": "SECRET", "infra.request_id": "SECRET", "http.status_code": "SECRET"}, path)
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
