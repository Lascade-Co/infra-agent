package redact

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// All names, addresses, numbers and tokens here are invented.
func TestMessageMasksPrivateValues(t *testing.T) {
	const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJleGFtcGxlIn0.c2lnbmF0dXJlLWV4YW1wbGU"
	for in, want := range map[string]string{
		// The two shapes this exists for.
		`ERROR shop.utils - UID:4821 - Unable to fetch user profile from billing - {'response': '{"errors":[{"detail":null}],"error_code":"not_authenticated","status_code":401}'}`: `ERROR shop.utils - UID:… - Unable to fetch user profile from billing - {'response': '{"errors":[{"detail":null}],"error_code":"not_authenticated","status_code":401}'}`,
		`[ERROR] Error handling request /orders/?email=jo@example.com&page=2`:                                                                                                       `[ERROR] Error handling request /orders/?…`,
		// Addresses, URLs and credentials.
		`mail to jo.o'neil+x@mail.example.com failed`:                     `mail to … failed`,
		`mail to 'jo@example.com' failed, jo%40example.com`:               `mail to '…' failed, …`,
		`connect 192.0.2.17:5432 and [2001:db8::7]:443, ::1`:              `connect …:5432 and […]:443, …`,
		`peer ::ffff:192.0.2.17 mac 02:00:5e:10:00:ff`:                    `peer … mac …`,
		`GET https://api.example.com/v1/x?q=it's&token=abc#frag HTTP/1.1`: `GET https://api.example.com/v1/x?… HTTP/1.1`,
		`see https://api.example.com/v1/x#section`:                        `see https://api.example.com/v1/x#…`,
		`search?q=blue+shoes failed`:                                      `search?… failed`,
		`postgres://shop:p@ss/w0rd@db.example.com:5432/shop`:              `postgres://…@db.example.com:5432/shop`,
		`redis://:hunter2@cache:6379/0`:                                   `redis://…@cache:6379/0`,
		`Authorization: Bearer abc.def`:                                   `Authorization: …`,
		`sent 'Authorization: Token abc' to host`:                         `sent 'Authorization: …' to host`,
		`{'Authorization': 'Basic am86cHc=', 'Accept': '*/*'}`:            `{'Authorization': '…', 'Accept': '*/*'}`,
		`Cookie: sessionid=abc; theme=dark`:                               `Cookie: …`,
		`[(b'host', b'shop.example.com'), (b'cookie', b'sid=abc; a=b')]`:  `[(b'host', b'shop.example.com'), (b'cookie', b'…')]`,
		`rejected Bearer abcdef for scope`:                                `rejected Bearer … for scope`,
		`header Basic am86cHc= refused`:                                   `header Basic … refused`,
		`got ` + jwt + ` back`:                                            `got … back`,
		`order 123e4567-e89b-12d3-a456-426614174000 missing`:              `order … missing`,
		`digest 9f86d081884c7d659a2feaa0c55ad015 bad`:                     `digest … bad`,
		`key demo_key_8fKq2ZpLw9XtRb4Yc7Nd bad`:                           `key … bad`,
		`blob YWJjZGVmZ2hpamtsbW5vcA== bad`:                               `blob … bad`,
		`GET /files/8fKq2ZpLw9XtRb4Yc7Nd/report.pdf`:                      `GET /files/…/report.pdf`,
		// Named secrets in every quoting.
		`password=hunter2 host=db`:                                            `password=… host=db`,
		`password: correct horse battery, retry 2`:                            `password: …, retry 2`,
		`{"password":"a\"b","api_key":"k","apiKey": "k", "n": 3}`:             `{"password":"…","api_key":"…","apiKey": "…", "n": 3}`,
		`{'db_passwd': 'don\'t', 'dsn': "x y", 'token': None}`:                `{'db_passwd': '…', 'dsn': "…", 'token': None}`,
		`"{\"client_secret\": \"abc def\", \"code\": 7}"`:                     `"{\"client_secret\": \"…\", \"code\": 7}"`,
		`{'session': {'a': 'b)', 'c': [1, 2]}, 'ok': True}`:                   `{'session': {…}, 'ok': True}`,
		`Client(token='abc', secret=SecretStr('abc def'), retries=3)`:         `Client(token='…', secret=…, retries=3)`,
		`'token': 'cut off in the mid`:                                        `'token': '…`,
		`run --db-password hunter two`:                                        `run --db-password … two`,
		`X-Api-Key: abc, accessToken=abc; signature=abc`:                      `X-Api-Key: …, accessToken=…; signature=…`,
		`reset password 'abc def' used, OTP 1234 wrong`:                       `reset password '…' used, OTP … wrong`,
		`<Password>a b</Password> :password => "abc", key -> abc, key != abc`: `<Password>…</Password> :password => "…", key -> …, key != …`,
		`session abc123def expired`:                                           `session … expired`,
		// People.
		`user_id=7 userId: 7 "user": {"id": 7}`:                   `user_id=… userId: … "user": {…}`,
		`user 12 and User #9 at /users/31/edit uid 5`:             `user … and User #… at /users/…/edit uid …`,
		`<User: Jo Example> has no cart`:                          `<User: …> has no cart`,
		`{'first_name': 'Jo', 'phone': '555', 'username': 'jo'}`:  `{'first_name': '…', 'phone': '…', 'username': '…'}`,
		`call +44 20 7946 0958 or (555) 010-9999 or 555-010-9999`: `call … or … or …`,
		`invoice 1048576 of 12345`:                                `invoice … of …`,
		`open /home/jo/shop/app.py`:                               `open /home/…/shop/app.py`,
		// Databases and coordinates.
		`DETAIL: Key (email)=(jo@example.com) already exists.`:                    `DETAIL: Key (email)=(…) already exists.`,
		`Key (lower(name::text), n)=(jo (x), 4) already exists.`:                  `Key (lower(name::text), n)=(…) already exists.`,
		`Failing row contains (4, Jo Example, null).`:                             `Failing row contains (…)`,
		`Duplicate entry 'jo' for key 'users.name'`:                               `Duplicate entry '…' for key 'users.name'`,
		`invalid input syntax for type integer: "jo"`:                             `invalid input syntax for type integer: "…"`,
		`[SQL: INSERT INTO t (a) VALUES ('jo', 3)]`:                               `[SQL: INSERT INTO t (a) VALUES (…)`,
		`near lat=12.97 lng: 77.59 or (12.9716, 77.5946) lat 12.9 POINT(77.5 12)`: `near lat=… lng: … or (…) lat … POINT(…)`,
		// Layout.
		"\x1b[31mfirst\x1b[0m\r\n\tsecond\x00\u202e third": `first second third`,
		`first\nsecond\\tthird`:                            `first second third`,
	} {
		if got := Message(in, 500); got != want {
			t.Errorf("%s\n got %s\nwant %s", in, got, want)
		}
	}
}

func TestMessageKeepsWhatExplainsAnError(t *testing.T) {
	for _, s := range []string{
		`ERROR django.security.DisallowedHost Invalid HTTP_HOST header: 'shop7.example.com'. You may need to add 'shop7.example.com' to ALLOWED_HOSTS.`,
		`django.db.utils.OperationalError: connection to server at "db.example.com", port 5432 failed: timeout expired`,
		`HTTP 503 from upstream after 3 retries in 12.5s (error_code=rate_limited, status_code=429)`,
		`"GET /api/orders/ HTTP/1.1" 500 145`,
		`shop.auth.tokens.InvalidTokenError: Signature has expired`,
		`KeyError: 'token'`,
		`ERROR shop.auth: Login failed`,
		`rest_framework.exceptions.AuthenticationFailed: Incorrect authentication credentials.`,
		`could not refresh token: DecodeError('Not enough segments')`,
		`Bearer token missing, Basic authentication required, token expired`,
		`time data '2026-12-23 10:00:00' does not match format '%Y-%m-%d'`,
		`Task shop.tasks.sync_inventory_from_warehouse[3] raised unexpected: ValueError('bad')`,
		`/usr/local/lib/python3.12/site-packages/django/core/handlers/base.py line 197`,
		`std::vector token_type=x max_connections=100 'token': '' password=None`,
		`relation "shop_orderitem" does not exist at character 15`,
		`naïve café – 完了 ✓`,
	} {
		if got := Message(s, 500); got != s {
			t.Errorf("changed\n     %s\n got %s", s, got)
		}
	}
}

func TestMessageBounds(t *testing.T) {
	for _, limit := range []int{1, 3, 10, 500} {
		got := Message(strings.Repeat("é", 400), limit)
		if len(got) > max(limit, len(Hidden)) || !utf8.ValidString(got) || !strings.HasSuffix(got, Hidden) {
			t.Errorf("limit %d: %q", limit, got)
		}
	}
	// A value cut by the input bound must not survive in part.
	for pad := maxMessage - 40; pad < maxMessage; pad++ {
		in := "password=" + strings.Repeat("x", pad) + " mail jo.example.person@mail.example.com and more text after it"
		if got := Message(in, 500); strings.Contains(got, "jo") {
			t.Fatalf("pad %d: %q", pad, got)
		}
	}
	if Message("", 500) != "" || Message(" \n\x00", 500) != "" || Message("bad \xff byte", 500) != "bad \uFFFD byte" {
		t.Error("empty or invalid text")
	}
	for s, ok := range map[string]bool{"fine …": true, "a\nb": false, "a\x1b[0m": false, "a\u202eb": false, "\xff": false, strings.Repeat("x", 11): false} {
		if IsMessage(s, 10) != ok {
			t.Errorf("IsMessage(%q) != %t", s, ok)
		}
	}
}

func FuzzMessage(f *testing.F) {
	for _, s := range []string{
		`ERROR a.b - UID:1 - {'token': 'x', "password": "y\"z"} jo@example.com 192.0.2.1`, `Key (a)=(b) already exists.`, `://a@b?c=d#e`, "\x1b[31m\\n…", `<User: a>`, `password: a b, c`,
		`'\\\'"token\\":`, `a::b::c 1:2:3:4:5`, `Authorization: "`, `Bearer Bearer Bearer`, `/home//Users/a+44 20 7946 0958`,
	} {
		f.Add(s, 500)
	}
	f.Fuzz(func(t *testing.T, s string, limit int) {
		if limit < len(Hidden) || limit > 2000 {
			limit = 500
		}
		got := Message(s, limit)
		if !IsMessage(got, limit) {
			t.Fatalf("not one bounded line: %q", got)
		}
		if again := Message(got, limit); again != got {
			t.Fatalf("not idempotent\n in %q\n 1st %q\n 2nd %q", s, got, again)
		}
	})
}

func BenchmarkMessage(b *testing.B) {
	for name, s := range map[string]string{
		"typical": `ERROR shop.utils - UID:4821 - Unable to fetch user profile from billing - {'response': '{"errors":[{"detail":null}],"error_code":"not_authenticated","status_code":401}'}`,
		"8KiB":    strings.Repeat(`{'token': 'abc', 'n': 12345} `, 280),
		"quotes":  strings.Repeat(`'token':'`, 900),
		"nested":  strings.Repeat(`token=(`, 1100),
	} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				Message(s, 500)
			}
		})
	}
}
