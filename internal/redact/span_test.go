package redact

import (
	"maps"
	"strings"
	"testing"
)

func TestTextHidesOnlyCredentials(t *testing.T) {
	opaque := "8fKq2ZpLw9XtRb4Yc7Nd"
	web := "ey" + "JhbGciOiJub25lIn0" + ".e30.x"
	for in, want := range map[string]string{
		`password=abc user_id=7 email=jo@example.com`:                       `password=… user_id=7 email=jo@example.com`,
		`{'token': 'abc', 'user': {'id': 7, 'name': 'Jo'}, "api_key": "k"}`: `{'token': '…', 'user': {'id': 7, 'name': 'Jo'}, "api_key": "…"}`,
		`Authorization: Token abc`:                                          `Authorization: …`,
		`[(b'host', b'a.example.com'), (b'cookie', b'sid=abc')]`:            `[(b'host', b'a.example.com'), (b'cookie', b'…')]`,
		`bad Bearer abc.def here`:                                           `bad Bearer … here`,
		`postgres://shop:p/w@db.example.com:5432/shop refused`:              `postgres://…@db.example.com:5432/shop refused`,
		`GET https://api.example.com/v1/ships?key=abc#x`:                    `GET https://api.example.com/v1/ships?…`,
		`value ` + opaque + ` and ` + web:                                   `value … and …`,
		`Key (session_key)=(abc) already exists.`:                           `Key (session_key)=(…) already exists.`,
		"two\nlines \x1b[31mred":                                            `two lines red`,
	} {
		if got := Text(in, 500); got != want {
			t.Errorf("%s\n got %s\nwant %s", in, got, want)
		}
	}
	for _, s := range []string{
		`GET /ships/{pk}/`, `SELECT vessels_vessel`, `SELECT auth_token`, `GET api.example.com`, `redis GET`, `celery positions.refresh`, `BEGIN`,
		`duplicate key value violates unique constraint "users_user_email_key" DETAIL: Key (email)=(jo@example.com) already exists.`,
		`HTTPSConnectionPool(host='api.example.com', port=443): Read timed out. (read timeout=30)`,
		`User 48213 at 192.0.2.7 (+44 20 7946 0958) has no order 123e4567-e89b-12d3-a456-426614174000`,
		`KeyError: 'token'`, `Vessel matching query does not exist.`, `invalid literal for int() with base 10: 'x'`,
		`https://api.example.com:8443/users/jo@example.com not found`, `/orders/4821/items/a1b2c3d4e5`,
		`Missing fields: ['token', 'email']`,
	} {
		if got := Text(s, 500); got != s {
			t.Errorf("changed\n     %s\n got %s", s, got)
		}
	}
}

func TestSQLKeepsStructure(t *testing.T) {
	for _, s := range []string{
		`SELECT "users_user"."email" FROM "users_user" WHERE "users_user"."id" = %s`,
		`INSERT INTO "auth_token" ("key", "user_id") VALUES (%s, %s)`,
		`SELECT "s"."session_key" FROM "django_session" "s" INNER JOIN "auth_token" ON ("s"."session_key" = "auth_token"."key") WHERE ("s"."session_key" = %s AND "s"."expire_date" > %s) LIMIT 21`,
		`UPDATE "users_user" SET "password" = %s, "token" = NULL, "note" = '' WHERE "users_user"."id" IN (%s, %s)`,
		`SELECT data ? 'a', data #>> '{a,b}', to_char(at, 'YYYY-MM') FROM "ships" WHERE status = 'active' AND a / b > 1`,
		`ALTER TABLE "x" ADD CONSTRAINT "shop_ship_a1b2c3d4e5f6a7b8c9d0_uniq" UNIQUE ("a")`,
		`SAVEPOINT "s281473568123_x12"`, `GET ?`, `HSET ? ? ?`, `AUTH ?`, `SET session:? ? EX ?`,
	} {
		if got := SQL(s, 1000); got != s {
			t.Errorf("changed\n     %s\n got %s", s, got)
		}
	}
	for in, want := range map[string]string{
		`SELECT 1 FROM t WHERE "token" IN ('abc', 'it''s') AND x = ''`: `SELECT 1 FROM t WHERE "token" IN ('…', '…') AND x = ''`,
		`INSERT INTO "auth_token" ("key", "n") VALUES ('abc', 4)`:      `INSERT INTO "auth_token" ("key", "n") VALUES ('…', 4)`,
		`ALTER USER shop PASSWORD 'abc`:                                `ALTER USER shop PASSWORD '…`,
		`SELECT E'a\'b' AS x, 'def' AS password`:                       `SELECT E'…`,
		`SELECT "it's", 'abc' AS secret`:                               `SELECT "it's", '…' AS secret`,
		`SELECT dblink('postgres://a:b@db.example.com/x?sslmode=off')`: `SELECT dblink('postgres://…@db.example.com/x?…')`,
		`SELECT * FROM t WHERE ref = '8fKq2ZpLw9XtRb4Yc7Nd'`:           `SELECT * FROM t WHERE ref = '…'`,
		`SELECT "a" FROM t /* 8fKq2ZpLw9XtRb4Yc7Nd */ WHERE "b" = %s`:  `SELECT "a" FROM t /* … */ WHERE "b" = %s`,
	} {
		if got := SQL(in, 1000); got != want {
			t.Errorf("%s\n got %s\nwant %s", in, got, want)
		}
	}
}

func TestSpanTextIsAllowlistedAndBounded(t *testing.T) {
	good := map[string]string{"db.system.name": "postgresql", "db.query.text": "SELECT %s", "server.address": "db.example.com", "url.path": "/ships/7/", "celery.task": "positions.refresh",
		"exception.type": "shop.errors.Empty", "exception.message": "no cart for jo@example.com", "code.file.path": "cart/views.py", "code.line.number": "42", "code.function.name": "<lambda>"}
	out := map[string]string{"http.request.method": "GET"}
	in := maps.Clone(good)
	in["user_id"], in["db.statement"], in["infra.request_id"] = "SECRET", "SECRET", "SECRET"
	SpanText(out, in)
	good["http.request.method"] = "GET"
	if !maps.Equal(out, good) {
		t.Errorf("got %v", out)
	}
	out = map[string]string{}
	SpanText(out, map[string]string{"db.system.name": "Bad Name", "db.query.text": "\x00", "server.address": "a b", "url.path": "ships", "celery.task": " ", "exception.type": "a b", "exception.message": "\n",
		"code.file.path": "a\"b", "code.line.number": "042", "code.function.name": "f()"})
	if len(out) != 0 {
		t.Errorf("accepted %v", out)
	}
	long := strings.Repeat("ab ", 3000)
	SpanText(out, map[string]string{"db.query.text": long, "exception.message": long, "url.path": "/ships/?token=" + long, "celery.task": long, "code.file.path": long, "server.address": strings.Repeat("a", 254)})
	if len(out) != 4 || len(out["db.query.text"]) > 1000 || len(out["exception.message"]) > 500 || len(out["celery.task"]) > 200 || out["url.path"] != "/ships/" {
		t.Errorf("not bounded: %v", out)
	}
}

func FuzzText(f *testing.F) {
	for _, s := range []string{`password: a b, 'token': "x"`, `"a" = 'b''c' secret`, `postgres://a:b/c@d?e#f`, `SELECT E'\' token '`, `x "' key 'a`, "\x1b[3\\n1m", `/a/123e4567-e89b-12d3-a456-426614174000/8fKq2ZpLw9XtRb4Yc7Nd`} {
		f.Add(s, 500)
	}
	f.Fuzz(func(t *testing.T, s string, limit int) {
		if limit < len(Hidden) || limit > 2000 {
			limit = 500
		}
		for name, clean := range map[string]func(string, int) string{"text": Text, "sql": SQL} {
			got := clean(s, limit)
			if !IsMessage(got, limit) {
				t.Fatalf("%s: not one bounded line: %q", name, got)
			}
			if again := clean(got, limit); again != got {
				t.Fatalf("%s: not idempotent\n in %q\n 1st %q\n 2nd %q", name, s, got, again)
			}
		}
	})
}

func BenchmarkSpanText(b *testing.B) {
	query := `SELECT ` + strings.Repeat(`"vessels_vessel"."name", `, 12) + `"vessels_vessel"."id" FROM "vessels_vessel" WHERE "vessels_vessel"."id" = %s LIMIT 21`
	for name, run := range map[string]func(){
		"name": func() { Text("GET /ships/{pk}/", MaxName) },
		"sql":  func() { SQL(query, 1000) },
		"error": func() {
			Text(`duplicate key value violates unique constraint "a" DETAIL: Key (email)=(jo@example.com) already exists.`, 500)
		},
		"route": func() { Route("/ships/{pk}/ports/") },
	} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				run()
			}
		})
	}
}
