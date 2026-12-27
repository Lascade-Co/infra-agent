package inputs

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Lines as Celery 5.7, PostgreSQL 16 and Redis 7 wrote them, with example values.
const celeryLog = `[2026-07-01 10:00:00,506: INFO/MainProcess] Task shop.tasks.say[7430298a-fdf5-4312-a40d-2ae87aec3923] received
[2026-07-01 10:00:00,506: WARNING/ForkPoolWorker-1] just a warning
[2026-07-01 10:00:00,506: ERROR/MainProcess] Received unregistered task of type 'shop.missing'.
The message has been ignored and discarded.

The full contents of the message body was:
b'[["jo@example.com"], {"note": "SECRET"}, {}]' (45b)
Traceback (most recent call last):
  File "/usr/local/lib/python3.12/site-packages/celery/worker/consumer/consumer.py", line 667, in on_task_received
    strategy = strategies[type_]
KeyError: 'shop.missing'
[2026-07-01 10:00:01,269: ERROR/ForkPoolWorker-1] payment failed for user_id=48213
[2026-07-01 10:00:01,269: CRITICAL/ForkPoolWorker-1] disk gone
[2026-07-01 10:00:01,278: ERROR/ForkPoolWorker-2] Task shop.tasks.boom[eca421f9-91b0-4033-a0d2-6b4e2ec09527] raised unexpected: ValueError('bad address jo@example.com')
Traceback (most recent call last):
  File "/usr/local/lib/python3.12/site-packages/celery/app/trace.py", line 453, in trace_task
    R = retval = fun(*args, **kwargs)
  File "/code/shop/tasks.py", line 7, in boom
    raise ValueError(f'bad address {email}')
ValueError: bad address jo@example.com
[2026-07-01 10:00:01,279: ERROR/MainProcess] Process 'ForkPoolWorker-1' pid:12 exited with 'signal 9 (SIGKILL)'
[2026-07-01 10:00:01,506: ERROR/MainProcess] consumer: Cannot connect to redis://:**@redis:6379/0: Error 111 connecting to redis:6379. Connection refused..
`

func TestCeleryErrors(t *testing.T) {
	c := newContainer(t)
	c.stderr(celeryLog)
	logs := c.want(
		`ERROR Received unregistered task of type 'shop.missing'.`,
		`ERROR payment failed for user_id=…`,
		`CRITICAL disk gone`,
		`ERROR Task shop.tasks.boom[…] raised unexpected: ValueError('bad address …') | ValueError: bad address … at shop/tasks.py:7 in boom`,
		`ERROR Process 'ForkPoolWorker-1' pid:12 exited with 'signal 9 (SIGKILL)'`,
	)
	if logs[2].Code != "critical" || logs[3].Code != "error" {
		t.Fatalf("wrong codes: %+v", logs)
	}
	c.want(`ERROR consumer: Cannot connect to redis://…@redis:6379/0: Error 111 connecting to redis:6379. Connection refused..`)
}

const postgresLog = `2026-07-01 10:00:00.271 UTC [41] LOG:  database system is ready to accept connections
2026-07-01 10:00:00.342 UTC [53] ERROR:  duplicate key value violates unique constraint "people_email_key"
2026-07-01 10:00:00.342 UTC [53] DETAIL:  Key (email)=(jo@example.com) already exists.
2026-07-01 10:00:00.342 UTC [53] STATEMENT:  insert into people values (2,'SECRET [ERROR] row',
	'[ERROR] SECRET second line',
	null)
2026-07-01 10:00:00.372 UTC [55] ERROR:  invalid input syntax for type date: "Jo SECRET" at character 33
2026-07-01 10:00:00.400 UTC [57] ERROR:  relation "nope" does not exist at character 15
2026-07-01 10:00:00.428 UTC [59] ERROR:  syntax error at or near "'SECRET'" at character 20
2026-07-01 10:00:00.456 UTC [61] ERROR:  malformed array literal: "{SECRET "quoted" SECRET" at character 8
2026-07-01 10:00:00.488 UTC [63] CONTEXT:  JSON data, line 1: {"name": SECRET...
2026-07-01 10:00:00.569 UTC [65] ERROR:  canceling statement due to statement timeout
2026-07-01 10:00:00.570 UTC [65] ERROR:  canceling autovacuum task
2026-07-01 10:00:00.599 UTC [67] FATAL:  terminating connection due to administrator command
2026-07-01 10:00:00.600 UTC [67] FATAL:  the database system is starting up
2026-07-01 10:00:00.637 UTC [69] FATAL:  password authentication failed for user "SECRET"
2026-07-01 10:00:00.637 UTC [69] DETAIL:  Role "SECRET" does not exist.
	Connection matched file "/var/lib/postgresql/data/pg_hba.conf" line 119: "host all all 127.0.0.1/32 scram-sha-256"
2026-07-01 10:00:00.665 UTC [71] WARNING:  there is no transaction in progress
2026-07-01 10:00:00.761 UTC [41] LOG:  server process (PID 79) was terminated by signal 9: Killed
2026-07-01 10:00:00.761 UTC [41] DETAIL:  Failed process was running: select 'SECRET'
2026-07-01 10:00:00.800 UTC [90] LOG:  archive command failed with exit code 103
2026-07-01 10:00:00.800 UTC [90] DETAIL:  The failed archive command was: push SECRET
2026-07-01 10:00:00.900 UTC [90] PANIC:  could not write to file "pg_wal/xlogtemp.90": No space left on device
`

func TestPostgresErrorsWithoutStatementsOrRows(t *testing.T) {
	c := newContainer(t)
	c.stderr(postgresLog + "2026-07-01 10:00:00.950 UTC [41] LOG:  shutting down\n")
	logs := c.want(
		`ERROR: duplicate key value violates unique constraint "people_email_key"`,
		`ERROR: invalid input syntax for type date: "…" at character 33`,
		`ERROR: relation "nope" does not exist at character 15`,
		`ERROR: syntax error at or near "…" at character 20`,
		`ERROR: malformed array literal: "…" at character 8`,
		`ERROR: canceling statement due to statement timeout`,
		`FATAL: password authentication failed for user …`,
		`LOG: server process (PID 79) was terminated by signal 9: Killed`,
		`LOG: archive command failed with exit code 103`,
		`PANIC: could not write to file "…": No space left on device`,
	)
	if logs[7].Code != "critical" || logs[8].Code != "error" || logs[9].Code != "critical" {
		t.Fatalf("wrong codes: %+v", logs)
	}
	b, _ := json.Marshal(logs)
	if strings.Contains(string(b), "SECRET") || strings.Contains(string(b), "example.com") {
		t.Fatalf("leaked a value: %s", b)
	}
}

// A statement can span polls and rotations, so what the container runs is
// remembered: its other lines never fall back to the application's format.
func TestDatabaseFormatSurvivesPollsAndRotation(t *testing.T) {
	c := newContainer(t)
	c.stderr("2026-07-01 10:00:00.342 UTC [53] STATEMENT:  insert into logs values (1,\n")
	c.want()
	c.stderr("\t'[ERROR] SECRET');\nERROR SECRET\n")
	c.want()
	c.now = c.now.Add(time.Hour)
	write(t, c.fs.root, "var/lib/docker/containers/"+id+"/"+id+"-json.log", rows(c.now, "stderr", "[ERROR] SECRET\n"))
	c.want()
}

const redisLog = `7:C 01 Jul 2026 10:00:00.040 # oO0OoO0OoO0Oo Redis is starting oO0OoO0OoO0Oo
7:M 01 Jul 2026 10:00:00.041 # Warning: Could not create server TCP listening socket ::*:6379: unable to bind socket, errno: 97
7:M 01 Jul 2026 10:00:00.041 # Server initialized
7:M 01 Jul 2026 10:00:00.041 # WARNING Memory overcommit must be enabled! Without it, a background save or replication may fail under low memory condition.
7:M 01 Jul 2026 10:00:00.042 * Ready to accept connections
9:C 01 Jul 2026 10:00:00.357 # Failed opening the temp RDB file temp-9.rdb (in server root dir /data) for saving: No such file or directory
7:M 01 Jul 2026 10:00:00.390 # Background saving error
7:M 01 Jul 2026 10:00:00.391 # Can't save in background: fork: Cannot allocate memory
7:M 01 Jul 2026 10:00:00.392 - Client closed connection id=5 addr=198.51.100.7:4242 error


=== REDIS BUG REPORT START: Cut & paste starting from here ===
7:M 01 Jul 2026 10:00:00.500 # Redis 7.0.15 crashed by signal: 11, si_code: 2
7:M 01 Jul 2026 10:00:00.500 # Accessing address: 0x7f7351053000
argv[0]: '"set"'
argv[1]: '"[ERROR] SECRET"'
ERROR SECRET
7:signal-handler (1782900000) Received SIGTERM scheduling shutdown...
`

func TestRedisFailuresWithoutAdviceOrArguments(t *testing.T) {
	c := newContainer(t)
	c.raw(rows(c.now, "stdout", redisLog+"7:M 01 Jul 2026 10:00:00.600 # Redis is now ready to exit, bye bye...\n"))
	logs := c.want(
		`Failed opening the temp RDB file temp-9.rdb (in server root dir /data) for saving: No such file or directory`,
		`Background saving error`,
		`Can't save in background: fork: Cannot allocate memory`,
		`Redis 7.0.15 crashed by signal: 11, si_code: 2`,
	)
	if logs[0].Code != "error" || logs[3].Code != "critical" {
		t.Fatalf("wrong codes: %+v", logs)
	}
}

// One retry loop must not use up the host's allowance for application errors.
func TestDatabaseRepeatsAreSentOnceAMinute(t *testing.T) {
	c := newContainer(t)
	line := func(text string) string { return "2026-07-01 10:00:00.342 UTC [53] ERROR:  " + text + "\n" }
	c.stderr(strings.Repeat(line("division by zero"), 40))
	logs, gap := c.poll()
	rest, _ := c.poll()
	if gap || len(logs)+len(rest) != 1 {
		t.Fatalf("sent %d repeats (gap %t)", len(logs)+len(rest), gap)
	}
	c.now = c.now.Add(time.Minute)
	c.stderr(line("division by zero"))
	c.poll()
	if _, over := c.tail.repeat("other", c.now.UnixMilli()); over || len(c.tail.recent) != 2 {
		t.Fatalf("an old error was not forgotten: %d", len(c.tail.recent))
	}

	c = newContainer(t)
	var many strings.Builder
	for i := range 2 * maxRecent {
		many.WriteString(line(fmt.Sprintf("relation \"t%d\" does not exist", i)))
	}
	c.stderr(many.String())
	logs, gap = c.poll()
	rest, _ = c.poll()
	if !gap || len(logs)+len(rest) != maxRecent || len(c.tail.recent) != maxRecent {
		t.Fatalf("sent %d different errors, gap %t", len(logs)+len(rest), gap)
	}
}

func TestLookalikesAreNotDatabaseLines(t *testing.T) {
	c := newContainer(t)
	c.stderr(`2026-07-01 10:00:00 shop ERROR: not PostgreSQL
[2026-07-01 10:00:00 +0000] [7] [INFO] ERROR: not a level
see [2026-07-01 10:00:00,506: ERROR/MainProcess] quoted
ERROR shop.cart still works
`)
	c.poll()
	if c.tail.format != application {
		t.Fatal("mistook an application for a database")
	}
	c = newContainer(t)
	c.stderr("2026-07-01 10:00:00 shop ERROR: x\nERROR shop.cart works\nINFO done\n")
	c.want(`ERROR shop.cart works`)
}

func TestFailedCheck(t *testing.T) {
	for _, tc := range []struct{ output, want string }{
		{"Health check exceeded timeout (30s)", "Health check exceeded timeout (30s)"},
		{"Error: No nodes replied within time constraint\n", "Error: No nodes replied within time constraint"},
		{"curl: (22) The requested URL returned error: 502\n", "curl: (22) The requested URL returned error: 502"},
		{"cannot reach redis://:hunter2@redis:6379/0 for jo@example.com", "cannot reach redis://…@redis:6379/0 for …"},
		{"Traceback (most recent call last):\n  File \"/app/x.py\", line 1\n    SECRET = 1\nValueError: bad password=hunter2\n", "ValueError: bad password=…"},
		{"", "health_check check_failed"},
	} {
		l := FailedCheck(now.UnixMilli(), tc.output)
		if !l.Valid() || l != l.Clean() || l.Body() != tc.want {
			t.Errorf("got %q, want %q", l.Body(), tc.want)
		}
	}
}
