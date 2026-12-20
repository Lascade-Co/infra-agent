package recording

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func pin(t *testing.T, r *Recorder, w TimeWindow) {
	t.Helper()
	if err := r.Pin(w, "incident"); err != nil {
		t.Fatal(err)
	}
}

func TestPinnedWindowSurvivesCrash(t *testing.T) {
	o := options(t)
	now := clock.Add(-3 * time.Minute)
	o.Now = func() time.Time { return now }
	r := open(t, o)
	w := Around(now.UnixMilli())
	if w.From != clock.Add(-8*time.Minute).UnixMilli() || w.To != clock.Add(-time.Minute).UnixMilli() {
		t.Fatal(w)
	}
	store(t, r, span(w.From))
	pin(t, r, w)
	// Snapshot what was actually committed before Close. Leave a torn new
	// metadata write, as if the host went down before the atomic rename.
	restart := o
	restart.Dir = privateDir(t)
	files, err := os.ReadDir(o.Dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		b, err := os.ReadFile(filepath.Join(o.Dir, file.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(restart.Dir, file.Name()), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(restart.Dir, "pins.tmp"), []byte("torn"), 0600); err != nil {
		t.Fatal(err)
	}
	now = clock
	r = open(t, restart)
	if r.Metrics().Pins != 1 {
		t.Fatal("lost pin")
	}
	store(t, r, span(w.To-1))
	for i := int64(40); i > 0; i-- {
		store(t, r, span(now.UnixMilli()-i))
	}
	checkDisk(t, restart, r)
	if got := inspect(t, restart, w); len(got) != 2 || got[0].At != w.From || got[1].At != w.To-1 {
		t.Fatal("lost pinned evidence", got)
	}
	pin(t, r, w)
	now = now.Add(58 * time.Minute)
	for i := int64(20); i > 0; i-- {
		store(t, r, span(now.UnixMilli()-i))
	}
	if got := inspect(t, restart, w); len(got) != 0 || r.Metrics().Pins != 0 {
		t.Fatal("duplicate receipt extended pin", got)
	}
}

func TestShortPinExpiresWithinAnHour(t *testing.T) {
	o := options(t)
	now := clock
	o.Now = func() time.Time { return now }
	r := open(t, o)
	pin(t, r, TimeWindow{From: now.UnixMilli() - 1, To: now.UnixMilli() + 1})
	now = now.Add(time.Hour)
	store(t, r, span(now.UnixMilli()-1))
	if r.Metrics().Pins != 0 {
		t.Fatal("short pin exceeded 1h")
	}
	checkDisk(t, o, r)
}

func TestCorruptPinMetadataDoesNotLoseHistory(t *testing.T) {
	o := options(t)
	r := open(t, o)
	store(t, r, span(clock.UnixMilli()-1))
	pin(t, r, Around(clock.UnixMilli()))
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(o.Dir, "pins"), []byte("torn"), 0600); err != nil {
		t.Fatal(err)
	}
	r = open(t, o)
	if r.Metrics().Drops == 0 || r.Metrics().Pins != 0 || len(inspect(t, o, history())) != 1 {
		t.Fatal("unsafe metadata recovery")
	}
	checkDisk(t, o, r)
}

func TestRecoveryDoesNotUnlinkUnexpectedMetadataEntry(t *testing.T) {
	o := options(t)
	path := filepath.Join(o.Dir, "pins.tmp")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if r, err := Open(o); err == nil {
		r.Close()
		t.Fatal("removed unexpected directory during recovery")
	}
	if info, err := os.Stat(path); err != nil || !info.IsDir() {
		t.Fatal("unexpected entry deleted")
	}
}

func TestPinCannotOverrideBudget(t *testing.T) {
	o := options(t)
	r := open(t, o)
	if r.Pin(history(), "incident") == nil || r.Pin(Around(clock.UnixMilli()), "a-secret") == nil || r.Pin(Around(clock.Add(time.Hour).UnixMilli()), "incident") == nil {
		t.Fatal("invalid pin accepted")
	}
	w := Around(clock.UnixMilli())
	if err := r.Pin(w, "task_loss"); err != nil {
		t.Fatal(err)
	}
	for i := int64(100); i > 0; i-- {
		store(t, r, span(clock.UnixMilli()-i))
		pin(t, r, Around(clock.UnixMilli()-i))
		checkDisk(t, o, r)
	}
	if r.Metrics().Pins == 0 || r.Metrics().Pins >= 100 || r.Metrics().Drops == 0 || r.Metrics().Truncated == 0 {
		t.Fatal(r.Metrics())
	}
	got := inspect(t, o, history())
	if len(got) == 0 || got[len(got)-1].At != clock.UnixMilli()-1 {
		t.Fatal("evicted newest despite older pins")
	}
	assertNoSecret(t, o)
}
