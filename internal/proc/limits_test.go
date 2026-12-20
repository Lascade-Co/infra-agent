package proc

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func TestNoisyAndMissingDocker(t *testing.T) {
	// A single giant frame cannot grow the scratch buffer or starve the next line.
	r := NewLines(strings.NewReader(strings.Repeat("x", 4<<20) + "\nok\n"))
	if _, err := r.Next(); !errors.Is(err, ErrOversize) {
		t.Fatalf("expected size limit, got %v", err)
	}
	b, err := r.Next()
	if err != nil || string(b) != "ok" || cap(b) > 64<<10 {
		t.Fatal("lost or unbounded follow-up")
	}
	if _, err = r.Next(); err != io.EOF {
		t.Fatal(err)
	}
	q := make(chan []byte, 1)
	ctx := t.Context()
	for range 100 {
		if err := Pump(ctx, bytes.NewBufferString(""), q); err != io.EOF {
			t.Fatal(err)
		}
	}
	done := make(chan error, 1)
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { done <- Pump(cctx, strings.NewReader(strings.Repeat("event\n", 10000)), q) }()
	select {
	case <-q:
	case <-time.After(time.Second):
		t.Fatal("no data")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("producer hung on full queue")
	}
	if len(q) > 1 {
		t.Fatal("unbounded queue")
	}
}
