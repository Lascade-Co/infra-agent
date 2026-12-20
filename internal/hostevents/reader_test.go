package hostevents

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestResumesWithoutDuplicates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cursor")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	first := raw("die", "task1", when)
	second := raw("die", "task2", when)
	late := raw("die", "late", when.Add(-time.Second))
	future := raw("die", "future", when.Add(time.Hour))
	attempt := 0
	var got []string
	gaps := 0
	src := EventSource{Selector: approved, CursorPath: path, Now: func() time.Time { return when }, gap: func() { gaps++ }, wait: func(context.Context) {
		if attempt == 3 {
			cancel()
		}
	}, Open: func(_ context.Context, since time.Time) (io.ReadCloser, error) {
		attempt++
		if since.Before(when.Add(-5*time.Minute)) || since.After(when) {
			t.Fatal("unbounded since")
		}
		switch attempt {
		case 1:
			return io.NopCloser(strings.NewReader(first)), nil
		case 2:
			return nil, os.ErrNotExist
		case 3:
			if !since.Equal(when) {
				t.Fatal("did not resume from cursor")
			}
			return io.NopCloser(strings.NewReader(first + second + late + future)), nil
		}
		t.Fatal("unexpected retry")
		return nil, io.EOF
	}}
	if err := Collect(ctx, src, func(e HostEvent) error { got = append(got, e.TaskID); return nil }); err != nil || strings.Join(got, ",") != "task1,task2" || gaps < 2 {
		t.Fatalf("resume %v, gaps %d, err %v", got, gaps, err)
	}
	data, err := os.ReadFile(path)
	if err != nil || bytes.Contains(data, []byte("SECRET")) {
		t.Fatal("invalid durable cursor")
	}
	if got := runBatch(t, path, when, first+second); len(got) != 0 {
		t.Fatalf("duplicate after restart: %+v", got)
	}
}
func TestHistoryGapAndSinkFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cursor")
	row := raw("die", "task1", when)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	gaps := 0
	src := EventSource{Selector: approved, CursorPath: path, Now: func() time.Time { return when }, gap: func() { gaps++ }, wait: func(context.Context) { cancel() }, Open: func(context.Context, time.Time) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(strings.Repeat(`{"Type":"network"}`+"\n", 256) + row)), nil
	}}
	rejected := errors.New("sink full")
	if err := Collect(ctx, src, func(e HostEvent) error {
		if gaps == 0 {
			t.Fatal("silent history truncation")
		}
		return rejected
	}); !errors.Is(err, rejected) {
		t.Fatal("ignored sink failure")
	}
	if got := runBatch(t, path, when, row); len(got) != 1 {
		t.Fatal("lost rejected event")
	}
}

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestEngineGetAllowlist(t *testing.T) {
	n := 0
	client := engine(transport(func(r *http.Request) (*http.Response, error) {
		n++
		if r.Method != "GET" || r.Host != "docker" || r.Body != nil {
			t.Fatal("unexpected request")
		}
		switch r.URL.Path {
		case "/events":
			if r.URL.Query().Get("since") != "1782900000.000000000" {
				t.Fatal("since ignored")
			}
		case "/containers/" + cid + "/json":
		default:
			t.Fatal("unexpected endpoint")
		}
		return &http.Response{StatusCode: 302, Header: http.Header{"Location": []string{"http://docker/write"}}, Body: io.NopCloser(strings.NewReader("SECRET"))}, nil
	}))
	if _, err := client.events(t.Context(), when); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Fatal("redirect")
	}
	if _, err := client.inspect(t.Context(), cid); err == nil {
		t.Fatal("redirect")
	}
	if _, err := client.inspect(t.Context(), "../foo"); err == nil || n != 2 {
		t.Fatal("unsafe inspect")
	}
}
