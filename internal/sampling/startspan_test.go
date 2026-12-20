package sampling

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func event(now time.Time, id int, kind string) Lifecycle {
	return Lifecycle{At: now.UnixMilli(), Event: kind, RequestID: fmt.Sprintf("%016x", id),
		TraceID: fmt.Sprintf("%032x", id), Route: "/"}
}

func workingStream(t *Tracker) {
	now := epoch.Add(-time.Second)
	t.Observe(now, event(now, 1, "request.start"))
	t.Observe(now, event(now, 1, "request.finish"))
}

func TestStallRequiresThreeMinutesAndAWorkingCompletionStream(t *testing.T) {
	var tracker Tracker
	workingStream(&tracker)
	start := event(epoch, 2, "request.start")
	start.RequestID = strings.Repeat("b", 32)
	start.Route = "/orders/{order_id}/"
	tracker.Observe(epoch, start)
	tracker.Observe(epoch.Add(time.Second), start) // retry must not postpone detection
	end := epoch.Add(3 * time.Minute)
	if tracker.Check(end.Add(-time.Nanosecond), true).Active {
		t.Fatal("premature stall")
	}
	if got := tracker.Check(end, true); !got.Known || !got.Active || got.TraceID != start.TraceID || got.Route != start.Route {
		t.Fatalf("missing stall evidence at threshold: %+v", got)
	}
	finish := start
	finish.Event, finish.At = "request.finish", end.UnixMilli()
	tracker.Observe(end, finish)
	if got := tracker.Check(end, true); !got.Known || got.Active {
		t.Fatalf("no recovery on matched completion: %+v", got)
	}
}

func TestNoStallOrRecoveryFromMissingTelemetry(t *testing.T) {
	for _, reason := range []string{"no finishes", "unmatched finish", "replayed finish", "dropped finish stream", "intake gap", "stale proof", "clock rollback"} {
		t.Run(reason, func(t *testing.T) {
			var tracker Tracker
			switch reason {
			case "no finishes":
			case "unmatched finish":
				tracker.Observe(epoch, event(epoch, 1, "request.finish"))
			case "replayed finish":
				tracker.Observe(epoch, event(epoch, 1, "request.start"))
				finish := event(epoch, 1, "request.finish")
				finish.Replayed = true
				tracker.Observe(epoch, finish)
			default:
				workingStream(&tracker)
			}
			tracker.Observe(epoch, event(epoch, 2, "request.start"))
			end := epoch.Add(3 * time.Minute)
			switch reason {
			case "intake gap":
				tracker.Gap()
			case "dropped finish stream":
				if got := tracker.Check(end, false); got.Known || got.Active {
					t.Fatalf("false evidence during outage: %+v", got)
				}
			case "stale proof":
				end = epoch.Add(5 * time.Minute)
			case "clock rollback":
				tracker.Check(epoch.Add(-time.Second), true)
			}
			if got := tracker.Check(end, true); got.Known || got.Active {
				t.Fatalf("invented a stall or recovery: %+v", got)
			}
		})
	}
}

func TestStallIsServiceWideNotAnOrphanTimeout(t *testing.T) {
	var tracker Tracker
	workingStream(&tracker)
	tracker.Observe(epoch, event(epoch, 2, "request.start"))
	end := epoch.Add(3 * time.Minute)
	progress := end.Add(-time.Second)
	for _, kind := range []string{"request.start", "request.finish"} {
		e := event(progress, 3, kind)
		e.Route = "/orders/"
		tracker.Observe(progress, e)
	}
	if got := tracker.Check(end, true); got.Active || !got.Known {
		t.Fatal("service made progress on another route")
	}
	if got := tracker.Check(progress.Add(3*time.Minute), true); got.Active || got.Known {
		t.Fatal("old orphan plus idle time is neither a stall nor a recovery")
	}
}

func TestIgnoreReplayHealthAndReorderedDuplicates(t *testing.T) {
	var tracker Tracker
	workingStream(&tracker)
	for i, route := range []string{"/ping/", "/healthcheck/", "/"} {
		e := event(epoch, i+2, "request.start")
		e.Route, e.Replayed = route, i == 2
		tracker.Observe(epoch, e)
	}
	if got := tracker.Check(epoch.Add(3*time.Minute), true); got.Active || got.Known {
		t.Fatal("health or replay generated live evidence")
	}
	var ordered Tracker
	ordered.Observe(epoch, event(epoch, 1, "request.finish"))
	ordered.Observe(epoch, event(epoch, 2, "request.start"))
	ordered.Observe(epoch, event(epoch, 2, "request.finish"))
	ordered.Observe(epoch, event(epoch, 1, "request.start"))
	ordered.Observe(epoch, event(epoch, 2, "request.start"))
	if got := ordered.Check(epoch.Add(3*time.Minute), true); got.Active {
		t.Fatal("late or duplicate start reopened a completed request")
	}
}

func TestMultipleReorderedFinishesCannotReopenEarlierRequests(t *testing.T) {
	var tracker Tracker
	for _, id := range []int{1, 2} {
		tracker.Observe(epoch, event(epoch, id, "request.finish"))
	}
	// A subsequent matched pair restores confidence, but neither late start
	// is new demand. Remember both finishes, not just the most recent one.
	tracker.Observe(epoch, event(epoch, 3, "request.start"))
	tracker.Observe(epoch, event(epoch, 3, "request.finish"))
	if got := tracker.Check(epoch, true); !got.Known || got.Active {
		t.Fatalf("failed to recognize genuine progress: %+v", got)
	}
	for _, id := range []int{1, 2} {
		tracker.Observe(epoch, event(epoch, id, "request.start"))
	}
	if got := tracker.Check(epoch.Add(3*time.Minute), true); got.Active {
		t.Fatal("a finish invalidated another request's tombstone")
	}
}

func TestDuplicateAndReplayedFinishesCannotMaskDemand(t *testing.T) {
	var tracker Tracker
	workingStream(&tracker)
	tracker.Observe(epoch, event(epoch, 2, "request.start"))
	tracker.Observe(epoch, event(epoch.Add(-time.Second), 1, "request.finish"))
	e := event(epoch, 2, "request.finish")
	e.Replayed = true
	tracker.Observe(epoch, e)
	if !tracker.Check(epoch.Add(3*time.Minute), true).Active {
		t.Fatal("replay or retry masked a live stall")
	}
}

func TestInvalidOrSkewedEventsAreGaps(t *testing.T) {
	for _, mutate := range []func(*Lifecycle){
		func(e *Lifecycle) { e.At = epoch.Add(-time.Minute).UnixMilli() },
		func(e *Lifecycle) { e.At = epoch.Add(time.Minute).UnixMilli() },
		func(e *Lifecycle) { e.RequestID = strings.Repeat("a", 15) },
		func(e *Lifecycle) { e.RequestID = strings.Repeat("b", 33) },
		func(e *Lifecycle) { e.RequestID = strings.Repeat("C", 16) },
		func(e *Lifecycle) { e.Event = "untrusted" },
	} {
		var tracker Tracker
		workingStream(&tracker)
		tracker.Observe(epoch, event(epoch, 2, "request.start"))
		e := event(epoch, 3, "request.finish")
		mutate(&e)
		tracker.Observe(epoch, e)
		if got := tracker.Check(epoch.Add(3*time.Minute), true); got.Known || got.Active || tracker.Gaps() == 0 {
			t.Fatalf("invalid event not reported as a gap: %+v", got)
		}
	}
}

func TestTrackerExpiresAndBoundsRequestsWithoutReportingRecovery(t *testing.T) {
	var tracker Tracker
	workingStream(&tracker)
	tracker.Observe(epoch, event(epoch, 2, "request.start"))
	if got := tracker.Check(epoch.Add(10*time.Minute), true); got.Known || got.Active || tracker.Gaps() == 0 {
		t.Fatalf("silent expiry or false recovery: %+v", got)
	}
	var full Tracker
	workingStream(&full)
	for i := 2; i <= 10000; i++ {
		full.Observe(epoch, event(epoch, i, "request.start"))
	}
	if got := full.Check(epoch.Add(3*time.Minute), true); got.Known || got.Active || full.Gaps() == 0 {
		t.Fatalf("silent overflow or false stall: %+v", got)
	}
}

func TestTrackerConcurrentIngestion(t *testing.T) {
	var tracker Tracker
	var wg sync.WaitGroup
	for i := 1; i <= 100; i++ {
		wg.Go(func() {
			tracker.Observe(epoch, event(epoch, i, "request.start"))
			tracker.Observe(epoch, event(epoch, i, "request.finish"))
			tracker.Check(epoch, true)
		})
	}
	wg.Wait()
	if got := tracker.Check(epoch, true); !got.Known || got.Active || tracker.Gaps() != 0 {
		t.Fatalf("lost concurrent completions: %+v", got)
	}
}
