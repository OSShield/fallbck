package events

import (
	"context"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/osshield/fallbck/pkg/db"
)

func testHub() *Hub {
	return &Hub{subs: map[chan Event]struct{}{}, labels: func(context.Context, string, uuid.UUID) (db.Labels, bool) {
		return db.Labels{"team": "a"}, true
	}}
}

func TestMergeKeepsTheStrongestChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := testHub()
		ch, stop := h.Subscribe()
		defer stop()
		in := make(chan string, 16)
		go h.merge(t.Context(), in)

		run := uuid.New()
		for _, op := range []string{"progress", "update", "progress"} {
			in <- fmt.Sprintf(`{"kind":"run","id":%q,"op":%q}`, run, op)
		}
		in <- `not json`
		time.Sleep(2 * mergeWindow)
		synctest.Wait()
		if len(ch) != 1 {
			t.Fatalf("%d events, want 1", len(ch))
		}
		if e := <-ch; e.Op != "update" || e.ID == nil || *e.ID != run || e.Labels["team"] != "a" {
			t.Errorf("got %+v", e)
		}

		// A cascade of deletes is one event that names nothing
		for range 5 {
			in <- fmt.Sprintf(`{"kind":"run","id":%q,"op":"delete"}`, uuid.New())
		}
		time.Sleep(2 * mergeWindow)
		synctest.Wait()
		if len(ch) != 1 {
			t.Fatalf("%d delete events, want 1", len(ch))
		}
		if e := <-ch; e.Op != "delete" || e.ID != nil {
			t.Errorf("got %+v", e)
		}
	})
}

func TestSlowSubscriberGetsResync(t *testing.T) {
	h := testHub()
	ch, stop := h.Subscribe()
	defer stop()
	for range subscriberBuffer + 1 {
		h.publish(Event{Kind: KindRun})
	}
	if len(ch) != 1 {
		t.Fatalf("%d events buffered, want only the resync", len(ch))
	}
	if e := <-ch; e.Kind != KindResync {
		t.Errorf("got %+v", e)
	}
}

func TestCloseEndsSubscriptions(t *testing.T) {
	h := testHub()
	ch, stop := h.Subscribe()
	h.Close()
	if _, ok := <-ch; ok {
		t.Error("channel still open")
	}
	stop()
	if late, _ := h.Subscribe(); len(late) != 0 {
		t.Error("late subscriber got events")
	} else if _, ok := <-late; ok {
		t.Error("a subscription after Close should be closed")
	}
}
