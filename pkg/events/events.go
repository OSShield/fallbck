// Package events tells open web UIs what changed. Database triggers (migration 032)
// announce every write to agents, jobs, runs and targets with NOTIFY, whoever made it;
// the hub listens on one connection and fans the changes out to the subscribers.
// Events carry no data: subscribers refetch through the API, which applies their scope.
package events

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/osshield/fallbck/pkg/db"
)

// Kinds of changed objects
const (
	KindAgent  = "agent"
	KindJob    = "job"
	KindRun    = "run"
	KindTarget = "target"
	// KindResync means events may have been missed: refetch everything shown
	KindResync = "resync"
)

// mergeWindow collects the changes of a burst (a run's items are one UPDATE each)
const mergeWindow = 500 * time.Millisecond

// subscriberBuffer is how many events a slow subscriber may fall behind before its
// backlog is replaced by one resync
const subscriberBuffer = 256

// Event is one changed object
type Event struct {
	Kind string `json:"kind"`
	// ID is nil when the row is gone or its visibility changed: refetch the kind
	ID *uuid.UUID `json:"id,omitempty"`
	// Op is insert, update, delete, relabel, seen or progress (see migration 032)
	Op string `json:"op,omitempty"`
	// Labels decide who may be told the ID (a run has its job's); never sent
	Labels db.Labels `json:"-"`
}

type key struct {
	kind string
	id   uuid.UUID
}

// Hub fans database changes out to subscribers
type Hub struct {
	// labels looks up the labels of an object (false: it is gone)
	labels func(ctx context.Context, kind string, id uuid.UUID) (db.Labels, bool)

	mu     sync.Mutex
	subs   map[chan Event]struct{}
	closed bool
}

// NewHub returns a hub that resolves labels from the database
func NewHub(d *db.DB) *Hub {
	return &Hub{labels: d.EventLabels, subs: map[chan Event]struct{}{}}
}

// Subscribe returns a channel of changes and a function that ends the subscription.
// The channel is closed when the hub shuts down.
func (h *Hub) Subscribe() (<-chan Event, func()) {
	ch := make(chan Event, subscriberBuffer)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		close(ch)
		return ch, func() {}
	}
	h.subs[ch] = struct{}{}
	return ch, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		delete(h.subs, ch)
	}
}

// Close ends every subscription, so open streams don't hold up a server shutdown
func (h *Hub) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
	for ch := range h.subs {
		close(ch)
		delete(h.subs, ch)
	}
}

func (h *Hub) idle() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs) == 0
}

// publish never blocks: a subscriber whose buffer is full gets a resync instead of its
// backlog. Only publish and Close send or close, both under mu.
func (h *Hub) publish(e Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs {
		select {
		case ch <- e:
			continue
		default:
		}
		for drained := false; !drained; {
			select {
			case <-ch:
			default:
				drained = true
			}
		}
		ch <- Event{Kind: KindResync}
	}
}

// Run listens until ctx ends, reconnecting after a lost connection. It needs a direct
// PostgreSQL connection: LISTEN doesn't work through a transaction-pooling proxy.
func (h *Hub) Run(ctx context.Context, cfg *pgx.ConnConfig) {
	for wait := time.Second; ctx.Err() == nil; wait = min(wait*2, 30*time.Second) {
		started := time.Now()
		err := h.listen(ctx, cfg)
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) > time.Minute {
			wait = time.Second
		}
		slog.Warn("Lost the database change feed, live updates in the web UI pause", "error", err, "retry_in", wait)
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
	}
}

func (h *Hub) listen(ctx context.Context, cfg *pgx.ConnConfig) error {
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return err
	}
	defer conn.Close(context.WithoutCancel(ctx))
	if _, err := conn.Exec(ctx, `LISTEN fallbck_events`); err != nil {
		return err
	}
	// Changes made while not listening were missed
	h.publish(Event{Kind: KindResync})

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	payloads := make(chan string, 1024)
	go h.merge(ctx, payloads)
	for {
		n, err := conn.WaitForNotification(ctx)
		if err != nil {
			return err
		}
		select {
		case payloads <- n.Payload:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// rank orders operations on one object within a merge window: the highest one is kept
var rank = map[string]int{"seen": 1, "progress": 1, "update": 2, "insert": 3, "relabel": 4, "delete": 5}

// merge publishes each changed object once per mergeWindow
func (h *Hub) merge(ctx context.Context, payloads <-chan string) {
	pending := map[key]string{}
	var flush <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case p := <-payloads:
			var n struct {
				Kind string    `json:"kind"`
				ID   uuid.UUID `json:"id"`
				Op   string    `json:"op"`
			}
			if json.Unmarshal([]byte(p), &n) != nil || h.idle() {
				continue
			}
			// Deletes and relabels go out without an id, so one per kind is enough
			if n.Op == "delete" || n.Op == "relabel" {
				n.ID = uuid.Nil
			}
			k := key{n.Kind, n.ID}
			if rank[n.Op] > rank[pending[k]] {
				pending[k] = n.Op
			}
			if flush == nil {
				flush = time.After(mergeWindow)
			}
		case <-flush:
			flush = nil
			for k, op := range pending {
				e := Event{Kind: k.kind, Op: op}
				if k.id != uuid.Nil {
					if labels, ok := h.labels(ctx, k.kind, k.id); ok {
						id := k.id
						e.ID, e.Labels = &id, labels
					}
				}
				h.publish(e)
			}
			clear(pending)
		}
	}
}
