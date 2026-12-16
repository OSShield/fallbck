package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/osshield/fallbck/pkg/auth"
	"github.com/osshield/fallbck/pkg/events"
)

// Stream timing; variables for tests
var (
	eventsKeepalive = 20 * time.Second
	// eventsReauth is how long a revoked session or removed binding keeps its stream
	eventsReauth = 30 * time.Second
)

// eventPerms is the permission a subscriber needs to hear about each kind
var eventPerms = map[string]string{
	events.KindAgent:  auth.PermAgentsRead,
	events.KindJob:    auth.PermJobsRead,
	events.KindRun:    auth.PermJobsRead,
	events.KindTarget: auth.PermTargetsRead,
}

// RegisterEvents mounts the change stream. It's separate from RegisterRoutes because
// the stream must not run under the API's request timeout.
func (s *ServerAPI) RegisterEvents(r chi.Router, admin Middleware) {
	r.With(admin, auth.RequireAny).Get("/api/v1/events", s.HandleEvents)
}

// visibleEvent is what p may be told about e; false: nothing
func visibleEvent(p *auth.Principal, e events.Event) (events.Event, bool) {
	if e.Kind == events.KindResync {
		return e, true
	}
	perm, ok := eventPerms[e.Kind]
	if !ok {
		return e, false
	}
	if e.ID == nil {
		// Gone or moved between scopes: whoever reads this kind somewhere refetches it
		return e, p.Can(perm)
	}
	return e, p.Allowed(perm, e.Labels)
}

// HandleEvents streams changes to agents, jobs, runs and targets as server-sent
// events, limited to the objects the principal can read
func (s *ServerAPI) HandleEvents(w http.ResponseWriter, r *http.Request) {
	if s.Events == nil {
		s.writeError(w, http.StatusServiceUnavailable, "Live updates are not available")
		return
	}
	p := auth.PrincipalFrom(r.Context())
	ch, stop := s.Events.Subscribe()
	defer stop()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no") // nginx would hold events back
	rc := http.NewResponseController(w)
	send := func(format string, args ...any) bool {
		// A client that stopped reading must not pin this handler
		_ = rc.SetWriteDeadline(time.Now().Add(15 * time.Second))
		if _, err := fmt.Fprintf(w, format, args...); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	// The deadline belongs to the connection, which may serve another request after this
	defer func() { _ = rc.SetWriteDeadline(time.Time{}) }()
	if !send("retry: 3000\n\n") {
		return
	}

	keepalive := time.NewTicker(eventsKeepalive)
	defer keepalive.Stop()
	reauth := time.NewTicker(eventsReauth)
	defer reauth.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-keepalive.C:
			if !send(": keepalive\n\n") {
				return
			}
		case <-reauth.C:
			if s.Reauthenticate == nil {
				continue
			}
			fresh, err := s.Reauthenticate(r)
			if err != nil || len(fresh.Bindings) == 0 {
				return // the browser reconnects and gets the 401 or 403
			}
			p = fresh
		case e, ok := <-ch:
			if !ok {
				return
			}
			if e, ok = visibleEvent(p, e); !ok {
				continue
			}
			data, err := json.Marshal(e)
			if err != nil {
				continue
			}
			if !send("data: %s\n\n", data) {
				return
			}
		}
	}
}
