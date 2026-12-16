package api

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/osshield/fallbck/pkg/auth"
	"github.com/osshield/fallbck/pkg/config"
	"github.com/osshield/fallbck/pkg/db"
	"github.com/osshield/fallbck/pkg/events"
)

func teamViewer(team string) *auth.Principal {
	return &auth.Principal{Kind: auth.PrincipalSession, Email: team + "@example.com", Bindings: []auth.Binding{
		{Role: auth.RoleViewer, Permissions: auth.BuiltinRoles()[auth.RoleViewer], Selector: db.MustSelector("team=" + team)},
	}}
}

// TestLiveEventStream follows writes from the database triggers to the stream of a
// viewer limited to team a
func TestLiveEventStream(t *testing.T) {
	d := liveDB(t)
	f := seed(t, d)
	ctx := t.Context()

	defer func(v time.Duration) { eventsReauth = v }(eventsReauth)
	eventsReauth = 50 * time.Millisecond
	var revoked atomic.Bool
	viewer := teamViewer("a")
	s := NewServerAPI(d, nil, config.DefaultServerConfig(), auth.NewTokenManager("test-secret-key-must-be-very-long-123456"), nil)
	s.Events = events.NewHub(d)
	s.Reauthenticate = func(*http.Request) (*auth.Principal, error) {
		if revoked.Load() {
			return nil, errors.New("revoked")
		}
		return viewer, nil
	}
	go s.Events.Run(ctx, d.Pool.Config().ConnConfig)
	r := chi.NewRouter()
	s.RegisterEvents(r, asPrincipal(viewer))
	srv := httptest.NewServer(r)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/api/v1/events")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content type %q", ct)
	}
	got := make(chan events.Event, 64)
	go func() {
		defer close(got)
		for sc := bufio.NewScanner(resp.Body); sc.Scan(); {
			if data, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
				var e events.Event
				_ = json.Unmarshal([]byte(data), &e)
				got <- e
			}
		}
	}()
	// next returns the next change; resyncs only mark the (re)connection of the hub
	next := func() events.Event {
		t.Helper()
		for {
			select {
			case e, ok := <-got:
				if !ok {
					t.Fatal("stream ended")
				}
				if e.Kind != events.KindResync {
					return e
				}
			case <-time.After(5 * time.Second):
				t.Fatal("no event")
			}
		}
	}
	waitListening(t, d)

	hb := func(a *db.Agent) {
		t.Helper()
		if _, err := d.UpdateAgentHeartbeat(ctx, a.ID, db.AgentStatusOnline, db.AgentCapabilities{}); err != nil {
			t.Fatal(err)
		}
	}
	hb(f.agentA) // may change the stored status and capabilities: update
	next()
	// Team b's agent beats too, and only team a's is reported
	hb(f.agentB)
	hb(f.agentA)
	if e := next(); e.Kind != "agent" || e.Op != "seen" || e.ID == nil || *e.ID != f.agentA.ID {
		t.Errorf("heartbeat: %+v", e)
	}

	if err := d.SetRunPhase(ctx, f.runA.ID, "uploading root (3s)", time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	if e := next(); e.Kind != "run" || e.Op != "progress" || e.ID == nil || *e.ID != f.runA.ID {
		t.Errorf("progress: %+v", e)
	}
	now := time.Now()
	if err := d.SetRunStatus(ctx, f.runA.ID, db.RunStatusCompleted, "", &now); err != nil {
		t.Fatal(err)
	}
	if e := next(); e.Kind != "run" || e.Op != "update" {
		t.Errorf("completion: %+v", e)
	}

	// Moving an agent out of scope, and deleting, name nothing
	if err := d.SetAgentLabels(ctx, f.agentA.ID, db.Labels{"team": "b"}); err != nil {
		t.Fatal(err)
	}
	if e := next(); e.Kind != "agent" || e.Op != "relabel" || e.ID != nil {
		t.Errorf("relabel: %+v", e)
	}
	if err := d.DeleteJob(ctx, f.jobA.ID); err != nil {
		t.Fatal(err)
	}
	for range 2 { // the job and its runs, in either order
		if e := next(); e.Op != "delete" || e.ID != nil {
			t.Errorf("delete: %+v", e)
		}
	}

	revoked.Store(true)
	select {
	case _, ok := <-got:
		for ok {
			_, ok = <-got
		}
	case <-time.After(5 * time.Second):
		t.Error("the stream of a revoked session stayed open")
	}
}

// waitListening waits until the hub's LISTEN connection is up
func waitListening(t *testing.T, d *db.DB) {
	t.Helper()
	for range 100 {
		var n int
		if err := d.Pool.QueryRow(t.Context(), `SELECT count(*) FROM pg_stat_activity WHERE query = 'LISTEN fallbck_events' AND datname = current_database()`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the hub never listened")
}

func TestLiveRunQueries(t *testing.T) {
	d := liveDB(t)
	f := seed(t, d)
	ctx := t.Context()
	for i := range 4 {
		run := &db.BackupRun{JobID: f.jobA.ID, AgentID: f.agentA.ID, TargetID: f.targetA.ID, Status: db.RunStatusCompleted, Trigger: db.RunTriggerSchedule}
		if i == 0 {
			run.Status, run.Trigger, run.TriggeredBy = db.RunStatusFailed, db.RunTriggerManual, "jd"
		}
		if err := d.CreateRun(ctx, run); err != nil {
			t.Fatal(err)
		}
	}
	h := liveRouter(d, teamViewer("a"))
	list := func(query string) []db.BackupRun {
		t.Helper()
		code, body := call(t, h, http.MethodGet, "/api/v1/runs"+query, nil)
		if code != http.StatusOK {
			t.Fatalf("GET /runs%s: %d %s", query, code, body)
		}
		var runs []db.BackupRun
		if err := json.Unmarshal(body, &runs); err != nil {
			t.Fatal(err)
		}
		return runs
	}
	// Team a's running run (#1) and the four above (#3-#6); #2 is team b's
	if all := list(""); len(all) != 5 || all[0].Number != 6 || all[0].JobName != "job-a" || all[0].TargetName != "pbs-a" || all[0].JobType != db.JobTypeFilesystem {
		t.Fatalf("all runs: %+v", all)
	}
	for query, want := range map[string]int{
		"?status=completed":             3,
		"?status=failed,running":        2,
		"?trigger=manual":               1,
		"?before=5&limit=2":             2,
		"?before=3":                     1,
		"?job_id=" + f.jobB.ID.String(): 0,
	} {
		if got := list(query); len(got) != want {
			t.Errorf("%s: %d runs, want %d", query, len(got), want)
		}
	}
	for _, query := range []string{"?limit=0", "?limit=100000", "?before=x", "?job_id=nope"} {
		if code, _ := call(t, h, http.MethodGet, "/api/v1/runs"+query, nil); code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", query, code)
		}
	}

	code, body := call(t, h, http.MethodGet, "/api/v1/runs/stats?days=3", nil)
	var st db.RunStats
	if err := json.Unmarshal(body, &st); code != http.StatusOK || err != nil {
		t.Fatalf("stats: %d %s", code, body)
	}
	if st.ByStatus["completed"] != 3 || st.Last24h["failed"] != 1 || len(st.Days) != 3 || st.Days[2].Succeeded != 3 || st.Days[2].Failed != 1 || st.Days[0].Succeeded != 0 {
		t.Errorf("stats: %+v", st)
	}
	for _, path := range []string{"/api/v1/runs/stats?days=0", "/api/v1/runs/stats?days=1000"} {
		if code, _ := call(t, h, http.MethodGet, path, nil); code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", path, code)
		}
	}

	// Jobs carry their last run, agents their alerts
	_, body = call(t, h, http.MethodGet, "/api/v1/jobs", nil)
	var jobs []db.BackupJob
	if err := json.Unmarshal(body, &jobs); err != nil || len(jobs) != 1 || jobs[0].LastRun == nil {
		t.Errorf("jobs: %v %s", err, body)
	}
	if code, body := call(t, h, http.MethodGet, "/api/v1/agents/"+f.agentA.ID.String()+"/alerts", nil); code != http.StatusOK || !strings.Contains(string(body), `"level"`) {
		t.Errorf("alerts of an agent that never reported: %d %s", code, body)
	}
	if code, _ := call(t, h, http.MethodGet, "/api/v1/agents/"+f.agentB.ID.String()+"/alerts", nil); code != http.StatusNotFound {
		t.Errorf("alerts outside the scope: %d, want 404", code)
	}
}

// TestLiveRunSteps checks the step timeline built from reported phases
func TestLiveRunSteps(t *testing.T) {
	d := liveDB(t)
	f := seed(t, d)
	ctx := t.Context()
	for i, phase := range []string{"starting (0s)", "precheck (1s)", "dump: app (2s)", "dump: crm (3s)", "upload (4s)", "scanning files (5s)", "1 of 2 units done (6s)", "finalizing snapshot (7s)"} {
		if err := d.SetRunPhase(ctx, f.runA.ID, phase, fmt.Sprintf("2026-12-16T02:00:0%dZ", i)); err != nil {
			t.Fatal(err)
		}
	}
	run, err := d.GetRunByID(context.Background(), f.runA.ID, db.Unscoped)
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		Phase string
		Steps []struct {
			Name      string
			StartedAt string `json:"started_at"`
		}
	}
	if err := json.Unmarshal(run.Progress, &p); err != nil {
		t.Fatal(err)
	}
	got := ""
	for _, s := range p.Steps {
		got += s.Name + s.StartedAt[18:19] + " "
	}
	if got != "Prepare0 Collect2 Upload4 Finish7 " || p.Phase != "finalizing snapshot (7s)" {
		t.Errorf("steps %q, phase %q", got, p.Phase)
	}
}

// TestLiveRunNumbersOnUpgrade reapplies migration 032 to a database that has runs
func TestLiveRunNumbersOnUpgrade(t *testing.T) {
	d := liveDB(t)
	f := seed(t, d)
	ctx := t.Context()
	if _, err := d.Pool.Exec(ctx, `
		ALTER TABLE backup_runs DROP COLUMN number, DROP COLUMN trigger_kind, DROP COLUMN triggered_by;
		UPDATE backup_runs SET created_at = '2020-01-01' WHERE id = '`+f.runB.ID.String()+`';
		DELETE FROM schema_migrations WHERE version = 32`); err != nil {
		t.Fatal(err)
	}
	if err := d.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	next := &db.BackupRun{JobID: f.jobA.ID, AgentID: f.agentA.ID, TargetID: f.targetA.ID}
	if err := d.CreateRun(ctx, next); err != nil {
		t.Fatal(err)
	}
	a, _ := d.GetRunByID(ctx, f.runA.ID, db.Unscoped)
	b, _ := d.GetRunByID(ctx, f.runB.ID, db.Unscoped)
	if b.Number != 1 || a.Number != 2 || next.Number != 3 {
		t.Errorf("numbers: oldest %d, newer %d, next %d", b.Number, a.Number, next.Number)
	}
}
