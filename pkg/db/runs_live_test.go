package db

import (
	"context"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/osshield/fallbck/pkg/config"
)

// TestLiveUpdateRunHighDedupRatio finalizes a run whose dedup ratio is above 999.99,
// which a nearly unchanged incremental backup reports. Set FALLBCK_TEST_DATABASE_URL
// as for pkg/api/rbac_live_test.go; the test creates and drops its own database
// there, so it doesn't race the live tests of other packages.
func TestLiveUpdateRunHighDedupRatio(t *testing.T) {
	dsn := os.Getenv("FALLBCK_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("FALLBCK_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	name := "fallbck_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := admin.Exec(ctx, `CREATE DATABASE `+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.Exec(ctx, `DROP DATABASE IF EXISTS `+name+` WITH (FORCE)`) })
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	d, err := New(ctx, config.DatabaseConfig{URL: u.String(), AutoMigrate: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)

	a := &Agent{Hostname: "host", TaskQueue: "q"}
	if err := d.CreateAgent(ctx, a); err != nil {
		t.Fatal(err)
	}
	tg := &BackupTarget{Name: "pbs", TargetType: "pbs", Endpoint: "https://pbs", Datastore: "ds", AuthToken: "u@pbs!t:secret"}
	if err := d.CreateTarget(ctx, tg); err != nil {
		t.Fatal(err)
	}
	j := &BackupJob{Name: "job", AgentID: a.ID, TargetID: tg.ID, BackupPaths: []string{"/etc"}, JobType: JobTypeFilesystem}
	if err := d.CreateJob(ctx, j); err != nil {
		t.Fatal(err)
	}
	run := &BackupRun{JobID: j.ID, AgentID: a.ID, TargetID: tg.ID, Status: RunStatusRunning}
	if err := d.CreateRun(ctx, run); err != nil {
		t.Fatal(err)
	}

	end := time.Now().UTC()
	run.Status = RunStatusCompleted
	run.EndTime = &end
	run.BytesScanned = 119607601295
	run.BytesUploaded = 13777547
	run.DedupRatio = float64(run.BytesScanned) / float64(run.BytesUploaded) // ~8681.34
	run.PBSSnapshotID = "host/agent/2026-12-16T04:43:27Z"
	if err := d.UpdateRun(ctx, run); err != nil {
		t.Fatalf("UpdateRun: %v", err)
	}

	got, err := d.GetRunByID(ctx, run.ID, Unscoped)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != RunStatusCompleted || got.PBSSnapshotID != run.PBSSnapshotID {
		t.Errorf("run = %s %q, want completed with snapshot", got.Status, got.PBSSnapshotID)
	}
	if got.DedupRatio != 8681.34 {
		t.Errorf("dedup_ratio = %v, want 8681.34", got.DedupRatio)
	}
}
