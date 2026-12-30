package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/osshield/fallbck/pkg/rundetail"
)

// runSelect reads runs with the names they are shown under; a run's details blob can
// be large, so lists leave it out
func runSelect(details bool) string {
	col := "'{}'::jsonb"
	if details {
		col = "r.details"
	}
	return `SELECT r.id, r.number, r.job_id, r.agent_id, r.target_id, r.workflow_id, r.run_id, r.status, r.start_time, r.end_time,
		r.bytes_scanned, r.bytes_uploaded, r.dedup_ratio, r.chunk_count, r.error_message, r.pbs_snapshot_id, r.log_tail, ` + col + `, r.progress,
		r.created_at, r.key_fingerprint, r.trigger_kind, r.triggered_by,
		j.name, j.job_type, a.hostname, t.name, t.namespace
	FROM backup_runs r
	JOIN backup_jobs j ON r.job_id = j.id
	JOIN agents a ON r.agent_id = a.id
	JOIN backup_targets t ON r.target_id = t.id`
}

func scanRun(row pgx.Row) (*BackupRun, error) {
	var r BackupRun
	var details, progress []byte
	err := row.Scan(&r.ID, &r.Number, &r.JobID, &r.AgentID, &r.TargetID, &r.WorkflowID, &r.RunID, &r.Status,
		&r.StartTime, &r.EndTime, &r.BytesScanned, &r.BytesUploaded, &r.DedupRatio,
		&r.ChunkCount, &r.ErrorMessage, &r.PBSSnapshotID, &r.LogTail, &details, &progress, &r.CreatedAt, &r.KeyFingerprint,
		&r.Trigger, &r.TriggeredBy, &r.JobName, &r.JobType, &r.AgentName, &r.TargetName, &r.TargetNamespace)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if len(details) > 0 && string(details) != "{}" {
		r.Details = details
	}
	if len(progress) > 0 && string(progress) != "{}" {
		r.Progress = progress
	}
	return &r, nil
}

// GetRunByID returns a single run whose job is within scope
func (d *DB) GetRunByID(ctx context.Context, id uuid.UUID, scope Scope) (*BackupRun, error) {
	where, args := scope.SQL("j.labels", []any{id})
	return scanRun(d.Pool.QueryRow(ctx, runSelect(true)+` WHERE r.id = $1 AND `+where, args...))
}

// GetRunByWorkflowID returns the run record created for a Temporal workflow execution
func (d *DB) GetRunByWorkflowID(ctx context.Context, workflowID string) (*BackupRun, error) {
	return scanRun(d.Pool.QueryRow(ctx, runSelect(true)+` WHERE r.workflow_id = $1 ORDER BY r.created_at DESC LIMIT 1`, workflowID))
}

// RunFilter narrows a run query; zero values don't filter
type RunFilter struct {
	JobID, AgentID, TargetID *uuid.UUID
	Statuses                 []string
	Trigger                  string
	// Before returns runs numbered below it (the cursor for older runs)
	Before int64
	// Limit defaults to 50 (lists only)
	Limit int
}

// where renders the filter and scope as a WHERE clause on runSelect's aliases
func (f RunFilter) where(scope Scope) (string, []any) {
	where, args := scope.SQL("j.labels", nil)
	add := func(cond string, v any) {
		args = append(args, v)
		where += fmt.Sprintf(" AND "+cond, len(args))
	}
	if f.JobID != nil {
		add("r.job_id = $%d", *f.JobID)
	}
	if f.AgentID != nil {
		add("r.agent_id = $%d", *f.AgentID)
	}
	if f.TargetID != nil {
		add("r.target_id = $%d", *f.TargetID)
	}
	if len(f.Statuses) > 0 {
		add("r.status = ANY($%d)", f.Statuses)
	}
	if f.Trigger != "" {
		add("r.trigger_kind = $%d", f.Trigger)
	}
	if f.Before > 0 {
		add("r.number < $%d", f.Before)
	}
	return where, args
}

// ListRuns lists the newest runs whose job is within scope, without their details.
// Runs have no labels of their own: a run is visible exactly when its job is.
func (d *DB) ListRuns(ctx context.Context, f RunFilter, scope Scope) ([]*BackupRun, error) {
	if f.Limit <= 0 {
		f.Limit = 50
	}
	where, args := f.where(scope)
	args = append(args, f.Limit)
	rows, err := d.Pool.Query(ctx, runSelect(false)+` WHERE `+where+fmt.Sprintf(` ORDER BY r.number DESC LIMIT $%d`, len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	runs := []*BackupRun{}
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		runs = append(runs, r)
	}
	return runs, rows.Err()
}

// RunDay counts the finished runs of one calendar day in the schedule timezone
type RunDay struct {
	Date      string `json:"date"` // YYYY-MM-DD
	Succeeded int    `json:"succeeded"`
	// Failed includes partial runs
	Failed int `json:"failed"`
}

// RunStats summarises the runs matching a filter
type RunStats struct {
	// ByStatus counts every matching run; Last24h those created in the last 24 hours
	ByStatus map[string]int `json:"by_status"`
	Last24h  map[string]int `json:"last_24h"`
	// Days has one entry per day, oldest first, today last
	Days []RunDay `json:"days"`
}

// GetRunStats counts the runs matching f within scope, overall and for the last days
func (d *DB) GetRunStats(ctx context.Context, f RunFilter, days int, scope Scope) (*RunStats, error) {
	st := &RunStats{ByStatus: map[string]int{}, Last24h: map[string]int{}}
	where, args := f.where(scope)
	from := ` FROM backup_runs r JOIN backup_jobs j ON r.job_id = j.id WHERE ` + where

	rows, err := d.Pool.Query(ctx, `SELECT r.status, count(*), count(*) FILTER (WHERE r.created_at > NOW() - interval '24 hours')`+from+` GROUP BY r.status`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var status string
		var all, recent int
		if err := rows.Scan(&status, &all, &recent); err != nil {
			return nil, err
		}
		st.ByStatus[status] = all
		if recent > 0 {
			st.Last24h[status] = recent
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// The first day starts at local midnight, so a day is never cut short
	loc := displayLocation()
	y, m, day := time.Now().In(loc).Date()
	byDate := map[string]*RunDay{}
	st.Days = make([]RunDay, days)
	for i := range st.Days {
		st.Days[i].Date = time.Date(y, m, day-days+1+i, 0, 0, 0, 0, loc).Format(time.DateOnly)
		byDate[st.Days[i].Date] = &st.Days[i]
	}
	args = append(args, time.Date(y, m, day-days+1, 0, 0, 0, 0, loc))
	drows, err := d.Pool.Query(ctx, `SELECT r.created_at, r.status`+from+fmt.Sprintf(` AND r.created_at >= $%d AND r.status IN ('completed', 'failed', 'partial')`, len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer drows.Close()
	for drows.Next() {
		var at time.Time
		var status RunStatus
		if err := drows.Scan(&at, &status); err != nil {
			return nil, err
		}
		e := byDate[at.In(loc).Format(time.DateOnly)]
		switch {
		case e == nil:
		case status == RunStatusCompleted:
			e.Succeeded++
		default:
			e.Failed++
		}
	}
	return st, drows.Err()
}

// MarkRunStarted moves a pending run to running once the workflow has prepared the session
func (d *DB) MarkRunStarted(ctx context.Context, id uuid.UUID, temporalRunID string, startedAt time.Time) error {
	_, err := d.Pool.Exec(ctx,
		`UPDATE backup_runs SET status = $2, run_id = $3, start_time = $4 WHERE id = $1 AND status IN ($5, $6)`,
		id, RunStatusRunning, temporalRunID, startedAt, RunStatusPending, RunStatusRunning)
	return err
}

// SetRunStatus updates the status (and optionally end time / message) of a run
func (d *DB) SetRunStatus(ctx context.Context, id uuid.UUID, status RunStatus, message string, endTime *time.Time) error {
	tag, err := d.Pool.Exec(ctx,
		`UPDATE backup_runs SET status = $2, error_message = $3, end_time = COALESCE($4, end_time) WHERE id = $1`,
		id, status, message, endTime)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateJob replaces the editable fields of a job
func (d *DB) UpdateJob(ctx context.Context, job *BackupJob) error {
	backupPathsJSON, err := json.Marshal(job.BackupPaths)
	if err != nil {
		return fmt.Errorf("failed to serialize backup paths: %w", err)
	}
	excludePathsJSON, err := json.Marshal(job.ExcludePaths)
	if err != nil {
		return fmt.Errorf("failed to serialize exclude paths: %w", err)
	}
	cols, err := d.jobTypeColumns(job)
	if err != nil {
		return err
	}
	job.UpdatedAt = time.Now().UTC()
	tag, err := d.Pool.Exec(ctx, `
		UPDATE backup_jobs
		SET name = $2, agent_id = $3, target_id = $4, schedule_cron = $5, backup_paths = $6,
		    exclude_paths = $7, enabled = $8, direct_pbs = $9, updated_at = $10,
		    job_type = $11, db_config = $12, k8s_config = $13, pve_config = $14, docker_config = $15,
		    m365_config = $16, m365_tenant_id = $17, backup_id = $18, labels = $19, one_file_system = $20,
		    vcs_config = $21, vcs_connection_id = $22, remote_config = $23, remote_id = $24
		WHERE id = $1`,
		job.ID, job.Name, job.AgentID, job.TargetID, job.ScheduleCron, backupPathsJSON,
		excludePathsJSON, job.Enabled, job.DirectPBS, job.UpdatedAt, cols.jobType, cols.db, cols.k8s, cols.pve, cols.docker,
		cols.m365, cols.tenantID, job.BackupID, job.Labels.JSON(), job.OneFileSystem,
		cols.vcs, cols.connectionID, cols.remote, cols.remoteID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// SetRunPhase records the current phase of an active run (jsonb_set: no
// read-modify-write) and, when the phase begins a later step (rundetail.StepOf), the
// time that step started
func (d *DB) SetRunPhase(ctx context.Context, runID uuid.UUID, phase, updatedAt string) error {
	step, reached := rundetail.StepOf(phase)
	_, err := d.Pool.Exec(ctx, `
		UPDATE backup_runs
		SET progress = jsonb_set(jsonb_set(coalesce(progress,'{}'::jsonb), '{phase}', to_jsonb($2::text)), '{updated_at}', to_jsonb($3::text))
			|| CASE WHEN $4::text = '' OR EXISTS (
				SELECT 1 FROM jsonb_array_elements(coalesce(progress->'steps', '[]'::jsonb)) s WHERE s->>'name' = ANY($5::text[])
			) THEN '{}'::jsonb
			ELSE jsonb_build_object('steps', coalesce(progress->'steps', '[]'::jsonb) || jsonb_build_object('name', $4::text, 'started_at', $3::text)) END
		WHERE id = $1 AND status IN ('pending','running','cancelling')`, runID, phase, updatedAt, step, reached)
	return err
}

// SetRunItems merges per-item statuses into an active run's progress. Each item is
// written at progress.items.<key> so concurrent per-item updates never clobber.
func (d *DB) SetRunItems(ctx context.Context, runID uuid.UUID, updatedAt string, items map[string][]byte) error {
	batch := &pgx.Batch{}
	for key, val := range items {
		batch.Queue(`
			UPDATE backup_runs
			SET progress = jsonb_set(
				jsonb_set(coalesce(progress,'{}'::jsonb), '{items}', coalesce(progress->'items','{}'::jsonb), true),
				ARRAY['items', $2::text], $3::jsonb, true)
			WHERE id = $1 AND status IN ('pending','running','cancelling')`, runID, key, val)
	}
	batch.Queue(`UPDATE backup_runs SET progress = jsonb_set(coalesce(progress,'{}'::jsonb),'{updated_at}', to_jsonb($2::text)) WHERE id = $1 AND status IN ('pending','running','cancelling')`, runID, updatedAt)
	br := d.Pool.SendBatch(ctx, batch)
	defer br.Close()
	for range items {
		if _, err := br.Exec(); err != nil {
			return err
		}
	}
	_, err := br.Exec()
	return err
}

// EventLabels looks up the labels that decide who may see a changed object
// (pkg/events); false when it's gone. A run has its job's labels.
func (d *DB) EventLabels(ctx context.Context, kind string, id uuid.UUID) (Labels, bool) {
	query, ok := map[string]string{
		"agent":  `SELECT labels FROM agents WHERE id = $1`,
		"job":    `SELECT labels FROM backup_jobs WHERE id = $1`,
		"run":    `SELECT j.labels FROM backup_runs r JOIN backup_jobs j ON r.job_id = j.id WHERE r.id = $1`,
		"target": `SELECT labels FROM backup_targets WHERE id = $1`,
	}[kind]
	if !ok {
		return nil, false
	}
	var l Labels
	if err := d.Pool.QueryRow(ctx, query, id).Scan(&l); err != nil {
		return nil, false
	}
	return l, true
}
