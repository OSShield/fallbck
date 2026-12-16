package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/osshield/fallbck/pkg/auth"
	"github.com/osshield/fallbck/pkg/db"
	"go.temporal.io/api/serviceerror"
)

// maxRunsPage caps ?limit= of the runs list
const maxRunsPage = 200

// runFilter reads the filters of the runs endpoints: job_id, agent_id, target_id,
// status (comma separated), trigger, before (a run number) and limit
func runFilter(q url.Values) (db.RunFilter, error) {
	var f db.RunFilter
	for name, dst := range map[string]**uuid.UUID{"job_id": &f.JobID, "agent_id": &f.AgentID, "target_id": &f.TargetID} {
		if v := q.Get(name); v != "" {
			id, err := uuid.Parse(v)
			if err != nil {
				return f, fmt.Errorf("%s is not a valid ID", name)
			}
			*dst = &id
		}
	}
	if v := q.Get("status"); v != "" {
		f.Statuses = strings.Split(v, ",")
	}
	f.Trigger = q.Get("trigger")
	if v := q.Get("before"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 1 {
			return f, errors.New("before must be a run number")
		}
		f.Before = n
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxRunsPage {
			return f, fmt.Errorf("limit must be between 1 and %d", maxRunsPage)
		}
		f.Limit = n
	}
	return f, nil
}

// HandleListRuns returns backup runs, newest first, without their details
func (s *ServerAPI) HandleListRuns(w http.ResponseWriter, r *http.Request) {
	f, err := runFilter(r.URL.Query())
	if err != nil {
		s.writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	runs, err := s.DB.ListRuns(r.Context(), f, scope(r, auth.PermJobsRead))
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "Failed to list runs")
		return
	}
	s.writeJSON(w, http.StatusOK, runs)
}

// HandleRunStats counts runs by status and by day (?days=, default 14) with the
// filters of the runs list
func (s *ServerAPI) HandleRunStats(w http.ResponseWriter, r *http.Request) {
	f, err := runFilter(r.URL.Query())
	if err != nil {
		s.writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	days := 14
	if v := r.URL.Query().Get("days"); v != "" {
		if days, err = strconv.Atoi(v); err != nil || days < 1 || days > 90 {
			s.writeError(w, http.StatusBadRequest, "days must be between 1 and 90")
			return
		}
	}
	stats, err := s.DB.GetRunStats(r.Context(), f, days, scope(r, auth.PermJobsRead))
	if err != nil {
		slog.Error("Counting runs failed", "error", err)
		s.writeError(w, http.StatusInternalServerError, "Failed to count runs")
		return
	}
	s.writeJSON(w, http.StatusOK, stats)
}

// HandleGetRun returns a single backup run
func (s *ServerAPI) HandleGetRun(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "Invalid run ID")
		return
	}
	run, err := s.DB.GetRunByID(r.Context(), id, scope(r, auth.PermJobsRead))
	if err != nil {
		s.writeError(w, http.StatusNotFound, "Run not found")
		return
	}
	s.writeJSON(w, http.StatusOK, run)
}

// HandleCancelRun cancels an in-flight backup run. The Temporal workflow is cancelled,
// which tells the agent activity to stop; the workflow then finalises the run as
// "cancelled". Until that happens the run shows as "cancelling". A run that never
// started (still pending, or no workflow) is marked cancelled immediately.
func (s *ServerAPI) HandleCancelRun(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "Invalid run ID")
		return
	}
	run, err := s.DB.GetRunByID(r.Context(), id, scope(r, auth.PermJobsRead))
	if err != nil {
		s.writeError(w, http.StatusNotFound, "Run not found")
		return
	}
	job, err := s.DB.GetJobByID(r.Context(), run.JobID, db.Unscoped)
	if err != nil {
		s.writeError(w, http.StatusNotFound, "Run not found")
		return
	}
	if !s.allow(w, r, auth.PermJobsRun, job.Labels) {
		return
	}
	if !run.Status.IsActive() {
		s.writeError(w, http.StatusConflict, "Run is not active (status: "+string(run.Status)+")")
		return
	}

	workflowGone := run.WorkflowID == "" || s.Temporal == nil
	if !workflowGone {
		if err := s.Temporal.CancelWorkflow(r.Context(), run.WorkflowID, run.RunID); err != nil {
			var notFound *serviceerror.NotFound
			if errors.As(err, &notFound) {
				workflowGone = true
			} else {
				slog.Error("Failed to cancel Temporal workflow", "error", err, "workflow_id", run.WorkflowID)
				s.writeError(w, http.StatusBadGateway, "Failed to cancel workflow: "+err.Error())
				return
			}
		}
	}

	status := db.RunStatusCancelling
	var endTime *time.Time
	if workflowGone || run.Status == db.RunStatusPending {
		// Nothing is (or will be) running for this row: finalise it right away
		status = db.RunStatusCancelled
		now := time.Now().UTC()
		endTime = &now
	}
	if err := s.DB.SetRunStatus(r.Context(), run.ID, status, "cancelled by operator", endTime); err != nil {
		s.writeError(w, http.StatusInternalServerError, "Failed to update run status")
		return
	}
	slog.Info("Backup run cancellation requested", "run_id", run.ID, "workflow_id", run.WorkflowID, "status", status)
	s.audit(r, "run.cancel", "run", run.ID.String(), job.Name, job.Labels, map[string]any{"job": job.ID, "status": status})
	s.writeJSON(w, http.StatusOK, map[string]string{"status": string(status), "run_id": run.ID.String()})
}

// HandleUpdateJob replaces a job's configuration (name, agent, target, paths, schedule,
// enabled, direct_pbs). The job ID in the path wins over any in the body.
func (s *ServerAPI) HandleUpdateJob(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "Invalid job ID")
		return
	}
	existing, err := s.DB.GetJobByID(r.Context(), id, scope(r, auth.PermJobsRead))
	if err != nil {
		s.writeError(w, http.StatusNotFound, "Job not found")
		return
	}
	if !s.allow(w, r, auth.PermJobsWrite, existing.Labels) {
		return
	}

	var job db.BackupJob
	if err := json.NewDecoder(r.Body).Decode(&job); err != nil {
		s.writeError(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	labels, ok := s.newLabels(w, r, auth.PermJobsWrite, existing.Labels, job.Labels)
	if !ok {
		return
	}
	job.Labels = labels
	if msg, err := s.validateJob(r.Context(), &job, existing); err != nil {
		s.writeError(w, http.StatusBadRequest, msg)
		return
	}

	job.ID = existing.ID
	job.CreatedAt = existing.CreatedAt
	if err := s.DB.UpdateJob(r.Context(), &job); err != nil {
		if errors.Is(err, db.ErrNotFound) {
			s.writeError(w, http.StatusNotFound, "Job not found")
			return
		}
		s.writeError(w, http.StatusInternalServerError, "Failed to update job")
		return
	}
	s.syncJobSchedule(r.Context(), &job)
	s.audit(r, "job.update", "job", job.ID.String(), job.Name, job.Labels, map[string]any{"old_labels": existing.Labels, "agent": job.AgentID, "target": job.TargetID, "enabled": job.Enabled})
	updated, err := s.DB.GetJobByID(r.Context(), job.ID, db.Unscoped)
	if err != nil {
		s.writeJSON(w, http.StatusOK, job.Sanitize())
		return
	}
	s.writeJSON(w, http.StatusOK, updated.Sanitize())
}
