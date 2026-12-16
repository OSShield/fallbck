-- Run numbers (#2199) and what started a run, for the new web UI. Existing runs are
-- numbered in the order they were created; their trigger stays unknown ('').
CREATE SEQUENCE IF NOT EXISTS backup_runs_number_seq;
ALTER TABLE backup_runs ADD COLUMN IF NOT EXISTS number BIGINT;
UPDATE backup_runs r SET number = o.n
FROM (SELECT id, row_number() OVER (ORDER BY created_at, id) AS n FROM backup_runs) o
WHERE r.id = o.id AND r.number IS NULL;
SELECT setval('backup_runs_number_seq', (SELECT COALESCE(MAX(number), 0) + 1 FROM backup_runs), false);
ALTER TABLE backup_runs ALTER COLUMN number SET DEFAULT nextval('backup_runs_number_seq');
ALTER TABLE backup_runs ALTER COLUMN number SET NOT NULL;
ALTER SEQUENCE backup_runs_number_seq OWNED BY backup_runs.number;
CREATE UNIQUE INDEX IF NOT EXISTS idx_backup_runs_number ON backup_runs(number DESC);

-- trigger_kind: 'schedule' | 'manual' | '' (runs from before this migration)
ALTER TABLE backup_runs ADD COLUMN IF NOT EXISTS trigger_kind TEXT NOT NULL DEFAULT '';
ALTER TABLE backup_runs ADD COLUMN IF NOT EXISTS triggered_by TEXT NOT NULL DEFAULT '';

-- Change notifications (pkg/events). Only the kind, id and operation travel: readers
-- fetch the row through the API, which applies their access scope. Operations:
--   insert, update, delete
--   relabel   labels changed, so who may see the row changed
--   seen      an agent heartbeat that changed nothing else
--   progress  live progress of a run, same status
CREATE OR REPLACE FUNCTION fallbck_notify() RETURNS trigger AS $$
DECLARE
    op TEXT := lower(TG_OP);
    row_id UUID;
BEGIN
    IF TG_OP = 'DELETE' THEN
        row_id := OLD.id;
    ELSE
        row_id := NEW.id;
    END IF;
    IF TG_OP = 'UPDATE' THEN
        IF TG_ARGV[0] = 'run' THEN
            IF NEW.status = OLD.status AND NEW.progress IS DISTINCT FROM OLD.progress THEN
                op := 'progress';
            END IF;
        ELSIF NEW.labels IS DISTINCT FROM OLD.labels THEN
            op := 'relabel';
        ELSIF TG_ARGV[0] = 'agent' AND
              to_jsonb(NEW) - 'last_seen_at' - 'updated_at' = to_jsonb(OLD) - 'last_seen_at' - 'updated_at' THEN
            op := 'seen';
        END IF;
    END IF;
    PERFORM pg_notify('fallbck_events', json_build_object('kind', TG_ARGV[0], 'id', row_id, 'op', op)::text);
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS fallbck_notify ON agents;
CREATE TRIGGER fallbck_notify AFTER INSERT OR UPDATE OR DELETE ON agents
    FOR EACH ROW EXECUTE FUNCTION fallbck_notify('agent');
DROP TRIGGER IF EXISTS fallbck_notify ON backup_jobs;
CREATE TRIGGER fallbck_notify AFTER INSERT OR UPDATE OR DELETE ON backup_jobs
    FOR EACH ROW EXECUTE FUNCTION fallbck_notify('job');
DROP TRIGGER IF EXISTS fallbck_notify ON backup_runs;
CREATE TRIGGER fallbck_notify AFTER INSERT OR UPDATE OR DELETE ON backup_runs
    FOR EACH ROW EXECUTE FUNCTION fallbck_notify('run');
DROP TRIGGER IF EXISTS fallbck_notify ON backup_targets;
CREATE TRIGGER fallbck_notify AFTER INSERT OR UPDATE OR DELETE ON backup_targets
    FOR EACH ROW EXECUTE FUNCTION fallbck_notify('target');
