-- NUMERIC(5,2) caps dedup_ratio at 999.99, but a nearly unchanged incremental backup
-- reports bytes scanned / bytes uploaded far above that, and the overflow made the
-- whole finalizing UPDATE fail, leaving the run 'running'. NUMERIC(22,2) holds any
-- ratio of two BIGINT byte counts.
ALTER TABLE backup_runs ALTER COLUMN dedup_ratio TYPE NUMERIC(22,2);
