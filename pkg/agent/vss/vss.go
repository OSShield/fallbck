// Package vss backs Windows backups with Volume Shadow Copies: every volume a job's
// paths live on is snapshotted, the shadow copy is exposed through a directory
// symlink under the agent's data directory, and the job's paths are remapped onto
// it so open and locked files are read from a consistent point in time. On other
// platforms nothing is snapshotted.
package vss

import (
	"context"
	"log/slog"
	"time"
)

// How long, and how often, a shadow copy is tried again while VSS reports that
// another one is being made (by another backup program, or System Restore)
const (
	busyWait  = 5 * time.Minute
	busyRetry = 10 * time.Second
)

// Snapshots holds the shadow copies of one backup run
type Snapshots struct {
	links   []string //nolint:unused
	shadows []shadow //nolint:unused
}

// shadow is one created shadow copy (platform-specific handle)
type shadow struct { //nolint:unused
	id     string
	volume string
	remove func() error
}

// Supported reports whether this platform can take shadow copies
func Supported() bool { return supported }

// Take snapshots the volumes of paths and returns each path remapped into its
// shadow copy (same order). linkDir receives one directory symlink per shadow copy.
// The caller must Release the snapshots when the backup is done.
func Take(ctx context.Context, linkDir string, paths []string) ([]string, *Snapshots, error) {
	return take(ctx, linkDir, paths)
}

// Release removes the symlinks and deletes the shadow copies (best effort, logged)
func (s *Snapshots) Release() {
	if s == nil {
		return
	}
	release(s)
}

// Sweep removes shadow copies and links left behind by a crashed run
func Sweep(linkDir string) { sweep(linkDir) }

// retryWhileBusy calls create until it succeeds, fails for a reason other than busy,
// or has been busy for wait. Windows asks for exactly this: "wait a few moments and
// try again".
func retryWhileBusy(ctx context.Context, wait, every time.Duration, busy func(error) bool, create func() (string, error)) (string, error) {
	deadline := time.Now().Add(wait)
	for {
		id, err := create()
		if err == nil || !busy(err) || time.Now().Add(every).After(deadline) {
			return id, err
		}
		slog.Warn("VSS is busy with another shadow copy; trying again", "retry_in", every, "error", err)
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(every):
		}
	}
}
