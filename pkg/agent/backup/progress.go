package backup

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/osshield/gopbs/pbs"
)

// liveProgress counts what a backup has done so far, for the detail line shown next
// to the phase (run page, heartbeats, failure messages). All counters are cheap: no
// extra scan of the tree, unlike gopbs's OnProgress.
type liveProgress struct {
	entries atomic.Int64 // entries the scan has visited
	skipped atomic.Int64 // entries left out because they could not be scanned

	mu    sync.Mutex
	stats map[string]pbs.UploadStats // latest stats per index, cumulative

	lastBytes uint64
	lastAt    time.Time
}

func newLiveProgress() *liveProgress {
	return &liveProgress{stats: map[string]pbs.UploadStats{}, lastAt: time.Now()}
}

// upload is a pbs.ClientConfig.OnUploadProgress callback (called per chunk, possibly
// from two goroutines for v2)
func (p *liveProgress) upload(name string, st pbs.UploadStats, _ bool) {
	p.mu.Lock()
	p.stats[name] = st
	p.mu.Unlock()
}

// line renders the counters: entries while scanning, then bytes processed, bytes
// sent to PBS and the rate since the previous call
func (p *liveProgress) line(now time.Time) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var done, sent uint64
	for _, st := range p.stats {
		done += st.Size
		sent += st.NewBytes
	}
	var s string
	if done == 0 && p.entries.Load() == 0 {
		return "" // nothing counted yet (opening the session, checking the previous snapshot)
	}
	if done == 0 {
		s = fmt.Sprintf("%d entries scanned", p.entries.Load())
	} else {
		s = fmt.Sprintf("%s processed, %s sent", formatBytes(done), formatBytes(sent))
		if secs := now.Sub(p.lastAt).Seconds(); secs > 0 && done >= p.lastBytes {
			s += fmt.Sprintf(", %s/s", formatBytes(uint64(float64(done-p.lastBytes)/secs)))
		}
	}
	p.lastBytes, p.lastAt = done, now
	if n := p.skipped.Load(); n > 0 {
		s += fmt.Sprintf(", %d skipped", n)
	}
	return s
}

// report calls detail with the current line every interval until ctx ends or the
// returned stop runs
func (p *liveProgress) report(ctx context.Context, interval time.Duration, detail func(string)) (stop func()) {
	done := make(chan struct{})
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-done:
				return
			case now := <-t.C:
				detail(p.line(now))
			}
		}
	}()
	return sync.OnceFunc(func() { close(done) })
}

func formatBytes(b uint64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %s", float64(b)/float64(div), []string{"KiB", "MiB", "GiB", "TiB", "PiB"}[exp])
}
