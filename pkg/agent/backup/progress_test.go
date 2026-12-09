package backup

import (
	"testing"
	"time"

	"github.com/osshield/gopbs/pbs"
)

func TestLiveProgressLine(t *testing.T) {
	p := newLiveProgress()
	start := p.lastAt
	if got := p.line(start); got != "" {
		t.Fatalf("idle line: %q", got)
	}
	p.entries.Add(1500)
	if got := p.line(start.Add(time.Second)); got != "1500 entries scanned" {
		t.Fatalf("scan line: %q", got)
	}
	// v2 uploads two indexes; their stats add up
	p.upload("root.mpxar.didx", pbs.UploadStats{Size: 1 << 20, NewBytes: 0}, false)
	p.upload("root.ppxar.didx", pbs.UploadStats{Size: 9 << 20, NewBytes: 2 << 20}, false)
	p.skipped.Add(2)
	if got := p.line(start.Add(3 * time.Second)); got != "10.0 MiB processed, 2.0 MiB sent, 5.0 MiB/s, 2 skipped" {
		t.Fatalf("upload line: %q", got)
	}
}
