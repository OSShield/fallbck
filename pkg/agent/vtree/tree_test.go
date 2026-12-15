package vtree

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/osshield/gopbs/archive"
	"github.com/osshield/gopbs/scan"
)

// A Skippable entry that won't open is left out with a warning; the archive completes
func TestSkippableEntry(t *testing.T) {
	now := time.Unix(1700000000, 0)
	ok := func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader("ok")), nil }
	bad := func() (io.ReadCloser, error) { return nil, errors.New("gone") }
	root, err := BuildTree("r", []Entry{
		{Path: "a", Size: 2, Mtime: now, Open: ok},
		{Path: "b", Size: 2, Mtime: now, Open: bad, Skippable: true},
	}, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	var skipped []string
	a, err := archive.New(archive.Options{Name: "r", Scan: scan.Options{SkipOnError: true}, OnWarn: func(w archive.Warning) {
		if w.Kind == archive.WarnSkipped {
			skipped = append(skipped, w.Path)
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.AddTree(root); err != nil {
		t.Fatal(err)
	}
	rc, err := a.GenerateV1(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(io.Discard, rc)
	rc.Close()
	if err != nil || len(skipped) != 1 {
		t.Fatalf("err %v, skipped %v", err, skipped)
	}
}
