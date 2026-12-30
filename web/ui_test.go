package web

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNewUI(t *testing.T) {
	ui := newUI()
	if ui == nil {
		t.Skip("web/ui isn't built")
	}
	for path, want := range map[string]struct {
		code  int
		index bool
	}{
		"/ui/":                          {200, true},
		"/ui/runs/some-id":              {200, true},
		"/ui/_app":                      {200, true}, // no directory listing
		"/ui/fallbck-icon.svg":          {200, false},
		"/ui/_app/immutable/missing.js": {404, false}, // never HTML in place of a script
	} {
		w := httptest.NewRecorder()
		ui.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if index := strings.Contains(w.Body.String(), "<!doctype html>"); w.Code != want.code || index != want.index {
			t.Errorf("%s: %d, index %v", path, w.Code, index)
		}
	}
}
