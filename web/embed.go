package web

import (
	"embed"
	"io/fs"
	"net/http"
	"strings"
)

// ui/build is the new web UI (npm run build in web/ui). It isn't in git: a plain
// `go build` gives a server without it.
//
//go:embed static templates all:ui/build
var Content embed.FS

func StaticFS() http.FileSystem {
	sub, err := fs.Sub(Content, "static")
	if err != nil {
		panic(err)
	}
	return http.FS(sub)
}

// newUI serves the new web UI under /ui/; nil when it wasn't built. Paths that aren't
// files are pages of the single-page app, so they get its index.
func newUI() http.Handler {
	build, err := fs.Sub(Content, "ui/build")
	if err != nil {
		panic(err)
	}
	index, err := fs.ReadFile(build, "index.html")
	if err != nil {
		return nil
	}
	files := http.StripPrefix("/ui/", http.FileServerFS(build))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/ui/")
		asset := strings.HasPrefix(name, "_app/immutable/") // the file names carry a content hash
		if st, err := fs.Stat(build, name); asset || (err == nil && !st.IsDir() && name != "index.html") {
			if asset && err == nil {
				w.Header().Set("Cache-Control", "private, max-age=31536000, immutable")
			}
			files.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(index)
	})
}
