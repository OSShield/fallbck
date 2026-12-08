package backup

import (
	"log/slog"
	"strings"

	"github.com/osshield/gopbs/scan"
)

// windowsSystemNames are the files at the root of a volume that we generally
// don't want to back up.
var windowsSystemNames = map[string]bool{
	"system volume information": true,
	"$recycle.bin":              true,
	"pagefile.sys":              true,
	"hiberfil.sys":              true,
	"swapfile.sys":              true,
	"dumpstack.log.tmp":         true,
}

// windowsSystemFilter returns a scan filter that leaves out windowsSystemNames
// directly below a backup path that is a volume root (C:\). readPaths are where the
// paths are actually read (their shadow copies, same order). Nil when no path is a
// volume root. Paths are handled as strings, so the logic should be
// the same on all platforms.
func windowsSystemFilter(paths, readPaths []string) func(path, archivePath string, st scan.Stat) bool {
	var roots []string
	for i, p := range paths {
		if p = strings.TrimRight(p, `\/`); len(p) == 2 && p[1] == ':' && i < len(readPaths) {
			roots = append(roots, strings.TrimRight(readPaths[i], `\/`))
		}
	}
	if len(roots) == 0 {
		return nil
	}
	return func(path, _ string, _ scan.Stat) bool {
		i := strings.LastIndexAny(path, `\/`)
		if i < 0 || !windowsSystemNames[strings.ToLower(path[i+1:])] {
			return true
		}
		for _, r := range roots {
			if strings.EqualFold(path[:i], r) {
				slog.Debug("Windows system entry left out of the backup", "path", path)
				return false
			}
		}
		return true
	}
}
