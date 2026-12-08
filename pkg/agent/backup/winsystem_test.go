package backup

import (
	"testing"

	"github.com/osshield/gopbs/scan"
)

func TestWindowsSystemFilter(t *testing.T) {
	if windowsSystemFilter([]string{`C:\Users`}, []string{`C:\vss\A\Users`}) != nil {
		t.Fatal("no volume root among the paths: expected no filter")
	}
	// C:\Users is read through shadow A, the whole of F: through shadow B
	f := windowsSystemFilter([]string{`C:\Users`, `F:\`}, []string{`C:\vss\A\Users`, `C:\vss\B`})
	for path, keep := range map[string]bool{
		`C:\vss\B\System Volume Information`: false,
		`C:\vss\B\$RECYCLE.BIN`:              false,
		`C:\vss\B\PAGEFILE.SYS`:              false,
		`C:\vss\B\Recovery`:                  true, // may be the user's own
		`C:\vss\B\data\pagefile.sys`:         true, // not at the volume root
		`C:\vss\A\Users\pagefile.sys`:        true, // C:\Users is not a volume root
		`C:\vss\B\data`:                      true,
	} {
		if got := f(path, "", scan.Stat{}); got != keep {
			t.Errorf("%s: keep = %v, want %v", path, got, keep)
		}
	}
	// Without VSS the volume is read live
	live := windowsSystemFilter([]string{`F:\`}, []string{`F:\`})
	if live(`F:\hiberfil.sys`, "", scan.Stat{}) || !live(`F:\docs`, "", scan.Stat{}) {
		t.Fatal("live volume root not handled")
	}
}
