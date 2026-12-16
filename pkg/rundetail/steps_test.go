package rundetail

import (
	"slices"
	"testing"
)

func TestStepOf(t *testing.T) {
	for phase, want := range map[string]string{
		"starting (0s)":                        "Prepare",
		"dump: app (3s)":                       "Collect",
		"uploading root.mpxar.didx: 3 GB (9s)": "Upload",
		"finalizing snapshot (1s)":             "Finish",
		"3 of 12 units done (0 failed) (8s)":   "",
		"":                                     "",
	} {
		if got, _ := StepOf(phase); got != want {
			t.Errorf("StepOf(%q) = %q, want %q", phase, got, want)
		}
	}
	// A database dump is followed by the archiver's own scan: not a step back
	if _, reached := StepOf("scanning files"); !slices.Contains(reached, "Upload") || slices.Contains(reached, "Prepare") {
		t.Errorf("scanning is ruled out by %v", reached)
	}
	for verb, step := range stepVerbs {
		if !slices.Contains(stepNames, step) {
			t.Errorf("%s maps to unknown step %s", verb, step)
		}
	}
}
