package rundetail

import "strings"

// stepNames are the steps of a run in order. A run only moves forward through them.
var stepNames = []string{"Prepare", "Scan", "Collect", "Manifest", "Upload", "Finish"}

// stepVerbs maps the first word of the phases agents report to a step
var stepVerbs = map[string]string{
	"starting": "Prepare", "preparing": "Prepare", "fetching": "Prepare", "resolving": "Prepare", "checking": "Prepare",
	"precheck": "Prepare", "connecting": "Prepare", "selecting": "Prepare", "opening": "Prepare", "creating": "Prepare",
	"scanning": "Scan", "listing": "Scan", "discovering": "Scan",
	"dump": "Collect", "dumping": "Collect", "basebackup": "Collect", "collecting": "Collect", "copying": "Collect",
	"snapshotting": "Collect", "cloning": "Collect", "backing": "Collect",
	"manifest": "Manifest", "writing": "Manifest",
	"upload": "Upload", "uploading": "Upload", "archiving": "Upload",
	"finalizing": "Finish",
}

// StepOf returns the step a reported phase begins ("" for phases that belong to no
// step, such as "3 of 12 units done"), and the steps that rule it out when the run has
// already reached one of them: that step and every later one. Deriving steps here
// rather than on the agent gives older agents a timeline too.
//
// ponytail: a run that interleaves steps (one upload per repository) shows the first
// time each step was reached; per-unit times need agents to report them.
func StepOf(phase string) (step string, reached []string) {
	word := strings.ToLower(phase)
	if i := strings.IndexAny(word, " :("); i >= 0 {
		word = word[:i]
	}
	step = stepVerbs[word]
	for i, n := range stepNames {
		if n == step {
			return step, stepNames[i:]
		}
	}
	return "", []string{}
}
