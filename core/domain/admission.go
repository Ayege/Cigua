package domain

import "strings"

// Bring your own detector (ADR-0079). Cigua admits, ships, signs and scores
// the detectors that meet its admission bar. Any other detector may run
// behind the plugin contract at the operator's choice: it is labelled with
// the reason Cigua does not admit it and is never credited with a score
// Cigua measured for something else. A profile may refuse such detectors.

// DetectorSource says which detectors a profile lets decide.
type DetectorSource string

const (
	// DetectorSourceAny lets every detector of the plugins file run;
	// bring-your-own detectors are labelled (the default).
	DetectorSourceAny DetectorSource = "any"
	// DetectorSourceAdmitted refuses every detector Cigua does not admit:
	// it gets no traffic, and the ids it would check count as unchecked.
	DetectorSourceAdmitted DetectorSource = "admitted"
)

// ParseDetectorSource reads spec.detectors.source ("" is any).
func ParseDetectorSource(s string) (DetectorSource, bool) {
	switch DetectorSource(s) {
	case "", DetectorSourceAny:
		return DetectorSourceAny, true
	case DetectorSourceAdmitted:
		return DetectorSourceAdmitted, true
	}
	return "", false
}

// BringYourOwnBuild reports whether version marks a bring-your-own build: a
// "byo" identifier in its build metadata (after "+"), as an admitted plugin
// reports when the operator swapped what it runs, such as a model. Such a
// build is never the one Cigua measured. The identifier is matched in any
// case.
func BringYourOwnBuild(version string) bool {
	_, meta, ok := strings.Cut(version, "+")
	if !ok {
		return false
	}
	for _, id := range strings.Split(meta, ".") {
		if strings.EqualFold(id, "byo") {
			return true
		}
	}
	return false
}

// BringYourOwn returns why a detector is bring your own, or "" when Cigua
// admits it: notAdmitted, the plugin index's reason (not listed, or not
// reference), when there is one, else a bring-your-own build of an admitted
// plugin.
func BringYourOwn(notAdmitted, version string) string {
	if notAdmitted != "" {
		return notAdmitted
	}
	if BringYourOwnBuild(version) {
		return "bring-your-own build " + version + " (its configuration is not the one Cigua measured)"
	}
	return ""
}
