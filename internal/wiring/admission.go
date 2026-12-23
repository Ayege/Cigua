package wiring

import (
	"github.com/ayege/cigua/adapters/outbound/pluginrt"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// Admission says, for `cigua plugin verify`, whether Cigua admits the plugin
// of kind ("Detector" or "Extractor") called name at version under p
// (ADR-0079): a line for the output, and whether p refuses it
// (spec.detectors.source: admitted, which covers detectors only,
// app.Switched). The index is read from indexPath (PluginIndexPath's lookup
// when empty).
func Admission(indexPath string, p domain.Profile, kind, name, version string) (line string, refused bool, err error) {
	index, err := readIndex(PluginIndexPath(indexPath))
	if err != nil {
		return "", false, err
	}
	why := domain.BringYourOwn(pluginrt.NotAdmitted(index, name), version)
	switch {
	case why == "":
		return "admitted: a reference plugin of the plugin index; Cigua ships, signs and scores it", false, nil
	case p.AdmittedOnly() && app.Switched(kind):
		return app.Refused(why), true, nil
	}
	return "bring your own: " + why + ". Cigua does not ship, sign or score it; it may run behind the plugin contract " +
		"at the operator's choice, labelled (ADR-0079)", false, nil
}
