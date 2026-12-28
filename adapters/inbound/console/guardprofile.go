package console

import (
	"fmt"

	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/domain"
)

// defaultProfileName is the profile a guard runs for a route that names
// none unless it was started with -profile.
var defaultProfileName = domain.DefaultProfile().Name

// GuardProfile is a profile the guard runs, as far as the console knows it.
type GuardProfile struct {
	Name string
	// Read is true when Name is what the guard's status says
	// (default_profile, ADR-0074); false when it was assumed or a route
	// names it.
	Read bool
	// Profile is the loaded SecurityProfile; nil when the guard runs the
	// built-in default, or when NotHeld.
	Profile *v1alpha1.SecurityProfile
	// NotHeld says the console's configuration does not hold the profile,
	// so nothing is known about what it runs.
	NotHeld bool
}

// DefaultProfile is the profile routes that name none run: the one the
// guard's status names, else (no status) the one named default, assumed.
func (s Snapshot) DefaultProfile() GuardProfile {
	g := GuardProfile{Name: defaultProfileName}
	if s.Guard != nil {
		g.Name, g.Read = s.Guard.DefaultProfile, true
	}
	g.Profile = findProfile(s, g.Name)
	g.NotHeld = g.Profile == nil && g.Name != defaultProfileName
	return g
}

// runsDefault reports whether a route with this profile name runs the
// guard's default profile: it names none, or names default and no profile
// of that name is loaded.
func runsDefault(snap Snapshot, named string) bool {
	return named == "" || named == defaultProfileName && findProfile(snap, named) == nil
}

// routeProfile is the profile the guard runs for a route that names named.
func routeProfile(snap Snapshot, named string) GuardProfile {
	if runsDefault(snap, named) {
		return snap.DefaultProfile()
	}
	p := findProfile(snap, named)
	return GuardProfile{Name: named, Profile: p, NotHeld: p == nil}
}

// findProfile is the snapshot's SecurityProfile called name, or nil.
func findProfile(snap Snapshot, name string) *v1alpha1.SecurityProfile {
	for _, p := range snap.Profiles {
		if p.Name == name {
			return p
		}
	}
	return nil
}

// unrated is snap with nothing known to run, for what runs a default profile
// the console's configuration does not hold: rating it as another profile
// would claim protection nobody checked.
func unrated(snap Snapshot, def GuardProfile) Snapshot {
	snap.Coverage = nil
	snap.CoverageError = fmt.Sprintf("the guard runs default profile %q, which this configuration does not hold", def.Name)
	return snap
}
