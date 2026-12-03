package consoledata

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"

	"github.com/ayege/cigua/adapters/inbound/console"
	"github.com/ayege/cigua/adapters/outbound/store"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/domain"
)

// Trust implements console.Data: SkillTrust resources in cluster mode, the
// local trust store (cigua skill evaluate) otherwise.
func (s *Source) Trust(ctx context.Context) ([]domain.TrustDecision, error) {
	if s.Cluster != nil {
		var l v1alpha1.SkillTrustList
		if err := s.Cluster.List(ctx, &l); err != nil {
			return nil, err
		}
		out := make([]domain.TrustDecision, 0, len(l.Items))
		for _, t := range l.Items {
			state := t.Status.State
			if state == "" {
				state = t.Spec.Desired
			}
			reason := t.Status.Reason
			if reason == "" {
				reason = t.Spec.Reason
			}
			out = append(out, domain.TrustDecision{Digest: t.Spec.Digest, Name: t.Spec.Name, State: domain.TrustState(state),
				Reason: reason, Actor: t.Status.Actor, Time: t.CreationTimestamp.Time})
		}
		sortTrust(out)
		return out, nil
	}
	if s.TrustFile == "" {
		return nil, console.ErrNotConfigured
	}
	if _, err := os.Stat(s.TrustFile); errors.Is(err, fs.ErrNotExist) {
		return nil, nil // configured, nothing evaluated yet
	}
	out, err := (&store.FileTrust{Path: s.TrustFile}).List(ctx)
	sortTrust(out)
	return out, err
}

// sortTrust puts revoked and re-evaluate first, then by name.
func sortTrust(ts []domain.TrustDecision) {
	rank := map[domain.TrustState]int{domain.TrustRevoked: 0, domain.TrustReevaluate: 1, domain.TrustUnknown: 2, domain.TrustTrusted: 3}
	sort.SliceStable(ts, func(i, j int) bool {
		if rank[ts[i].State] != rank[ts[j].State] {
			return rank[ts[i].State] < rank[ts[j].State]
		}
		return ts[i].Name < ts[j].Name
	})
}

// Intel implements console.Data from the threat-intel cache directory.
func (s *Source) Intel(ctx context.Context) (console.Intel, error) {
	if s.IntelDir == "" {
		return console.Intel{}, console.ErrNotConfigured
	}
	in := console.Intel{Location: s.IntelDir}
	if _, err := os.Stat(filepath.Join(s.IntelDir, "advisories.json")); errors.Is(err, fs.ErrNotExist) {
		return in, nil // configured, never synced
	}
	c := &store.Advisories{Dir: s.IntelDir}
	advs, err := c.List(ctx)
	in.Advisories, in.Updated = advs, c.Updated()
	return in, err
}
