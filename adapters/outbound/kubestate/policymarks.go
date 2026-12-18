package kubestate

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/ayege/cigua/core/ports"
)

// PolicyMarksName is the ConfigMap that keeps the rollback marks of signed
// policy directories for every guard replica (B480, ADR-0045). The chart
// creates it and lets the guard's account get and update it by that name.
const PolicyMarksName = "cigua-policy-marks"

// ErrPolicyMarksMissing reports a missing ConfigMap. The guard does not read
// that as "no marks": a deleted ConfigMap is how a rollback would be hidden,
// so a guard that cannot find it loads no bundle.
var ErrPolicyMarksMissing = errors.New("the policy marks ConfigMap " + PolicyMarksName + " is missing; the chart creates it")

// maxMarkRetries bounds compare-and-swap retries of one raise.
const maxMarkRetries = 8

// PolicyMarkStore returns the marks in the ConfigMap PolicyMarksName of the
// store's namespace, as a ports.PolicyMarkStore. Each directory has a key,
// "m-" and a hash of its path; its value is the signed_at in RFC 3339 and
// the path, so an operator can read it. A raise is an update on the
// ConfigMap's resourceVersion and never lowers a mark. Everyone with update
// rights on the ConfigMap can lower it by hand, so grant them to the guards
// only (the chart's Role does).
func (s *Store) PolicyMarkStore() ports.PolicyMarkStore { return policyMarks{s} }

type policyMarks struct{ s *Store }

var _ ports.PolicyMarkStore = policyMarks{}

func markKey(dir string) string { return "m-" + hashLabel(dir) }

// parseMark reads a mark's value. A value that is not a time and the path it
// was written for (a different path with the same hash, or edited data) is an
// error.
func parseMark(dir, v string) (time.Time, error) {
	at, path, ok := strings.Cut(v, " ")
	if !ok || path != dir {
		return time.Time{}, fmt.Errorf("policy mark of %q: unreadable value", dir)
	}
	t, err := time.Parse(time.RFC3339Nano, at)
	if err != nil {
		return time.Time{}, fmt.Errorf("policy mark of %q: %w", dir, err)
	}
	return t, nil
}

func (m policyMarks) get(ctx context.Context) (*corev1.ConfigMap, error) {
	var cm corev1.ConfigMap
	err := m.s.direct().Get(ctx, client.ObjectKey{Namespace: m.s.Namespace, Name: PolicyMarksName}, &cm)
	if apierrors.IsNotFound(err) {
		return nil, ErrPolicyMarksMissing
	}
	return &cm, err
}

// Marks implements ports.PolicyMarkStore.
func (m policyMarks) Marks(ctx context.Context, dirs []string) (map[string]time.Time, error) {
	cm, err := m.get(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]time.Time{}
	for _, dir := range dirs {
		v, ok := cm.Data[markKey(dir)]
		if !ok {
			continue
		}
		if out[dir], err = parseMark(dir, v); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Raise implements ports.PolicyMarkStore.
func (m policyMarks) Raise(ctx context.Context, dir string, at time.Time) (time.Time, error) {
	at = at.UTC()
	key := markKey(dir)
	for range maxMarkRetries {
		cm, err := m.get(ctx)
		if err != nil {
			return time.Time{}, err
		}
		if v, ok := cm.Data[key]; ok {
			cur, err := parseMark(dir, v)
			if err != nil {
				return time.Time{}, err
			}
			if !at.After(cur) {
				return cur, nil
			}
		}
		if cm.Data == nil {
			cm.Data = map[string]string{}
		}
		cm.Data[key] = at.Format(time.RFC3339Nano) + " " + dir
		err = m.s.Client.Update(ctx, cm) // on the resourceVersion read: a concurrent raise conflicts
		if err == nil {
			return at, nil
		}
		if !apierrors.IsConflict(err) {
			return time.Time{}, err
		}
	}
	return time.Time{}, fmt.Errorf("%w: policy mark of %q", ports.ErrConflict, dir)
}
