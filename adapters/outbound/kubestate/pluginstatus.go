package kubestate

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// PluginStatus is what the guards say about the detector plugins that
// answered them (B575): one ConfigMap, one key per plugin, the value a JSON
// entry with the plugin's version, the ids and directions it declared in
// Describe and when it last answered. The operator's policy review reads it
// to tell a plugin that answers from one that is only configured, because it
// cannot call the plugins itself (they accept the guard and the Bench job
// only).
//
// The chart creates the ConfigMap; a guard may only patch it (its Role names
// the one object), and a guard patches only the keys of its own plugins.
// What is read is a claim by a guard, or by whoever can write the ConfigMap:
// Read bounds it (an entry is used only while it is fresh, and it is size
// and shape checked), and the review never lets it override a probe that
// answers (docs/threat-model.md, T276).
type PluginStatus struct {
	// Writer patches the ConfigMap (guards); Reader reads it (the operator).
	Writer    client.Client
	Reader    client.Reader
	Namespace string
	Name      string
}

const (
	// maxPluginEntryBytes bounds one entry on read.
	maxPluginEntryBytes = 64 << 10
	// maxPluginIDs bounds the ids of an entry, on write and on read.
	maxPluginIDs = 1024
	// maxPluginTextLen bounds the version, an id and a direction.
	maxPluginTextLen = 128
	// futureSkew is how far past the reader's clock an answer may be dated.
	futureSkew = time.Minute
)

// pluginKey is what a ConfigMap key may be.
var pluginKey = regexp.MustCompile(`^[-._a-zA-Z0-9]{1,253}$`)

// pluginEntry is the value of one key.
type pluginEntry struct {
	Version    string    `json:"version,omitempty"`
	IDs        []string  `json:"ids"`
	Directions []string  `json:"directions,omitempty"`
	AnsweredAt time.Time `json:"answeredAt"`
}

// Publish writes the answers into the ConfigMap, one key per plugin, with a
// merge patch that touches those keys only. A plugin whose name is not a
// valid key, or that declares more ids than an entry may hold, is left out
// and named in the error, so the others still publish.
func (p *PluginStatus) Publish(ctx context.Context, answers []ports.DetectorAnswer) error {
	data := map[string]string{}
	var skipped []string
	for _, a := range answers {
		if !pluginKey.MatchString(a.Ref.Name) || len(a.Ref.Detections) > maxPluginIDs {
			skipped = append(skipped, a.Ref.Name)
			continue
		}
		e := pluginEntry{Version: domain.CutUTF8(a.Ref.Version, maxPluginTextLen), IDs: make([]string, 0, len(a.Ref.Detections)), AnsweredAt: a.At.UTC()}
		for _, id := range a.Ref.Detections {
			e.IDs = append(e.IDs, string(id))
		}
		for _, d := range a.Ref.Directions {
			if d.Valid() {
				e.Directions = append(e.Directions, string(d))
			}
		}
		b, err := json.Marshal(e)
		if err != nil {
			return err
		}
		data[a.Ref.Name] = string(b)
	}
	var err error
	if len(data) > 0 {
		var patch []byte
		if patch, err = json.Marshal(map[string]any{"data": data}); err != nil {
			return err
		}
		cm := &corev1.ConfigMap{}
		cm.Namespace, cm.Name = p.Namespace, p.Name
		err = p.Writer.Patch(ctx, cm, client.RawPatch(types.MergePatchType, patch))
	}
	if err == nil && len(skipped) > 0 {
		err = fmt.Errorf("plugin status: not published for %v (the name is not a ConfigMap key, or it declares more than %d ids)", skipped, maxPluginIDs)
	}
	return err
}

// Read returns the plugins the guards say answered, by name, that are fresh:
// answered within maxAge before now and not after now plus a minute. An
// entry that is older, dated in the future, too large, not valid JSON, or
// without an id reads as absent, so its plugin is rated as configured only.
// An id that is not valid is dropped from an entry; an entry with a direction
// that is not valid is dropped whole.
func (p *PluginStatus) Read(ctx context.Context, now time.Time, maxAge time.Duration) (map[string]ports.DetectorAnswer, error) {
	var cm corev1.ConfigMap
	if err := p.Reader.Get(ctx, client.ObjectKey{Namespace: p.Namespace, Name: p.Name}, &cm); err != nil {
		return nil, err
	}
	out := map[string]ports.DetectorAnswer{}
	for name, raw := range cm.Data {
		if len(raw) > maxPluginEntryBytes || !pluginKey.MatchString(name) {
			continue
		}
		var e pluginEntry
		if json.Unmarshal([]byte(raw), &e) != nil || len(e.IDs) > maxPluginIDs {
			continue
		}
		if e.AnsweredAt.IsZero() || now.Sub(e.AnsweredAt) > maxAge || e.AnsweredAt.After(now.Add(futureSkew)) {
			continue
		}
		ref := ports.DetectorRef{Name: name, Version: domain.CutUTF8(e.Version, maxPluginTextLen)}
		for _, id := range e.IDs {
			if id != "" && len(id) <= maxPluginTextLen {
				ref.Detections = append(ref.Detections, domain.DetectionID(id))
			}
		}
		valid := true
		for _, d := range e.Directions {
			if dir := domain.Direction(d); dir.Valid() {
				ref.Directions = append(ref.Directions, dir)
			} else {
				valid = false // dropping it would widen "these directions" to all of them
			}
		}
		if !valid || len(ref.Detections) == 0 { // a plugin that names no id answers nothing (ProbeDetector)
			continue
		}
		out[name] = ports.DetectorAnswer{Ref: ref, At: e.AnsweredAt}
	}
	return out, nil
}

// PluginStatus returns the plugin status ConfigMap called name in the
// store's namespace.
func (s *Store) PluginStatus(name string) *PluginStatus {
	return &PluginStatus{Writer: s.Client, Reader: s.direct(), Namespace: s.Namespace, Name: name}
}
