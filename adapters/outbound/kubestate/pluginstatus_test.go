package kubestate

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

const statusName = "cigua-plugin-status"

func statusStore(t *testing.T, data map[string]string) (*PluginStatus, client.Client) {
	t.Helper()
	s := runtime.NewScheme()
	if err := corev1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: statusName, Namespace: "cigua-system"}, Data: data}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(cm).Build()
	return &PluginStatus{Writer: c, Reader: c, Namespace: "cigua-system", Name: statusName}, c
}

func answer(name string, at time.Time, ids ...string) ports.DetectorAnswer {
	ref := ports.DetectorRef{Name: name, Version: "1.2.3", Directions: []domain.Direction{domain.DirectionPrompt}}
	for _, id := range ids {
		ref.Detections = append(ref.Detections, domain.DetectionID(id))
	}
	return ports.DetectorAnswer{Ref: ref, At: at}
}

// A guard publishes what its plugins declared, and the operator reads it
// back with the version, ids, directions and time.
func TestPluginStatusRoundTrip(t *testing.T) {
	st, _ := statusStore(t, map[string]string{"someone-elses": "kept"})
	if err := st.Publish(context.Background(), []ports.DetectorAnswer{answer("coraza", now, "CG-WAF-001", "CG-WAF-002")}); err != nil {
		t.Fatal(err)
	}
	got, err := st.Read(context.Background(), now.Add(time.Minute), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	a, ok := got["coraza"]
	if !ok || a.Ref.Version != "1.2.3" || len(a.Ref.Detections) != 2 || a.Ref.Directions[0] != domain.DirectionPrompt || !a.At.Equal(now) {
		t.Fatalf("read back %+v", got)
	}
	// The patch touched the plugin's key only.
	var cm corev1.ConfigMap
	if err := st.Reader.Get(context.Background(), client.ObjectKey{Namespace: "cigua-system", Name: statusName}, &cm); err != nil {
		t.Fatal(err)
	}
	if cm.Data["someone-elses"] != "kept" {
		t.Fatalf("a key that is not a plugin's was changed: %v", cm.Data)
	}
}

// An entry older than the bound reads as absent, so the plugin is rated as
// configured only.
func TestPluginStatusStaleEntryReadsAsAbsent(t *testing.T) {
	st, _ := statusStore(t, nil)
	if err := st.Publish(context.Background(), []ports.DetectorAnswer{answer("coraza", now, "CG-WAF-001")}); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.Read(context.Background(), now.Add(15*time.Minute), 15*time.Minute); len(got) != 1 {
		t.Fatal("an entry at the bound is fresh")
	}
	if got, _ := st.Read(context.Background(), now.Add(15*time.Minute+time.Second), 15*time.Minute); len(got) != 0 {
		t.Fatalf("an entry past the bound was read: %v", got)
	}
}

// Whoever can write the ConfigMap controls what is in it: an entry that is
// dated ahead, too large, not JSON, empty of ids or with a direction that
// does not exist reads as absent.
func TestPluginStatusHostileEntriesAreRefused(t *testing.T) {
	enc := func(e pluginEntry) string { b, _ := json.Marshal(e); return string(b) }
	fresh := now.Add(-time.Minute)
	ids := make([]string, maxPluginIDs+1)
	for i := range ids {
		ids[i] = "CG-X-001"
	}
	st, _ := statusStore(t, map[string]string{
		"future":     enc(pluginEntry{IDs: []string{"CG-PI-001"}, AnsweredAt: now.Add(48 * time.Hour)}),
		"notjson":    "{not json",
		"noids":      enc(pluginEntry{AnsweredAt: fresh}),
		"baddir":     enc(pluginEntry{IDs: []string{"CG-PI-001"}, Directions: []string{"PROMPT", "SIDEWAYS"}, AnsweredAt: fresh}),
		"toomany":    enc(pluginEntry{IDs: ids, AnsweredAt: fresh}),
		"huge":       strings.Repeat("x", maxPluginEntryBytes+1),
		"never":      enc(pluginEntry{IDs: []string{"CG-PI-001"}}),
		"bad key/..": enc(pluginEntry{IDs: []string{"CG-PI-001"}, AnsweredAt: fresh}),
		"fine":       enc(pluginEntry{IDs: []string{"CG-PI-001", "", strings.Repeat("a", 500)}, AnsweredAt: fresh}),
	})
	got, err := st.Read(context.Background(), now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || len(got["fine"].Ref.Detections) != 1 {
		t.Fatalf("read %v, want only the valid entry with its one valid id", got)
	}
}

// A plugin whose name is not a ConfigMap key is not published and says so;
// the others are.
func TestPluginStatusPublishSkipsWhatItCannotKey(t *testing.T) {
	st, _ := statusStore(t, nil)
	err := st.Publish(context.Background(), []ports.DetectorAnswer{answer("a/b", now, "CG-PI-001"), answer("ok", now, "CG-PI-001")})
	if err == nil || !strings.Contains(err.Error(), "a/b") {
		t.Fatalf("err = %v, want the skipped plugin named", err)
	}
	if got, _ := st.Read(context.Background(), now, time.Hour); len(got) != 1 || got["ok"].Ref.Name != "ok" {
		t.Fatalf("read %v, want only ok", got)
	}
}

// With no ConfigMap (the chart did not create it, or it was deleted) a
// publish fails and a read fails: the review then has no claim.
func TestPluginStatusWithoutTheConfigMap(t *testing.T) {
	s := runtime.NewScheme()
	_ = corev1.AddToScheme(s)
	c := fake.NewClientBuilder().WithScheme(s).Build()
	st := &PluginStatus{Writer: c, Reader: c, Namespace: "cigua-system", Name: statusName}
	if err := st.Publish(context.Background(), []ports.DetectorAnswer{answer("ok", now, "CG-PI-001")}); err == nil {
		t.Fatal("publish to a ConfigMap that is not there must fail, not create it")
	}
	if _, err := st.Read(context.Background(), now, time.Hour); err == nil {
		t.Fatal("read of a missing ConfigMap must fail")
	}
}
