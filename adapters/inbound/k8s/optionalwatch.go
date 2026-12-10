package k8s

import (
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// served reports whether the API server serves kind. Kyverno and Argo
// Workflows are optional, and a watch on a kind that is not served never
// syncs: controller-runtime then stops the manager, with every reconciler in
// it, after the cache sync timeout (2 minutes by default; B359). A kind that
// is not served (its CRD is not installed) is false with no error.
func served(mapper meta.RESTMapper, kind schema.GroupVersionKind) (bool, error) {
	_, err := mapper.RESTMapping(kind.GroupKind(), kind.Version)
	if meta.IsNoMatchError(err) {
		return false, nil
	}
	return err == nil, err
}
