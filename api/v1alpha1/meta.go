package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

func metav1AddToGroupVersion(s *runtime.Scheme) { metav1.AddToGroupVersion(s, GroupVersion) }

// ManagedByLabelKey marks the resources the operator writes (AIAssets and
// the ConfigMaps it renders), with ManagedByValue.
const (
	ManagedByLabelKey = "app.kubernetes.io/managed-by"
	ManagedByValue    = "cigua"
)
