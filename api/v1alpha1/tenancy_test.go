package v1alpha1

import (
	"context"
	"reflect"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestPolicyNamespaces(t *testing.T) {
	for _, c := range []struct {
		configured []string
		want       []string
	}{
		{nil, []string{"cigua-system"}},
		{[]string{""}, []string{"cigua-system"}},
		{[]string{" , ,"}, []string{"cigua-system"}},
		{[]string{"policies"}, []string{"policies"}},
		{[]string{"a, b,,c "}, []string{"a", "b", "c"}},
		{[]string{"a", "b,c", "a"}, []string{"a", "b", "c"}}, // repeated names count once
	} {
		if got := PolicyNamespaces(DefaultPolicyNamespace, c.configured...); !reflect.DeepEqual(got, c.want) {
			t.Errorf("PolicyNamespaces(%q) = %q, want %q", c.configured, got, c.want)
		}
	}
	if got := PolicyNamespaces("ops"); !reflect.DeepEqual(got, []string{"ops"}) {
		t.Errorf("fallback: %q", got)
	}
}

// ListInNamespaces reads only the namespaces it is given (ADR-0047).
func TestListInNamespaces(t *testing.T) {
	s := runtime.NewScheme()
	if err := AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	ap := func(ns string) *AgentPolicy {
		return &AgentPolicy{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: ns}, Spec: AgentPolicySpec{Agents: []string{"*"}}}
	}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(ap("cigua-system"), ap("team-a"), ap("team-b")).Build()
	got, err := ListInNamespaces(context.Background(), c, []string{"cigua-system", "team-b"}, func(l *AgentPolicyList) []AgentPolicy { return l.Items })
	if err != nil {
		t.Fatal(err)
	}
	var nss []string
	for _, p := range got {
		nss = append(nss, p.Namespace)
	}
	if !reflect.DeepEqual(nss, []string{"cigua-system", "team-b"}) {
		t.Fatalf("listed from %q", nss)
	}
}
