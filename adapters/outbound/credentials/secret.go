package credentials

import (
	"context"
	"errors"
	"fmt"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/cigua/cigua/core/ports"
)

// KubernetesSecret serves a static upstream key held in a Kubernetes Secret,
// for upstreams that accept nothing else. The cluster encrypts Secrets at
// rest with KMS v2 (expansion plan decision 4). The agent never sees the
// key: the guard injects it per call, and only the broker's service account
// may read the Secret (Role limited by resourceNames).
type KubernetesSecret struct {
	Client    kubernetes.Interface
	Namespace string
	Name      string
	Key       string
	Header    string // default "Authorization"
	Prefix    string // e.g. "Bearer " (default for Authorization)
}

// Mint implements ports.CredentialBroker.
func (k *KubernetesSecret) Mint(ctx context.Context, r ports.MintRequest) (ports.Credential, error) {
	if k.Client == nil || k.Name == "" || k.Key == "" {
		return ports.Credential{}, errors.New("kubernetes secret: client, name and key are required")
	}
	s, err := k.Client.CoreV1().Secrets(k.Namespace).Get(ctx, k.Name, metav1.GetOptions{})
	if err != nil {
		return ports.Credential{}, fmt.Errorf("kubernetes secret %s/%s: %w", k.Namespace, k.Name, err)
	}
	v, ok := s.Data[k.Key]
	if !ok || len(v) == 0 {
		return ports.Credential{}, fmt.Errorf("kubernetes secret %s/%s has no key %q", k.Namespace, k.Name, k.Key)
	}
	header, prefix := k.Header, k.Prefix
	if header == "" {
		header = headerAuthorization
		if prefix == "" {
			prefix = "Bearer "
		}
	}
	// No expiry: the broker caps it, so the guard asks again at least every
	// 15 minutes and a rotated Secret takes effect.
	return ports.Credential{Audience: r.Audience, Header: header, Value: prefix + string(v)}, nil
}
