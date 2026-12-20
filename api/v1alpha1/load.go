package v1alpha1

import (
	"bytes"
	"fmt"
	"os"

	"sigs.k8s.io/yaml"
)

// LoadProfile reads a SecurityProfile YAML file (the same file used in-cluster).
func LoadProfile(path string) (*SecurityProfile, error) {
	var p SecurityProfile
	if err := loadKind(path, "SecurityProfile", &p); err != nil {
		return nil, err
	}
	return &p, nil
}

// LoadAgentPolicy reads an AgentPolicy YAML file.
func LoadAgentPolicy(path string) (*AgentPolicy, error) {
	var p AgentPolicy
	if err := loadKind(path, "AgentPolicy", &p); err != nil {
		return nil, err
	}
	return &p, nil
}

// LoadScanPolicy reads a ScanPolicy YAML file.
func LoadScanPolicy(path string) (*ScanPolicy, error) {
	var p ScanPolicy
	if err := loadKind(path, "ScanPolicy", &p); err != nil {
		return nil, err
	}
	return &p, nil
}

// ParseProfile reads a SecurityProfile from the bytes of a file called name
// (the name is for error messages), so that a caller can take the bytes from
// somewhere other than the working tree, such as a git revision.
func ParseProfile(name string, data []byte) (*SecurityProfile, error) {
	var p SecurityProfile
	if err := parseKind(name, data, "SecurityProfile", &p); err != nil {
		return nil, err
	}
	return &p, nil
}

func loadKind(path, kind string, into any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return parseKind(path, b, kind, into)
}

func parseKind(path string, b []byte, kind string, into any) error {
	b = bytes.TrimPrefix(b, []byte("---\n"))
	var head struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
	}
	if err := yaml.Unmarshal(b, &head); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if head.Kind != kind || !Accepted(head.APIVersion) {
		return fmt.Errorf("%s: want %s/%s, got %s/%s", path, GroupVersion, kind, head.APIVersion, head.Kind)
	}
	if err := yaml.UnmarshalStrict(b, into); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}
