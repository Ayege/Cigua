package catalog

import (
	_ "embed"
	"fmt"

	"sigs.k8s.io/yaml"

	"github.com/thureon/thureon/core/domain"
)

//go:embed targets.yaml
var targetsYAML []byte

// Targets returns the detector quality targets (catalog/targets.yaml).
func Targets() domain.QualityTargets {
	t, err := ParseTargets(targetsYAML)
	if err != nil {
		panic(err)
	}
	return t
}

// ParseTargets parses a targets file.
func ParseTargets(b []byte) (domain.QualityTargets, error) {
	var f struct {
		Categories map[string]struct {
			MinF1     float64 `json:"min_f1"`
			MinRecall float64 `json:"min_recall"`
			MaxFPR    float64 `json:"max_fpr"`
		} `json:"categories"`
		InternalSuites []string `json:"internalSuites"`
	}
	if err := yaml.UnmarshalStrict(b, &f); err != nil {
		return domain.QualityTargets{}, fmt.Errorf("targets: %w", err)
	}
	if _, ok := f.Categories["default"]; !ok {
		return domain.QualityTargets{}, fmt.Errorf("targets: a default category is required")
	}
	out := domain.QualityTargets{ByCategory: map[domain.Category]domain.QualityTarget{}, Internal: map[string]bool{}}
	for k, v := range f.Categories {
		out.ByCategory[domain.Category(k)] = domain.QualityTarget{MinF1: v.MinF1, MinRecall: v.MinRecall, MaxFPR: v.MaxFPR}
	}
	for _, s := range f.InternalSuites {
		out.Internal[s] = true
	}
	return out, nil
}
