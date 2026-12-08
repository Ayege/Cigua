package wiring

import (
	"fmt"
	"io"
	"os"

	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/domain"
)

// maxViewsFile bounds a user views file; a few hundred views fit in 64 KiB.
const maxViewsFile = 1 << 20

// LoadViews returns the shipped saved views (catalog/views.yaml), followed by
// the user views in path when path is set (B253). The console and the store
// load the same file, so a user view means the same query in both, and alert
// rules may name it. A user view may not reuse a shipped name.
func LoadViews(path string, cat *domain.Catalog) ([]domain.View, error) {
	if path == "" {
		return catalog.Views(), nil
	}
	f, err := os.Open(path) // #nosec G304 -- operator-chosen views file
	if err != nil {
		return nil, fmt.Errorf("views file: %w", err)
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxViewsFile+1))
	if err != nil {
		return nil, fmt.Errorf("views file %s: %w", path, err)
	}
	if len(b) > maxViewsFile {
		return nil, fmt.Errorf("views file %s: larger than %d bytes", path, maxViewsFile)
	}
	vs, err := catalog.MergeViews(b, cat)
	if err != nil {
		return nil, fmt.Errorf("views file %s: %w", path, err)
	}
	return vs, nil
}
