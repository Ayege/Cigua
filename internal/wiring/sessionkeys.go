package wiring

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/internal/keyfile"
)

// LoadSessionKeys reads the guard's session keys (ADR-0044) from dir: one
// key per file, named by the file, as a Kubernetes Secret mounted as a
// volume lays them out. Dot entries ("..data" and the timestamped
// directory of a Secret volume) are skipped; symlinks are followed. A key is
// the file's content without the ASCII white space around it (keyfile.Trim,
// B483) and must be at least app.MinSessionKeyLen bytes. A file whose name
// is no key name is refused rather than skipped, so a mistake fails at
// start.
func LoadSessionKeys(dir string) (map[string][]byte, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("session keys: %w", err)
	}
	keys := map[string][]byte{}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		path := filepath.Join(dir, name)
		st, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("session key %s: %w", name, err)
		}
		if st.IsDir() {
			continue
		}
		if !domain.ValidSessionKeyName(name) {
			return nil, fmt.Errorf("session key %q: not a key name (%s)", name, domain.SessionKeyNamePattern)
		}
		b, err := os.ReadFile(path) // #nosec G304 -- the operator-configured key directory
		if err != nil {
			return nil, fmt.Errorf("session key %s: %w", name, err)
		}
		k := keyfile.Trim(b)
		if len(k) < app.MinSessionKeyLen {
			return nil, fmt.Errorf("session key %s: %d bytes, need at least %d", name, len(k), app.MinSessionKeyLen)
		}
		keys[name] = k
	}
	return keys, nil
}
