package attest

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/cigua/cigua/core/domain"
)

// ModelStatement builds an OpenSSF model-signing (OMS v1.0 layout) statement
// for a model file or directory: every file's SHA-256 as a resource, and the
// subject digest over the ordered resource list. Symlinks are rejected.
func ModelStatement(path string, ignore []string) (domain.Statement, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return domain.Statement{}, err
	}
	root := path
	var files []string
	if info.IsDir() {
		err = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			if d.IsDir() {
				if rel != "." && (d.Name() == ".git" || matchesAny(rel, ignore)) {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type()&fs.ModeSymlink != 0 {
				return fmt.Errorf("symlink %s is not allowed in a signed model", rel)
			}
			if !matchesAny(rel, ignore) {
				files = append(files, rel)
			}
			return nil
		})
		if err != nil {
			return domain.Statement{}, err
		}
	} else {
		root = filepath.Dir(path)
		files = []string{filepath.Base(path)}
	}
	sort.Strings(files)
	resources := make([]any, 0, len(files))
	manifest := sha256.New()
	for _, rel := range files {
		d, err := fileDigest(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			return domain.Statement{}, err
		}
		resources = append(resources, map[string]any{"name": rel, "algorithm": algSHA256, "digest": d})
		fmt.Fprintf(manifest, "%s\x00%s\n", rel, d)
	}
	ign := make([]any, len(ignore))
	for i, s := range ignore {
		ign[i] = s
	}
	return domain.Statement{
		Subjects: []domain.Subject{{Name: filepath.Base(filepath.Clean(path)),
			Digest: map[string]string{algSHA256: hex.EncodeToString(manifest.Sum(nil))}}},
		PredicateType: domain.PredicateModelSigning,
		Predicate: map[string]any{
			"serialization": map[string]any{"method": "files", "hash_type": algSHA256, "allow_symlinks": false, "ignore_paths": ign},
			"resources":     resources,
		},
	}, nil
}

// VerifyModel recomputes the manifest of path and compares it with a verified statement.
func VerifyModel(path string, st domain.Statement) error {
	if st.PredicateType != domain.PredicateModelSigning {
		return fmt.Errorf("statement is %s, not a model signature", st.PredicateType)
	}
	var ignore []string
	if ser, ok := st.Predicate["serialization"].(map[string]any); ok {
		if ips, ok := ser["ignore_paths"].([]any); ok {
			for _, p := range ips {
				if s, ok := p.(string); ok {
					ignore = append(ignore, s)
				}
			}
		}
	}
	cur, err := ModelStatement(path, ignore)
	if err != nil {
		return err
	}
	if len(st.Subjects) == 0 || cur.Subjects[0].Digest[algSHA256] != st.Subjects[0].Digest[algSHA256] {
		return fmt.Errorf("model contents do not match the signature (files added, removed or modified)")
	}
	return nil
}

func fileDigest(p string) (string, error) {
	f, err := os.Open(p) // #nosec G304 -- hashing the user's model files
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// FileDigest returns "sha256:<hex>" of a file.
func FileDigest(p string) (string, error) {
	d, err := fileDigest(p)
	if err != nil {
		return "", err
	}
	return "sha256:" + d, nil
}

func matchesAny(rel string, patterns []string) bool {
	for _, p := range patterns {
		if ok, _ := filepath.Match(p, rel); ok || strings.HasPrefix(rel, strings.TrimSuffix(p, "/")+"/") {
			return true
		}
	}
	return false
}
