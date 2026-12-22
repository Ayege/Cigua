package app

import (
	"cmp"
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

const (
	// DetectionUnreadFile is the finding for a file of a known model format
	// that no scanner of the scan read (ADR-0018).
	DetectionUnreadFile domain.DetectionID = "CG-SC-011"
	// UnreadCheck names the listing when it fails, and UnreadSource is the
	// source of its findings.
	UnreadCheck  = "unread-files"
	UnreadSource = "cigua"
	// MaxUnreadFindings bounds the files a scan names one by one: a sharded
	// model has hundreds. A last finding counts the rest.
	MaxUnreadFindings = 100
)

// unreadFindings lists the files under t that are of a known model format
// and that no claim of the scanners reads, one finding each, and one more
// that counts what was cut. Their locations are named as the scanners name
// theirs (t.Root), so that relocate and the gate treat them alike.
func (uc *ScanArtifact) unreadFindings(ctx context.Context, t ports.ScanTarget, claims []domain.ReadClaim) ([]domain.Finding, error) {
	files, total, err := uc.Unread.Unread(ctx, t.Ref, uc.Formats, claims, MaxUnreadFindings)
	if err != nil {
		return nil, err
	}
	root := cmp.Or(t.Root, t.Ref)
	out := make([]domain.Finding, 0, len(files)+1)
	for _, u := range files {
		loc := root
		if u.Rel != "" {
			loc = filepath.Join(root, filepath.FromSlash(u.Rel))
		}
		out = append(out, unreadFinding(filepath.ToSlash(loc), u.Format, unreadWhy(u)))
	}
	if more := total - len(files); more > 0 {
		out = append(out, unreadFinding(filepath.ToSlash(root), "", fmt.Sprintf("%d more files of known model formats were not read by any scanner", more)))
	}
	return out, nil
}

func unreadFinding(loc, format, msg string) domain.Finding {
	if format != "" {
		msg = format + " file not read: " + msg
	}
	return domain.Finding{DetectionID: DetectionUnreadFile, Message: msg, Resource: domain.Resource{Kind: "file", Name: filepath.Base(loc), Location: loc},
		Attributes: map[string]string{"not_read": "true", "format": format}}
}

// unreadWhy says why no scanner read the file.
func unreadWhy(u domain.UnreadFile) string {
	switch {
	case u.Link && u.Format == "":
		return "symbolic link to a folder outside the one scanned: the scanners do not follow it, so nothing in it is read"
	case u.Link:
		return "it is a symbolic link, which the scanners do not follow"
	case u.Packed != "":
		return "it is compressed with " + u.Packed + ", which no scanner opens"
	case len(u.Kinds) > 0:
		return "its content is not " + orList(readable(u.Kinds))
	}
	return "no scanner of this scan reads this format"
}

// readable names the kinds of content, as a reader would say them.
func readable(kinds []string) []string {
	names := map[string]string{domain.ContentPickle: "a pickle", domain.ContentPickleHeader: "a pickle", domain.ContentArchive: "an archive",
		domain.ContentNumpy: "a NumPy array", domain.ContentHDF5: "HDF5", domain.ContentGGUF: "GGUF", domain.ContentSafetensors: "safetensors"}
	var out []string
	for _, k := range kinds {
		if n := cmp.Or(names[k], k); !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// orList is "a", "a or b", "a, b or c".
func orList(xs []string) string {
	if len(xs) < 2 {
		return strings.Join(xs, "")
	}
	return strings.Join(xs[:len(xs)-1], ", ") + " or " + xs[len(xs)-1]
}
