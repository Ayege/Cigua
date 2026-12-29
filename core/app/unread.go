package app

import (
	"cmp"
	"context"
	"fmt"
	"math"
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

// failedReads are the files that the scanners which failed would have read.
type failedReads struct {
	names  []string
	claims []domain.ReadClaim
}

func (f *failedReads) add(name string, reads []domain.ReadClaim) {
	f.names = append(f.names, name)
	f.claims = append(f.claims, reads...)
}

// unreadFindings lists the files under t that are of a known model format
// and that no claim of the scanners reads, one finding each, and one more
// that counts what was cut. A file that only a scanner that failed reads is
// listed too, with that reason: the gate already fails on the scanner, and
// the user is told which files went unchecked. Their locations are named as
// the scanners name theirs (t.Root), so that relocate and the gate treat
// them alike.
func (uc *ScanArtifact) unreadFindings(ctx context.Context, t ports.ScanTarget, claims []domain.ReadClaim, failed failedReads) ([]domain.Finding, error) {
	limit := MaxUnreadFindings
	if len(failed.names) > 0 {
		limit = math.MaxInt32 // the diff below needs every file, the cut comes after
	}
	files, total, err := uc.Unread.Unread(ctx, t.Ref, uc.Formats, append(slices.Clone(claims), failed.claims...), limit)
	if err != nil {
		return nil, err
	}
	why := make([]string, len(files))
	for i, u := range files {
		why[i] = unreadWhy(u)
	}
	if len(failed.names) > 0 {
		skipped, _, err := uc.Unread.Unread(ctx, t.Ref, uc.Formats, claims, limit)
		if err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		for _, u := range files {
			seen[u.Rel] = true
		}
		for _, u := range skipped {
			if !seen[u.Rel] {
				files, why = append(files, u), append(why, "a scanner that reads it failed ("+strings.Join(failed.names, ", ")+"), so nothing in it was checked")
			}
		}
		total = len(files)
	}
	order := make([]int, len(files))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int { return cmp.Compare(files[a].Rel, files[b].Rel) })
	root := cmp.Or(t.Root, t.Ref)
	out := make([]domain.Finding, 0, min(len(files), MaxUnreadFindings)+1)
	for _, i := range order[:min(len(order), MaxUnreadFindings)] {
		u := files[i]
		loc := root
		if u.Rel != "" {
			loc = filepath.Join(root, filepath.FromSlash(u.Rel))
		}
		out = append(out, unreadFinding(filepath.ToSlash(loc), u.Format, why[i]))
	}
	if more := total - len(out); more > 0 {
		out = append(out, unreadFinding(filepath.ToSlash(root), "", fmt.Sprintf("%d more files of known model formats were not read by any scanner", more)))
	}
	return out, nil
}

func unreadFinding(loc, format, msg string) domain.Finding {
	if format != "" {
		msg = format + " file not read: " + msg
	}
	return domain.Finding{DetectionID: DetectionUnreadFile, Message: msg, Resource: domain.Resource{Kind: resourceFile, Name: filepath.Base(loc), Location: loc},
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
