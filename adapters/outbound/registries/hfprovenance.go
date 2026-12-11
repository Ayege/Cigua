package registries

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// HFProvenance is an InventorySource for models on the Hugging Face Hub
// (B268): one model asset per reference, with who publishes it, whether it
// is gated, when it last changed and how many of its files a pickle loader
// reads. Posture rule CG-POS-029 reads these. It asks the Hub for the
// model-info reply the fetcher reads, with the same client, limits and
// network rules, and downloads no file. Hub is a named field, not embedded,
// so HFProvenance has no Fetch.
type HFProvenance struct {
	Hub    HuggingFace
	Models []string // hf://ORG/REPO[@REVISION][/PATH]
	// TrustedAuthors are the Hub users and organizations whose models count
	// as from a known author (compared without case).
	TrustedAuthors []string
}

var _ ports.InventorySource = (*HFProvenance)(nil)

// NewHFProvenance reads the Hub endpoint, token and limits from cfg, as
// the fetcher does.
func NewHFProvenance(cfg Config, models, trustedAuthors []string) *HFProvenance {
	return &HFProvenance{Hub: *cfg.huggingFace(), Models: models, TrustedAuthors: trustedAuthors}
}

// Name implements ports.InventorySource.
func (p *HFProvenance) Name() string { return "huggingface" }

// Discover implements ports.InventorySource. A model it cannot read is in
// the error and not in the assets; the others are still listed.
func (p *HFProvenance) Discover(ctx context.Context) ([]domain.Asset, error) {
	ctx, cancel := withTotal(ctx, p.Hub.Options)
	defer cancel()
	s, err := p.Hub.open()
	if err != nil {
		return nil, err
	}
	defer s.close()
	var assets []domain.Asset
	var errs []error
	for _, ref := range p.Models {
		a, err := p.asset(ctx, s, ref)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		assets = append(assets, a)
	}
	return assets, errors.Join(errs...)
}

// hfPickleExt are the extensions of files a pickle loader reads: pickle,
// joblib and dill dumps, NumPy arrays (object arrays unpickle) and torch.load
// checkpoints, of which pytorch_model.bin is the usual name on the Hub. The
// same list as the picklescan wrapper's, with .bin and .dill.
var hfPickleExt = []string{".pkl", ".pickle", ".joblib", ".dill", ".npy", ".pt", ".pth", ".ckpt", ".bin"}

func (p *HFProvenance) asset(ctx context.Context, s *hfSession, ref string) (domain.Asset, error) {
	r, err := ParseHFRef(ref)
	if err != nil {
		return domain.Asset{}, err
	}
	repo, err := s.repo(ctx, r)
	if err != nil {
		return domain.Asset{}, err
	}
	pickles := 0
	for _, f := range selectHFFiles(repo.Files, r.Path) {
		if slices.Contains(hfPickleExt, strings.ToLower(path.Ext(f.Name))) {
			pickles++
		}
	}
	props := map[string]string{
		"hub":            "huggingface",
		"revision":       repo.Commit,
		"signed":         "false", // nothing here verifies a signature
		"gated":          hfGated(repo.info.Gated),
		"author_trusted": "false",
		"pickle_files":   strconv.Itoa(pickles),
	}
	// An author or date that does not read is left out, never guessed.
	if a := repo.info.Author; validRepoName(a) {
		props["author"] = a
		if slices.ContainsFunc(p.TrustedAuthors, func(t string) bool { return strings.EqualFold(t, a) }) {
			props["author_trusted"] = "true"
		}
	}
	if t, err := time.Parse(time.RFC3339Nano, repo.info.LastModified); err == nil {
		props["last_modified"] = t.UTC().Format(time.RFC3339)
	}
	// The reference as asked (with its branch, not the commit) keeps the
	// asset id stable from one commit to the next; revision has the commit.
	return domain.Asset{Kind: domain.AssetModel, Name: r.Org + "/" + r.Repo, Location: r.String(), Properties: props}, nil
}

// hfGated reads the gated field: false, or the approval mode "auto" or
// "manual" (huggingface_hub ModelInfo). Anything else is "unknown", which
// CG-POS-029 counts as not gated.
func hfGated(raw json.RawMessage) string {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("false")) {
		return "false"
	}
	var mode string
	if json.Unmarshal(raw, &mode) == nil && (mode == "auto" || mode == "manual") {
		return mode
	}
	return "unknown"
}
