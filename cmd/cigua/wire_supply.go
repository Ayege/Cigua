package main

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/attest"
	"github.com/ayege/cigua/adapters/outbound/kyverno"
	"github.com/ayege/cigua/adapters/outbound/opa"
	"github.com/ayege/cigua/adapters/outbound/registries"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

func init() { registry = append(registry, supplyCommands) }

func supplyCommands() []cli.Command {
	return []cli.Command{
		{Name: "keygen", Summary: "generate an ECDSA P-256 signing key pair (cosign/Kyverno compatible)", Run: runKeygen},
		{Name: "sign", Summary: "sign a model file or directory (OpenSSF model-signing layout, DSSE)", Run: runSign},
		{Name: "verify", Summary: "verify a model signature against its files", Run: runVerify},
		{Name: "attest scan", Summary: "scan a path and emit a signed scan attestation (or predicate for cosign)", Run: runAttestScan},
		{Name: "admit", Summary: "check an artifact digest against signed attestations and the admission policy", Run: runAdmit},
		{Name: "admission render", Summary: "render a ScanPolicy into a Kyverno ClusterPolicy", Run: runAdmissionRender},
	}
}

func runKeygen(_ context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "keygen")
	out := fs.String("out", "cigua", "output `PREFIX`: PREFIX.key and PREFIX.pub")
	if err := cli.ParseFlags(fs, args); err != nil {
		return 2
	}
	priv, pub, err := attest.GenerateKey()
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	if err := os.WriteFile(*out+".key", priv, 0o600); err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	if err := os.WriteFile(*out+".pub", pub, 0o644); err != nil { // #nosec G306 -- public key
		fmt.Fprintln(env.Err, err)
		return 2
	}
	fmt.Fprintf(env.Out, "wrote %s.key (keep secret) and %s.pub\n", *out, *out)
	return 0
}

func loadPriv(path string) (*ecdsa.PrivateKey, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- user-provided key path
	if err != nil {
		return nil, err
	}
	return attest.ParsePrivateKey(b)
}

func loadPubs(paths []string) ([]*ecdsa.PublicKey, error) {
	var out []*ecdsa.PublicKey
	for _, p := range paths {
		b, err := os.ReadFile(p) // #nosec G304 -- user-provided key path
		if err != nil {
			return nil, err
		}
		k, err := attest.ParsePublicKey(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		out = append(out, k)
	}
	return out, nil
}

func writeEnvelope(env *cli.Env, e domain.Envelope, out string) error {
	b, err := attest.MarshalEnvelope(e)
	if err != nil {
		return err
	}
	if out == "" || out == "-" {
		_, err = env.Out.Write(append(b, '\n'))
		return err
	}
	return os.WriteFile(out, append(b, '\n'), 0o644) // #nosec G306 -- attestations are public
}

func runSign(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "sign")
	key := fs.String("key", "", "private key PEM `FILE` (required)")
	out := fs.String("o", "", "signature output `FILE` (default <path>.sig.json)")
	var ignore cli.StringList
	fs.Var(&ignore, "ignore", "path `PATTERN` to exclude (repeatable)")
	paths, err := cli.Parse(fs, args)
	if err != nil || len(paths) != 1 || *key == "" {
		fmt.Fprintln(env.Err, "usage: cigua sign MODEL_PATH --key signing.key [-o model.sig.json]")
		return 2
	}
	priv, err := loadPriv(*key)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	st, err := attest.ModelStatement(paths[0], ignore)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	e, err := (&attest.Signer{Private: priv}).Sign(ctx, st)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	if *out == "" {
		*out = strings.TrimSuffix(paths[0], "/") + ".sig.json"
	}
	if err := writeEnvelope(env, e, *out); err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	fmt.Fprintf(env.Out, "signed %s (%d files, manifest sha256:%s) -> %s\n", paths[0],
		len(st.Predicate["resources"].([]any)), st.Subjects[0].Digest["sha256"][:12], *out)
	return 0
}

func runVerify(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "verify")
	var keys cli.StringList
	fs.Var(&keys, "key", "trusted public key PEM `FILE` (repeatable, required)")
	sig := fs.String("signature", "", "signature `FILE` (default <path>.sig.json)")
	paths, err := cli.Parse(fs, args)
	if err != nil || len(paths) != 1 || len(keys) == 0 {
		fmt.Fprintln(env.Err, "usage: cigua verify MODEL_PATH --key signer.pub [--signature model.sig.json]")
		return 2
	}
	if *sig == "" {
		if registries.IsRemote(paths[0]) {
			fmt.Fprintln(env.Err, "--signature is required for a registry reference")
			return 2
		}
		*sig = strings.TrimSuffix(paths[0], "/") + ".sig.json"
	}
	pubs, err := loadPubs(keys)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	b, err := os.ReadFile(*sig) // #nosec G304 -- user-provided signature path
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	e, err := attest.UnmarshalEnvelope(b)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	st, err := (&attest.Signer{Trusted: pubs}).Verify(ctx, e)
	if err == nil {
		// A registry reference is fetched, then checked like a local model.
		var art ports.Artifact
		var release func()
		if art, release, err = resolveArtifact(ctx, paths[0]); err == nil {
			err = attest.VerifyModel(art.Path, st)
			release()
		}
	}
	if err != nil {
		fmt.Fprintf(env.Out, "FAIL %s: %v (CG-SC-003)\n", paths[0], err)
		return 1
	}
	fmt.Fprintf(env.Out, "OK %s: signature and contents verified\n", paths[0])
	return 0
}

func runAttestScan(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "attest scan")
	var sf scanFlags
	sf.register(fs)
	key := fs.String("key", "", "private key PEM `FILE`; omit with --predicate-only")
	subjectDigest := fs.String("subject-digest", "", "artifact `DIGEST` sha256:<hex> (default: digest of PATH if it is a file)")
	subjectName := fs.String("subject-name", "", "subject `NAME` (default: PATH)")
	out := fs.String("o", "", "envelope output `FILE` (default stdout)")
	predOnly := fs.String("predicate-only", "", "write only the predicate JSON to `FILE` (for cosign attest --predicate)")
	paths, err := cli.Parse(fs, args)
	if err != nil || len(paths) != 1 {
		fmt.Fprintln(env.Err, "usage: cigua attest scan PATH [--subject-digest sha256:...] (--key k.key | --predicate-only pred.json)")
		return 2
	}
	profile, err := cli.LoadProfile(sf.profile)
	if err != nil {
		fmt.Fprintln(env.Err, "profile:", err)
		return 2
	}
	uc, source, err := scanEngine(env, sf.plugins, sf.policy)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	// A registry reference is fetched once; its pinned form and digest become
	// the attestation subject.
	art, release, err := resolveArtifact(ctx, paths[0])
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	defer release()
	if art.Digest != "" {
		if *subjectDigest == "" {
			*subjectDigest = art.Digest
		}
		if *subjectName == "" {
			*subjectName = art.Ref
		}
	}
	fetched := func(context.Context, string) (ports.Artifact, func(), error) { return art, func() {}, nil }
	res, err := scanFetched(ctx, uc, profile, paths, "path", fetched)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	counts := map[string]any{}
	for _, f := range res.findings {
		k := f.Severity.String()
		n, _ := counts[k].(int)
		counts[k] = n + 1
	}
	predicate := map[string]any{
		"passed": res.passed, "profile": profile.Name, "fail_on": profile.FailOn.String(),
		"findings_by_severity": counts, "reasons": res.reasons, "plugins": source,
		"scanner":    map[string]any{"name": "cigua", "version": env.Version},
		"scanned_at": time.Now().UTC().Format(time.RFC3339),
	}
	if len(res.waivedIDs) > 0 {
		predicate["waived"] = res.waivedIDs
	}
	writeFeedNote(env, res.feed)
	res.writeWaived(env.Err)
	if *predOnly != "" {
		b, _ := json.MarshalIndent(predicate, "", "  ")
		if err := os.WriteFile(*predOnly, b, 0o644); err != nil { // #nosec G306 -- public predicate
			fmt.Fprintln(env.Err, err)
			return 2
		}
		fmt.Fprintf(env.Out, "scan passed=%v; predicate written to %s (type %s)\n", res.passed, *predOnly, domain.PredicateScan)
		return 0
	}
	if *key == "" {
		fmt.Fprintln(env.Err, "--key or --predicate-only is required")
		return 2
	}
	digest := *subjectDigest
	if digest == "" {
		if digest, err = attest.FileDigest(paths[0]); err != nil {
			fmt.Fprintln(env.Err, "subject digest:", err, "(use --subject-digest for directories and images)")
			return 2
		}
	}
	algo, hexd, ok := strings.Cut(digest, ":")
	if !ok {
		fmt.Fprintln(env.Err, "subject digest must look like sha256:<hex>")
		return 2
	}
	name := *subjectName
	if name == "" {
		name = paths[0]
	}
	priv, err := loadPriv(*key)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	e, err := (&attest.Signer{Private: priv}).Sign(ctx, domain.Statement{
		Subjects:      []domain.Subject{{Name: name, Digest: map[string]string{algo: hexd}}},
		PredicateType: domain.PredicateScan, Predicate: predicate,
	})
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	if err := writeEnvelope(env, e, *out); err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	return 0
}

var predicateAliases = map[string]string{
	"scan": domain.PredicateScan, "redteam": domain.PredicateRedTeam, "oms": domain.PredicateModelSigning,
}

func runAdmit(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "admit")
	digest := fs.String("digest", "", "artifact `DIGEST` sha256:<hex> (or --file)")
	file := fs.String("file", "", "compute the digest of this `FILE`")
	var keys, atts, require cli.StringList
	fs.Var(&keys, "key", "trusted public key PEM `FILE` (repeatable)")
	fs.Var(&atts, "attestation", "DSSE attestation `FILE` (repeatable)")
	fs.Var(&require, "require", "required `PREDICATE`: scan|redteam|oms|<uri> (repeatable)")
	if err := cli.ParseFlags(fs, args); err != nil {
		return 2
	}
	if registries.IsRemote(*file) {
		// A registry reference: admit the digest of what the registry serves.
		art, release, err := resolveArtifact(ctx, *file)
		if err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
		release()
		*digest = art.Digest
	} else if *file != "" {
		d, err := attest.FileDigest(*file)
		if err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
		*digest = d
	}
	if *digest == "" || len(keys) == 0 {
		fmt.Fprintln(env.Err, "usage: cigua admit (--digest sha256:... | --file F) --key signer.pub --attestation a.json --require scan [--require ...]")
		return 2
	}
	pubs, err := loadPubs(keys)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	var envs []domain.Envelope
	for _, a := range atts {
		b, err := os.ReadFile(a) // #nosec G304 -- user-provided attestation path
		if err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
		e, err := attest.UnmarshalEnvelope(b)
		if err != nil {
			fmt.Fprintln(env.Err, a+":", err)
			return 2
		}
		envs = append(envs, e)
	}
	var req []string
	for _, r := range require {
		if full, ok := predicateAliases[r]; ok {
			r = full
		}
		req = append(req, r)
	}
	pol, err := opa.New()
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	uc := &app.AdmitArtifact{Signer: &attest.Signer{Trusted: pubs}, Policy: pol}
	dec, err := uc.Admit(ctx, *digest, "artifact", envs, req)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	if !dec.Allowed {
		fmt.Fprintf(env.Out, "DENY %s (CG-SC-003)\n", *digest)
		for _, r := range dec.Reasons {
			fmt.Fprintln(env.Out, "  -", r)
		}
		return 1
	}
	fmt.Fprintf(env.Out, "ALLOW %s (%d attestation(s) verified)\n", *digest, len(envs))
	return 0
}

func runAdmissionRender(_ context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "admission render")
	paths, err := cli.Parse(fs, args)
	if err != nil || len(paths) == 0 {
		fmt.Fprintln(env.Err, "usage: cigua admission render scanpolicy.yaml...")
		return 2
	}
	for i, p := range paths {
		sp, err := v1alpha1.LoadScanPolicy(p)
		if err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
		pol, err := kyverno.Render(sp)
		if err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
		b, err := yaml.Marshal(pol)
		if err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
		if i > 0 {
			fmt.Fprintln(env.Out, "---")
		}
		fmt.Fprintf(env.Out, "# Generated by cigua from %s. Do not edit; edit the ScanPolicy.\n%s", p, b)
	}
	return 0
}
