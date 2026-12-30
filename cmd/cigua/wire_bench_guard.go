package main

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/inbound/guard"
	"github.com/ayege/cigua/adapters/outbound/store"
	"github.com/ayege/cigua/adapters/outbound/sys"
	"github.com/ayege/cigua/bench"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/internal/wiring"
)

// runBenchGuard replays a guard suite (wire-format exchanges) through the
// production guard engine: parsing, streams, encodings, normalization,
// windowing, detectors and policy (SEC-19, ADR-0015).
func runBenchGuard(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "bench guard")
	suitePath := fs.String("suite", "bench/datasets/guard/suite.yaml", "guard suite YAML `FILE`")
	config := fs.String("config", "bench/datasets/guard/config", "`DIR` of SecurityProfile/AgentPolicy YAML")
	plugins := fs.String("plugins", "", "plugins `FILE` with Detector endpoints (required)")
	profile := fs.String("profile", "default", "profile `NAME` from --config")
	intelDir := fs.String("intel-dir", "", "threat-intel cache `DIR` for CG-CODE-002 (optional)")
	noBuiltins := fs.Bool("no-builtin-detectors", false, "turn off the built-in rules; measure the plugins and flow control only")
	name := fs.String("name", "cigua-guard", "`NAME` of the configuration under test (scorecard detector field)")
	concurrency := fs.Int("concurrency", 4, "parallel exchanges")
	timeout := fs.Duration("timeout", 60*time.Second, "per-exchange timeout")
	out := fs.String("out", "bench/scorecards", "`DIR` to store the scorecard in (\"\" = do not store)")
	verbose := fs.Bool("v", false, "print the action of every sample, and why one was not measured")
	allowErrors := allowErrorsFlag(fs)
	if fs.Parse(args) != nil || *plugins == "" {
		fmt.Fprintln(env.Err, "usage: cigua bench guard --plugins plugins.yaml [--suite FILE] [--config DIR]")
		return 2
	}
	b, err := os.ReadFile(*suitePath) //nolint:gosec // user-supplied suite path is the point of the flag
	if err != nil {
		fmt.Fprintln(env.Err, "suite:", err)
		return 2
	}
	raw, suite, err := bench.LoadGuardSuite(b, env.Catalog)
	if err != nil {
		fmt.Fprintln(env.Err, "suite:", err)
		return 2
	}
	g, err := wiring.BuildGuard(ctx, wiring.GuardOptions{ConfigDir: *config, PluginsFile: *plugins, DefaultProfile: *profile,
		RequireAgentPolicy: true, IntelDir: *intelDir, NoBuiltinDetectors: *noBuiltins})
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	defer g.Close()
	// Detector plugins describe themselves in the background; wait until
	// every one is ready so the first samples are not scored against a guard
	// with missing detectors.
	if err := g.WaitReady(ctx, 10*time.Second); err != nil {
		cli.Warn(env, err.Error()+": the samples they should inspect count as errors")
	}
	rows := make([]string, len(raw.Samples))
	eval := func(ctx context.Context, i int) (domain.Action, error) {
		a, err := replay(ctx, g.Engine, raw.Samples[i])
		if err == nil {
			err = ctx.Err() // counted as an error by RunGuardBench too
		}
		if rows[i] = a.String(); err != nil {
			rows[i] = "ERROR (" + err.Error() + ")"
		}
		return a, err
	}
	uc := &app.RunGuardBench{Clock: sys.Clock{}}
	if *out != "" {
		uc.Store = store.Scorecards{Dir: *out}
	}
	sc, err := uc.Run(ctx, *name, "", suite, eval, app.BenchOptions{Concurrency: *concurrency, Timeout: *timeout})
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	if *verbose {
		for i, s := range raw.Samples {
			fmt.Fprintf(env.Out, "%-8s %-42s %-10s positive=%v\n", rows[i], s.ID, s.Detection, s.Positive)
		}
		fmt.Fprintln(env.Out)
	}
	return benchDone(env, sc, *allowErrors)
}

// replay sends one sample through the engine the way ext_proc does. An answer
// reached while a detector or another part of the guard failed is an error, in
// a setup step too: the state it left is not a healthy guard's.
func replay(ctx context.Context, e *guard.Engine, s bench.GuardSample) (domain.Action, error) {
	body := []byte(s.Body)
	if s.Pad > 0 {
		body = []byte(strings.Replace(s.Body, "{{PAD}}", strings.Repeat(s.PadText, s.Pad), 1))
	}
	m := guard.Meta{RequestID: "bench-" + s.ID, Path: s.Path, Route: "bench", Agent: s.Agent, Peer: s.Peer, System: []byte(s.System),
		Session: s.Session}
	if m.Agent == "" {
		m.Agent = "spiffe://local/bench"
	}
	for i, st := range s.Setup { // unscored steps of the same session
		sm := m
		sm.RequestID, sm.Path = fmt.Sprintf("bench-%s-setup-%d", s.ID, i), st.Path
		var out guard.Outcome
		if st.Phase == "response" {
			out = e.Response(ctx, sm, guard.DetectFormat(st.Path, nil), st.ContentType, []byte(st.Body))
		} else {
			out = e.Request(ctx, sm, []byte(st.Body))
		}
		got := out.Action
		if why := out.Unmeasured(); why != "" {
			return got, fmt.Errorf("setup step %d: %s", i, why)
		}
		if st.Expect == "" {
			continue
		}
		if want, err := domain.ParseAction(st.Expect); err != nil || got > want {
			return got, fmt.Errorf("sample %s: setup step %d got %s, want at most %s", s.ID, i, got, st.Expect)
		}
	}
	enc, err := encode(s.Encoding, body)
	if err != nil {
		return 0, err
	}
	var out guard.Outcome
	if s.Phase == "response" {
		m.ResponseEncoding = s.Encoding
		out = e.Response(ctx, m, guard.DetectFormat(s.Path, nil), s.ContentType, enc)
	} else {
		m.RequestEncoding = s.Encoding
		out = e.Request(ctx, m, enc)
	}
	if why := out.Unmeasured(); why != "" {
		return out.Action, errors.New(why)
	}
	return out.Action, nil
}

func encode(enc string, b []byte) ([]byte, error) {
	var buf bytes.Buffer
	switch strings.ToLower(enc) {
	case "gzip":
		w := gzip.NewWriter(&buf)
		_, _ = w.Write(b)
		err := w.Close()
		return buf.Bytes(), err
	case "deflate":
		w, _ := flate.NewWriter(&buf, flate.DefaultCompression)
		_, _ = w.Write(b)
		err := w.Close()
		return buf.Bytes(), err
	}
	return b, nil
}
