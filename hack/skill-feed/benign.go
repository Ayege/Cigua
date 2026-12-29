package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/ayege/cigua/core/domain"
)

// dropBenign leaves out every digest and near-copy indicator that matches a
// harmless skill under dirs, and says which: a campaign copies genuine skills,
// and a digest of what it copied would fail the original.
func dropBenign(ctx context.Context, is []domain.Indicator, dirs []string, out io.Writer) ([]domain.Indicator, error) {
	hit := map[int]string{}
	near := map[int]domain.NearSignature{}
	exact := map[string][]int{}
	for n, i := range is {
		if i.Kind == domain.IndicatorNearCopy {
			sig, err := domain.ParseNearSignature(i.Value)
			if err != nil {
				return nil, err
			}
			near[n] = sig
			continue
		}
		exact[string(i.Kind)+" "+i.Value] = append(exact[string(i.Kind)+" "+i.Value], n)
	}
	mark := func(ns []int, at string) {
		for _, n := range ns {
			if hit[n] == "" {
				hit[n] = at
			}
		}
	}
	for _, dir := range dirs {
		err := eachSkill(ctx, dir, func(s domain.SkillRef, files []skillFile) error {
			mark(exact[string(domain.IndicatorSkillDigest)+" "+digestOf(files)], s.Dir)
			for _, f := range files {
				at := filepath.Join(s.Dir, f.path)
				for _, d := range domain.FileDigests(f.raw) {
					mark(exact[string(domain.IndicatorFileDigest)+" "+d], at)
				}
				if len(near) == 0 {
					continue
				}
				if sig, ok := domain.NewNearSignature(f.raw); ok {
					for n, x := range near {
						if x.Near(sig) {
							mark([]int{n}, at)
						}
					}
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	var keep []domain.Indicator
	for n, i := range is {
		if at := hit[n]; at != "" {
			fmt.Fprintf(out, "left out: %s %.30s of campaign %s matches the harmless %s\n", i.Kind, i.Value, i.Campaign, at)
			continue
		}
		keep = append(keep, i)
	}
	return keep, nil
}

// signed is a file with a signature, for measure.
type signed struct {
	skillFile
	sig    domain.NearSignature
	digest string
}

// runMeasure compares every file of the harmless skills with those of every
// other skill, as if each were an indicator. Two files with one normal form are
// copies and not counted. For the rest it gives the pairs that match, by the
// true share of shingles, and the share of files that a match would hit.
func runMeasure(ctx context.Context, fs *flag.FlagSet, args []string, out io.Writer) error {
	show := fs.Bool("pairs", false, "list the pairs")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("usage: measure [-pairs] HARMLESS-DIR")
	}
	var all []signed
	skills, files := 0, 0
	for _, dir := range fs.Args() {
		err := eachSkill(ctx, dir, func(_ domain.SkillRef, fsOf []skillFile) error {
			skills++
			for _, f := range fsOf {
				files++
				if sig, ok := domain.NewNearSignature(f.raw); ok {
					all = append(all, signed{f, sig, domain.DigestSkillFile("", f.raw).Digest})
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	bands := []struct {
		name  string
		from  float64
		pairs int
	}{{"under 50%", 0, 0}, {"50% to 80%", 0.5, 0}, {"80% to 90%", 0.8, 0}, {"90% and more", 0.9, 0}}
	hitFiles, hitSkills, compared := map[string]bool{}, map[string]bool{}, 0
	for i, a := range all {
		for _, b := range all[i+1:] {
			if a.skill == b.skill || a.digest == b.digest {
				continue
			}
			compared++
			if !a.sig.Near(b.sig) {
				continue
			}
			share := domain.ShingleShare(a.raw, b.raw)
			for k := len(bands) - 1; k >= 0; k-- {
				if share >= bands[k].from {
					bands[k].pairs++
					break
				}
			}
			for _, x := range []signed{a, b} {
				hitFiles[filepath.Join(x.skill, x.path)], hitSkills[x.skill] = true, true
			}
			if *show {
				fmt.Fprintf(out, "%.2f\t%d\t%s\t%s\n", share, a.sig.Agree(b.sig), filepath.Join(a.skill, a.path), filepath.Join(b.skill, b.path))
			}
		}
	}
	fmt.Fprintf(out, "%d skills, %d files, %d with a signature; %d pairs of files of different skills, not equal\n", skills, files, len(all), compared)
	fmt.Fprintln(out, "pairs that match, by the share of shingles that they have in common:")
	for _, b := range bands {
		fmt.Fprintf(out, "  %s %d\n", b.name+strings.Repeat(" ", 13-len(b.name)), b.pairs)
	}
	fmt.Fprintf(out, "files with a near copy in another skill: %d; skills with one: %d\n", len(hitFiles), len(hitSkills))
	return nil
}
