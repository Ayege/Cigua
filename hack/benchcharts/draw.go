package main

import (
	"bytes"
	"fmt"
	"html"
	"sort"
	"strconv"
	"strings"
)

// theme is one page colour scheme. The two bar colours are one hue, a light
// and a dark step (the brand's primary turquoise, docs/brand.md), checked as
// an ordinal pair against the chart surface; the other tools are dashed
// lines in the secondary ink, so no third colour has to be told apart.
// onBefore and onAfter are the label inks inside each bar (contrast above
// 5.8:1 on its fill in both themes).
type theme struct {
	suffix                                 string
	surface, border, text, text2           string
	grid, baseline, before, after, refLine string
	onBefore, onAfter                      string
}

var themes = []theme{
	{suffix: "", surface: "#FFFFFF", border: "#E2DACB", text: "#17211E", text2: "#4A5753",
		grid: "#ECE6DA", baseline: "#857A63", before: "#7CC3C8", after: "#0A6670", refLine: "#4A5753",
		onBefore: "#17211E", onAfter: "#FFFFFF"},
	{suffix: "-dark", surface: "#141E1B", border: "#26332F", text: "#E9EFEC", text2: "#A2B1AC",
		grid: "#22302B", baseline: "#6F857E", before: "#1C6E73", after: "#3CC4C9", refLine: "#A2B1AC",
		onBefore: "#FFFFFF", onAfter: "#0D1513"},
}

// Layout, in pixels.
const (
	width     = 800
	padX      = 24
	plotLeft  = 150
	plotRight = 724
	barH      = 16
	barGap    = 6
	radius    = 4
	font      = "system-ui, -apple-system, 'Segoe UI', Helvetica, Arial, sans-serif"
)

func x(c chart, pct float64) float64 {
	return plotLeft + pct/float64(c.Axis.Max)*(plotRight-plotLeft)
}

func f(v float64) string { return strconv.FormatFloat(v, 'f', 1, 64) }

func pctLabel(v value) string { return strconv.FormatFloat(v.pct(), 'f', 1, 64) + "%" }

func esc(s string) string { return html.EscapeString(s) }

// draw renders one chart in one theme.
func draw(c chart, t theme) []byte {
	var body bytes.Buffer
	text := func(xp, yp float64, size float64, fill, weight, anchor, s string) {
		attrs := ""
		if weight != "" {
			attrs += ` font-weight="` + weight + `"`
		}
		if anchor != "" {
			attrs += ` text-anchor="` + anchor + `"`
		}
		fmt.Fprintf(&body, `<text x="%s" y="%s" font-size="%s" fill="%s"%s>%s</text>`+"\n", f(xp), f(yp), f(size), fill, attrs, esc(s))
	}

	y := 34.0
	text(padX, y, 17, t.text, "600", "", c.Title)
	y = 58
	for _, s := range c.Subtitle {
		text(padX, y, 12.5, t.text2, "", "", s)
		y += 18
	}
	if hasRefs(c) {
		y += 8
		fmt.Fprintf(&body, `<line x1="%s" y1="%s" x2="%s" y2="%s" stroke="%s" stroke-width="1.5" stroke-dasharray="6 4"/>`+"\n",
			f(padX), f(y-4), f(padX+24), f(y-4), t.refLine)
		text(padX+32, y, 12, t.text2, "", "", "Dashed: "+c.RefKey)
		y += 22
	} else {
		y += 10
	}

	var groupEnd float64
	for _, g := range c.Groups {
		titleY := y + 13
		fmt.Fprintf(&body, `<text x="%s" y="%s" font-size="13.5" fill="%s" font-weight="600">%s<tspan font-weight="400" fill="%s"> (%s is better)</tspan></text>`+"\n",
			f(padX), f(titleY), t.text, esc(g.Title), t.text2, g.Better)
		refTop := titleY + 20
		barsTop := titleY + 10
		if len(g.Refs) > 0 {
			barsTop = refTop + 8
		}
		barsBottom := barsTop + 2*barH + barGap
		bandTop, bandBottom := barsTop-5, barsBottom+5

		for tick := c.Axis.Step; tick <= c.Axis.Max; tick += c.Axis.Step {
			xt := x(c, float64(tick))
			fmt.Fprintf(&body, `<line x1="%s" y1="%s" x2="%s" y2="%s" stroke="%s" stroke-width="1"/>`+"\n", f(xt), f(bandTop), f(xt), f(bandBottom), t.grid)
		}
		fmt.Fprintf(&body, `<line x1="%s" y1="%s" x2="%s" y2="%s" stroke="%s" stroke-width="1"/>`+"\n", f(plotLeft), f(bandTop), f(plotLeft), f(bandBottom), t.baseline)

		pair := []value{g.Before, g.After}
		inside := labelsInside(c, pair, g.Refs)
		for i, v := range pair {
			by := barsTop + float64(i)*(barH+barGap)
			fill, on, weight := t.before, t.onBefore, ""
			if i == 1 {
				fill, on, weight = t.after, t.onAfter, "600"
			}
			text(padX, by+12.5, 12.5, t.text2, "", "", c.Series[i])
			w := x(c, v.pct()) - plotLeft
			if p := barPath(plotLeft, by, w, barH); p != "" {
				fmt.Fprintf(&body, `<path d="%s" fill="%s"><title>%s: %s, %s of %s</title></path>`+"\n",
					p, fill, esc(c.Series[i]), pctLabel(v), thousands(v.N), thousands(v.Of))
			}
			if inside {
				fmt.Fprintf(&body, `<text x="%s" y="%s" font-size="12.5" fill="%s"%s text-anchor="end">%s</text>`+"\n",
					f(plotLeft+w-6), f(by+12.5), on, weightAttr(weight), pctLabel(v))
				continue
			}
			fmt.Fprintf(&body, `<text x="%s" y="%s" font-size="12.5" fill="%s"%s>%s</text>`+"\n",
				f(plotLeft+w+6), f(by+12.5), t.text, weightAttr(weight), pctLabel(v))
		}

		refs := append([]ref(nil), g.Refs...)
		sort.SliceStable(refs, func(i, j int) bool { return refs[i].pct() < refs[j].pct() })
		for i, r := range refs {
			xr := x(c, r.pct())
			fmt.Fprintf(&body, `<line x1="%s" y1="%s" x2="%s" y2="%s" stroke="%s" stroke-width="1.5" stroke-dasharray="6 4"><title>%s: %s, %s of %s</title></line>`+"\n",
				f(xr), f(bandTop), f(xr), f(bandBottom), t.refLine, esc(r.Name), pctLabel(r.value), thousands(r.N), thousands(r.Of))
			label := r.Name + " " + pctLabel(r.value)
			ly := refTop
			if i%2 == 1 {
				ly = barsBottom + 19
			}
			anchor, lx := "middle", xr
			if half := 3.2 * float64(len(label)); xr-half < plotLeft {
				anchor, lx = "start", plotLeft
			} else if xr+half > width-padX {
				anchor, lx = "end", width-padX
			}
			text(lx, ly, 11.5, t.text2, "", anchor, label)
		}

		groupEnd = bandBottom
		if len(refs) > 1 {
			groupEnd = barsBottom + 23
		}
		y = groupEnd + 16
	}

	tickY := groupEnd + 18
	for tick := 0; tick <= c.Axis.Max; tick += c.Axis.Step {
		text(x(c, float64(tick)), tickY, 11.5, t.text2, "", "middle", strconv.Itoa(tick)+"%")
	}
	y = tickY + 30
	for _, s := range c.Notes {
		text(padX, y, 12, t.text2, "", "", s)
		y += 17
	}
	y += 6
	text(padX, y, 11.5, t.text2, "", "", "Source: "+c.Source+". Drawn by hack/benchcharts from bench/reports/charts.json.")
	height := y + 18

	var out bytes.Buffer
	fmt.Fprintf(&out, `<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%s" viewBox="0 0 %d %s" role="img" aria-labelledby="title desc" font-family="%s">`+"\n",
		width, f(height), width, f(height), font)
	fmt.Fprintf(&out, "<!-- Code generated by hack/benchcharts from bench/reports/charts.json. DO NOT EDIT; run `go run ./hack/benchcharts`. -->\n")
	fmt.Fprintf(&out, `<title id="title">%s</title>`+"\n", esc(c.Title))
	fmt.Fprintf(&out, `<desc id="desc">%s</desc>`+"\n", esc(describe(c)))
	fmt.Fprintf(&out, `<rect x="0.5" y="0.5" width="%d" height="%s" rx="10" fill="%s" stroke="%s"/>`+"\n", width-1, f(height-1), t.surface, t.border)
	out.Write(body.Bytes())
	out.WriteString("</svg>\n")
	return out.Bytes()
}

// labelWidth is a little more than a value label of s is wide at 12.5px in
// semibold system sans (measured in Chrome on macOS): a digit 7.6px, the
// point 3.6px, the per cent sign 11.5px.
func labelWidth(s string) float64 {
	w := 0.0
	for _, r := range s {
		switch r {
		case '.':
			w += 3.6
		case '%':
			w += 11.5
		default:
			w += 7.6
		}
	}
	return w
}

// labelsInside reports whether a group's value labels go inside the bars
// rather than past their ends: when a label past its bar's end would cross
// a reference line, and both labels fit inside with room on each side. Both
// labels of a group take the same place, so the eye does not have to jump.
func labelsInside(c chart, pair []value, refs []ref) bool {
	cross := false
	for _, v := range pair {
		end := x(c, v.pct())
		from, to := end+2, end+6+labelWidth(pctLabel(v))+4
		for _, r := range refs {
			if xr := x(c, r.pct()); xr >= from && xr <= to {
				cross = true
			}
		}
	}
	if !cross {
		return false
	}
	for _, v := range pair {
		if x(c, v.pct())-plotLeft < labelWidth(pctLabel(v))+12 {
			return false
		}
	}
	return true
}

func weightAttr(w string) string {
	if w == "" {
		return ""
	}
	return ` font-weight="` + w + `"`
}

func hasRefs(c chart) bool {
	for _, g := range c.Groups {
		if len(g.Refs) > 0 {
			return true
		}
	}
	return false
}

// barPath is a bar from the baseline at x0, square there and rounded at its
// data end. A bar narrower than the radius is a plain rectangle; a bar of
// zero width is not drawn.
func barPath(x0, y, w, h float64) string {
	switch {
	case w <= 0:
		return ""
	case w < radius:
		return fmt.Sprintf("M%s %sh%sv%sh-%sZ", f(x0), f(y), f(w), f(h), f(w))
	}
	return fmt.Sprintf("M%s %sH%sA%d %d 0 0 1 %s %sV%sA%d %d 0 0 1 %s %sH%sZ",
		f(x0), f(y), f(x0+w-radius), radius, radius, f(x0+w), f(y+radius), f(y+h-radius),
		radius, radius, f(x0+w-radius), f(y+h), f(x0))
}

// describe is the chart as text, for screen readers and for the page that
// cannot show the image.
func describe(c chart) string {
	var parts []string
	for _, g := range c.Groups {
		s := fmt.Sprintf("%s (%s is better): %s %s of %s (%s), %s %s (%s)", g.Title, g.Better,
			strings.ToLower(c.Series[0]), thousands(g.Before.N), thousands(g.Before.Of), pctLabel(g.Before),
			strings.ToLower(c.Series[1]), thousands(g.After.N), pctLabel(g.After))
		for _, r := range g.Refs {
			s += fmt.Sprintf(", %s %s (%s)", r.Name, thousands(r.N), pctLabel(r.value))
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, ". ") + ". " + strings.Join(c.Notes, " ")
}
