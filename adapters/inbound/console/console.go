// Package console is Cigua's built-in web console (ADR-0025): a
// server-rendered, read-mostly UI over data Cigua already has (CRDs,
// PolicyReports, Bench scorecards, Prometheus metrics, the Scan API, the
// findings store, compliance reports and the audit log). Its only action is
// deciding human approvals.
//
// Security (ADR-0012): no inline scripts or styles and no external assets
// (strict CSP), html/template escaping, CSRF tokens on every POST, and either
// a trusted gateway identity header (in cluster) or a local token made at
// each start (cigua ui), which signs in until the process stops. Read-only API tokens may read /api/v1/ JSON and nothing else.
package console

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ayege/cigua/adapters/present/activity"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/internal/httpjson"
)

// Auth decides who the user is.
type Auth struct {
	// LocalToken enables local mode: a request that carries ?token= gets an
	// HttpOnly cookie. The token is not single-use: it signs in until the
	// process stops, which is why local mode listens on loopback only. The
	// user is "local" and may decide approvals.
	LocalToken string
	// IdentityHeader enables gateway mode: the gateway (Envoy Gateway OIDC)
	// authenticates users and overwrites this header. Never enable it unless
	// the gateway strips the header from client input and a NetworkPolicy
	// admits only the gateway.
	IdentityHeader string
	// GroupsHeader carries comma-separated groups; ApproverGroups may decide.
	GroupsHeader   string
	ApproverGroups []string
	// APITokens are bearer tokens for read-only JSON (/api/v1/), e.g. for
	// the Backstage plugin's proxy. They cannot open pages or decide.
	APITokens []string
}

// Server serves the console.
type Server struct {
	Data     Data
	Catalog  *domain.Catalog
	Controls []domain.Control // catalog/controls.yaml, for the detector pages
	Views    []domain.View    // catalog/views.yaml, for the search pages
	Probes   []Probe          // the red-team attack library (metadata only)
	Auth     Auth
	Log      *slog.Logger
	Version  string
	Now      func() time.Time

	pages  map[string]*template.Template
	errorT *template.Template
	secret []byte // CSRF and flash key, per process
	nav    navCache
}

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// staticVersion is a digest of the embedded files, part of their address.
var staticVersion = func() string {
	h := sha256.New()
	err := fs.WalkDir(staticFS, "static", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := staticFS.ReadFile(name)
		fmt.Fprintf(h, "%s %d\n", name, len(b))
		h.Write(b)
		return err
	})
	if err != nil {
		panic(err) // the files are compiled in
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}()

const (
	cookieName = "cigua_console"
	flashName  = "cigua_flash"
)

// page names, their titles and nav groups.
var pageTitles = map[string]string{
	pageOverview: "Overview", pageApprovals: "Approvals", collFindings: "Findings", pageActivity: "Activity",
	pageQuarantines: "Access control", pageAgents: "Agents", "agent": "Agent policy",
	pageInventory: "Inventory", pageRedteam: "Red teaming", "campaign": "Campaign",
	pageDetectors: "Coverage", "detector": "Detection", pageCompliance: "Compliance",
	pageAudit: "Audit log", "alerts": "Alerts", "sources": "Settings",
	"tool-calls": "Tool calls", pageRoutes: "Routes", "route": "Route", pageSupply: "Supply chain", pageIntel: "Threat intel",
	pagePlugins: "Plugins", pageBenchmarks: "Benchmarks", "library": "Attack library", pageAsset: "AI asset",
	"finding": "Finding", "decision": labelDecision, pageConfirm: "Approve this call?",
	pageIncidents: "Incidents", pageIncident: "Incident", pageGraph: "Graph",
}

// pageConfirm is the confirm step before approving a call of a privileged or
// unclassified tool.
const pageConfirm = "confirm"

// pageTemplate maps pages that share a template.
var pageTemplate = map[string]string{"finding": "record", "decision": "record"}

// pageHref is the path of a list page.
func pageHref(name string) string {
	if name == pageOverview {
		return "/"
	}
	return "/" + name
}

// navParent highlights the list page of a detail page in the nav.
var navParent = map[string]string{"agent": pageAgents, "campaign": pageRedteam, "detector": pageDetectors, "route": pageRoutes,
	"library": pageRedteam, pageAsset: pageInventory, "finding": collFindings, "decision": pageActivity, pageConfirm: pageApprovals,
	pageIncident: pageIncidents, pageGraph: pageIncidents}

// pathApprovals is the page where a held call is decided.
const pathApprovals = "/approvals"

// routes are the GET pages that may be token-exchange redirect targets.
var routes = []string{"/", pathApprovals, "/alerts", "/findings", "/incidents", "/activity", "/tool-calls", "/quarantines", "/agents", "/routes",
	"/inventory", "/supply-chain", "/intel", "/redteam", "/detectors", "/plugins", "/benchmarks", "/compliance", "/audit", "/sources"}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// New validates the configuration and parses the templates.
func New(s *Server) (*Server, error) {
	if s.Auth.LocalToken == "" && s.Auth.IdentityHeader == "" {
		return nil, errors.New("console: set a local token or a trusted identity header; unauthenticated access is not supported")
	}
	for _, t := range s.Auth.APITokens {
		if len(t) < 16 {
			return nil, errors.New("console: API tokens must be at least 16 characters")
		}
	}
	if s.Log == nil {
		s.Log = slog.Default()
	}
	s.secret = make([]byte, 32)
	if _, err := rand.Read(s.secret); err != nil {
		return nil, err
	}
	funcs := template.FuncMap{
		"pct":   pct,
		"num":   func(f float64) string { return formatFloat(f, 0) },
		"ago":   func(t time.Time) string { return ago(s.now().Sub(t)) },
		"until": func(t time.Time) string { return until(t.Sub(s.now())) },
		"stamp": func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05 UTC") },
		"iso":   func(t time.Time) string { return t.UTC().Format(time.RFC3339) },
		"day":   func(t time.Time) string { return t.UTC().Format("Monday 2 January 2006") },
		"urgent": func(t time.Time) bool {
			d := t.Sub(s.now())
			return d > 0 && d < UrgentWithin
		},
		"stale":  func(t time.Time) bool { return !t.IsZero() && s.now().Sub(t) > IntelStaleAfter },
		"sharg":  shellArg,
		"lower":  strings.ToLower,
		"dur":    dur,
		"lat":    lat,
		"plural": func(n int, one, many string) string { return plural(n, one, many) },
		"join":   strings.Join,
		"split":  strings.Split,
		"slug":   func(s string) string { return strings.ReplaceAll(strings.ToLower(s), " ", "-") },
		"deref": func(v any) any {
			switch p := v.(type) {
			case *int:
				if p == nil {
					return nil
				}
				return *p
			case *bool:
				if p == nil {
					return nil
				}
				return *p
			}
			return v
		},
		"json": func(v any) string {
			b, err := json.MarshalIndent(v, "", "  ")
			if err != nil {
				return err.Error()
			}
			return string(b)
		},
		"digest":       argsDigest,
		"qset":         qset,
		"exportHref":   exportHref,
		"sortLink":     sortLink,
		"sortDir":      sortDir,
		"chips":        chips,
		"short":        short,
		"title":        func(name string) string { return pageTitles[name] },
		"sevKey":       sevKey,
		"sevLabel":     sevLabel,
		"severities":   func() []string { return severityKeys },
		"tone":         tone,
		"statusLabel":  statusLabel,
		"agentName":    agentName,
		"pathParts":    pathParts,
		"verdictLabel": verdictLabel,
		"cap":          upperFirst,
		"segs":         segs,
		"filterVals":   func(q url.Values, key string) []string { v, _ := filterSet(q, key); return v },
		"negated":      func(q url.Values, key string) bool { _, n := filterSet(q, key); return n },
		"hidden":       hiddenFields,
		"fresh":        func(t time.Time) string { return fresh(s.now().Sub(t)) },
		"add":          func(a, b int) int { return a + b },
		"sub":          func(a, b int) int { return a - b },
		"pctOf": func(n, total int) int {
			if total <= 0 {
				return 0
			}
			return (n*100 + total/2) / total
		},
		"list": func(v ...any) []any { return v },
		// dict hands a partial named values: key, value, key, value.
		"dict": func(kv ...any) map[string]any {
			m := make(map[string]any, len(kv)/2)
			for i := 0; i+1 < len(kv); i += 2 {
				k, _ := kv[i].(string)
				m[k] = kv[i+1]
			}
			return m
		},
		"joinAnd":      joinAnd,
		"fieldLabel":   fieldLabel,
		"words":        kindLabel,
		"eventLabel":   eventLabel,
		"controlLabel": controlLabel,
		"static":       func(file string) string { return "/static/" + staticVersion + "/" + file },
		"classLabel":   classLabel,
		"optionLabel":  optionLabel,
		"on":           func(active, name string) bool { return active == name || navParent[active] == name },
	}
	s.pages = map[string]*template.Template{}
	for name := range pageTitles {
		file := name
		if f, ok := pageTemplate[name]; ok {
			file = f
		}
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(templateFS, "templates/layout.html", "templates/_*.html", "templates/"+file+".html")
		if err != nil {
			return nil, err
		}
		s.pages[name] = t
	}
	t, err := template.New("error.html").Funcs(funcs).ParseFS(templateFS, "templates/error.html")
	if err != nil {
		return nil, err
	}
	s.errorT = t
	return s, nil
}

// dur shortens a Go duration string: "1h0m0s" -> "1h", "10m0s" -> "10m".
func dur(v any) string {
	var d time.Duration
	switch x := v.(type) {
	case time.Duration:
		if x <= 0 {
			return "" // nothing to show, never a dash
		}
		d = x
		if d < time.Second {
			return d.Round(10 * time.Microsecond).String()
		}
		if d < time.Minute {
			return d.Round(10 * time.Millisecond).String()
		}
	case string:
		p, err := time.ParseDuration(x)
		if err != nil || p <= 0 {
			return x
		}
		d = p
	default:
		return fmt.Sprint(v)
	}
	if d >= 24*time.Hour && d%(24*time.Hour) == 0 {
		return strconv.Itoa(int(d/(24*time.Hour))) + "d"
	}
	out := d.String()
	for _, z := range []string{"m0s", "h0m"} {
		if strings.HasSuffix(out, z) {
			out = strings.TrimSuffix(out, z[1:])
		}
	}
	return out
}

// lat writes a latency for a table cell: whole milliseconds from 10 ms up, one
// decimal below that, seconds with two decimals from one second. The exports
// keep the exact value.
func lat(d time.Duration) string {
	switch {
	case d <= 0:
		return ""
	case d >= time.Second:
		return strconv.FormatFloat(d.Seconds(), 'f', 2, 64) + " s"
	case d >= 10*time.Millisecond:
		return strconv.FormatInt(d.Round(time.Millisecond).Milliseconds(), 10) + " ms"
	}
	return strconv.FormatFloat(float64(d.Round(100*time.Microsecond))/float64(time.Millisecond), 'f', 1, 64) + " ms"
}

// short shortens long identifiers (SPIFFE ids, digests) for tables; the full
// value stays in the title attribute.
func short(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(staticFS, "static")
	files := http.StripPrefix("/static/", http.FileServerFS(static))
	versioned := http.StripPrefix("/static/"+staticVersion+"/", http.FileServerFS(static))
	mux.HandleFunc("GET /static/", func(w http.ResponseWriter, r *http.Request) {
		files := files
		if name, ok := strings.CutPrefix(r.URL.Path, "/static/"+staticVersion+"/"); ok {
			files = versioned
			// The address changes with the files, so the browser may keep them:
			// asked for again on every page, an icon can arrive after the page
			// has moved in. An error is not kept.
			if st, err := fs.Stat(static, name); err == nil && !st.IsDir() {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			}
		}
		// Go's built-in table has no type for the console's one font
		// (ADR-0092), and responses carry nosniff.
		if strings.HasSuffix(r.URL.Path, ".woff2") {
			w.Header().Set("Content-Type", "font/woff2")
		}
		files.ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	mux.HandleFunc("GET /{$}", s.page(pageOverview, NeedAll, s.overview))
	mux.HandleFunc("GET /approvals", s.page(pageApprovals, NeedConfig, s.approvals))
	mux.HandleFunc("GET /alerts", s.page("alerts", 0, s.alerts))
	mux.HandleFunc("GET /search", s.authed(s.globalSearch))
	mux.HandleFunc("GET /findings/{uid}", s.page("finding", 0, s.recordPage(collFindings)))
	mux.HandleFunc("GET /decisions/{uid}", s.page("decision", 0, s.recordPage(collDecisions)))
	mux.HandleFunc("GET /tool-calls", s.page("tool-calls", 0, s.toolCallsPage))
	mux.HandleFunc("GET /incidents", s.page(pageIncidents, NeedInventory, s.incidentsPage))
	mux.HandleFunc("GET /incidents/export", s.authed(s.incidentsExport))
	mux.HandleFunc("GET /incidents/{id}", s.page(pageIncident, NeedInventory, s.incidentPage))
	mux.HandleFunc("GET /graph", s.page(pageGraph, NeedInventory, s.graphPage))
	mux.HandleFunc("GET /routes", s.page(pageRoutes, NeedConfig|NeedScorecards, s.routesPage))
	mux.HandleFunc("GET /routes/{name}", s.page("route", NeedConfig|NeedScorecards, s.routePage))
	mux.HandleFunc("GET /supply-chain", s.page(pageSupply, NeedConfig|NeedInventory, s.supplyPage))
	mux.HandleFunc("GET /intel", s.page(pageIntel, NeedInventory, s.intelPage))
	mux.HandleFunc("GET /inventory/asset", s.page(pageAsset, NeedConfig|NeedInventory, s.assetPage))
	mux.HandleFunc("GET /plugins", s.page(pagePlugins, NeedConfig|NeedScorecards, s.pluginsWithShadows))
	mux.HandleFunc("GET /benchmarks", s.page(pageBenchmarks, NeedScorecards, s.benchPage))
	mux.HandleFunc("GET /redteam/library", s.page("library", 0, s.libraryPage))
	mux.HandleFunc("GET /sources", s.page("sources", NeedAll, s.sources))
	mux.HandleFunc("POST /approvals/{id}/{decision}", s.authed(s.decide))
	mux.HandleFunc("POST /setup/hide", s.authed(s.hideSetup))
	mux.HandleFunc("GET /findings", s.page(collFindings, 0, s.findings))
	mux.HandleFunc("GET /findings/export", s.authed(s.export))
	mux.HandleFunc("GET /activity", s.page(pageActivity, 0, s.activity))
	// Alert links are <link base>/<collection>?q=… (ADR-0030); the decision
	// log lives at /activity. The target path is fixed: never an open redirect.
	mux.HandleFunc("GET /decisions", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/activity?"+r.URL.Query().Encode(), http.StatusFound) // #nosec G710 -- fixed path; only the re-encoded query is copied
	})
	mux.HandleFunc("GET /quarantines", s.page(pageQuarantines, 0, s.quarantines))
	mux.HandleFunc("GET /agents", s.page(pageAgents, NeedConfig|NeedInventory, s.agents))
	mux.HandleFunc("GET /agents/{name}", s.page("agent", NeedConfig, s.agent))
	mux.HandleFunc("GET /inventory", s.page(pageInventory, NeedInventory, s.inventory))
	mux.HandleFunc("GET /redteam", s.page(pageRedteam, NeedConfig, s.campaigns))
	mux.HandleFunc("GET /redteam/{name}", s.page("campaign", NeedConfig, s.campaign))
	mux.HandleFunc("GET /detectors", s.page(pageDetectors, NeedConfig|NeedScorecards, s.detectors))
	mux.HandleFunc("GET /detectors/{id}", s.page("detector", NeedConfig|NeedScorecards, s.detector))
	mux.HandleFunc("GET /compliance", s.page(pageCompliance, 0, s.compliance))
	mux.HandleFunc("GET /audit", s.page(pageAudit, 0, s.auditPage))
	mux.HandleFunc("GET /api/v1/coverage", s.api(s.coverageJSON))
	mux.HandleFunc("GET /api/v1/routes", s.apiJSON(NeedConfig|NeedScorecards, s.routesJSON))
	mux.HandleFunc("GET /api/v1/supply-chain", s.apiJSON(NeedConfig|NeedInventory, s.supplyJSON))
	mux.HandleFunc("GET /api/v1/intel", s.apiJSON(NeedInventory, s.intelJSON))
	mux.HandleFunc("GET /api/v1/tool-calls", s.apiJSON(0, s.toolCallsJSON))
	mux.HandleFunc("GET /api/v1/plugins", s.apiJSON(NeedConfig|NeedScorecards, s.pluginsJSON))
	mux.HandleFunc("GET /api/v1/benchmarks", s.apiJSON(NeedScorecards, s.benchJSON))
	mux.HandleFunc("GET /api/v1/library", s.apiJSON(0, s.libraryJSON))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		s.fail(w, http.StatusNotFound, "Page not found", "There is no console page at "+r.URL.Path+".")
	})
	return securityHeaders(mux)
}

// user is the authenticated console user.
type user struct {
	Name     string
	Approver bool
	API      bool // read-only API token: /api/v1/ only
}

func (s *Server) authenticate(w http.ResponseWriter, r *http.Request) (user, bool) {
	// API tokens count only on /api/: a gateway that forwards its own OIDC
	// bearer token must not break sign-in on the pages.
	if strings.HasPrefix(r.URL.Path, "/api/") {
		if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok && tok != "" {
			for i, t := range s.Auth.APITokens {
				if subtle.ConstantTimeCompare([]byte(tok), []byte(t)) == 1 {
					return user{Name: "api-token-" + strconv.Itoa(i+1), API: true}, true
				}
			}
		}
	}
	if s.Auth.IdentityHeader != "" {
		name := strings.TrimSpace(r.Header.Get(s.Auth.IdentityHeader))
		if name == "" {
			return user{}, false
		}
		u := user{Name: name}
		for _, g := range strings.Split(r.Header.Get(s.Auth.GroupsHeader), ",") {
			if slices.Contains(s.Auth.ApproverGroups, strings.TrimSpace(g)) {
				u.Approver = true
			}
		}
		return u, true
	}
	tok := s.Auth.LocalToken
	if c, err := r.Cookie(cookieName); err == nil && subtle.ConstantTimeCompare([]byte(c.Value), []byte(tok)) == 1 {
		return user{Name: "local", Approver: true}, true
	}
	if q := r.URL.Query().Get("token"); q != "" && subtle.ConstantTimeCompare([]byte(q), []byte(tok)) == 1 {
		// Secure is honored on loopback (a secure context) and required elsewhere.
		http.SetCookie(w, &http.Cookie{Name: cookieName, Value: tok, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
		// Drop the token from the URL (history, referrers). Only known pages
		// are redirect targets, so this can never be an open redirect.
		target := "/"
		for _, p := range routes {
			if p == r.URL.Path {
				target = p
			}
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
		return user{}, false
	}
	return user{}, false
}

func (s *Server) unauthorized(w http.ResponseWriter) {
	if w.Header().Get("Location") != "" {
		return // the token exchange already redirected
	}
	msg := "Sign in through your gateway to open the console."
	if s.Auth.LocalToken != "" {
		msg = "Open the URL that `cigua ui` printed when it started (it carries the sign-in token). Restarting `cigua ui` prints a new one."
	}
	s.fail(w, http.StatusUnauthorized, "Sign in required", msg)
}

// authed admits signed-in people (not API tokens).
func (s *Server) authed(h func(http.ResponseWriter, *http.Request, user)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, ok := s.authenticate(w, r)
		if !ok {
			s.unauthorized(w)
			return
		}
		if u.API {
			s.fail(w, http.StatusForbidden, "Not allowed", "API tokens can read /api/v1/ only.")
			return
		}
		h(w, r, u)
	}
}

// api admits people and API tokens to read-only JSON.
func (s *Server) api(h func(http.ResponseWriter, *http.Request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := s.authenticate(w, r); !ok {
			if w.Header().Get("Location") == "" { // else the token exchange already answered
				httpjson.Write(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			}
			return
		}
		h(w, r)
	}
}

// mac is an HMAC with the per-process key.
func (s *Server) mac(parts ...string) string {
	m := hmac.New(sha256.New, s.secret)
	for _, p := range parts {
		m.Write([]byte(p))
		m.Write([]byte{0})
	}
	return hex.EncodeToString(m.Sum(nil))
}

// csrf is an HMAC of the user name: stable per process, unguessable without
// the per-process key.
func (s *Server) csrf(u user) string { return s.mac("csrf", u.Name) }

func (s *Server) checkCSRF(r *http.Request, u user) bool {
	if o := r.Header.Get("Origin"); o != "" {
		if ou, err := url.Parse(o); err != nil || ou.Host != r.Host {
			return false
		}
	}
	return hmac.Equal([]byte(r.PostFormValue("csrf")), []byte(s.csrf(u)))
}

// setFlash stores a one-time message for user in a signed cookie, so a
// crafted link cannot make the console display text it did not write.
func (s *Server) setFlash(w http.ResponseWriter, u user, msg string) {
	v := base64.RawURLEncoding.EncodeToString([]byte(msg))
	http.SetCookie(w, &http.Cookie{Name: flashName, Value: v + "." + s.mac("flash", u.Name, v), Path: "/", MaxAge: 60,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
}

// takeFlash returns and clears the user's flash message.
func (s *Server) takeFlash(w http.ResponseWriter, r *http.Request, u user) string {
	c, err := r.Cookie(flashName)
	if err != nil {
		return ""
	}
	http.SetCookie(w, &http.Cookie{Name: flashName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	v, sig, ok := strings.Cut(c.Value, ".")
	if !ok || !hmac.Equal([]byte(sig), []byte(s.mac("flash", u.Name, v))) {
		return ""
	}
	b, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil {
		return ""
	}
	return string(b)
}

// view is what every page template receives.
type view struct {
	Title, Active, Version, CSRF string
	User                         user
	Snap                         Snapshot
	Flash                        string
	Query                        url.Values
	Parent                       *Link // detail pages: the list page, for the breadcrumb
	Nav                          []NavGroup
	Badge                        Badge
	Body                         any
}

// heading is implemented by detail pages whose title is the object's name.
type heading interface{ Heading() string }

// notFound is returned by a page body to render a 404 instead.
type notFound struct{ what string }

func (s *Server) page(name string, need Need, body func(*http.Request, *Snapshot, user) any) http.HandlerFunc {
	return s.authed(func(w http.ResponseWriter, r *http.Request, u user) {
		snap := s.Data.Snapshot(r.Context(), need)
		v := view{Title: pageTitles[name], Active: name, Version: s.Version, CSRF: s.csrf(u), User: u, Snap: snap,
			Flash: s.takeFlash(w, r, u), Query: r.URL.Query()}
		if !exporting(v.Query) {
			v.Nav = buildNav(name, s.navCounts(r.Context()))
		}
		v.Body = body(r, &v.Snap, u)
		if nf, ok := v.Body.(notFound); ok {
			s.fail(w, http.StatusNotFound, "Not found", nf.what)
			return
		}
		if exporting(v.Query) {
			if !writeExport(w, v.Query, name, v.Body, s.now()) {
				s.fail(w, http.StatusNotFound, "No such download", "This page has no table named "+strconv.Quote(v.Query.Get("table"))+" to download.")
			}
			return
		}
		if h, ok := v.Body.(heading); ok && h.Heading() != "" {
			v.Title = h.Heading()
		}
		s.render(w, name, v)
	})
}

// render draws a page. It renders to a buffer so a template error is a clean
// 500, never a half-drawn page.
func (s *Server) render(w http.ResponseWriter, name string, v view) {
	if p, ok := navParent[name]; ok {
		v.Parent = &Link{Label: pageTitles[p], Href: pageHref(p)}
	}
	if v.Nav == nil {
		v.Nav = buildNav(name, NavCounts{})
	}
	v.Badge = badge(v.Snap.Mode, v.User)
	var buf bytes.Buffer
	if err := s.pages[name].Execute(&buf, v); err != nil {
		s.Log.Error("console render", "page", name, "err", err)
		s.fail(w, http.StatusInternalServerError, "This page could not be drawn", "The error is in the console log.")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = buf.WriteTo(w)
}

// fail renders an error page.
func (s *Server) fail(w http.ResponseWriter, code int, title, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	if err := s.errorT.Execute(w, map[string]any{"Code": code, "Title": title, "Message": msg, "Version": s.Version}); err != nil {
		s.Log.Error("console render", "page", "error", "err", err)
	}
}

// errText is the message a page shows for a source error.
func errText(err error) string {
	if err == nil || errors.Is(err, ErrNotConfigured) {
		return ""
	}
	return err.Error()
}

func (s *Server) overview(r *http.Request, snap *Snapshot, _ user) any {
	in, _ := s.Data.Intel(r.Context())
	o := BuildOverview(s.Catalog, *snap, in.Advisories)
	l := s.readLive(r.Context())
	fs, err := s.Data.Facets(r.Context(), Search{Collection: collFindings, Query: "since:" + overviewWindow}, []string{keySeverity})
	switch {
	case errors.Is(err, ErrNotConfigured):
	case err != nil:
		o.Findings = FindingCounts{Error: err.Error(), Window: overviewWindow}
	default:
		o.Findings = buildFindingCounts(fs, overviewWindow)
	}
	if c, err := r.Cookie(setupHiddenName); err == nil && c.Value == "1" {
		o.SetupHidden = true
	}
	if l.approvalsErr == nil {
		o.Pending = len(BuildApprovals(l.approvals).Pending)
	}
	if l.qErr == nil {
		o.Quarantined, o.Held = quarantineCounts(l.quarantines)
	}
	if l.rulesErr == nil {
		o.Firing = BuildAlerts(l.rules, nil, nil, s.now()).Firing
	}
	o.Unpolicied = len(BuildAgents(*snap).Unpolicied)
	o.Setup, o.Connected, o.SetupTotal = BuildSetup(s.Data.Sources())
	o.Attention = BuildAttention(o, *snap, l, s.now())
	o.AllClear = allClear(o)
	return o
}

// setupHiddenName is the cookie that hides the overview's setup strip. It
// holds no secret; Settings lists every source either way.
const setupHiddenName = "cigua_setup_hidden"

// hideSetup hides the setup strip for a year (POST, CSRF-checked).
func (s *Server) hideSetup(w http.ResponseWriter, r *http.Request, u user) {
	if !s.checkCSRF(r, u) {
		s.fail(w, http.StatusForbidden, "Request refused", "The form expired or came from another site. Reload the page and try again.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: setupHiddenName, Value: "1", Path: "/", MaxAge: 365 * 24 * 3600,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) detectors(r *http.Request, snap *Snapshot, _ user) any {
	return BuildCoverageList(s.Catalog, *snap, r.URL.Query())
}

func (s *Server) detector(r *http.Request, snap *Snapshot, _ user) any {
	d, ok := BuildDetectorDetail(s.Catalog, s.Controls, *snap, r.PathValue("id"))
	if !ok {
		return notFound{"The detection catalog has no id " + r.PathValue("id") + "."}
	}
	d.Shadows = s.shadowRows(r.Context(), *snap, string(d.Entry.ID))
	return d
}

func (s *Server) coverageJSON(w http.ResponseWriter, r *http.Request) {
	c := BuildCoverage(s.Catalog, s.Data.Snapshot(r.Context(), NeedConfig|NeedScorecards))
	httpjson.Write(w, http.StatusOK, map[string]any{"targets": map[string]float64{"f1": TargetF1, "fpr": TargetFPR},
		"counts": c.Counts, "rows": c.Rows})
}

func (s *Server) approvals(r *http.Request, snap *Snapshot, u user) any {
	as, err := s.Data.Approvals(r.Context())
	if errors.Is(err, ErrNotConfigured) {
		return ApprovalsView{}
	}
	classes := map[string]string{}
	for _, a := range as {
		classes[a.ID] = toolClass(snap.AgentPolicies, a)
	}
	v := FilterApprovals(BuildApprovals(as), r.URL.Query(), classes, u.Name, s.now())
	v.Error = errText(err)
	return v
}

func (s *Server) decide(w http.ResponseWriter, r *http.Request, u user) {
	if !s.checkCSRF(r, u) {
		s.fail(w, http.StatusForbidden, "Request refused", "The form expired or came from another site (CSRF check). Reload the page and try again.")
		return
	}
	if !u.Approver {
		s.fail(w, http.StatusForbidden, "Not an approver", "You are not in an approver group, so you can view approvals but not decide them.")
		return
	}
	d := r.PathValue("decision")
	if d != decisionApprove && d != "deny" {
		s.fail(w, http.StatusBadRequest, "Bad request", "A decision must be approve or deny.")
		return
	}
	id := r.PathValue("id")
	// The form field allows 500 characters; at most 500 bytes are kept, cut
	// on a UTF-8 boundary.
	reason := domain.CapFieldN(strings.TrimSpace(r.PostFormValue("reason")), 500)
	// Watch mode survives a decision; the target is one of two fixed paths.
	back := "/approvals"
	if r.PostFormValue("watch") == "1" {
		back = "/approvals?watch=1"
	}
	// A call to a tool its policy classes as privileged (money, identity,
	// deletion, code execution), or names in no class, is approved in two
	// steps: the first click shows the call alone, the second approves it.
	if d == decisionApprove && r.PostFormValue("confirm") != "1" {
		if a, class, ok := s.pendingReview(r.Context(), id); ok {
			s.render(w, pageConfirm, view{Title: pageTitles[pageConfirm], Active: pageConfirm, Version: s.Version, CSRF: s.csrf(u), User: u,
				Snap: s.Data.Snapshot(r.Context(), 0), Body: ConfirmView{Approval: a, Hold: activity.Hold(a), Reason: reason, Watch: back != "/approvals", Unclassified: class == ""}})
			return
		}
	}
	_, err := s.Data.Decide(r.Context(), id, d == decisionApprove, u.Name, reason)
	// Every decision attempt is logged with the human who made it (SEC-12).
	// The id comes from the URL path and the name from a header: capped.
	s.Log.Info("console approval decision", "approval", domain.CapField(id), "decision", d, "user", domain.CapField(u.Name), "ok", err == nil)
	s.setFlash(w, u, decisionFlash(d, id, err))
	http.Redirect(w, r, back, http.StatusSeeOther)
}

func (s *Server) quarantines(r *http.Request, _ *Snapshot, _ user) any {
	qs, qerr := s.Data.Quarantines(r.Context())
	gs, gerr := s.Data.Grants(r.Context())
	now := s.now()
	live := gs[:0:0]
	for _, g := range gs {
		if g.ExpiresAt.IsZero() || g.ExpiresAt.After(now) {
			live = append(live, g)
		}
	}
	return FilterQuarantines(QuarantinesView{
		Quarantines: qs, QConfigured: !errors.Is(qerr, ErrNotConfigured), QError: errText(qerr),
		Grants: live, GConfigured: !errors.Is(gerr, ErrNotConfigured), GError: errText(gerr),
	}, r.URL.Query())
}

func (s *Server) agents(r *http.Request, snap *Snapshot, _ user) any {
	return FilterAgents(BuildAgents(*snap), r.URL.Query())
}

func (s *Server) agent(r *http.Request, snap *Snapshot, _ user) any {
	qs, qerr := s.Data.Quarantines(r.Context())
	gs, gerr := s.Data.Grants(r.Context())
	d, ok := BuildAgentDetail(s.Catalog, *snap, r.PathValue("name"), qs, gs)
	if !ok {
		return notFound{"No AgentPolicy is named " + r.PathValue("name") + "."}
	}
	for _, e := range []struct {
		what string
		err  error
	}{{"quarantines", qerr}, {"grants", gerr}} {
		if t := errText(e.err); t != "" {
			d.StateErrors = append(d.StateErrors, e.what+": "+t)
		}
	}
	return d
}

func (s *Server) inventory(r *http.Request, snap *Snapshot, _ user) any {
	in, _ := s.Data.Intel(r.Context())
	return BuildInventory(*snap, in.Advisories, r.URL.Query(), s.now())
}

func (s *Server) campaigns(r *http.Request, snap *Snapshot, _ user) any {
	return FilterCampaigns(BuildCampaigns(*snap), r.URL.Query())
}

func (s *Server) campaign(r *http.Request, snap *Snapshot, _ user) any {
	d, ok := BuildCampaignDetail(*snap, r.PathValue("name"))
	if !ok {
		return notFound{"No RedTeamCampaign is named " + r.PathValue("name") + "."}
	}
	return d
}

func (s *Server) compliance(r *http.Request, _ *Snapshot, _ user) any {
	rs, err := s.Data.Compliance(r.Context())
	return map[string]any{"Reports": rs, "Configured": !errors.Is(err, ErrNotConfigured), "Error": errText(err)}
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("X-Frame-Options", "DENY")
		// Not no-referrer: a browser then names the origin of the console's own
		// form posts "null", which checkCSRF refuses. Nothing goes to another
		// site either way.
		hd.Set("Referrer-Policy", "same-origin")
		hd.Set("Cache-Control", "no-store")
		hd.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.ServeHTTP(w, r)
	})
}
