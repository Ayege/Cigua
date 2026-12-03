// Package console is Cigua's built-in web console (ADR-0025): a
// server-rendered, read-mostly UI over data Cigua already has (CRDs,
// PolicyReports, Bench scorecards, Prometheus metrics, the Scan API, the
// findings store, compliance reports and the audit log). Its only action is
// deciding human approvals.
//
// Security (ADR-0012): no inline scripts or styles and no external assets
// (strict CSP), html/template escaping, CSRF tokens on every POST, and either
// a trusted gateway identity header (in cluster) or a one-time local token
// (cigua ui). Read-only API tokens may read /api/v1/ JSON and nothing else.
package console

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// Auth decides who the user is.
type Auth struct {
	// LocalToken enables local mode: the first request carries ?token=, which
	// sets an HttpOnly cookie. The user is "local" and may decide approvals.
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
	Auth     Auth
	Log      *slog.Logger
	Version  string
	Now      func() time.Time

	pages  map[string]*template.Template
	errorT *template.Template
	secret []byte // CSRF and flash key, per process
}

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

const (
	cookieName = "cigua_console"
	flashName  = "cigua_flash"
)

// page names, their titles and nav groups.
var pageTitles = map[string]string{
	"overview": "Overview", "approvals": "Approvals", collFindings: "Findings", "activity": "Activity",
	"quarantines": "Quarantines & grants", "agents": "Agents", "agent": "Agent policy",
	"inventory": "Inventory & posture", "redteam": "Red teaming", "campaign": "Campaign",
	"detectors": "Detectors & coverage", "detector": "Detection", "compliance": "Compliance evidence",
	"audit": "Audit log",
}

// navParent highlights the list page of a detail page in the nav.
var navParent = map[string]string{"agent": "agents", "campaign": "redteam", "detector": "detectors"}

// routes are the GET pages that may be token-exchange redirect targets.
var routes = []string{"/", "/approvals", "/findings", "/activity", "/quarantines", "/agents", "/inventory",
	"/redteam", "/detectors", "/compliance", "/audit"}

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
		"pct": func(f float64) string {
			return strings.TrimRight(strings.TrimRight(formatFloat(f*100, 1), "0"), ".") + "%"
		},
		"num":   func(f float64) string { return formatFloat(f, 0) },
		"ago":   func(t time.Time) string { return ago(s.now().Sub(t)) },
		"until": func(t time.Time) string { return until(t.Sub(s.now())) },
		"stamp": func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05 UTC") },
		"lower": strings.ToLower,
		"join":  strings.Join,
		"slug":  func(s string) string { return strings.ReplaceAll(strings.ToLower(s), " ", "-") },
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
		"digest":   func(args map[string]any) string { return app.ArgsDigest(args) },
		"qset":     qset,
		"sortLink": sortLink,
		"short":    short,
		"title":    func(name string) string { return pageTitles[name] },
		"list":     func(v ...any) []any { return v },
		"on":       func(active, name string) bool { return active == name || navParent[active] == name },
	}
	s.pages = map[string]*template.Template{}
	for name := range pageTitles {
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(templateFS, "templates/layout.html", "templates/_parts.html", "templates/"+name+".html")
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
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	mux.HandleFunc("GET /{$}", s.page("overview", NeedAll, s.overview))
	mux.HandleFunc("GET /approvals", s.page("approvals", 0, s.approvals))
	mux.HandleFunc("POST /approvals/{id}/{decision}", s.authed(s.decide))
	mux.HandleFunc("GET /findings", s.page(collFindings, 0, s.findings))
	mux.HandleFunc("GET /findings/export", s.authed(s.export))
	mux.HandleFunc("GET /activity", s.page("activity", 0, s.activity))
	mux.HandleFunc("GET /quarantines", s.page("quarantines", 0, s.quarantines))
	mux.HandleFunc("GET /agents", s.page("agents", NeedConfig|NeedInventory, s.agents))
	mux.HandleFunc("GET /agents/{name}", s.page("agent", NeedConfig, s.agent))
	mux.HandleFunc("GET /inventory", s.page("inventory", NeedInventory, s.inventory))
	mux.HandleFunc("GET /redteam", s.page("redteam", NeedConfig, s.campaigns))
	mux.HandleFunc("GET /redteam/{name}", s.page("campaign", NeedConfig, s.campaign))
	mux.HandleFunc("GET /detectors", s.page("detectors", NeedConfig|NeedScorecards, s.detectors))
	mux.HandleFunc("GET /detectors/{id}", s.page("detector", NeedConfig|NeedScorecards, s.detector))
	mux.HandleFunc("GET /compliance", s.page("compliance", 0, s.compliance))
	mux.HandleFunc("GET /audit", s.page("audit", 0, s.audit))
	mux.HandleFunc("GET /api/v1/coverage", s.api(s.coverageJSON))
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
		msg = "Open the URL that `cigua ui` printed when it started (it carries a one-time token). Restarting `cigua ui` prints a new one."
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
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			}
			return
		}
		h(w, r)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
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
	Body                         any
}

// notFound is returned by a page body to render a 404 instead.
type notFound struct{ what string }

func (s *Server) page(name string, need Need, body func(*http.Request, *Snapshot, user) any) http.HandlerFunc {
	return s.authed(func(w http.ResponseWriter, r *http.Request, u user) {
		snap := s.Data.Snapshot(r.Context(), need)
		v := view{Title: pageTitles[name], Active: name, Version: s.Version, CSRF: s.csrf(u), User: u, Snap: snap,
			Flash: s.takeFlash(w, r, u), Query: r.URL.Query()}
		v.Body = body(r, &v.Snap, u)
		if nf, ok := v.Body.(notFound); ok {
			s.fail(w, http.StatusNotFound, "Not found", nf.what)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := s.pages[name].Execute(w, v); err != nil {
			s.Log.Error("console render", "page", name, "err", err)
		}
	})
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
	o := BuildOverview(s.Catalog, *snap)
	if as, err := s.Data.Approvals(r.Context()); err == nil {
		o.Pending = len(BuildApprovals(as).Pending)
	}
	if qs, err := s.Data.Quarantines(r.Context()); err == nil {
		o.Quarantined = len(qs)
	}
	return o
}

func (s *Server) detectors(r *http.Request, snap *Snapshot, _ user) any {
	return BuildCoverageList(s.Catalog, *snap, r.URL.Query())
}

func (s *Server) detector(r *http.Request, snap *Snapshot, _ user) any {
	d, ok := BuildDetectorDetail(s.Catalog, s.Controls, *snap, r.PathValue("id"))
	if !ok {
		return notFound{"The detection catalog has no id " + r.PathValue("id") + "."}
	}
	return d
}

func (s *Server) coverageJSON(w http.ResponseWriter, r *http.Request) {
	c := BuildCoverage(s.Catalog, s.Data.Snapshot(r.Context(), NeedConfig|NeedScorecards))
	writeJSON(w, http.StatusOK, map[string]any{"targets": map[string]float64{"f1": TargetF1, "fpr": TargetFPR},
		"counts": c.Counts, "rows": c.Rows})
}

func (s *Server) approvals(r *http.Request, _ *Snapshot, _ user) any {
	as, err := s.Data.Approvals(r.Context())
	if errors.Is(err, ErrNotConfigured) {
		return ApprovalsView{}
	}
	v := BuildApprovals(as)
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
	if d != "approve" && d != "deny" {
		s.fail(w, http.StatusBadRequest, "Bad request", "A decision must be approve or deny.")
		return
	}
	id := r.PathValue("id")
	reason := strings.TrimSpace(r.PostFormValue("reason"))
	if len(reason) > 500 {
		reason = reason[:500]
	}
	_, err := s.Data.Decide(r.Context(), id, d == "approve", u.Name, reason)
	// Every decision attempt is logged with the human who made it (SEC-12).
	s.Log.Info("console approval decision", "approval", id, "decision", d, "user", u.Name, "ok", err == nil)
	flash := "Approval " + id + ": " + map[string]string{"approve": "approved", "deny": "denied"}[d]
	if err != nil {
		flash = "Could not " + d + " " + id + ": " + err.Error()
	}
	s.setFlash(w, u, flash)
	http.Redirect(w, r, "/approvals", http.StatusSeeOther)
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
	return map[string]any{
		"Quarantines": qs, "QConfigured": !errors.Is(qerr, ErrNotConfigured), "QError": errText(qerr),
		"Grants": live, "GConfigured": !errors.Is(gerr, ErrNotConfigured), "GError": errText(gerr),
	}
}

func (s *Server) agents(_ *http.Request, snap *Snapshot, _ user) any { return BuildAgents(*snap) }

func (s *Server) agent(r *http.Request, snap *Snapshot, _ user) any {
	qs, qerr := s.Data.Quarantines(r.Context())
	gs, gerr := s.Data.Grants(r.Context())
	d, ok := BuildAgentDetail(*snap, r.PathValue("name"), qs, gs)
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
	return BuildInventory(*snap, r.URL.Query(), s.now())
}

func (s *Server) campaigns(_ *http.Request, snap *Snapshot, _ user) any { return BuildCampaigns(*snap) }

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

func (s *Server) audit(r *http.Request, _ *Snapshot, _ user) any {
	a, err := s.Data.Audit(r.Context(), 100)
	return map[string]any{"Log": a, "Configured": !errors.Is(err, ErrNotConfigured), "Error": errText(err)}
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("Cache-Control", "no-store")
		hd.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.ServeHTTP(w, r)
	})
}
