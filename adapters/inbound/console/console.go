// Package console is Thureon's built-in web console (ADR-0025): a
// server-rendered, read-mostly UI over data Thureon already has (CRDs,
// PolicyReports, Bench scorecards, Prometheus metrics, the Scan API). Its only
// action is deciding human approvals.
//
// Security (ADR-0012): no inline scripts or external assets (strict CSP),
// html/template escaping, CSRF tokens on every POST, and either a trusted
// gateway identity header (in cluster) or a one-time local token (thureon ui).
package console

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"errors"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/thureon/thureon/api/v1alpha1"
	"github.com/thureon/thureon/core/domain"
)

// Data is everything the console reads, plus its one action.
type Data interface {
	Snapshot(ctx context.Context) Snapshot
	// Approvals returns pending approvals; ok is false when no Scan API is
	// configured.
	Approvals(ctx context.Context) (as []domain.Approval, ok bool, err error)
	// Decide records a human decision. user is the authenticated console user.
	Decide(ctx context.Context, id string, approve bool, user, reason string) (domain.Approval, error)
}

// Snapshot is the read model behind the pages. Missing sources leave their
// fields empty and add a Warning; a page never fails because one source is down.
type Snapshot struct {
	Mode          string // "cluster" or "local"
	Profiles      []*v1alpha1.SecurityProfile
	AgentPolicies []*v1alpha1.AgentPolicy
	Campaigns     []*v1alpha1.RedTeamCampaign
	Assets        []v1alpha1.AIAsset
	Findings      []ReportResult
	Scorecards    []domain.Scorecard
	Metrics       *Metrics // nil without Prometheus
	Warnings      []string
}

// ReportResult is one PolicyReport result.
type ReportResult struct {
	Namespace, Policy, Rule, Result, Severity, Message, Resource string
}

// Metrics are guard aggregates over Window.
type Metrics struct {
	Window        string
	Verdicts      map[string]float64 // action -> count
	TopDetections []Count
}

// Count is a labeled number.
type Count struct {
	Label string
	Value float64
}

// Auth decides who the user is.
type Auth struct {
	// LocalToken enables local mode: the first request carries ?token=, which
	// sets an HttpOnly cookie. The user is "local" and may decide approvals.
	LocalToken string
	// IdentityHeader enables gateway mode: the gateway (Envoy Gateway OIDC)
	// authenticates users and overwrites this header. Never enable it unless
	// the gateway strips the header from client input.
	IdentityHeader string
	// GroupsHeader carries comma-separated groups; ApproverGroups may decide.
	GroupsHeader   string
	ApproverGroups []string
}

// Server serves the console.
type Server struct {
	Data    Data
	Catalog *domain.Catalog
	Auth    Auth
	Log     *slog.Logger
	Version string

	pages  map[string]*template.Template
	secret []byte // CSRF key, per process
}

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

const cookieName = "thureon_console"

// New validates the configuration and parses the templates.
func New(s *Server) (*Server, error) {
	if s.Auth.LocalToken == "" && s.Auth.IdentityHeader == "" {
		return nil, errors.New("console: set a local token or a trusted identity header; unauthenticated access is not supported")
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
		"ago":   func(t time.Time) string { return ago(time.Since(t)) },
		"until": func(t time.Time) string { return until(time.Until(t)) },
		"lower": strings.ToLower,
		"join":  strings.Join,
		"slug":  func(s string) string { return strings.ReplaceAll(s, " ", "-") },
		"deref": func(v any) any {
			switch p := v.(type) {
			case *int:
				return *p
			case *bool:
				return *p
			}
			return v
		},
	}
	s.pages = map[string]*template.Template{}
	for _, p := range []string{"overview", "approvals", "agents", "inventory", "redteam", "detectors"} {
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(templateFS, "templates/layout.html", "templates/"+p+".html")
		if err != nil {
			return nil, err
		}
		s.pages[p] = t
	}
	return s, nil
}

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(staticFS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	mux.HandleFunc("GET /{$}", s.page("overview", s.overview))
	mux.HandleFunc("GET /approvals", s.page("approvals", s.approvals))
	mux.HandleFunc("POST /approvals/{id}/{decision}", s.authed(s.decide))
	mux.HandleFunc("GET /agents", s.page("agents", s.snapshotOnly))
	mux.HandleFunc("GET /inventory", s.page("inventory", s.snapshotOnly))
	mux.HandleFunc("GET /redteam", s.page("redteam", s.snapshotOnly))
	mux.HandleFunc("GET /detectors", s.page("detectors", s.detectors))
	return securityHeaders(mux)
}

// user is the authenticated console user.
type user struct {
	Name     string
	Approver bool
}

func (s *Server) authenticate(w http.ResponseWriter, r *http.Request) (user, bool) {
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

func (s *Server) authed(h func(http.ResponseWriter, *http.Request, user)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, ok := s.authenticate(w, r)
		if !ok {
			if w.Header().Get("Location") == "" {
				http.Error(w, "unauthorized: open the URL printed by `thureon ui`, or sign in through the gateway", http.StatusUnauthorized)
			}
			return
		}
		h(w, r, u)
	}
}

// csrf is an HMAC of the user name: stable per process, unguessable without
// the per-process key.
func (s *Server) csrf(u user) string {
	m := hmac.New(sha256.New, s.secret)
	m.Write([]byte(u.Name))
	return hex.EncodeToString(m.Sum(nil))
}

func (s *Server) checkCSRF(r *http.Request, u user) bool {
	if o := r.Header.Get("Origin"); o != "" {
		if ou, err := url.Parse(o); err != nil || ou.Host != r.Host {
			return false
		}
	}
	return hmac.Equal([]byte(r.PostFormValue("csrf")), []byte(s.csrf(u)))
}

// view is what every page template receives.
type view struct {
	Title, Active, Version, CSRF string
	User                         user
	Snap                         Snapshot
	Flash                        string
	Body                         any
}

func (s *Server) page(name string, body func(*http.Request, *Snapshot, user) any) http.HandlerFunc {
	return s.authed(func(w http.ResponseWriter, r *http.Request, u user) {
		snap := s.Data.Snapshot(r.Context())
		v := view{Title: titles[name], Active: name, Version: s.Version, CSRF: s.csrf(u), User: u, Snap: snap,
			Flash: r.URL.Query().Get("flash")}
		v.Body = body(r, &v.Snap, u)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := s.pages[name].Execute(w, v); err != nil {
			s.Log.Error("console render", "page", name, "err", err)
		}
	})
}

// routes are the GET pages (token-exchange redirect targets).
var routes = []string{"/", "/approvals", "/agents", "/inventory", "/redteam", "/detectors"}

var titles = map[string]string{"overview": "Overview", "approvals": "Approvals", "agents": "Agents",
	"inventory": "Inventory & posture", "redteam": "Red teaming", "detectors": "Detectors & coverage"}

func (s *Server) snapshotOnly(*http.Request, *Snapshot, user) any { return nil }

func (s *Server) overview(_ *http.Request, snap *Snapshot, _ user) any {
	return BuildOverview(s.Catalog, *snap)
}

func (s *Server) detectors(_ *http.Request, snap *Snapshot, _ user) any {
	return BuildCoverage(s.Catalog, *snap)
}

type approvalsBody struct {
	Pending    []domain.Approval
	Configured bool
	Error      string
}

func (s *Server) approvals(r *http.Request, _ *Snapshot, _ user) any {
	as, ok, err := s.Data.Approvals(r.Context())
	b := approvalsBody{Pending: as, Configured: ok}
	if err != nil {
		b.Error = err.Error()
	}
	return b
}

func (s *Server) decide(w http.ResponseWriter, r *http.Request, u user) {
	if !s.checkCSRF(r, u) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	if !u.Approver {
		http.Error(w, "you are not in an approver group", http.StatusForbidden)
		return
	}
	d := r.PathValue("decision")
	if d != "approve" && d != "deny" {
		http.Error(w, "decision must be approve or deny", http.StatusBadRequest)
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
	flash := "Approval " + id + ": " + d + "d"
	if err != nil {
		flash = "Could not " + d + " " + id + ": " + err.Error()
	}
	http.Redirect(w, r, "/approvals?flash="+url.QueryEscape(flash), http.StatusSeeOther)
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
