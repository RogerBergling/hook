// Package admin implements the authenticated, internal admin application.
package admin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/RogerBergling/hook/internal/config"
	"github.com/RogerBergling/hook/internal/events"
	"github.com/RogerBergling/hook/internal/exclusions"
	"github.com/RogerBergling/hook/internal/model"
	"github.com/RogerBergling/hook/internal/store"
	"github.com/RogerBergling/hook/internal/webui"
	"github.com/go-webauthn/webauthn/webauthn"
)

// Server is the admin HTTP application.
type Server struct {
	cfg          config.Config
	store        *store.Store
	log          *slog.Logger
	hub          *events.Hub
	exclusions   *exclusions.Manager
	version      string
	pages        map[string]*template.Template
	loginPage    *template.Template
	static       http.Handler
	mux          *http.ServeMux
	webauthn     *webauthn.WebAuthn
	challenges   *challengeStore
	loginLimiter *loginLimiter
	started      time.Time
	adminHits    atomic.Int64
}

// New constructs the admin server and parses its embedded templates.
func New(cfg config.Config, st *store.Store, log *slog.Logger, hub *events.Hub, exclusionsManager *exclusions.Manager, version string) (*Server, error) {
	staticFS, err := fs.Sub(webui.Static, "static")
	if err != nil {
		return nil, fmt.Errorf("admin assets: %w", err)
	}
	s := &Server{
		cfg:          cfg,
		store:        st,
		log:          log,
		hub:          hub,
		exclusions:   exclusionsManager,
		version:      version,
		static:       http.StripPrefix("/static/", http.FileServer(http.FS(staticFS))),
		mux:          http.NewServeMux(),
		challenges:   newChallengeStore(),
		loginLimiter: newLoginLimiter(cfg.LoginMaxFailures, cfg.LoginWindow),
		started:      time.Now(),
	}
	w, err := newWebAuthn(cfg)
	if err != nil {
		return nil, fmt.Errorf("configure WebAuthn: %w", err)
	}
	s.webauthn = w
	if err := s.parseTemplates(); err != nil {
		return nil, err
	}
	if err := s.initLoginPage(); err != nil {
		return nil, err
	}
	s.routes()
	return s, nil
}

// Handler returns the admin handler with allowlist, auth, CSRF, and security
// headers applied.
func (s *Server) Handler() http.Handler {
	return s.securityHeaders(s.authMiddleware(s.mux))
}

func (s *Server) parseTemplates() error {
	pages := []string{"dashboard", "requests", "request_detail", "sessions", "session_detail", "purge", "audit", "help", "security", "cookie-security", "exclusions", "error"}
	s.pages = make(map[string]*template.Template, len(pages))
	for _, page := range pages {
		t, err := template.New("layout").Funcs(templateFuncs()).ParseFS(webui.Templates,
			"templates/layout.html", "templates/partials.html", "templates/"+page+".html")
		if err != nil {
			return fmt.Errorf("parse template %s: %w", page, err)
		}
		s.pages[page] = t
	}
	return nil
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /{$}", s.dashboard)
	s.mux.HandleFunc("GET /requests", s.requestsPage)
	s.mux.HandleFunc("GET /requests/{id}", s.requestDetail)
	s.mux.HandleFunc("GET /requests/{id}/raw", s.downloadRaw)
	s.mux.HandleFunc("GET /requests/{id}/body", s.downloadBody)
	s.mux.HandleFunc("POST /requests/{id}/star", s.starRequest)
	s.mux.HandleFunc("POST /requests/{id}/meta", s.metaRequest)
	s.mux.HandleFunc("POST /requests/{id}/delete", s.deleteRequest)
	s.mux.HandleFunc("POST /requests/bulk", s.bulkRequests)
	s.mux.HandleFunc("GET /sessions", s.sessionsPage)
	s.mux.HandleFunc("GET /sessions/{id}", s.sessionDetail)
	s.mux.HandleFunc("POST /sessions/{id}/star", s.starSession)
	s.mux.HandleFunc("POST /sessions/{id}/meta", s.metaSession)
	s.mux.HandleFunc("POST /sessions/{id}/delete", s.deleteSession)
	s.mux.HandleFunc("GET /purge", s.purgePage)
	s.mux.HandleFunc("POST /purge", s.purge)
	s.mux.HandleFunc("GET /audit", s.auditPage)
	s.mux.HandleFunc("GET /help", s.helpPage)
	s.mux.HandleFunc("GET /security", s.securityPage)
	s.mux.HandleFunc("POST /security/passkeys/{id}/delete", s.deletePasskey)
	s.mux.HandleFunc("GET /cookie-security", s.cookieSecurityPage)
	s.mux.HandleFunc("POST /cookie-security", s.cookieSecurityPage)
	s.mux.HandleFunc("GET /exclusions", s.exclusionsPage)
	s.mux.HandleFunc("POST /exclusions", s.addExclusion)
	s.mux.HandleFunc("POST /exclusions/{id}/delete", s.deleteExclusion)
	s.mux.HandleFunc("GET /login", s.serveLogin)
	s.mux.HandleFunc("POST /login", s.login)
	s.mux.HandleFunc("GET /login/passkey/begin", s.beginPasskeyLogin)
	s.mux.HandleFunc("POST /login/passkey/begin", s.beginPasskeyLogin)
	s.mux.HandleFunc("POST /login/passkey/finish", s.finishPasskeyLogin)
	s.mux.HandleFunc("POST /logout", s.logout)
	s.mux.HandleFunc("POST /passkeys/register/begin", s.beginPasskeyRegistration)
	s.mux.HandleFunc("POST /passkeys/register/finish", s.finishPasskeyRegistration)
	s.mux.HandleFunc("GET /export", s.export)
	s.mux.HandleFunc("GET /events", s.events)
	// Short POST polling for proxies that reject same-origin GET requests without
	// an Origin header. Browsers always send Origin on cross-origin-capable
	// POSTs, so this works where EventSource is blocked by the proxy.
	s.mux.HandleFunc("POST /events/poll", s.eventsPoll)
	s.mux.HandleFunc("GET /metrics", s.metrics)
	s.mux.HandleFunc("GET /healthz", s.health)
	s.mux.HandleFunc("GET /readyz", s.health)
	s.mux.Handle("GET /static/", s.static)
	s.mux.HandleFunc("/", s.notFound)
}

// Base contains fields shared by every admin page.
type Base struct {
	Title        string
	Active       string
	CSRF         string
	User         string
	TrustedProxy bool
	Version      string
	Now          time.Time
	Flash        string
	Error        string
}

func (s *Server) base(r *http.Request, title, active string) Base {
	user := s.cfg.AdminUser
	csrf := ""
	if session := sessionFrom(r); session != nil {
		user = session.Username
		csrf = session.CSRF
	}
	return Base{
		Title:        title,
		Active:       active,
		CSRF:         csrf,
		User:         user,
		TrustedProxy: trustedProxyFrom(r),
		Version:      s.version,
		Now:          time.Now().UTC(),
		Flash:        r.URL.Query().Get("flash"),
	}
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, page string, data any) {
	t, ok := s.pages[page]
	if !ok {
		s.renderError(w, r, http.StatusInternalServerError, "Template not found")
		return
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout", data); err != nil {
		s.log.Error("render admin page", "page", page, "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Could not render page")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) renderError(w http.ResponseWriter, r *http.Request, status int, message string) {
	t, ok := s.pages["error"]
	if !ok {
		http.Error(w, message, status)
		return
	}
	data := struct {
		Base
		Status  int
		Message string
	}{Base: s.base(r, "Error", ""), Status: status, Message: message}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout", data); err != nil {
		http.Error(w, message, status)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) notFound(w http.ResponseWriter, r *http.Request) {
	s.renderError(w, r, http.StatusNotFound, "That page does not exist.")
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		// CSP belongs on documents. Sending default-src 'none' on a JS/CSS
		// response can make browsers/extensions report the asset as blocked.
		if !strings.HasPrefix(r.URL.Path, "/static/") {
			w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer := peerIP(r.RemoteAddr)
		if !s.allowed(peer) {
			s.log.Warn("admin blocked by CIDR allowlist", "peer", peer, "path", r.URL.Path)
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		// Limit admin request bodies before any handler parses forms.
		r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxAdminBodyBytes)

		// Static assets and health probes do not need a session. The login page
		// is still checked below because trusted OneGate requests should skip
		// it entirely.
		if strings.HasPrefix(r.URL.Path, "/static/") || r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
			next.ServeHTTP(w, r)
			return
		}
		if s.publicAdminPath(r) && r.URL.Path != "/login" {
			next.ServeHTTP(w, r)
			return
		}

		// OneGate SSO/trusted-proxy authentication. Only requests from the
		// configured OneGate CIDRs with both headers can enter here.
		if user, applicable, err := s.trustedIdentity(r); applicable {
			if err != nil {
				s.log.Warn("trusted proxy authentication failed", "peer", peer, "err", err)
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			session, lookupErr := s.lookupSession(r)
			if lookupErr != nil || !strings.EqualFold(session.Username, user) {
				// Do not reuse a session belonging to a different identity
				// (for example a password session left in the same browser).
				if lookupErr == nil {
					_ = s.store.DeleteAdminSession(r.Context(), session.TokenHash)
				}
				session, err = s.createSession(w, r, user)
				if err != nil {
					s.log.Error("create trusted admin session", "err", err)
					http.Error(w, "Could not create session", http.StatusInternalServerError)
					return
				}
			}
			r = withTrustedProxy(withSession(r, session))
			if r.URL.Path == "/login" {
				http.Redirect(w, r, "/", http.StatusSeeOther)
				return
			}
			if !s.checkCSRF(w, r, session) {
				return
			}
			s.adminHits.Add(1)
			next.ServeHTTP(w, r)
			return
		}

		if s.publicAdminPath(r) {
			next.ServeHTTP(w, r)
			return
		}

		method, session, ok := s.authenticate(r)
		if !ok {
			s.log.Warn("admin authentication required", "peer", peer, "path", r.URL.Path)
			if wantsHTMLRedirect(r) {
				nextPath := r.URL.RequestURI()
				http.Redirect(w, r, "/login?next="+url.QueryEscape(nextPath), http.StatusSeeOther)
				return
			}
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		if method == "bearer" && !bearerAllowedPath(r.URL.Path) {
			http.Error(w, "bearer tokens are only accepted for metrics, exports, and events", http.StatusForbidden)
			return
		}
		if session != nil {
			r = withSession(r, session)
		}
		if method != "bearer" && !s.checkCSRF(w, r, session) {
			return
		}
		s.adminHits.Add(1)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) checkCSRF(w http.ResponseWriter, r *http.Request, session *model.AdminSession) bool {
	if !isMutating(r.Method) {
		return true
	}
	token := r.Header.Get("X-Hook-CSRF")
	if token == "" {
		if err := r.ParseForm(); err != nil {
			s.renderError(w, r, http.StatusBadRequest, "Could not parse form.")
			return false
		}
		token = r.Form.Get("csrf")
	}
	if session == nil || !constantTimeEqual(token, session.CSRF) {
		s.renderError(w, r, http.StatusForbidden, "Invalid or missing CSRF token. Reload the page and try again.")
		return false
	}
	return true
}

func bearerAllowedPath(path string) bool {
	switch path {
	case "/metrics", "/export", "/events":
		return true
	default:
		return false
	}
}

func (s *Server) publicAdminPath(r *http.Request) bool {
	switch r.URL.Path {
	case "/login", "/login/passkey/begin", "/login/passkey/finish", "/healthz", "/readyz":
		return true
	}
	return strings.HasPrefix(r.URL.Path, "/static/")
}

func wantsHTMLRedirect(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html") {
		return true
	}
	return r.URL.Path == "/"
}

func (s *Server) allowed(peer string) bool {
	if len(s.cfg.AdminAllowedCIDRs) == 0 {
		return true
	}
	addr, err := netip.ParseAddr(peer)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, p := range s.cfg.AdminAllowedCIDRs {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func peerIP(remote string) string {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return remote
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().String()
	}
	return host
}

func constantTimeEqual(a, b string) bool {
	ha := sha256.Sum256([]byte(a))
	hb := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

func isMutating(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("ok\n"))
}

func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	stats, err := s.store.Stats(ctx)
	if err != nil {
		http.Error(w, "stats unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	fmt.Fprintf(w, "# HELP hook_requests_total Captured requests currently stored.\n")
	fmt.Fprintf(w, "# TYPE hook_requests_total gauge\nhook_requests_total %d\n", stats.TotalRequests)
	fmt.Fprintf(w, "# HELP hook_requests_24h Captured requests in the last 24 hours.\n")
	fmt.Fprintf(w, "# TYPE hook_requests_24h gauge\nhook_requests_24h %d\n", stats.Last24h)
	fmt.Fprintf(w, "# HELP hook_sessions_total Stored sessions.\n")
	fmt.Fprintf(w, "# TYPE hook_sessions_total gauge\nhook_sessions_total %d\n", stats.UniqueSessions)
	fmt.Fprintf(w, "# HELP hook_db_live_bytes Live SQLite page bytes.\n")
	fmt.Fprintf(w, "# TYPE hook_db_live_bytes gauge\nhook_db_live_bytes %d\n", stats.DBLiveBytes)
	fmt.Fprintf(w, "# HELP hook_db_file_bytes SQLite database plus WAL/SHM size.\n")
	fmt.Fprintf(w, "# TYPE hook_db_file_bytes gauge\nhook_db_file_bytes %d\n", stats.DBFileBytes)
	fmt.Fprintf(w, "# HELP hook_uptime_seconds Process uptime.\n")
	fmt.Fprintf(w, "# TYPE hook_uptime_seconds gauge\nhook_uptime_seconds %.0f\n", time.Since(s.started).Seconds())
	fmt.Fprintf(w, "# HELP hook_admin_requests_total Authenticated admin requests since start.\n")
	fmt.Fprintf(w, "# TYPE hook_admin_requests_total counter\nhook_admin_requests_total %d\n", s.adminHits.Load())
}

func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, "retry: 5000\n\n")
	flusher.Flush()

	ch, cancel := s.hub.Subscribe()
	defer cancel()
	keepalive := time.NewTicker(25 * time.Second)
	defer keepalive.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			b, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			fmt.Fprintf(w, "event: request\ndata: %s\n\n", b)
			flusher.Flush()
		case <-keepalive.C:
			fmt.Fprint(w, ": keepalive\n\n")
			flusher.Flush()
		}
	}
}

// eventsPoll returns immediately with the latest event newer than "after".
// It exists for reverse proxies that reject the EventSource GET because the
// browser does not attach an Origin header to it. It must not block: some
// proxies process requests per resource serially, so a long-poll would delay
// every subsequent page load.
func (s *Server) eventsPoll(w http.ResponseWriter, r *http.Request) {
	ev, ok := s.hub.Latest()
	if ok {
		w.Header().Set("X-Hook-Event-ID", strconv.FormatInt(ev.ID, 10))
	}
	// The first poll establishes a cursor without replaying an old event.
	if !r.URL.Query().Has("after") {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	if !ok || ev.ID <= after {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(ev); err != nil {
		s.log.Debug("write event poll", "err", err)
	}
}

func (s *Server) audit(ctx context.Context, r *http.Request, action, details string) {
	// Do not lose the audit entry because the browser closed the connection.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	actor := s.cfg.AdminUser
	if session := sessionFrom(r); session != nil {
		actor = session.Username
	}
	if err := s.store.AddAudit(ctx, actor, action, details); err != nil {
		s.log.Error("write audit log", "action", action, "err", err)
	}
}

func requestID(r *http.Request) (int64, error) {
	return strconv.ParseInt(r.PathValue("id"), 10, 64)
}

func redirectBack(w http.ResponseWriter, r *http.Request, fallback string, flash string) {
	target := r.FormValue("return_to")
	if !safeLocalPath(target) {
		target = fallback
	}
	if flash != "" {
		sep := "?"
		if strings.Contains(target, "?") {
			sep = "&"
		}
		target += sep + "flash=" + url.QueryEscape(flash)
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func safeLocalPath(p string) bool {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsAny(p, "\\\r\n\t") {
		return false
	}
	u, err := url.Parse(p)
	if err != nil || u.IsAbs() || u.Host != "" {
		return false
	}
	return true
}

func parseTimeValue(raw string, endOfDay bool) (time.Time, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, false
	}
	layouts := []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02T15:04", "2006-01-02"}
	for _, layout := range layouts {
		if t, err := time.ParseInLocation(layout, raw, time.UTC); err == nil {
			if layout == "2006-01-02" && endOfDay {
				t = t.Add(24*time.Hour - time.Millisecond)
			}
			return t, true
		}
	}
	return time.Time{}, false
}
