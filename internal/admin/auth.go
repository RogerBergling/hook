package admin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/RogerBergling/hook/internal/config"
	"github.com/RogerBergling/hook/internal/id"
	"github.com/RogerBergling/hook/internal/model"
	"github.com/RogerBergling/hook/internal/store"
	"github.com/RogerBergling/hook/internal/webui"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

const (
	sessionCookieName   = "hook_admin_session"
	loginCSRFCookieName = "hook_login_csrf"
	challengeCookieName = "hook_webauthn_challenge"
	sessionTTLDefault   = 12 * time.Hour
	challengeTTL        = 5 * time.Minute
)

type authContextKey struct{}
type trustedProxyContextKey struct{}

func sessionFrom(r *http.Request) *model.AdminSession {
	s, _ := r.Context().Value(authContextKey{}).(*model.AdminSession)
	return s
}

func withSession(r *http.Request, session *model.AdminSession) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), authContextKey{}, session))
}

func trustedProxyFrom(r *http.Request) bool {
	v, _ := r.Context().Value(trustedProxyContextKey{}).(bool)
	return v
}

func withTrustedProxy(r *http.Request) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), trustedProxyContextKey{}, true))
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func (s *Server) cookieSecure(r *http.Request) bool {
	switch s.cfg.AdminCookieSecure {
	case "true":
		return true
	case "false":
		return false
	}
	if r.TLS != nil {
		return true
	}
	if s.cfg.TrustProxy {
		proto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])
		if strings.EqualFold(proto, "https") {
			return true
		}
	}
	return false
}

func (s *Server) setCookie(w http.ResponseWriter, r *http.Request, name, value string, ttl time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   int(ttl.Seconds()),
		Expires:  time.Now().Add(ttl),
		HttpOnly: true,
		Secure:   s.cookieSecure(r),
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearCookie(w http.ResponseWriter, r *http.Request, name string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(1, 0),
		HttpOnly: true,
		Secure:   s.cookieSecure(r),
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) createSession(w http.ResponseWriter, r *http.Request, username string) (*model.AdminSession, error) {
	ttl := s.cfg.AdminSessionTTL
	if ttl <= 0 {
		ttl = sessionTTLDefault
	}
	now := time.Now()
	raw := id.New(32)
	csrf := id.New(24)
	session := model.AdminSession{
		TokenHash:    hashToken(raw),
		CSRF:         csrf,
		Username:     username,
		CreatedUnix:  now.UnixMilli(),
		ExpiresUnix:  now.Add(ttl).UnixMilli(),
		LastSeenUnix: now.UnixMilli(),
		IP:           peerIP(r.RemoteAddr),
		UserAgent:    r.UserAgent(),
	}
	if err := s.store.CreateAdminSession(r.Context(), session); err != nil {
		return nil, err
	}
	s.setCookie(w, r, sessionCookieName, raw, ttl)
	return &session, nil
}

func (s *Server) lookupSession(r *http.Request) (*model.AdminSession, error) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return nil, store.ErrNotFound
	}
	session, err := s.store.GetAdminSession(r.Context(), hashToken(c.Value))
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(session.Username, s.cfg.AdminUser) && !s.trustedUserAllowed(session.Username) {
		_ = s.store.DeleteAdminSession(r.Context(), session.TokenHash)
		return nil, store.ErrNotFound
	}
	return session, nil
}

func (s *Server) authenticate(r *http.Request) (string, *model.AdminSession, bool) {
	if session, err := s.lookupSession(r); err == nil {
		return "session", session, true
	}
	if s.cfg.AdminAPIToken != "" {
		auth := r.Header.Get("Authorization")
		if strings.HasPrefix(auth, "Bearer ") {
			if constantTimeEqual(strings.TrimPrefix(auth, "Bearer "), s.cfg.AdminAPIToken) {
				return "bearer", nil, true
			}
		}
	}
	return "", nil, false
}

func (s *Server) requestOrigin(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	host := r.Host
	if s.cfg.TrustProxy {
		if proto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]); proto == "http" || proto == "https" {
			scheme = proto
		}
		if forwarded := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0]); forwarded != "" {
			host = forwarded
		}
	}
	return scheme + "://" + host
}

func (s *Server) webAuthnOriginOK(r *http.Request) bool {
	if s.webauthn == nil {
		return false
	}
	origin := strings.TrimRight(s.requestOrigin(r), "/")
	for _, allowed := range s.cfg.WebAuthnOrigins {
		if strings.EqualFold(strings.TrimRight(allowed, "/"), origin) {
			return true
		}
	}
	return false
}

// loginPageData is rendered by the standalone login template.
type loginPageData struct {
	LoginCSRF       string
	Next            string
	Error           string
	Version         string
	Year            int
	WebAuthnEnabled bool
	HasPasskeys     bool
	PasskeyOriginOK bool
	WebAuthnOrigins string
	LoginOrigin     string
}

func (s *Server) renderLogin(w http.ResponseWriter, r *http.Request, data loginPageData, status int) {
	if s.loginPage == nil {
		http.Error(w, "login unavailable", http.StatusInternalServerError)
		return
	}
	var buf bytes.Buffer
	if err := s.loginPage.Execute(&buf, data); err != nil {
		s.log.Error("render login page", "err", err)
		http.Error(w, "login unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) serveLogin(w http.ResponseWriter, r *http.Request) {
	if _, err := s.lookupSession(r); err == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	csrf := id.New(24)
	s.setCookie(w, r, loginCSRFCookieName, csrf, 10*time.Minute)
	next := r.URL.Query().Get("next")
	if !safeLocalPath(next) {
		next = "/"
	}
	count, _ := s.store.CountPasskeys(r.Context())
	s.renderLogin(w, r, loginPageData{
		LoginCSRF:       csrf,
		Next:            next,
		Version:         s.version,
		Year:            time.Now().Year(),
		WebAuthnEnabled: s.webauthn != nil,
		HasPasskeys:     count > 0,
		PasskeyOriginOK: s.webAuthnOriginOK(r),
		WebAuthnOrigins: strings.Join(s.cfg.WebAuthnOrigins, ", "),
		LoginOrigin:     s.requestOrigin(r),
	}, http.StatusOK)
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.renderLogin(w, r, s.loginData(r, "Could not parse the login form."), http.StatusBadRequest)
		return
	}
	cookie, err := r.Cookie(loginCSRFCookieName)
	if err != nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if !constantTimeEqual(cookie.Value, r.Form.Get("csrf")) {
		s.renderLogin(w, r, s.loginData(r, "Login form expired. Reload and try again."), http.StatusBadRequest)
		return
	}
	peer := peerIP(r.RemoteAddr)
	if !s.loginLimiter.allowed(peer) {
		s.log.Warn("admin login rate limited", "peer", peer)
		s.renderLogin(w, r, s.loginData(r, "Too many login attempts. Try again later."), http.StatusTooManyRequests)
		return
	}
	user := r.Form.Get("username")
	pass := r.Form.Get("password")
	userOK := constantTimeEqual(user, s.cfg.AdminUser)
	passOK := constantTimeEqual(pass, s.cfg.AdminPassword)
	if !userOK || !passOK {
		s.loginLimiter.fail(peer)
		s.log.Warn("admin password login failed", "peer", peer)
		s.renderLogin(w, r, s.loginData(r, "Invalid username or password."), http.StatusUnauthorized)
		return
	}
	s.loginLimiter.success(peer)
	session, err := s.createSession(w, r, user)
	if err != nil {
		s.log.Error("create admin session", "err", err)
		s.renderLogin(w, r, s.loginData(r, "Could not create a session."), http.StatusInternalServerError)
		return
	}
	s.clearCookie(w, r, loginCSRFCookieName)
	s.audit(r.Context(), r, "admin.login", "session="+session.TokenHash[:12]+" ip="+peer)
	next := r.Form.Get("next")
	if !safeLocalPath(next) {
		next = "/"
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) loginData(r *http.Request, message string) loginPageData {
	csrf := ""
	if c, err := r.Cookie(loginCSRFCookieName); err == nil {
		csrf = c.Value
	}
	next := r.FormValue("next")
	if !safeLocalPath(next) {
		next = "/"
	}
	count, _ := s.store.CountPasskeys(r.Context())
	return loginPageData{
		LoginCSRF:       csrf,
		Next:            next,
		Error:           message,
		Version:         s.version,
		Year:            time.Now().Year(),
		WebAuthnEnabled: s.webauthn != nil,
		HasPasskeys:     count > 0,
		PasskeyOriginOK: s.webAuthnOriginOK(r),
		WebAuthnOrigins: strings.Join(s.cfg.WebAuthnOrigins, ", "),
		LoginOrigin:     s.requestOrigin(r),
	}
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	session := sessionFrom(r)
	if session != nil {
		s.audit(r.Context(), r, "admin.logout", "ip="+peerIP(r.RemoteAddr))
		_ = s.store.DeleteAdminSession(r.Context(), session.TokenHash)
	}
	s.clearCookie(w, r, sessionCookieName)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// loginLimiter is a small in-memory failure limiter keyed by socket peer.
type loginLimiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	items  map[string]*loginFailure
}

type loginFailure struct {
	count int
	first time.Time
}

func newLoginLimiter(max int, window time.Duration) *loginLimiter {
	if max <= 0 {
		max = 10
	}
	if window <= 0 {
		window = 15 * time.Minute
	}
	return &loginLimiter{max: max, window: window, items: make(map[string]*loginFailure)}
}

func (l *loginLimiter) pruneLocked(now time.Time) {
	for key, item := range l.items {
		if now.Sub(item.first) > l.window {
			delete(l.items, key)
		}
	}
}

func (l *loginLimiter) allowed(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.pruneLocked(now)
	item := l.items[key]
	return item == nil || item.count < l.max
}

func (l *loginLimiter) fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	item := l.items[key]
	if item == nil || now.Sub(item.first) > l.window {
		l.items[key] = &loginFailure{count: 1, first: now}
		return
	}
	item.count++
}

func (l *loginLimiter) success(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.items, key)
}

// challengeStore keeps short-lived WebAuthn ceremony state server-side.
type ceremonyKind string

const (
	ceremonyRegister ceremonyKind = "register"
	ceremonyLogin    ceremonyKind = "login"
)

type ceremony struct {
	kind        ceremonyKind
	sessionHash string
	name        string
	data        webauthn.SessionData
	expires     time.Time
}

type challengeStore struct {
	mu sync.Mutex
	m  map[string]ceremony
}

func newChallengeStore() *challengeStore {
	return &challengeStore{m: make(map[string]ceremony)}
}

func (c *challengeStore) put(kind ceremonyKind, sessionHash, name string, data webauthn.SessionData) string {
	id := id.New(24)
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	for key, item := range c.m {
		if now.After(item.expires) {
			delete(c.m, key)
		}
	}
	c.m[id] = ceremony{kind: kind, sessionHash: sessionHash, name: name, data: data, expires: now.Add(challengeTTL)}
	return id
}

func (c *challengeStore) take(id string, kind ceremonyKind, sessionHash string) (ceremony, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	item, ok := c.m[id]
	if !ok {
		return ceremony{}, false
	}
	delete(c.m, id)
	if item.kind != kind || (sessionHash != "" && item.sessionHash != sessionHash) || time.Now().After(item.expires) {
		return ceremony{}, false
	}
	return item, true
}

func (s *Server) setChallengeCookie(w http.ResponseWriter, r *http.Request, id string) {
	s.setCookie(w, r, challengeCookieName, id, challengeTTL)
}

func (s *Server) takeChallenge(r *http.Request, kind ceremonyKind, sessionHash string) (ceremony, bool) {
	cookie, err := r.Cookie(challengeCookieName)
	if err != nil || cookie.Value == "" {
		return ceremony{}, false
	}
	return s.challenges.take(cookie.Value, kind, sessionHash)
}

// adminWebAuthnUser is the single admin account exposed to the WebAuthn
// library. Credentials are loaded from SQLite for every ceremony.
type adminWebAuthnUser struct {
	id    []byte
	name  string
	creds []webauthn.Credential
}

func (u *adminWebAuthnUser) WebAuthnID() []byte                         { return u.id }
func (u *adminWebAuthnUser) WebAuthnName() string                       { return u.name }
func (u *adminWebAuthnUser) WebAuthnDisplayName() string                { return u.name }
func (u *adminWebAuthnUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func (s *Server) loadWebAuthnUser(ctx context.Context) (*adminWebAuthnUser, error) {
	rows, err := s.store.ListPasskeys(ctx)
	if err != nil {
		return nil, err
	}
	user := &adminWebAuthnUser{id: []byte("hook-admin-v1"), name: s.cfg.AdminUser}
	for _, row := range rows {
		var credential webauthn.Credential
		if err := json.Unmarshal([]byte(row.CredentialJSON), &credential); err != nil {
			s.log.Error("decode stored passkey", "id", row.ID, "err", err)
			continue
		}
		user.creds = append(user.creds, credential)
	}
	return user, nil
}

func newWebAuthn(cfg config.Config) (*webauthn.WebAuthn, error) {
	if cfg.WebAuthnRPID == "" {
		return nil, nil
	}
	return webauthn.New(&webauthn.Config{
		RPDisplayName: cfg.WebAuthnRPName,
		RPID:          cfg.WebAuthnRPID,
		RPOrigins:     cfg.WebAuthnOrigins,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationPreferred,
		},
	})
}

func (s *Server) beginPasskeyRegistration(w http.ResponseWriter, r *http.Request) {
	if s.webauthn == nil {
		http.Error(w, "passkeys are not configured", http.StatusNotImplemented)
		return
	}
	session := sessionFrom(r)
	if session == nil {
		http.Error(w, "not signed in", http.StatusUnauthorized)
		return
	}
	var body struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		name = "Passkey"
	}
	if len([]rune(name)) > 100 {
		name = string([]rune(name)[:100])
	}
	user, err := s.loadWebAuthnUser(r.Context())
	if err != nil {
		s.log.Error("load passkeys", "err", err)
		http.Error(w, "could not load passkeys", http.StatusInternalServerError)
		return
	}
	options, sessionData, err := s.webauthn.BeginRegistration(user)
	if err != nil {
		s.log.Error("begin passkey registration", "err", err)
		http.Error(w, "could not start passkey registration", http.StatusInternalServerError)
		return
	}
	id := s.challenges.put(ceremonyRegister, session.TokenHash, name, *sessionData)
	s.setChallengeCookie(w, r, id)
	writeJSON(w, http.StatusOK, options)
}

func (s *Server) finishPasskeyRegistration(w http.ResponseWriter, r *http.Request) {
	if s.webauthn == nil {
		http.Error(w, "passkeys are not configured", http.StatusNotImplemented)
		return
	}
	session := sessionFrom(r)
	if session == nil {
		http.Error(w, "not signed in", http.StatusUnauthorized)
		return
	}
	ceremony, ok := s.takeChallenge(r, ceremonyRegister, session.TokenHash)
	if !ok {
		http.Error(w, "passkey registration expired", http.StatusBadRequest)
		return
	}
	user, err := s.loadWebAuthnUser(r.Context())
	if err != nil {
		s.log.Error("load passkeys", "err", err)
		http.Error(w, "could not load passkeys", http.StatusInternalServerError)
		return
	}
	credential, err := s.webauthn.FinishRegistration(user, ceremony.data, r)
	if err != nil {
		s.log.Warn("finish passkey registration failed", "err", err)
		http.Error(w, "passkey registration failed", http.StatusBadRequest)
		return
	}
	raw, err := json.Marshal(credential)
	if err != nil {
		http.Error(w, "could not store passkey", http.StatusInternalServerError)
		return
	}
	if err := s.store.AddPasskey(r.Context(), credential.ID, ceremony.name, string(raw), int64(credential.Authenticator.SignCount)); err != nil {
		s.log.Error("store passkey", "err", err)
		http.Error(w, "could not store passkey", http.StatusInternalServerError)
		return
	}
	s.clearCookie(w, r, challengeCookieName)
	s.audit(r.Context(), r, "passkey.add", "name="+ceremony.name)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) beginPasskeyLogin(w http.ResponseWriter, r *http.Request) {
	if s.webauthn == nil {
		http.Error(w, "passkeys are not configured", http.StatusNotImplemented)
		return
	}
	count, err := s.store.CountPasskeys(r.Context())
	if err != nil || count == 0 {
		http.Error(w, "no passkeys registered", http.StatusConflict)
		return
	}
	peer := peerIP(r.RemoteAddr)
	if !s.loginLimiter.allowed(peer) {
		http.Error(w, "too many attempts", http.StatusTooManyRequests)
		return
	}
	options, sessionData, err := s.webauthn.BeginDiscoverableLogin()
	if err != nil {
		s.log.Error("begin passkey login", "err", err)
		http.Error(w, "could not start passkey login", http.StatusInternalServerError)
		return
	}
	id := s.challenges.put(ceremonyLogin, "", "", *sessionData)
	s.setChallengeCookie(w, r, id)
	writeJSON(w, http.StatusOK, options)
}

func (s *Server) finishPasskeyLogin(w http.ResponseWriter, r *http.Request) {
	if s.webauthn == nil {
		http.Error(w, "passkeys are not configured", http.StatusNotImplemented)
		return
	}
	peer := peerIP(r.RemoteAddr)
	if !s.loginLimiter.allowed(peer) {
		http.Error(w, "too many attempts", http.StatusTooManyRequests)
		return
	}
	ceremony, ok := s.takeChallenge(r, ceremonyLogin, "")
	if !ok {
		http.Error(w, "passkey login expired", http.StatusBadRequest)
		return
	}
	user, err := s.loadWebAuthnUser(r.Context())
	if err != nil {
		http.Error(w, "could not load passkeys", http.StatusInternalServerError)
		return
	}
	_, credential, err := s.webauthn.FinishPasskeyLogin(func(rawID, userHandle []byte) (webauthn.User, error) {
		return user, nil
	}, ceremony.data, r)
	if err != nil {
		s.loginLimiter.fail(peer)
		s.log.Warn("passkey login failed", "peer", peer, "err", err)
		http.Error(w, "passkey login failed", http.StatusUnauthorized)
		return
	}
	if credential != nil {
		_ = s.store.UpdatePasskeyUsage(r.Context(), credential.ID, int64(credential.Authenticator.SignCount))
	}
	s.loginLimiter.success(peer)
	session, err := s.createSession(w, r, s.cfg.AdminUser)
	if err != nil {
		s.log.Error("create admin session after passkey", "err", err)
		http.Error(w, "could not create session", http.StatusInternalServerError)
		return
	}
	s.clearCookie(w, r, challengeCookieName)
	s.audit(r.Context(), r, "admin.login.passkey", "session="+session.TokenHash[:12]+" ip="+peer)
	writeJSON(w, http.StatusOK, map[string]any{"redirect": "/"})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

// initLoginPage parses the standalone login template.
func (s *Server) initLoginPage() error {
	root, err := template.New("login").Funcs(templateFuncs()).ParseFS(webui.Templates, "templates/login.html")
	if err != nil {
		return fmt.Errorf("parse login template: %w", err)
	}
	page := root.Lookup("login.html")
	if page == nil {
		return fmt.Errorf("parse login template: template not found")
	}
	s.loginPage = page
	return nil
}

// trustedIdentity returns the OneGate-authenticated user when the request
// comes from an allowed proxy and carries the configured secret header.
func (s *Server) trustedIdentity(r *http.Request) (string, bool, error) {
	if s.cfg.AdminTrustedHeader == "" {
		return "", false, nil
	}
	peer, err := netip.ParseAddr(peerIP(r.RemoteAddr))
	if err != nil || !prefixContains(s.cfg.AdminTrustedCIDRs, peer.Unmap()) {
		return "", false, nil
	}
	user := strings.TrimSpace(r.Header.Get(s.cfg.AdminTrustedHeader))
	if user == "" {
		return "", false, nil
	}
	secret := r.Header.Get(s.cfg.AdminTrustedSecretHeader)
	if !constantTimeEqual(secret, s.cfg.AdminTrustedSecret) {
		return "", true, fmt.Errorf("trusted proxy secret mismatch")
	}
	if !s.trustedUserAllowed(user) {
		return "", true, fmt.Errorf("trusted proxy user %q is not allowed", user)
	}
	return user, true, nil
}

func (s *Server) trustedUserAllowed(user string) bool {
	for _, allowed := range s.cfg.AdminTrustedUsers {
		if strings.EqualFold(strings.TrimSpace(allowed), user) {
			return true
		}
	}
	return false
}

func prefixContains(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}
