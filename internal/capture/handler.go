// Package capture implements the public "swallow everything" HTTP endpoint and
// the small public landing page.
package capture

import (
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/RogerBergling/hook/internal/config"
	"github.com/RogerBergling/hook/internal/events"
	"github.com/RogerBergling/hook/internal/exclusions"
	"github.com/RogerBergling/hook/internal/id"
	"github.com/RogerBergling/hook/internal/model"
	"github.com/RogerBergling/hook/internal/notify"
	"github.com/RogerBergling/hook/internal/store"
	"github.com/RogerBergling/hook/internal/webui"
)

// Server routes the public capture handler and the reserved /_hook namespace.
type Server struct {
	cfg       config.Config
	store     *store.Store
	log       *slog.Logger
	hub       *events.Hub
	exclude   *exclusions.Manager
	notifier  notify.Notifier
	version   string
	page      *template.Template
	auditPage *template.Template
	static    http.Handler
	publicMux *http.ServeMux
}

// New creates the public capture server.
func New(cfg config.Config, st *store.Store, log *slog.Logger, hub *events.Hub, exclude *exclusions.Manager, notifier notify.Notifier, version string) (*Server, error) {
	page, err := template.ParseFS(webui.Public, "public/index.html")
	if err != nil {
		return nil, fmt.Errorf("parse public page: %w", err)
	}
	auditPage, err := template.ParseFS(webui.Public, "public/cookie-audit.html")
	if err != nil {
		return nil, fmt.Errorf("parse cookie audit page: %w", err)
	}
	staticFS, err := fs.Sub(webui.Public, "public")
	if err != nil {
		return nil, fmt.Errorf("public assets: %w", err)
	}
	s := &Server{
		cfg:       cfg,
		store:     st,
		log:       log,
		hub:       hub,
		exclude:   exclude,
		notifier:  notifier,
		version:   version,
		page:      page,
		auditPage: auditPage,
		static:    http.StripPrefix("/_hook/static/", http.FileServer(http.FS(staticFS))),
	}
	s.publicMux = http.NewServeMux()
	s.publicMux.HandleFunc("GET /_hook", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/_hook/", http.StatusMovedPermanently)
	})
	s.publicMux.HandleFunc("GET /_hook/{$}", s.servePage)
	s.publicMux.HandleFunc("GET /_hook/healthz", s.serveHealth)
	s.publicMux.HandleFunc("GET /_hook/cookie-audit", s.serveCookieAudit)
	s.publicMux.Handle("GET /_hook/static/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setPublicHeaders(w)
		w.Header().Del("Content-Security-Policy")
		// Always revalidate public JS/CSS so an old browser-context.js cannot
		// keep a previous manual-only version after an image update.
		w.Header().Set("Cache-Control", "no-cache, must-revalidate")
		s.static.ServeHTTP(w, r)
	}))
	return s, nil
}

// ServeHTTP is the outer handler for the capture port.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if wantsLandingPage(r) {
		// A browser opening the root gets the public guide. The request itself
		// is still stored first, and only query-free GET navigations qualify;
		// SSO callbacks, webhooks, and every other method remain captures.
		s.capture(w, r, true)
		return
	}
	if r.URL.Path == "/_hook" || strings.HasPrefix(r.URL.Path, "/_hook/") {
		s.publicMux.ServeHTTP(w, r)
		return
	}
	s.capture(w, r, false)
}

func wantsLandingPage(r *http.Request) bool {
	if r.Method != http.MethodGet || r.URL.Path != "/" || r.URL.RawQuery != "" {
		return false
	}
	return strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html")
}

func (s *Server) capture(w http.ResponseWriter, r *http.Request, landing bool) {
	start := time.Now()
	uid := id.New(12)
	response := s.responseSpec(r)
	if landing {
		response = responseSpec{status: http.StatusOK, contentType: "text/html; charset=utf-8"}
	}

	setCaptureHeaders(w)
	s.applyCORS(w, r)
	if requested := r.Header.Get("Access-Control-Request-Headers"); requested != "" {
		w.Header().Set("Access-Control-Allow-Headers", requested)
	}
	w.Header().Set("X-Hook-Request-Id", uid)
	w.Header().Set("Access-Control-Expose-Headers", "X-Hook-Request-Id, X-Hook-Stored, X-Hook-Excluded")

	clientIP, remoteIP, remotePort, scheme, host := ResolveClient(r, s.cfg.TrustProxy, s.cfg.TrustedProxyCIDRs)
	if s.excludedClient(clientIP) {
		// Drain only a bounded amount so a monitoring POST cannot hold the
		// connection indefinitely; close it afterward if more remains.
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
		r.Close = true
		w.Header().Del("X-Hook-Request-Id")
		w.Header().Set("X-Hook-Stored", "false")
		w.Header().Set("X-Hook-Excluded", "true")
		s.log.Debug("capture excluded by IP", "client_ip", clientIP, "method", r.Method, "path", r.URL.Path)
		if landing {
			s.servePage(w, r)
			return
		}
		writeResponse(w, r, s.responseSpec(r))
		return
	}
	raw, truncated, readErr := ReadBody(r, s.cfg.MaxBodyBytes)
	if truncated {
		r.Close = true
	}

	decoded, decodedTruncated, decodeErr := DecodeBody(raw, r.Header.Get("Content-Encoding"), s.cfg.MaxBodyBytes)
	bodyText := TextBody(decoded, r.Header.Get("Content-Type"), strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data"))
	parsed, fields := ParseBody(r, decoded)
	parsed.BodyDecoded = r.Header.Get("Content-Encoding") != "" && r.Header.Get("Content-Encoding") != "identity"
	parsed.DecodeError = decodeErr
	parsedJSON, err := json.Marshal(parsed)
	if err != nil {
		parsedJSON = []byte("{}")
	}
	headers, headersJSON := BuildHeaders(r)
	tlsInfo, tlsJSON := TLSDetails(r)
	searchText := BuildSearchText(r, clientIP, remoteIP, scheme, host, headers, fields, bodyText, s.cfg.SearchIndexBytes)

	var errs []string
	if readErr != nil {
		errs = append(errs, "read body: "+readErr.Error())
	}
	if truncated {
		errs = append(errs, fmt.Sprintf("body truncated at %d bytes", s.cfg.MaxBodyBytes))
	}
	if decodedTruncated {
		errs = append(errs, fmt.Sprintf("decoded body truncated at %d bytes", s.cfg.MaxBodyBytes))
	}
	if decodeErr != "" {
		errs = append(errs, decodeErr)
	}

	req := &model.Request{
		UID:              uid,
		ReceivedAt:       start.UTC(),
		ReceivedUnix:     start.UnixMilli(),
		RemoteAddr:       remoteIP,
		ClientIP:         clientIP,
		RemotePort:       remotePort,
		Method:           r.Method,
		Scheme:           scheme,
		Host:             host,
		Path:             r.URL.Path,
		RawQuery:         r.URL.RawQuery,
		HTTPVersion:      r.Proto,
		HeadersJSON:      headersJSON,
		Headers:          headers,
		ContentType:      r.Header.Get("Content-Type"),
		ContentLength:    r.ContentLength,
		TransferEncoding: strings.Join(r.TransferEncoding, ", "),
		Body:             raw,
		BodySize:         int64(len(raw)),
		BodyTruncated:    truncated,
		BodySHA256:       HashBody(raw),
		BodyText:         bodyText,
		BodyEncoding:     r.Header.Get("Content-Encoding"),
		ParsedJSON:       string(parsedJSON),
		Parsed:           parsed,
		UserAgent:        r.UserAgent(),
		Referer:          r.Referer(),
		TLSJSON:          tlsJSON,
		TLS:              tlsInfo,
		Status:           response.status,
		SessionID:        "",
		SearchText:       searchText,
		Error:            strings.Join(errs, "; "),
	}
	if r.Method == http.MethodPost {
		switch r.URL.Path {
		case "/cookie-audit/report":
			req.Tags = "cookie-audit"
		case "/browser-context":
			req.Tags = "browser-context"
		case "/login":
			req.Tags = "login"
		}
	}
	req.DurationMS = time.Since(start).Milliseconds()

	// Persist even if the client disconnects. Losing a captured request because
	// a browser navigated away would defeat the purpose of this service.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
	defer cancel()
	if err := s.store.InsertRequest(ctx, req, fields); err != nil {
		s.log.Error("store captured request", "uid", uid, "err", err)
		w.Header().Set("X-Hook-Stored", "false")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte("hook: storage error\n"))
		}
		return
	}
	w.Header().Set("X-Hook-Stored", "true")

	s.log.Info("capture",
		"uid", uid, "id", req.ID, "client_ip", clientIP, "remote", remoteIP,
		"method", r.Method, "host", host, "path", r.URL.Path,
		"status", response.status, "body_bytes", req.BodySize,
		"truncated", truncated, "duration_ms", req.DurationMS, "session", req.SessionID)

	s.hub.Publish(events.Event{
		Type:       "request",
		ID:         req.ID,
		UID:        req.UID,
		ReceivedAt: req.ReceivedAt,
		ClientIP:   req.ClientIP,
		Method:     req.Method,
		Host:       req.Host,
		Path:       req.Path,
		Status:     req.Status,
		BodySize:   req.BodySize,
		SessionID:  req.SessionID,
	})
	if s.notifier != nil {
		s.notifier.Notify(req)
	}

	if landing {
		s.servePage(w, r)
		return
	}
	writeResponse(w, r, response)
}

type responseSpec struct {
	status      int
	body        string
	contentType string
	location    string
}

func (s *Server) responseSpec(r *http.Request) responseSpec {
	status := s.cfg.CaptureStatus
	body := s.cfg.CaptureBody
	contentType := s.cfg.CaptureContentType
	location := s.cfg.CaptureLocation
	if r.Method == http.MethodOptions {
		status = s.cfg.CaptureOptions
		body = ""
	}
	if s.cfg.AllowOverride {
		q := r.URL.Query()
		if v := q.Get("__hook_status"); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n >= 200 && n <= 599 {
				status = n
			}
		}
		if v := q.Get("__hook_body"); v != "" {
			if len(v) > 64<<10 {
				v = v[:64<<10]
			}
			body = v
		}
		if v := q.Get("__hook_content_type"); v != "" && !strings.ContainsAny(v, "\r\n") && safeOverrideContentType(v) {
			contentType = v
		}
		if v := q.Get("__hook_location"); v != "" && !strings.ContainsAny(v, "\r\n") && safeLocation(v) {
			location = v
			if q.Get("__hook_status") == "" {
				status = http.StatusFound
			}
		}
	}
	if status == http.StatusNoContent || status == http.StatusNotModified {
		body = ""
	}
	return responseSpec{status: status, body: body, contentType: contentType, location: location}
}

func safeLocation(raw string) bool {
	if raw == "" || strings.ContainsAny(raw, "\\\r\n\t") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if u.IsAbs() {
		return (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
	}
	return strings.HasPrefix(raw, "/") && !strings.HasPrefix(raw, "//")
}

// safeOverrideContentType prevents the query-controlled response from becoming
// a reflected-XSS primitive. Operators can still set an arbitrary default via
// CAPTURE_CONTENT_TYPE in the environment.
func safeOverrideContentType(v string) bool {
	ct := strings.ToLower(strings.TrimSpace(strings.Split(v, ";")[0]))
	switch ct {
	case "text/plain", "application/json", "text/json", "application/xml", "text/xml",
		"application/x-www-form-urlencoded", "text/csv", "application/octet-stream":
		return true
	default:
		return false
	}
}

func writeResponse(w http.ResponseWriter, r *http.Request, spec responseSpec) {
	if spec.location != "" {
		w.Header().Set("Location", spec.location)
	}
	if spec.contentType != "" && spec.status != http.StatusNoContent && spec.status != http.StatusNotModified {
		w.Header().Set("Content-Type", spec.contentType)
	}
	w.WriteHeader(spec.status)
	if r.Method == http.MethodHead || spec.status == http.StatusNoContent || spec.status == http.StatusNotModified || spec.body == "" {
		return
	}
	_, _ = w.Write([]byte(spec.body))
}

func setCaptureHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS, TRACE, CONNECT")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Requested-With, *")
	w.Header().Set("Access-Control-Max-Age", "600")
}

func (s *Server) excludedClient(ip string) bool {
	return s.exclude != nil && s.exclude.Excluded(ip)
}

func (s *Server) applyCORS(w http.ResponseWriter, r *http.Request) {
	configOrigin := strings.TrimSpace(s.cfg.CORSAllowOrigin)
	if configOrigin == "" {
		return
	}
	origin := r.Header.Get("Origin")
	if configOrigin == "*" {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		return
	}
	for _, allowed := range strings.Split(configOrigin, ",") {
		if strings.TrimSpace(allowed) == origin && origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			return
		}
	}
}

func (s *Server) servePage(w http.ResponseWriter, r *http.Request) {
	setPublicHeaders(w)
	baseURL := s.publicBaseURL(r)
	snippet := strings.ReplaceAll(clientAuditSnippet, "__ENDPOINT__", baseURL+"/browser-context")
	if s.cfg.ClientAuditRawCookies {
		snippet = strings.Replace(snippet, "const INCLUDE_RAW_COOKIES = false;", "const INCLUDE_RAW_COOKIES = true;", 1)
	}
	data := struct {
		BaseURL          string
		Version          string
		Year             int
		ClientSnippet    string
		ClientRawCookies bool
	}{
		BaseURL:          baseURL,
		Version:          s.version,
		Year:             time.Now().Year(),
		ClientSnippet:    snippet,
		ClientRawCookies: s.cfg.ClientAuditRawCookies,
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := s.page.Execute(w, data); err != nil {
		s.log.Error("render public page", "err", err)
	}
}

func (s *Server) serveHealth(w http.ResponseWriter, r *http.Request) {
	setPublicHeaders(w)
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("ok\n"))
}

func setPublicHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
}
