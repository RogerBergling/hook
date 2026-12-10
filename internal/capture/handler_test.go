package capture

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RogerBergling/hook/internal/config"
	"github.com/RogerBergling/hook/internal/events"
	"github.com/RogerBergling/hook/internal/exclusions"
	"github.com/RogerBergling/hook/internal/model"
	"github.com/RogerBergling/hook/internal/store"
)

func testConfig(t *testing.T) config.Config {
	t.Helper()
	return config.Config{
		CaptureAddr:        ":0",
		AdminAddr:          ":0",
		DBPath:             filepath.Join(t.TempDir(), "hook.db"),
		AdminUser:          "admin",
		AdminPassword:      "test-password-123",
		AdminAllowedCIDRs:  nil,
		MaxBodyBytes:       1024,
		MaxHeaderBytes:     1 << 20,
		PreviewBytes:       256,
		SearchIndexBytes:   4096,
		CaptureStatus:      200,
		CaptureBody:        "ok\n",
		CaptureContentType: "text/plain; charset=utf-8",
		CaptureOptions:     204,
		AllowOverride:      false,
		CORSAllowOrigin:    "*",
		SessionGap:         30 * time.Minute,
	}
}

func newTestServer(t *testing.T, cfg config.Config) (*httptest.Server, *store.Store) {
	t.Helper()
	st, err := store.Open(cfg.DBPath, cfg.SessionGap)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	exclude, err := exclusions.New(context.Background(), st, cfg.ExcludeCIDRs, logger)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(cfg, st, logger, events.NewHub(), exclude, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	return ts, st
}

func TestCaptureAnything(t *testing.T) {
	cfg := testConfig(t)
	ts, st := newTestServer(t, cfg)
	req, _ := http.NewRequest("PATCH", ts.URL+"/onegate/acs?a=1&a=2", strings.NewReader(`{"user":"ada","token":"abc"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Custom", "one")
	req.Header.Set("X-Custom", "two")
	req.Header.Set("Cookie", "session=abc123; theme=dark")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("status = %d", res.StatusCode)
	}
	if res.Header.Get("X-Hook-Request-Id") == "" || res.Header.Get("X-Hook-Stored") != "true" {
		t.Fatalf("missing capture headers: %v", res.Header)
	}
	rows, total, err := st.ListRequests(context.Background(), model.Filter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(rows) != 1 {
		t.Fatalf("expected one stored request, got %d", total)
	}
	got, fields, err := st.GetRequest(context.Background(), rows[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Method != "PATCH" || got.Path != "/onegate/acs" || got.RawQuery != "a=1&a=2" {
		t.Fatalf("unexpected request: %+v", got)
	}
	if got.BodyText == "" || got.Parsed.JSON != true {
		t.Fatalf("body/JSON parsing failed: %q parsed=%+v", got.BodyText, got.Parsed)
	}
	if got.Parsed.Query[0].Name != "a" || got.Parsed.Query[1].Value != "2" {
		t.Fatalf("query order not preserved: %+v", got.Parsed.Query)
	}
	if len(got.Headers) < 2 {
		t.Fatalf("headers not captured: %+v", got.Headers)
	}
	if len(fields) == 0 {
		t.Fatalf("form fields not stored")
	}
	if len(got.Parsed.Cookies) != 2 || got.Parsed.Cookies[0].Name != "session" {
		t.Fatalf("cookies not captured: %+v", got.Parsed.Cookies)
	}
}

func TestBodyTruncation(t *testing.T) {
	cfg := testConfig(t)
	cfg.MaxBodyBytes = 10
	ts, st := newTestServer(t, cfg)
	res, err := http.Post(ts.URL+"/big", "text/plain", strings.NewReader("0123456789abcdefghij"))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	rows, _, err := st.ListRequests(context.Background(), model.Filter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := st.GetRequest(context.Background(), rows[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.BodySize != 10 || !got.BodyTruncated {
		t.Fatalf("expected truncated body, size=%d truncated=%t", got.BodySize, got.BodyTruncated)
	}
	if string(got.Body) != "0123456789" {
		t.Fatalf("unexpected body %q", got.Body)
	}
}

func TestResponseOverrides(t *testing.T) {
	cfg := testConfig(t)
	cfg.AllowOverride = true
	ts, _ := newTestServer(t, cfg)
	client := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	res, err := client.Get(ts.URL + "/redirect?__hook_status=302&__hook_location=/next")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 302 || res.Header.Get("Location") != "/next" {
		t.Fatalf("override failed: status=%d location=%q", res.StatusCode, res.Header.Get("Location"))
	}

	bad, err := client.Get(ts.URL + "/redirect?__hook_location=javascript:alert(1)")
	if err != nil {
		t.Fatal(err)
	}
	bad.Body.Close()
	if bad.StatusCode != 200 || bad.Header.Get("Location") != "" {
		t.Fatalf("unsafe redirect should be ignored, got status=%d location=%q", bad.StatusCode, bad.Header.Get("Location"))
	}

	xss, err := client.Get(ts.URL + "/x?__hook_content_type=text/html&__hook_body=%3Cscript%3Ealert(1)%3C/script%3E")
	if err != nil {
		t.Fatal(err)
	}
	xss.Body.Close()
	if strings.HasPrefix(xss.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("query override allowed HTML content type")
	}
}

func TestPublicPageAndHealth(t *testing.T) {
	cfg := testConfig(t)
	ts, _ := newTestServer(t, cfg)
	res, err := http.Get(ts.URL + "/_hook/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(body), "swallows everything") {
		t.Fatalf("public page failed: status=%d", res.StatusCode)
	}
	if !strings.Contains(string(body), "include_visible_cookies") || !strings.Contains(string(body), "data-browser-context-raw") || !strings.Contains(string(body), "browser-context.js") {
		t.Fatalf("public page is missing automatic browser context collection")
	}
	if strings.Contains(string(body), "browser-context-send") || strings.Contains(string(body), "What can this browser tell us") {
		t.Fatalf("public page still exposes the browser context UI")
	}
	if !strings.Contains(string(body), "login-form-inline") || !strings.Contains(string(body), `name="username"`) {
		t.Fatalf("public page is missing the login form")
	}
	if !strings.Contains(string(body), "client-audit-snippet") || !strings.Contains(string(body), "INCLUDE_RAW_COOKIES") {
		t.Fatalf("public page is missing the client audit snippet")
	}
	if !strings.Contains(string(body), "/_hook/static/admin-dashboard.png") {
		t.Fatalf("public page is missing the admin dashboard screenshot")
	}
	shot, err := http.Get(ts.URL + "/_hook/static/admin-dashboard.png")
	if err != nil {
		t.Fatal(err)
	}
	shot.Body.Close()
	if shot.StatusCode != 200 || shot.Header.Get("Content-Type") != "image/png" {
		t.Fatalf("dashboard screenshot failed: status=%d type=%q", shot.StatusCode, shot.Header.Get("Content-Type"))
	}
	if strings.Contains(string(body), "admin") && strings.Contains(string(body), "captured requests are visible") {
		// The page is allowed to explain privacy; just ensure it does not embed
		// an admin link or request data.
		if strings.Contains(string(body), `href="/requests`) {
			t.Fatalf("public page leaks admin links")
		}
	}
	health, err := http.Get(ts.URL + "/_hook/healthz")
	if err != nil {
		t.Fatal(err)
	}
	health.Body.Close()
	if health.StatusCode != 200 {
		t.Fatalf("health status=%d", health.StatusCode)
	}
}

func TestCookieAuditPageAndReport(t *testing.T) {
	cfg := testConfig(t)
	ts, st := newTestServer(t, cfg)

	res, err := http.Get(ts.URL + "/_hook/cookie-audit")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(body), "What can JavaScript read?") {
		t.Fatalf("cookie audit page failed: status=%d", res.StatusCode)
	}
	if !strings.Contains(string(body), "document.cookie") || !strings.Contains(string(body), "Raw values are not sent") {
		t.Fatalf("cookie audit page is missing the audit snippet/explanation")
	}

	report := `{"type":"cookie-exposure-audit","origin":"https://app.example.test","cookie_count":1,"cookies":[{"name":"JSESSIONID","length":32,"sha256":"abc","readable_by_js":true}]}`
	res, err = http.Post(ts.URL+"/cookie-audit/report", "application/json", strings.NewReader(report))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("cookie report status=%d", res.StatusCode)
	}
	rows, total, err := st.ListRequests(context.Background(), model.Filter{Tag: "cookie-audit", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(rows) != 1 {
		t.Fatalf("cookie report was not tagged: total=%d", total)
	}
}

func TestLoginTagged(t *testing.T) {
	cfg := testConfig(t)
	ts, st := newTestServer(t, cfg)
	res, err := http.PostForm(ts.URL+"/login", map[string][]string{
		"username": {"demo-user"},
		"password": {"demo-password"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("login status=%d", res.StatusCode)
	}
	rows, total, err := st.ListRequests(context.Background(), model.Filter{Tag: "login", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(rows) != 1 {
		t.Fatalf("login was not tagged: total=%d", total)
	}
	got, fields, err := st.GetRequest(context.Background(), rows[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Method != "POST" || got.Path != "/login" {
		t.Fatalf("unexpected login request: %+v", got)
	}
	found := map[string]bool{}
	for _, f := range fields {
		found[f.Name] = true
	}
	if !found["username"] || !found["password"] {
		t.Fatalf("login fields not parsed: %+v", fields)
	}
}

func TestBrowserContextReportTagged(t *testing.T) {
	cfg := testConfig(t)
	ts, st := newTestServer(t, cfg)
	report := `{"type":"browser-context","user_agent":"test","cookie_count":0,"cookie_names":[]}`
	res, err := http.Post(ts.URL+"/browser-context", "application/json", strings.NewReader(report))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("browser context report status=%d", res.StatusCode)
	}
	rows, total, err := st.ListRequests(context.Background(), model.Filter{Tag: "browser-context", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(rows) != 1 {
		t.Fatalf("browser context report was not tagged: total=%d", total)
	}
}

func TestClientAuditSnippetRawCookieSetting(t *testing.T) {
	cfg := testConfig(t)
	cfg.ClientAuditRawCookies = true
	ts, _ := newTestServer(t, cfg)
	req, _ := http.NewRequest("GET", ts.URL+"/", nil)
	req.Header.Set("Accept", "text/html")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if !strings.Contains(string(body), "const INCLUDE_RAW_COOKIES = true;") {
		t.Fatalf("raw cookie setting was not applied to the snippet")
	}
	if !strings.Contains(string(body), `data-browser-context-raw="true"`) {
		t.Fatalf("raw cookie setting was not applied to automatic collection")
	}
}

func TestPublicStaticAssetsHaveNoDocumentCSP(t *testing.T) {
	cfg := testConfig(t)
	ts, _ := newTestServer(t, cfg)
	res, err := http.Get(ts.URL + "/_hook/static/public.js")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 || res.Header.Get("Content-Security-Policy") != "" {
		t.Fatalf("public static asset status=%d csp=%q", res.StatusCode, res.Header.Get("Content-Security-Policy"))
	}
}

func TestRootLandingIsCaptured(t *testing.T) {
	cfg := testConfig(t)
	ts, st := newTestServer(t, cfg)

	// A browser-like root navigation gets the guide and is still stored.
	req, _ := http.NewRequest("GET", ts.URL+"/", nil)
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(body), "swallows everything") {
		t.Fatalf("root landing failed: status=%d", res.StatusCode)
	}
	if res.Header.Get("X-Hook-Stored") != "true" {
		t.Fatalf("landing request was not stored")
	}

	// A callback with a query string is a capture, even for a browser.
	req, _ = http.NewRequest("GET", ts.URL+"/?code=abc", nil)
	req.Header.Set("Accept", "text/html")
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || string(body) != "ok\n" {
		t.Fatalf("root callback response = %d %q", res.StatusCode, body)
	}

	// A webhook/non-browser root GET is captured and gets the configured response.
	req, _ = http.NewRequest("GET", ts.URL+"/", nil)
	req.Header.Set("Accept", "*/*")
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || string(body) != "ok\n" {
		t.Fatalf("root capture response = %d %q", res.StatusCode, body)
	}

	// A root POST is captured normally.
	res, err = http.Post(ts.URL+"/", "application/json", strings.NewReader(`{"root":true}`))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("root POST status=%d", res.StatusCode)
	}

	rows, total, err := st.ListRequests(context.Background(), model.Filter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if total != 4 || len(rows) != 4 {
		t.Fatalf("expected 4 stored root requests, got %d", total)
	}
}

func TestExcludedIPNotStored(t *testing.T) {
	cfg := testConfig(t)
	cfg.ExcludeCIDRs = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	ts, st := newTestServer(t, cfg)
	res, err := http.Get(ts.URL + "/monitoring")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 || res.Header.Get("X-Hook-Excluded") != "true" || res.Header.Get("X-Hook-Stored") != "false" {
		t.Fatalf("unexpected excluded response: status=%d headers=%v", res.StatusCode, res.Header)
	}
	if res.Header.Get("X-Hook-Request-Id") != "" {
		t.Fatalf("excluded response should not expose a request ID")
	}
	if _, total, err := st.ListRequests(context.Background(), model.Filter{Limit: 10}); err != nil || total != 0 {
		t.Fatalf("excluded request was stored: total=%d err=%v", total, err)
	}
}

func TestExcludedResolvedProxyIP(t *testing.T) {
	cfg := testConfig(t)
	cfg.TrustProxy = true
	cfg.TrustedProxyCIDRs = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	cfg.ExcludeCIDRs = []netip.Prefix{netip.MustParsePrefix("203.0.113.9/32")}
	ts, st := newTestServer(t, cfg)

	req, _ := http.NewRequest("GET", ts.URL+"/monitor", nil)
	req.Header.Set("X-Forwarded-For", "203.0.113.9, 127.0.0.1")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.Header.Get("X-Hook-Excluded") != "true" {
		t.Fatalf("resolved excluded IP not detected: %v", res.Header)
	}

	req, _ = http.NewRequest("GET", ts.URL+"/real", nil)
	req.Header.Set("X-Forwarded-For", "198.51.100.20, 127.0.0.1")
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	rows, total, err := st.ListRequests(context.Background(), model.Filter{Limit: 10})
	if err != nil || total != 1 || len(rows) != 1 || rows[0].ClientIP != "198.51.100.20" {
		t.Fatalf("non-excluded request missing: total=%d rows=%+v err=%v", total, rows, err)
	}
}
