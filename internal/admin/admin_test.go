package admin

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/RogerBergling/hook/internal/config"
	"github.com/RogerBergling/hook/internal/events"
	"github.com/RogerBergling/hook/internal/exclusions"
	"github.com/RogerBergling/hook/internal/id"
	"github.com/RogerBergling/hook/internal/model"
	"github.com/RogerBergling/hook/internal/store"
)

const testAdminPassword = "test-password-123"

func adminTestConfig(t *testing.T) config.Config {
	t.Helper()
	return config.Config{
		CaptureAddr:       ":0",
		AdminAddr:         ":0",
		DBPath:            filepath.Join(t.TempDir(), "hook.db"),
		AdminUser:         "admin",
		AdminPassword:     testAdminPassword,
		AdminAllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		AdminSessionTTL:   time.Hour,
		AdminCookieSecure: "false",
		LoginMaxFailures:  100,
		LoginWindow:       time.Minute,
		MaxAdminBodyBytes: 1 << 20,
		PreviewBytes:      256,
		SessionGap:        30 * time.Minute,
		RetentionDays:     30,
		MaxDBBytes:        1 << 30,
		WebAuthnRPName:    "hook admin test",
	}
}

func newAdminTestServer(t *testing.T, cfg config.Config) (*httptest.Server, *store.Store) {
	t.Helper()
	ts, st, _ := newAdminTestServerWithApp(t, cfg)
	return ts, st
}

func newAdminTestServerWithApp(t *testing.T, cfg config.Config) (*httptest.Server, *store.Store, *Server) {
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
	srv, err := New(cfg, st, logger, events.NewHub(), exclude, "test")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, st, srv
}

func insertAdminTestRequest(t *testing.T, st *store.Store, body string) *model.Request {
	t.Helper()
	now := time.Now().UTC()
	r := &model.Request{
		UID:           id.New(12),
		ReceivedAt:    now,
		ReceivedUnix:  now.UnixMilli(),
		RemoteAddr:    "198.51.100.1",
		ClientIP:      "198.51.100.1",
		Method:        "POST",
		Scheme:        "https",
		Host:          "hook.test",
		Path:          "/login",
		HTTPVersion:   "HTTP/1.1",
		HeadersJSON:   `[{"name":"Content-Type","value":"text/plain"}]`,
		Headers:       []model.Header{{Name: "Content-Type", Value: "text/plain"}},
		ContentType:   "text/plain",
		ContentLength: int64(len(body)),
		Body:          []byte(body),
		BodySize:      int64(len(body)),
		BodyText:      body,
		ParsedJSON:    `{}`,
		UserAgent:     "test-agent",
		Status:        200,
		SearchText:    "POST /login " + body,
	}
	if err := st.InsertRequest(context.Background(), r, nil); err != nil {
		t.Fatal(err)
	}
	return r
}

func newClient() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

func login(t *testing.T, client *http.Client, baseURL string) {
	t.Helper()
	res, err := client.Get(baseURL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("login page status=%d", res.StatusCode)
	}
	m := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(string(body))
	if len(m) != 2 {
		t.Fatalf("login csrf not found")
	}
	form := url.Values{
		"csrf":     {m[1]},
		"username": {"admin"},
		"password": {testAdminPassword},
		"next":     {"/"},
	}
	res, err = client.PostForm(baseURL+"/login", form)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("login status=%d location=%q", res.StatusCode, res.Header.Get("Location"))
	}
}

func csrfFromDashboard(t *testing.T, client *http.Client, baseURL string) string {
	t.Helper()
	res, err := client.Get(baseURL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("dashboard status=%d", res.StatusCode)
	}
	m := regexp.MustCompile(`name="csrf-token" content="([^"]+)"`).FindStringSubmatch(string(body))
	if len(m) != 2 {
		t.Fatalf("session csrf not found")
	}
	return m[1]
}

func TestAdminAuthAndCSRF(t *testing.T) {
	cfg := adminTestConfig(t)
	ts, st := newAdminTestServer(t, cfg)
	r := insertAdminTestRequest(t, st, "hello")

	client := newClient()
	res, err := client.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(res.Header.Get("Location"), "/login") {
		t.Fatalf("unauthenticated dashboard status=%d location=%q", res.StatusCode, res.Header.Get("Location"))
	}

	// Wrong password is rejected without creating a session.
	loginPage, _ := client.Get(ts.URL + "/login")
	loginBody, _ := io.ReadAll(loginPage.Body)
	loginPage.Body.Close()
	m := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(string(loginBody))
	bad, err := client.PostForm(ts.URL+"/login", url.Values{
		"csrf": {m[1]}, "username": {"admin"}, "password": {"wrong-password"}, "next": {"/"},
	})
	if err != nil {
		t.Fatal(err)
	}
	bad.Body.Close()
	if bad.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password status=%d", bad.StatusCode)
	}

	login(t, client, ts.URL)
	csrf := csrfFromDashboard(t, client, ts.URL)

	// Missing CSRF is rejected.
	req, _ := http.NewRequest("POST", ts.URL+"/requests/"+strconv.FormatInt(r.ID, 10)+"/star", strings.NewReader("starred=1"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, _ = client.Do(req)
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("missing CSRF status=%d", res.StatusCode)
	}

	// Valid CSRF succeeds.
	req, _ = http.NewRequest("POST", ts.URL+"/requests/"+strconv.FormatInt(r.ID, 10)+"/star", strings.NewReader("csrf="+csrf+"&starred=1&return_to=/requests/"+strconv.FormatInt(r.ID, 10)))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, _ = client.Do(req)
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("valid CSRF status=%d", res.StatusCode)
	}
	got, _, err := st.GetRequest(context.Background(), r.ID)
	if err != nil || !got.Starred {
		t.Fatalf("star not saved: %+v err=%v", got, err)
	}

	// Logout removes the session.
	res, err = client.PostForm(ts.URL+"/logout", url.Values{"csrf": {csrf}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("logout status=%d", res.StatusCode)
	}
	res, _ = client.Get(ts.URL + "/")
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("session survived logout: %d", res.StatusCode)
	}
}

func TestAdminStaticAssetsHaveNoDocumentCSP(t *testing.T) {
	cfg := adminTestConfig(t)
	ts, _ := newAdminTestServer(t, cfg)
	res, err := http.Get(ts.URL + "/static/passkeys.js")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 || res.Header.Get("Content-Security-Policy") != "" {
		t.Fatalf("static asset status=%d csp=%q", res.StatusCode, res.Header.Get("Content-Security-Policy"))
	}
}

func TestAdminCIDRAllowlist(t *testing.T) {
	cfg := adminTestConfig(t)
	cfg.AdminAllowedCIDRs = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	ts, _ := newAdminTestServer(t, cfg)
	res, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatalf("expected 403 from CIDR allowlist, got %d", res.StatusCode)
	}
}

func TestAdminEscapesCapturedXSS(t *testing.T) {
	cfg := adminTestConfig(t)
	ts, st := newAdminTestServer(t, cfg)
	r := insertAdminTestRequest(t, st, `<script>alert("xss")</script>`)
	client := newClient()
	login(t, client, ts.URL)
	res, err := client.Get(ts.URL + "/requests/" + strconv.FormatInt(r.ID, 10))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if strings.Contains(string(body), `<script>alert("xss")</script>`) {
		t.Fatalf("captured script was rendered unescaped")
	}
	if !strings.Contains(string(body), "&lt;script&gt;") {
		t.Fatalf("escaped payload not present in detail page")
	}
}

func TestLoginPageAndSecurityPage(t *testing.T) {
	cfg := adminTestConfig(t)
	ts, _ := newAdminTestServer(t, cfg)
	client := newClient()
	res, err := client.Get(ts.URL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(body), "Welcome back") {
		t.Fatalf("login page failed: status=%d", res.StatusCode)
	}
	login(t, client, ts.URL)
	sec, err := client.Get(ts.URL + "/security")
	if err != nil {
		t.Fatal(err)
	}
	secBody, _ := io.ReadAll(sec.Body)
	sec.Body.Close()
	if sec.StatusCode != 200 || !strings.Contains(string(secBody), "Passkeys") {
		t.Fatalf("security page failed: status=%d", sec.StatusCode)
	}
	help, err := client.Get(ts.URL + "/help")
	if err != nil {
		t.Fatal(err)
	}
	helpBody, _ := io.ReadAll(help.Body)
	help.Body.Close()
	if help.StatusCode != 200 || !strings.Contains(string(helpBody), "excluded IPs") {
		t.Fatalf("help page failed: status=%d", help.StatusCode)
	}
}

func TestCookieSecurityAnalyzer(t *testing.T) {
	findings, errs := analyzeSetCookieHeaders("Set-Cookie: JSESSIONID=abc; Path=/; SameSite=None\nSet-Cookie: theme=dark; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=31536000")
	if len(errs) != 0 || len(findings) != 2 {
		t.Fatalf("findings=%d errs=%v", len(findings), errs)
	}
	if findings[0].Severity != "high" || findings[0].HTTPOnly || findings[0].Secure {
		t.Fatalf("unexpected first finding: %+v", findings[0])
	}
	if findings[1].Severity == "ok" {
		t.Fatalf("long-lived cookie should have a warning: %+v", findings[1])
	}
	bad, _ := analyzeSetCookieHeaders("not a cookie")
	if len(bad) != 0 {
		t.Fatalf("invalid header parsed unexpectedly: %+v", bad)
	}
}

func TestCookieSecurityPage(t *testing.T) {
	cfg := adminTestConfig(t)
	ts, _ := newAdminTestServer(t, cfg)
	client := newClient()
	login(t, client, ts.URL)
	csrf := csrfFromDashboard(t, client, ts.URL)
	res, err := client.PostForm(ts.URL+"/cookie-security", url.Values{
		"csrf":      {csrf},
		"setcookie": {"Set-Cookie: sessionid=abc; Path=/; SameSite=None"},
	})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("cookie security status=%d", res.StatusCode)
	}
	if !strings.Contains(string(body), "Missing HttpOnly") || !strings.Contains(string(body), "Missing Secure") {
		t.Fatalf("analyzer did not report insecure flags")
	}
}

func TestExclusionsPage(t *testing.T) {
	cfg := adminTestConfig(t)
	ts, st := newAdminTestServer(t, cfg)
	client := newClient()
	login(t, client, ts.URL)
	csrf := csrfFromDashboard(t, client, ts.URL)

	res, err := client.PostForm(ts.URL+"/exclusions", url.Values{
		"csrf": {csrf}, "cidr": {"192.0.2.55"}, "note": {"monitoring"}, "return_to": {"/exclusions"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("add exclusion status=%d", res.StatusCode)
	}
	entries, err := st.ListExcludedIPs(context.Background())
	if err != nil || len(entries) != 1 || entries[0].CIDR != "192.0.2.55/32" {
		t.Fatalf("exclusion not stored: %+v err=%v", entries, err)
	}
	page, err := client.Get(ts.URL + "/exclusions")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(page.Body)
	page.Body.Close()
	if page.StatusCode != 200 || !strings.Contains(string(body), "192.0.2.55/32") {
		t.Fatalf("exclusion missing from page: status=%d", page.StatusCode)
	}
	res, err = client.PostForm(ts.URL+"/exclusions/"+strconv.FormatInt(entries[0].ID, 10)+"/delete", url.Values{
		"csrf": {csrf}, "return_to": {"/exclusions"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("delete exclusion status=%d", res.StatusCode)
	}
	if entries, _ := st.ListExcludedIPs(context.Background()); len(entries) != 0 {
		t.Fatalf("exclusion not deleted: %+v", entries)
	}
}

func TestTrustedProxyAuth(t *testing.T) {
	cfg := adminTestConfig(t)
	cfg.AdminTrustedHeader = "X-OneGate-User"
	cfg.AdminTrustedSecretHeader = "X-Hook-Proxy-Secret"
	cfg.AdminTrustedSecret = "trusted-proxy-secret-123456789"
	cfg.AdminTrustedUsers = []string{"roger@bergling.net"}
	cfg.AdminTrustedCIDRs = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	ts, _ := newAdminTestServer(t, cfg)
	client := newClient()

	req, _ := http.NewRequest("GET", ts.URL+"/", nil)
	req.Header.Set("X-OneGate-User", "roger@bergling.net")
	req.Header.Set("X-Hook-Proxy-Secret", "trusted-proxy-secret-123456789")
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(body), "Everything that hit the hole") {
		t.Fatalf("trusted dashboard failed: status=%d", res.StatusCode)
	}
	if strings.Contains(string(body), "sign out") {
		t.Fatalf("trusted dashboard should not offer hook sign out")
	}
	if len(client.Jar.Cookies(mustURL(t, ts.URL))) == 0 {
		t.Fatalf("trusted auth did not create a session cookie")
	}

	req, _ = http.NewRequest("GET", ts.URL+"/sessions", nil)
	req.Header.Set("X-OneGate-User", "roger@bergling.net")
	req.Header.Set("X-Hook-Proxy-Secret", "trusted-proxy-secret-123456789")
	res, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("trusted sessions failed: status=%d", res.StatusCode)
	}

	req, _ = http.NewRequest("GET", ts.URL+"/login", nil)
	req.Header.Set("X-OneGate-User", "roger@bergling.net")
	req.Header.Set("X-Hook-Proxy-Secret", "trusted-proxy-secret-123456789")
	res, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
		t.Fatalf("trusted login should redirect: status=%d location=%q", res.StatusCode, res.Header.Get("Location"))
	}

	req, _ = http.NewRequest("GET", ts.URL+"/", nil)
	req.Header.Set("X-OneGate-User", "roger@bergling.net")
	req.Header.Set("X-Hook-Proxy-Secret", "wrong-secret")
	res, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("bad trusted secret status=%d", res.StatusCode)
	}

	req, _ = http.NewRequest("GET", ts.URL+"/", nil)
	req.Header.Set("X-OneGate-User", "other@example.test")
	req.Header.Set("X-Hook-Proxy-Secret", "trusted-proxy-secret-123456789")
	res, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("unlisted trusted user status=%d", res.StatusCode)
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestTrustedProxyWithoutHeadersUsesLogin(t *testing.T) {
	cfg := adminTestConfig(t)
	cfg.AdminTrustedHeader = "X-OneGate-User"
	cfg.AdminTrustedSecretHeader = "X-Hook-Proxy-Secret"
	cfg.AdminTrustedSecret = "trusted-proxy-secret-123456789"
	cfg.AdminTrustedUsers = []string{"roger@bergling.net"}
	cfg.AdminTrustedCIDRs = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	ts, _ := newAdminTestServer(t, cfg)
	client := newClient()
	res, err := client.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(res.Header.Get("Location"), "/login") {
		t.Fatalf("fallback login status=%d location=%q", res.StatusCode, res.Header.Get("Location"))
	}

	// A password session must still be able to sign out even when trusted
	// proxy support is configured.
	login(t, client, ts.URL)
	res, err = client.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(body), "sign out") {
		t.Fatalf("password dashboard status=%d missing sign out", res.StatusCode)
	}
}

func TestTrustedProxyRequiresTrustedPeer(t *testing.T) {
	cfg := adminTestConfig(t)
	cfg.AdminTrustedHeader = "X-OneGate-User"
	cfg.AdminTrustedSecretHeader = "X-Hook-Proxy-Secret"
	cfg.AdminTrustedSecret = "trusted-proxy-secret-123456789"
	cfg.AdminTrustedUsers = []string{"roger@bergling.net"}
	// The test client connects from 127.0.0.1, which is not in this prefix.
	cfg.AdminTrustedCIDRs = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	ts, _ := newAdminTestServer(t, cfg)
	client := newClient()

	req, _ := http.NewRequest("GET", ts.URL+"/", nil)
	req.Header.Set("X-OneGate-User", "roger@bergling.net")
	req.Header.Set("X-Hook-Proxy-Secret", "trusted-proxy-secret-123456789")
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(res.Header.Get("Location"), "/login") {
		t.Fatalf("untrusted peer status=%d location=%q", res.StatusCode, res.Header.Get("Location"))
	}
}

func TestTrustedProxyDoesNotReuseDifferentPasswordSession(t *testing.T) {
	cfg := adminTestConfig(t)
	cfg.AdminTrustedHeader = "X-OneGate-User"
	cfg.AdminTrustedSecretHeader = "X-Hook-Proxy-Secret"
	cfg.AdminTrustedSecret = "trusted-proxy-secret-123456789"
	cfg.AdminTrustedUsers = []string{"roger@bergling.net"}
	cfg.AdminTrustedCIDRs = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	ts, _ := newAdminTestServer(t, cfg)
	client := newClient()

	login(t, client, ts.URL)

	req, _ := http.NewRequest("GET", ts.URL+"/", nil)
	req.Header.Set("X-OneGate-User", "roger@bergling.net")
	req.Header.Set("X-Hook-Proxy-Secret", "trusted-proxy-secret-123456789")
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(body), "roger@bergling.net") {
		t.Fatalf("trusted identity not applied: status=%d", res.StatusCode)
	}
}

func TestAdminEventsPoll(t *testing.T) {
	cfg := adminTestConfig(t)
	ts, _, srv := newAdminTestServerWithApp(t, cfg)
	client := newClient()
	login(t, client, ts.URL)
	csrf := csrfFromDashboard(t, client, ts.URL)

	poll := func(query string) (*http.Response, []byte) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, "POST", ts.URL+"/events/poll"+query, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Hook-CSRF", csrf)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		return res, body
	}

	srv.hub.Publish(events.Event{
		Type:     "request",
		ID:       42,
		ClientIP: "198.51.100.1",
		Method:   "GET",
		Path:     "/poll",
	})

	// The first poll only establishes a cursor; it must not replay old events.
	res, body := poll("")
	if res.StatusCode != http.StatusNoContent || res.Header.Get("X-Hook-Event-ID") != "42" || len(body) != 0 {
		t.Fatalf("baseline poll status=%d cursor=%q body=%s", res.StatusCode, res.Header.Get("X-Hook-Event-ID"), body)
	}

	res, body = poll("?after=0")
	if res.StatusCode != http.StatusOK || !strings.Contains(string(body), `"id":42`) {
		t.Fatalf("event poll status=%d body=%s", res.StatusCode, body)
	}
	if res.Header.Get("X-Hook-Event-ID") != "42" {
		t.Fatalf("event poll cursor=%q", res.Header.Get("X-Hook-Event-ID"))
	}

	res, body = poll("?after=42")
	if res.StatusCode != http.StatusNoContent || len(body) != 0 {
		t.Fatalf("caught-up poll status=%d body=%s", res.StatusCode, body)
	}
}

func TestAdminEventsPollRequiresCSRF(t *testing.T) {
	cfg := adminTestConfig(t)
	ts, _ := newAdminTestServer(t, cfg)
	client := newClient()
	login(t, client, ts.URL)

	res, err := client.Post(ts.URL+"/events/poll", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("event poll without CSRF status=%d", res.StatusCode)
	}
}
