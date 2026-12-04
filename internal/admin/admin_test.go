package admin

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/RogerBergling/hook/internal/config"
	"github.com/RogerBergling/hook/internal/events"
	"github.com/RogerBergling/hook/internal/id"
	"github.com/RogerBergling/hook/internal/model"
	"github.com/RogerBergling/hook/internal/store"
)

func adminTestConfig(t *testing.T) config.Config {
	t.Helper()
	return config.Config{
		CaptureAddr:       ":0",
		AdminAddr:         ":0",
		DBPath:            filepath.Join(t.TempDir(), "hook.db"),
		AdminUser:         "admin",
		AdminPassword:     "test-password-123",
		AdminAllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		MaxAdminBodyBytes: 1 << 20,
		PreviewBytes:      256,
		SessionGap:        30 * time.Minute,
		RetentionDays:     30,
		MaxDBBytes:        1 << 30,
	}
}

func newAdminTestServer(t *testing.T, cfg config.Config) (*httptest.Server, *store.Store) {
	t.Helper()
	st, err := store.Open(cfg.DBPath, cfg.SessionGap)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := New(cfg, st, logger, events.NewHub(), "test")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, st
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

func TestAdminAuthAndCSRF(t *testing.T) {
	cfg := adminTestConfig(t)
	ts, st := newAdminTestServer(t, cfg)
	r := insertAdminTestRequest(t, st, "hello")

	client := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	res, err := client.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 401 {
		t.Fatalf("unauthorized status=%d", res.StatusCode)
	}

	req, _ := http.NewRequest("GET", ts.URL+"/", nil)
	req.SetBasicAuth("admin", "wrong-password")
	res, _ = client.Do(req)
	res.Body.Close()
	if res.StatusCode != 401 {
		t.Fatalf("wrong password status=%d", res.StatusCode)
	}

	req, _ = http.NewRequest("GET", ts.URL+"/", nil)
	req.SetBasicAuth("admin", "test-password-123")
	res, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("authorized status=%d", res.StatusCode)
	}
	m := regexp.MustCompile(`name="csrf-token" content="([^"]+)"`).FindStringSubmatch(string(body))
	if len(m) != 2 {
		t.Fatalf("csrf token not found")
	}
	csrf := m[1]

	// Missing CSRF is rejected.
	req, _ = http.NewRequest("POST", ts.URL+"/requests/"+strconv.FormatInt(r.ID, 10)+"/star", strings.NewReader("starred=1"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("admin", "test-password-123")
	res, _ = client.Do(req)
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatalf("missing CSRF status=%d", res.StatusCode)
	}

	// Valid CSRF succeeds.
	req, _ = http.NewRequest("POST", ts.URL+"/requests/"+strconv.FormatInt(r.ID, 10)+"/star", strings.NewReader("csrf="+csrf+"&starred=1&return_to=/requests/"+strconv.FormatInt(r.ID, 10)))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("admin", "test-password-123")
	res, _ = client.Do(req)
	res.Body.Close()
	if res.StatusCode != 303 {
		t.Fatalf("valid CSRF status=%d", res.StatusCode)
	}
	got, _, err := st.GetRequest(context.Background(), r.ID)
	if err != nil || !got.Starred {
		t.Fatalf("star not saved: %+v err=%v", got, err)
	}
}

func TestAdminCIDRAllowlist(t *testing.T) {
	cfg := adminTestConfig(t)
	cfg.AdminAllowedCIDRs = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	ts, _ := newAdminTestServer(t, cfg)
	req, _ := http.NewRequest("GET", ts.URL+"/", nil)
	req.SetBasicAuth("admin", "test-password-123")
	res, err := http.DefaultClient.Do(req)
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
	req, _ := http.NewRequest("GET", ts.URL+"/requests/"+strconv.FormatInt(r.ID, 10), nil)
	req.SetBasicAuth("admin", "test-password-123")
	res, err := http.DefaultClient.Do(req)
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
