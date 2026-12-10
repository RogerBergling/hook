package config

import (
	"strings"
	"testing"
)

func TestLoadValid(t *testing.T) {
	t.Setenv("ADMIN_PASSWORD", "a-long-test-password")
	t.Setenv("ADMIN_PASSWORD_FILE", "")
	t.Setenv("ADMIN_ALLOWED_CIDRS", "127.0.0.0/8")
	t.Setenv("CAPTURE_ADDR", "127.0.0.1:18081")
	t.Setenv("ADMIN_ADDR", "127.0.0.1:19091")
	t.Setenv("DB_PATH", t.TempDir()+"/hook.db")
	t.Setenv("CAPTURE_LOCATION", "")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AdminPassword != "a-long-test-password" || cfg.CaptureStatus != 200 {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	if len(cfg.AdminAllowedCIDRs) != 1 {
		t.Fatalf("unexpected CIDRs: %+v", cfg.AdminAllowedCIDRs)
	}
}

func TestLoadRejectsShortPassword(t *testing.T) {
	t.Setenv("ADMIN_PASSWORD", "short")
	t.Setenv("ADMIN_PASSWORD_FILE", "")
	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "at least 12") {
		t.Fatalf("expected password error, got %v", err)
	}
}

func TestLoadRejectsMalformedInteger(t *testing.T) {
	t.Setenv("ADMIN_PASSWORD", "a-long-test-password")
	t.Setenv("ADMIN_PASSWORD_FILE", "")
	t.Setenv("CAPTURE_ADDR", "127.0.0.1:18081")
	t.Setenv("ADMIN_ADDR", "127.0.0.1:19091")
	t.Setenv("DB_PATH", t.TempDir()+"/hook.db")
	t.Setenv("MAX_BODY_BYTES", "not-a-number")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "MAX_BODY_BYTES") {
		t.Fatalf("expected MAX_BODY_BYTES error, got %v", err)
	}
}

func TestLoadRedirectDefaultsTo302(t *testing.T) {
	t.Setenv("ADMIN_PASSWORD", "a-long-test-password")
	t.Setenv("ADMIN_PASSWORD_FILE", "")
	t.Setenv("CAPTURE_ADDR", "127.0.0.1:18081")
	t.Setenv("ADMIN_ADDR", "127.0.0.1:19091")
	t.Setenv("DB_PATH", t.TempDir()+"/hook.db")
	t.Setenv("CAPTURE_LOCATION", "https://example.test/after")
	t.Setenv("CAPTURE_STATUS", "")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CaptureStatus != 302 {
		t.Fatalf("expected 302, got %d", cfg.CaptureStatus)
	}
}

func TestLoadSMTP(t *testing.T) {
	t.Setenv("ADMIN_PASSWORD", "a-long-test-password")
	t.Setenv("ADMIN_PASSWORD_FILE", "")
	t.Setenv("CAPTURE_ADDR", "127.0.0.1:18081")
	t.Setenv("ADMIN_ADDR", "127.0.0.1:19091")
	t.Setenv("DB_PATH", t.TempDir()+"/hook.db")
	t.Setenv("SMTP_ENABLED", "true")
	t.Setenv("SMTP_HOST", "127.0.0.1")
	t.Setenv("SMTP_PORT", "25")
	t.Setenv("SMTP_FROM", "hook@example.test")
	t.Setenv("SMTP_TO", "ops@example.test,oncall@example.test")
	t.Setenv("SMTP_TLS", "none")
	t.Setenv("SMTP_ADMIN_URL", "https://admin.example.test")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.SMTPEnabled || cfg.SMTPPort != 25 || len(cfg.SMTPTo) != 2 || cfg.SMTPTLS != "none" {
		t.Fatalf("unexpected SMTP config: %+v", cfg)
	}
}

func TestLoadSMTPRequiresRecipient(t *testing.T) {
	t.Setenv("ADMIN_PASSWORD", "a-long-test-password")
	t.Setenv("ADMIN_PASSWORD_FILE", "")
	t.Setenv("CAPTURE_ADDR", "127.0.0.1:18081")
	t.Setenv("ADMIN_ADDR", "127.0.0.1:19091")
	t.Setenv("DB_PATH", t.TempDir()+"/hook.db")
	t.Setenv("SMTP_ENABLED", "true")
	t.Setenv("SMTP_HOST", "127.0.0.1")
	t.Setenv("SMTP_FROM", "hook@example.test")
	t.Setenv("SMTP_TO", "")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SMTP_TO") {
		t.Fatalf("expected SMTP_TO error, got %v", err)
	}
}

func TestLoadExcludeIPs(t *testing.T) {
	t.Setenv("ADMIN_PASSWORD", "a-long-test-password")
	t.Setenv("ADMIN_PASSWORD_FILE", "")
	t.Setenv("CAPTURE_ADDR", "127.0.0.1:18081")
	t.Setenv("ADMIN_ADDR", "127.0.0.1:19091")
	t.Setenv("DB_PATH", t.TempDir()+"/hook.db")
	t.Setenv("EXCLUDE_IPS", "192.0.2.10,10.0.0.0/8")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.ExcludeCIDRs) != 2 {
		t.Fatalf("unexpected excluded CIDRs: %+v", cfg.ExcludeCIDRs)
	}
}

func TestLoadWebAuthn(t *testing.T) {
	t.Setenv("ADMIN_PASSWORD", "a-long-test-password")
	t.Setenv("ADMIN_PASSWORD_FILE", "")
	t.Setenv("CAPTURE_ADDR", "127.0.0.1:18081")
	t.Setenv("ADMIN_ADDR", "127.0.0.1:19091")
	t.Setenv("DB_PATH", t.TempDir()+"/hook.db")
	t.Setenv("WEBAUTHN_RPID", "admin.example.test")
	t.Setenv("WEBAUTHN_ORIGINS", "https://admin.example.test")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.WebAuthnRPID != "admin.example.test" || len(cfg.WebAuthnOrigins) != 1 {
		t.Fatalf("unexpected WebAuthn config: %+v", cfg)
	}
}

func TestLoadWebAuthnRejectsMismatchedOrigin(t *testing.T) {
	t.Setenv("ADMIN_PASSWORD", "a-long-test-password")
	t.Setenv("ADMIN_PASSWORD_FILE", "")
	t.Setenv("CAPTURE_ADDR", "127.0.0.1:18081")
	t.Setenv("ADMIN_ADDR", "127.0.0.1:19091")
	t.Setenv("DB_PATH", t.TempDir()+"/hook.db")
	t.Setenv("WEBAUTHN_RPID", "admin.example.test")
	t.Setenv("WEBAUTHN_ORIGINS", "https://other.example.test")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "not within") {
		t.Fatalf("expected origin mismatch error, got %v", err)
	}
}

func TestLoadClientAuditRawCookies(t *testing.T) {
	t.Setenv("ADMIN_PASSWORD", "a-long-test-password")
	t.Setenv("ADMIN_PASSWORD_FILE", "")
	t.Setenv("CAPTURE_ADDR", "127.0.0.1:18081")
	t.Setenv("ADMIN_ADDR", "127.0.0.1:19091")
	t.Setenv("DB_PATH", t.TempDir()+"/hook.db")
	t.Setenv("CLIENT_AUDIT_INCLUDE_RAW_COOKIES", "true")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.ClientAuditRawCookies {
		t.Fatalf("expected raw cookie setting")
	}
}

func TestLoadTrustedProxy(t *testing.T) {
	t.Setenv("ADMIN_PASSWORD", "a-long-test-password")
	t.Setenv("ADMIN_PASSWORD_FILE", "")
	t.Setenv("CAPTURE_ADDR", "127.0.0.1:18081")
	t.Setenv("ADMIN_ADDR", "127.0.0.1:19091")
	t.Setenv("DB_PATH", t.TempDir()+"/hook.db")
	t.Setenv("ADMIN_TRUSTED_HEADER", "X-OneGate-User")
	t.Setenv("ADMIN_TRUSTED_USERS", "roger@bergling.net")
	t.Setenv("ADMIN_TRUSTED_SECRET_HEADER", "X-Hook-Proxy-Secret")
	t.Setenv("ADMIN_TRUSTED_SECRET", "trusted-proxy-secret-123456789")
	t.Setenv("ADMIN_TRUSTED_CIDRS", "192.168.4.10/32")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AdminTrustedHeader != "X-OneGate-User" || len(cfg.AdminTrustedUsers) != 1 || len(cfg.AdminTrustedCIDRs) != 1 {
		t.Fatalf("unexpected trusted proxy config: %+v", cfg)
	}
}

func TestLoadTrustedProxyRequiresSecret(t *testing.T) {
	t.Setenv("ADMIN_PASSWORD", "a-long-test-password")
	t.Setenv("ADMIN_PASSWORD_FILE", "")
	t.Setenv("CAPTURE_ADDR", "127.0.0.1:18081")
	t.Setenv("ADMIN_ADDR", "127.0.0.1:19091")
	t.Setenv("DB_PATH", t.TempDir()+"/hook.db")
	t.Setenv("ADMIN_TRUSTED_HEADER", "X-OneGate-User")
	t.Setenv("ADMIN_TRUSTED_USERS", "roger@bergling.net")
	t.Setenv("ADMIN_TRUSTED_SECRET", "")
	t.Setenv("ADMIN_TRUSTED_CIDRS", "192.168.4.10/32")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "ADMIN_TRUSTED_SECRET") {
		t.Fatalf("expected trusted secret error, got %v", err)
	}
}
