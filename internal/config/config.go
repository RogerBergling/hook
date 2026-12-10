// Package config loads and validates hook's runtime configuration from the
// environment. All settings have safe defaults except the admin password,
// which must be supplied explicitly.
package config

import (
	"fmt"
	"log/slog"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const defaultAllowedCIDRs = "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,::1/128,fc00::/7,fe80::/10"

// Config is the complete runtime configuration.
type Config struct {
	CaptureAddr string
	AdminAddr   string
	DBPath      string

	AdminUser                string
	AdminPassword            string
	AdminAPIToken            string
	AdminAllowedCIDRs        []netip.Prefix
	AdminTrustedHeader       string
	AdminTrustedUsers        []string
	AdminTrustedSecretHeader string
	AdminTrustedSecret       string
	AdminTrustedCIDRs        []netip.Prefix
	ExcludeCIDRs             []netip.Prefix
	AdminSessionTTL          time.Duration
	AdminCookieSecure        string
	SMTPEnabled              bool
	SMTPHost                 string
	SMTPPort                 int
	SMTPFrom                 string
	SMTPTo                   []string
	SMTPHelo                 string
	SMTPUsername             string
	SMTPPassword             string
	SMTPTLS                  string
	SMTPTLSInsecure          bool
	SMTPTimeout              time.Duration
	SMTPSubjectPrefix        string
	SMTPAdminURL             string
	SMTPIncludeHeaders       bool
	SMTPIncludeBody          bool
	SMTPQueueSize            int
	LoginMaxFailures         int
	LoginWindow              time.Duration
	WebAuthnRPID             string
	WebAuthnRPName           string
	WebAuthnOrigins          []string
	TrustProxy               bool
	TrustedProxyCIDRs        []netip.Prefix
	PublicBaseURL            string
	MaxBodyBytes             int64
	MaxHeaderBytes           int
	PreviewBytes             int64
	SearchIndexBytes         int
	CaptureStatus            int
	CaptureBody              string
	CaptureContentType       string
	CaptureLocation          string
	CaptureOptions           int
	AllowOverride            bool
	ClientAuditRawCookies    bool
	CORSAllowOrigin          string
	RetentionDays            int
	MaxDBBytes               int64
	RetentionInterval        time.Duration
	SessionGap               time.Duration
	ReadHeaderTimeout        time.Duration
	ReadTimeout              time.Duration
	WriteTimeout             time.Duration
	IdleTimeout              time.Duration
	ShutdownTimeout          time.Duration
	LogLevel                 slog.Level
	MaxAdminBodyBytes        int64
	TrustedProxyHeaders      bool
}

// Load reads configuration from the process environment and validates it.
func Load() (cfg Config, err error) {
	// Parse helpers panic with a precise key/value on malformed input; turn
	// that into a normal startup error instead of a stack trace.
	defer func() {
		if r := recover(); r != nil {
			cfg = Config{}
			err = fmt.Errorf("invalid configuration: %v", r)
		}
	}()
	cfg = Config{
		CaptureAddr:              env("CAPTURE_ADDR", ":8080"),
		AdminAddr:                env("ADMIN_ADDR", ":9090"),
		DBPath:                   env("DB_PATH", "./data/hook.db"),
		AdminUser:                env("ADMIN_USER", "admin"),
		AdminAPIToken:            env("ADMIN_API_TOKEN", ""),
		AdminTrustedHeader:       strings.TrimSpace(env("ADMIN_TRUSTED_HEADER", "")),
		AdminTrustedUsers:        splitCSV(env("ADMIN_TRUSTED_USERS", "")),
		AdminTrustedSecretHeader: strings.TrimSpace(env("ADMIN_TRUSTED_SECRET_HEADER", "X-Hook-Proxy-Secret")),
		AdminTrustedSecret:       env("ADMIN_TRUSTED_SECRET", ""),
		ExcludeCIDRs:             mustCIDRs(env("EXCLUDE_IPS", "")),
		AdminSessionTTL:          envDuration("ADMIN_SESSION_TTL", 12*time.Hour),
		AdminCookieSecure:        strings.ToLower(env("ADMIN_COOKIE_SECURE", "auto")),
		SMTPEnabled:              envBool("SMTP_ENABLED", false),
		SMTPHost:                 strings.TrimSpace(env("SMTP_HOST", "")),
		SMTPPort:                 envInt("SMTP_PORT", 25),
		SMTPFrom:                 strings.TrimSpace(env("SMTP_FROM", "")),
		SMTPTo:                   parseAddressList(env("SMTP_TO", "")),
		SMTPHelo:                 env("SMTP_HELO", "localhost"),
		SMTPUsername:             env("SMTP_USERNAME", ""),
		SMTPPassword:             env("SMTP_PASSWORD", ""),
		SMTPTLS:                  strings.ToLower(env("SMTP_TLS", "auto")),
		SMTPTLSInsecure:          envBool("SMTP_TLS_INSECURE", false),
		SMTPTimeout:              envDuration("SMTP_TIMEOUT", 10*time.Second),
		SMTPSubjectPrefix:        env("SMTP_SUBJECT_PREFIX", "[hook]"),
		SMTPAdminURL:             strings.TrimRight(env("SMTP_ADMIN_URL", ""), "/"),
		SMTPIncludeHeaders:       envBool("SMTP_INCLUDE_HEADERS", false),
		SMTPIncludeBody:          envBool("SMTP_INCLUDE_BODY", false),
		SMTPQueueSize:            envInt("SMTP_QUEUE_SIZE", 100),
		LoginMaxFailures:         envInt("ADMIN_LOGIN_MAX_FAILURES", 10),
		LoginWindow:              envDuration("ADMIN_LOGIN_WINDOW", 15*time.Minute),
		WebAuthnRPID:             strings.TrimSpace(env("WEBAUTHN_RPID", "")),
		WebAuthnRPName:           env("WEBAUTHN_RP_NAME", "hook admin"),
		WebAuthnOrigins:          splitCSV(env("WEBAUTHN_ORIGINS", "")),
		TrustProxy:               envBool("TRUST_PROXY", false),
		PublicBaseURL:            strings.TrimRight(env("PUBLIC_BASE_URL", ""), "/"),
		MaxBodyBytes:             envBytes("MAX_BODY_BYTES", 10<<20),
		MaxHeaderBytes:           envInt("MAX_HEADER_BYTES", 1<<20),
		PreviewBytes:             envBytes("PREVIEW_BYTES", 256<<10),
		SearchIndexBytes:         envInt("SEARCH_INDEX_BYTES", 32<<10),
		CaptureStatus:            envInt("CAPTURE_STATUS", 200),
		CaptureBody:              env("CAPTURE_BODY", "ok\n"),
		CaptureContentType:       env("CAPTURE_CONTENT_TYPE", "text/plain; charset=utf-8"),
		CaptureLocation:          env("CAPTURE_LOCATION", ""),
		CaptureOptions:           envInt("CAPTURE_OPTIONS_STATUS", 204),
		AllowOverride:            envBool("ALLOW_RESPONSE_OVERRIDES", false),
		ClientAuditRawCookies:    envBool("CLIENT_AUDIT_INCLUDE_RAW_COOKIES", false),
		CORSAllowOrigin:          env("CORS_ALLOW_ORIGIN", "*"),
		RetentionDays:            envInt("RETENTION_DAYS", 30),
		MaxDBBytes:               envBytes("MAX_DB_MB", 5120) * 1024 * 1024,
		RetentionInterval:        envDuration("RETENTION_INTERVAL", 10*time.Minute),
		SessionGap:               envDuration("SESSION_GAP", 30*time.Minute),
		ReadHeaderTimeout:        envDuration("READ_HEADER_TIMEOUT", 10*time.Second),
		ReadTimeout:              envDuration("READ_TIMEOUT", 60*time.Second),
		WriteTimeout:             envDuration("WRITE_TIMEOUT", 60*time.Second),
		IdleTimeout:              envDuration("IDLE_TIMEOUT", 120*time.Second),
		ShutdownTimeout:          envDuration("SHUTDOWN_TIMEOUT", 15*time.Second),
		LogLevel:                 envLogLevel("LOG_LEVEL", slog.LevelInfo),
		MaxAdminBodyBytes:        envBytes("MAX_ADMIN_BODY_BYTES", 1<<20),
	}
	cfg.TrustedProxyHeaders = cfg.TrustProxy

	password, err := secret("ADMIN_PASSWORD", "ADMIN_PASSWORD_FILE")
	if err != nil {
		return Config{}, err
	}
	if password == "" {
		return Config{}, fmt.Errorf("ADMIN_PASSWORD or ADMIN_PASSWORD_FILE is required; refusing to start an unprotected admin port")
	}
	cfg.AdminPassword = password

	allowed, err := parseCIDRs(env("ADMIN_ALLOWED_CIDRS", defaultAllowedCIDRs))
	if err != nil {
		return Config{}, fmt.Errorf("ADMIN_ALLOWED_CIDRS: %w", err)
	}
	cfg.AdminAllowedCIDRs = allowed

	trustedAdmin, err := parseCIDRs(env("ADMIN_TRUSTED_CIDRS", ""))
	if err != nil {
		return Config{}, fmt.Errorf("ADMIN_TRUSTED_CIDRS: %w", err)
	}
	cfg.AdminTrustedCIDRs = trustedAdmin

	trusted, err := parseCIDRs(env("TRUSTED_PROXY_CIDRS", defaultAllowedCIDRs))
	if err != nil {
		return Config{}, fmt.Errorf("TRUSTED_PROXY_CIDRS: %w", err)
	}
	cfg.TrustedProxyCIDRs = trusted

	if cfg.CaptureLocation != "" && os.Getenv("CAPTURE_STATUS") == "" {
		// A configured redirect implies a redirect response unless the
		// operator explicitly chose another status.
		cfg.CaptureStatus = 302
	}

	if err := cfg.validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (c Config) validate() error {
	if strings.TrimSpace(c.CaptureAddr) == "" {
		return fmt.Errorf("CAPTURE_ADDR must not be empty")
	}
	if strings.TrimSpace(c.AdminAddr) == "" {
		return fmt.Errorf("ADMIN_ADDR must not be empty")
	}
	if strings.TrimSpace(c.DBPath) == "" {
		return fmt.Errorf("DB_PATH must not be empty")
	}
	if strings.TrimSpace(c.AdminUser) == "" {
		return fmt.Errorf("ADMIN_USER must not be empty")
	}
	if strings.ContainsAny(c.AdminUser, ":\r\n") {
		return fmt.Errorf("ADMIN_USER must not contain a colon or control characters")
	}
	if c.AdminAddr == c.CaptureAddr {
		return fmt.Errorf("ADMIN_ADDR and CAPTURE_ADDR must differ")
	}
	if c.MaxBodyBytes < 1 {
		return fmt.Errorf("MAX_BODY_BYTES must be greater than zero")
	}
	if c.MaxHeaderBytes < 1024 {
		return fmt.Errorf("MAX_HEADER_BYTES must be at least 1024")
	}
	if c.PreviewBytes < 1024 {
		return fmt.Errorf("PREVIEW_BYTES must be at least 1024")
	}
	if c.SearchIndexBytes < 1024 {
		return fmt.Errorf("SEARCH_INDEX_BYTES must be at least 1024")
	}
	if c.CaptureStatus < 200 || c.CaptureStatus > 599 {
		return fmt.Errorf("CAPTURE_STATUS must be between 200 and 599")
	}
	if c.CaptureOptions < 200 || c.CaptureOptions > 599 {
		return fmt.Errorf("CAPTURE_OPTIONS_STATUS must be between 200 and 599")
	}
	if c.RetentionDays < 0 {
		return fmt.Errorf("RETENTION_DAYS must be zero or greater")
	}
	if c.MaxDBBytes < 0 {
		return fmt.Errorf("MAX_DB_MB must be zero or greater")
	}
	if c.RetentionInterval < time.Minute {
		return fmt.Errorf("RETENTION_INTERVAL must be at least 1m")
	}
	if c.SessionGap < time.Minute {
		return fmt.Errorf("SESSION_GAP must be at least 1m")
	}
	if c.ReadHeaderTimeout <= 0 || c.ReadTimeout <= 0 || c.WriteTimeout <= 0 || c.IdleTimeout <= 0 {
		return fmt.Errorf("HTTP timeouts must be greater than zero")
	}
	if c.ShutdownTimeout < time.Second {
		return fmt.Errorf("SHUTDOWN_TIMEOUT must be at least 1s")
	}
	if len(c.AdminPassword) < 12 {
		// Do not silently accept a weak password.
		return fmt.Errorf("ADMIN_PASSWORD must be at least 12 characters")
	}
	if c.AdminAPIToken != "" && len(c.AdminAPIToken) < 24 {
		return fmt.Errorf("ADMIN_API_TOKEN must be at least 24 characters when set")
	}
	if c.AdminTrustedHeader != "" {
		if !strings.HasPrefix(strings.ToLower(c.AdminTrustedHeader), "x-") {
			return fmt.Errorf("ADMIN_TRUSTED_HEADER must start with X-")
		}
		if !strings.HasPrefix(strings.ToLower(c.AdminTrustedSecretHeader), "x-") {
			return fmt.Errorf("ADMIN_TRUSTED_SECRET_HEADER must start with X-")
		}
		if strings.EqualFold(c.AdminTrustedHeader, c.AdminTrustedSecretHeader) {
			return fmt.Errorf("ADMIN_TRUSTED_HEADER and ADMIN_TRUSTED_SECRET_HEADER must differ")
		}
		if len(c.AdminTrustedUsers) == 0 {
			return fmt.Errorf("ADMIN_TRUSTED_USERS is required when ADMIN_TRUSTED_HEADER is set")
		}
		if len(c.AdminTrustedSecret) < 24 {
			return fmt.Errorf("ADMIN_TRUSTED_SECRET must be at least 24 characters when trusted proxy auth is enabled")
		}
		if len(c.AdminTrustedCIDRs) == 0 {
			return fmt.Errorf("ADMIN_TRUSTED_CIDRS is required when ADMIN_TRUSTED_HEADER is set")
		}
	}
	if c.AdminSessionTTL < 5*time.Minute {
		return fmt.Errorf("ADMIN_SESSION_TTL must be at least 5m")
	}
	switch c.AdminCookieSecure {
	case "auto", "true", "false":
	default:
		return fmt.Errorf("ADMIN_COOKIE_SECURE must be auto, true, or false")
	}
	if c.LoginMaxFailures < 1 || c.LoginMaxFailures > 10000 {
		return fmt.Errorf("ADMIN_LOGIN_MAX_FAILURES must be between 1 and 10000")
	}
	if c.LoginWindow < time.Minute {
		return fmt.Errorf("ADMIN_LOGIN_WINDOW must be at least 1m")
	}
	if (c.WebAuthnRPID == "") != (len(c.WebAuthnOrigins) == 0) {
		return fmt.Errorf("WEBAUTHN_RPID and WEBAUTHN_ORIGINS must be set together")
	}
	if c.SMTPEnabled {
		if c.SMTPHost == "" {
			return fmt.Errorf("SMTP_HOST is required when SMTP_ENABLED=true")
		}
		if c.SMTPPort < 1 || c.SMTPPort > 65535 {
			return fmt.Errorf("SMTP_PORT must be between 1 and 65535")
		}
		if c.SMTPFrom == "" {
			return fmt.Errorf("SMTP_FROM is required when SMTP_ENABLED=true")
		}
		if _, err := mail.ParseAddress(c.SMTPFrom); err != nil {
			return fmt.Errorf("SMTP_FROM: %w", err)
		}
		if len(c.SMTPTo) == 0 {
			return fmt.Errorf("SMTP_TO is required when SMTP_ENABLED=true")
		}
		for _, address := range c.SMTPTo {
			if _, err := mail.ParseAddress(address); err != nil {
				return fmt.Errorf("SMTP_TO %q: %w", address, err)
			}
		}
		switch c.SMTPTLS {
		case "none", "auto", "starttls":
		default:
			return fmt.Errorf("SMTP_TLS must be none, auto, or starttls")
		}
		if strings.TrimSpace(c.SMTPHelo) == "" {
			return fmt.Errorf("SMTP_HELO must not be empty")
		}
		if strings.ContainsAny(c.SMTPHelo, "\r\n") {
			return fmt.Errorf("SMTP_HELO contains control characters")
		}
		if strings.ContainsAny(c.SMTPSubjectPrefix, "\r\n") {
			return fmt.Errorf("SMTP_SUBJECT_PREFIX contains control characters")
		}
		if c.SMTPTimeout < time.Second {
			return fmt.Errorf("SMTP_TIMEOUT must be at least 1s")
		}
		if c.SMTPQueueSize < 1 || c.SMTPQueueSize > 100000 {
			return fmt.Errorf("SMTP_QUEUE_SIZE must be between 1 and 100000")
		}
		if c.SMTPAdminURL != "" {
			u, err := url.Parse(c.SMTPAdminURL)
			if err != nil || !u.IsAbs() || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return fmt.Errorf("SMTP_ADMIN_URL must be an absolute http(s) URL")
			}
		}
	}
	if c.WebAuthnRPID != "" {
		if strings.ContainsAny(c.WebAuthnRPID, "/: \t\r\n") {
			return fmt.Errorf("WEBAUTHN_RPID must be a bare hostname without scheme or port")
		}
		for _, origin := range c.WebAuthnOrigins {
			u, err := url.Parse(origin)
			if err != nil || !u.IsAbs() || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Path != "" {
				return fmt.Errorf("WEBAUTHN_ORIGINS entry %q must be an absolute http(s) origin without a path", origin)
			}
			host := u.Hostname()
			if host != c.WebAuthnRPID && !strings.HasSuffix(host, "."+c.WebAuthnRPID) {
				return fmt.Errorf("WEBAUTHN_ORIGINS host %q is not within WEBAUTHN_RPID %q", host, c.WebAuthnRPID)
			}
		}
	}
	if c.TrustProxy && len(c.TrustedProxyCIDRs) == 0 {
		return fmt.Errorf("TRUST_PROXY is enabled but TRUSTED_PROXY_CIDRS is empty")
	}
	if c.CaptureLocation != "" && c.CaptureStatus >= 400 {
		return fmt.Errorf("CAPTURE_LOCATION requires a non-error CAPTURE_STATUS")
	}
	if c.CaptureLocation != "" {
		if strings.ContainsAny(c.CaptureLocation, "\\\r\n\t") {
			return fmt.Errorf("CAPTURE_LOCATION contains invalid characters")
		}
		u, err := url.Parse(c.CaptureLocation)
		if err != nil || (u.IsAbs() && u.Scheme != "http" && u.Scheme != "https") ||
			(!u.IsAbs() && (!strings.HasPrefix(c.CaptureLocation, "/") || strings.HasPrefix(c.CaptureLocation, "//"))) {
			return fmt.Errorf("CAPTURE_LOCATION must be an absolute http(s) URL or a local path")
		}
	}
	if strings.ContainsAny(c.CaptureContentType, "\r\n") {
		return fmt.Errorf("CAPTURE_CONTENT_TYPE contains control characters")
	}
	if strings.ContainsAny(c.CORSAllowOrigin, "\r\n") {
		return fmt.Errorf("CORS_ALLOW_ORIGIN contains control characters")
	}
	if c.PublicBaseURL != "" {
		if strings.ContainsAny(c.PublicBaseURL, "\r\n") {
			return fmt.Errorf("PUBLIC_BASE_URL contains control characters")
		}
		u, err := url.Parse(c.PublicBaseURL)
		if err != nil || !u.IsAbs() || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("PUBLIC_BASE_URL must be an absolute http(s) URL")
		}
	}
	return nil
}

// LogSummary returns a safe, non-secret configuration summary for startup logs.
func (c Config) LogSummary() []any {
	return []any{
		"capture_addr", c.CaptureAddr,
		"admin_addr", c.AdminAddr,
		"db_path", c.DBPath,
		"admin_user", c.AdminUser,
		"admin_cidrs", prefixStrings(c.AdminAllowedCIDRs),
		"admin_trusted_header", c.AdminTrustedHeader,
		"admin_trusted_cidrs", prefixStrings(c.AdminTrustedCIDRs),
		"exclude_ips", prefixStrings(c.ExcludeCIDRs),
		"admin_session_ttl", c.AdminSessionTTL.String(),
		"admin_cookie_secure", c.AdminCookieSecure,
		"webauthn_rpid", c.WebAuthnRPID,
		"webauthn_origins", strings.Join(c.WebAuthnOrigins, ","),
		"smtp_enabled", c.SMTPEnabled,
		"smtp_host", c.SMTPHost,
		"smtp_port", c.SMTPPort,
		"smtp_tls", c.SMTPTLS,
		"smtp_include_headers", c.SMTPIncludeHeaders,
		"smtp_include_body", c.SMTPIncludeBody,
		"trust_proxy", c.TrustProxy,
		"max_body_bytes", c.MaxBodyBytes,
		"retention_days", c.RetentionDays,
		"max_db_bytes", c.MaxDBBytes,
		"capture_status", c.CaptureStatus,
		"response_overrides", c.AllowOverride,
		"client_audit_raw_cookies", c.ClientAuditRawCookies,
		"public_base_url", c.PublicBaseURL,
	}
}

func env(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		panic(fmt.Sprintf("invalid %s=%q: %v", key, v, err))
	}
	return n
}

func envBytes(key string, fallback int64) int64 {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	// MAX_DB_MB is intentionally named in megabytes; all other *_BYTES
	// variables are plain bytes. Callers multiply MB values themselves.
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		panic(fmt.Sprintf("invalid %s=%q: %v", key, v, err))
	}
	return n
}

func envBool(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	switch strings.ToLower(v) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		panic(fmt.Sprintf("invalid %s=%q: expected true/false", key, v))
	}
}

func envDuration(key string, fallback time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		panic(fmt.Sprintf("invalid %s=%q: %v", key, v, err))
	}
	return d
}

func envLogLevel(key string, fallback slog.Level) slog.Level {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	var l slog.Level
	if err := l.UnmarshalText([]byte(v)); err != nil {
		panic(fmt.Sprintf("invalid %s=%q: %v", key, v, err))
	}
	return l
}

func secret(valueKey, fileKey string) (string, error) {
	if path := strings.TrimSpace(os.Getenv(fileKey)); path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("read %s: %w", fileKey, err)
		}
		return strings.TrimRight(string(b), "\r\n"), nil
	}
	return os.Getenv(valueKey), nil
}

func parseCIDRs(raw string) ([]netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]netip.Prefix, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "/") {
			p, err := netip.ParsePrefix(part)
			if err != nil {
				return nil, fmt.Errorf("invalid prefix %q: %w", part, err)
			}
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(part)
		if err != nil {
			return nil, fmt.Errorf("invalid address %q: %w", part, err)
		}
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

func mustCIDRs(raw string) []netip.Prefix {
	prefixes, err := parseCIDRs(raw)
	if err != nil {
		panic("invalid EXCLUDE_IPS: " + err.Error())
	}
	return prefixes
}

func parseAddressList(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func splitCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, strings.TrimRight(part, "/"))
		}
	}
	return out
}

func prefixStrings(prefixes []netip.Prefix) string {
	parts := make([]string, len(prefixes))
	for i, p := range prefixes {
		parts[i] = p.String()
	}
	return strings.Join(parts, ",")
}
