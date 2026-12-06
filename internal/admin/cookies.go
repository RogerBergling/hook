package admin

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

type cookieSecurityData struct {
	Base
	Findings []cookieFinding
	Errors   []string
}

type cookieIssue struct {
	Severity string
	Title    string
	Detail   string
	Fix      string
}

type cookieFinding struct {
	Name        string
	ValueLength int
	Secure      bool
	HTTPOnly    bool
	SameSite    string
	Domain      string
	Path        string
	Lifetime    string
	Partitioned bool
	SessionLike bool
	Severity    string
	Issues      []cookieIssue
}

func (s *Server) cookieSecurityPage(w http.ResponseWriter, r *http.Request) {
	data := cookieSecurityData{Base: s.base(r, "Cookie audit", "cookie-security")}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			data.Errors = append(data.Errors, "Could not parse the form.")
		} else {
			data.Findings, data.Errors = analyzeSetCookieHeaders(r.Form.Get("setcookie"))
		}
	}
	s.render(w, r, "cookie-security", data)
}

func analyzeSetCookieHeaders(raw string) ([]cookieFinding, []string) {
	var findings []cookieFinding
	var errors []string
	lines := strings.Split(raw, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(strings.ToLower(line), "set-cookie:") {
			line = strings.TrimSpace(line[len("set-cookie:"):])
		}
		if line == "" {
			continue
		}
		cookie, err := http.ParseSetCookie(line)
		if err != nil {
			errors = append(errors, "Could not parse Set-Cookie line: "+err.Error())
			continue
		}
		findings = append(findings, analyzeCookie(cookie))
	}
	if len(findings) == 0 && len(errors) == 0 {
		errors = append(errors, "Paste one Set-Cookie header per line.")
	}
	return findings, errors
}

func analyzeCookie(cookie *http.Cookie) cookieFinding {
	f := cookieFinding{
		Name:        cookie.Name,
		ValueLength: len(cookie.Value),
		Secure:      cookie.Secure,
		HTTPOnly:    cookie.HttpOnly,
		SameSite:    sameSiteName(cookie.SameSite),
		Domain:      cookie.Domain,
		Path:        cookie.Path,
		Partitioned: cookie.Partitioned,
	}
	f.SessionLike = sessionLikeName(cookie.Name)
	switch {
	case cookie.MaxAge > 0:
		f.Lifetime = fmt.Sprintf("%d seconds", cookie.MaxAge)
	case cookie.MaxAge < 0:
		f.Lifetime = "delete immediately"
	case !cookie.Expires.IsZero():
		f.Lifetime = cookie.Expires.UTC().Format(time.RFC3339)
	default:
		f.Lifetime = "session cookie"
	}

	if !cookie.Secure {
		f.add("high", "Missing Secure", "The cookie can be sent over plaintext HTTP.", "Add `Secure` and serve the whole application over HTTPS.")
	}
	if !cookie.HttpOnly {
		severity := "medium"
		if f.SessionLike {
			severity = "high"
		}
		f.add(severity, "Missing HttpOnly", "JavaScript on this origin can read the cookie value; any XSS or malicious third-party script can exfiltrate it.", "Add `HttpOnly` to session and authentication cookies.")
	}
	switch cookie.SameSite {
	case http.SameSiteNoneMode:
		if !cookie.Secure {
			f.add("high", "SameSite=None without Secure", "Browsers require Secure with SameSite=None; insecure configuration may be rejected or exposed.", "Add `Secure` or use `SameSite=Lax`/`Strict`.")
		} else {
			f.add("low", "SameSite=None", "Cross-site requests may send the cookie. Only use this when the flow genuinely requires cross-site cookies.", "Prefer `SameSite=Lax` or `Strict` for session cookies.")
		}
	default:
		if cookie.SameSite == http.SameSiteDefaultMode || cookie.SameSite == 0 {
			f.add("medium", "SameSite not specified", "Browser defaults vary; cross-site behavior is less predictable.", "Set `SameSite=Lax` (default choice) or `Strict` for session cookies.")
		}
	}
	if cookie.Domain != "" {
		f.add("low", "Domain scope", "The cookie may be shared with subdomains of `"+cookie.Domain+"`.", "Use the narrowest Domain possible, or omit Domain for a host-only cookie.")
	}
	if strings.HasPrefix(cookie.Name, "__Host-") {
		if !cookie.Secure || cookie.Domain != "" || cookie.Path != "/" {
			f.add("high", "__Host- prefix violated", "`__Host-` requires Secure, Path=/, and no Domain attribute.", "Add `Secure; Path=/` and remove Domain, or drop the __Host- prefix.")
		}
	}
	if strings.HasPrefix(cookie.Name, "__Secure-") && !cookie.Secure {
		f.add("high", "__Secure- prefix violated", "`__Secure-` requires the Secure attribute.", "Add `Secure` or drop the __Secure- prefix.")
	}
	if cookie.MaxAge > 30*24*60*60 {
		f.add("medium", "Long-lived cookie", "The cookie persists for more than 30 days.", "Shorten session lifetime and rotate the identifier after login or privilege changes.")
	} else if !cookie.Expires.IsZero() && time.Until(cookie.Expires) > 30*24*time.Hour {
		f.add("medium", "Long-lived cookie", "The cookie expires more than 30 days from now.", "Shorten session lifetime and rotate the identifier after login or privilege changes.")
	}
	if f.SessionLike && cookie.Path != "" && cookie.Path != "/" {
		f.add("low", "Narrow Path on session cookie", "The cookie is scoped to `"+cookie.Path+"`; confirm that is intentional.", "Use `Path=/` for a site-wide session, or keep the narrow scope if the session is isolated.")
	}
	if len(f.Issues) == 0 {
		f.Severity = "ok"
		f.Issues = append(f.Issues, cookieIssue{
			Severity: "ok",
			Title:    "No obvious flag issues",
			Detail:   "Secure, HttpOnly, SameSite, and scope look consistent. Still verify the value is high-entropy and rotated on login.",
		})
		return f
	}
	f.Severity = "low"
	for _, issue := range f.Issues {
		if issue.Severity == "high" {
			f.Severity = "high"
			break
		}
		if issue.Severity == "medium" {
			f.Severity = "medium"
		}
	}
	return f
}

func (f *cookieFinding) add(severity, title, detail, fix string) {
	f.Issues = append(f.Issues, cookieIssue{Severity: severity, Title: title, Detail: detail, Fix: fix})
}

func sameSiteName(mode http.SameSite) string {
	switch mode {
	case http.SameSiteLaxMode:
		return "Lax"
	case http.SameSiteStrictMode:
		return "Strict"
	case http.SameSiteNoneMode:
		return "None"
	default:
		return "unspecified"
	}
}

func sessionLikeName(name string) bool {
	n := strings.ToLower(name)
	for _, needle := range []string{"session", "sess", "sid", "auth", "token", "jwt", "remember", "login"} {
		if strings.Contains(n, needle) {
			return true
		}
	}
	return false
}
