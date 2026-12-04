package capture

import (
	"net/http"
	"strings"
	"time"
)

// cookieAuditSnippet is intentionally metadata-only. It is designed to be
// pasted into the browser console or a page on the customer's origin so the
// tester can prove that cookies are JavaScript-readable without sending live
// session values to hook.
const cookieAuditSnippet = `(async function () {
  const endpoint = "__ENDPOINT__";
  const sessionName = /session|sess|sid|auth|token|jwt|remember|login/i;

  function visibleCookies() {
    return document.cookie.split(";").map(function (part) {
      return part.trim();
    }).filter(Boolean).map(function (pair) {
      const eq = pair.indexOf("=");
      const name = eq < 0 ? pair : pair.slice(0, eq);
      const value = eq < 0 ? "" : pair.slice(eq + 1);
      return { name: name, value: value };
    });
  }

  async function sha256(value) {
    if (!window.crypto || !crypto.subtle) return null;
    try {
      const data = new TextEncoder().encode(value);
      const digest = await crypto.subtle.digest("SHA-256", data);
      return Array.from(new Uint8Array(digest)).map(function (b) {
        return b.toString(16).padStart(2, "0");
      }).join("");
    } catch (err) {
      return null;
    }
  }

  const cookies = [];
  for (const cookie of visibleCookies()) {
    cookies.push({
      name: cookie.name,
      length: cookie.value.length,
      sha256: await sha256(cookie.value),
      readable_by_js: true,
      looks_like_session: sessionName.test(cookie.name)
    });
  }

  const report = {
    type: "cookie-exposure-audit",
    origin: location.origin,
    url: location.href,
    user_agent: navigator.userAgent,
    cookie_count: cookies.length,
    cookies: cookies,
    note: "Only non-HttpOnly cookies for this origin are visible to JavaScript. Raw values are not sent."
  };

  console.table(cookies);
  console.log("Visible cookie names:", cookies.map(function (c) { return c.name; }));
  try {
    const response = await fetch(endpoint, {
      method: "POST",
      mode: "cors",
      credentials: "omit",
      headers: {
        "Content-Type": "application/json",
        "X-Hook-Cookie-Audit": "1"
      },
      body: JSON.stringify(report)
    });
    console.log("hook cookie audit:", response.status, response.headers.get("X-Hook-Request-Id"));
  } catch (err) {
    console.error("hook cookie audit failed:", err);
  }
})();`

type cookieAuditData struct {
	BaseURL  string
	Endpoint string
	Version  string
	Year     int
	Snippet  string
}

func (s *Server) serveCookieAudit(w http.ResponseWriter, r *http.Request) {
	setPublicHeaders(w)
	baseURL := s.publicBaseURL(r)
	endpoint := baseURL + "/cookie-audit/report"
	data := cookieAuditData{
		BaseURL:  baseURL,
		Endpoint: endpoint,
		Version:  s.version,
		Year:     time.Now().Year(),
		Snippet:  strings.ReplaceAll(cookieAuditSnippet, "__ENDPOINT__", endpoint),
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := s.auditPage.Execute(w, data); err != nil {
		s.log.Error("render cookie audit page", "err", err)
	}
}

func (s *Server) publicBaseURL(r *http.Request) string {
	if s.cfg.PublicBaseURL != "" {
		return s.cfg.PublicBaseURL
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	host := r.Host
	if s.cfg.TrustProxy {
		if proto := firstHeaderValue(r, "X-Forwarded-Proto"); proto == "http" || proto == "https" {
			scheme = proto
		}
		if forwardedHost := firstHeaderValue(r, "X-Forwarded-Host"); forwardedHost != "" {
			host = forwardedHost
		}
	}
	return scheme + "://" + host
}
