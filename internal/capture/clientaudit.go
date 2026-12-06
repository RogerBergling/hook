package capture

import (
	"net/http"
	"strings"
	"time"
)

const clientAuditSnippet = `(async function () {
  const endpoint = "__ENDPOINT__";
  const INCLUDE_RAW_COOKIES = false; // change only with authorization

  function safe(fn, fallback) {
    try { return fn(); } catch (err) { return fallback; }
  }

  function cookies() {
    return safe(function () {
      return document.cookie.split(";").map(function (pair) {
        pair = pair.trim();
        var eq = pair.indexOf("=");
        return { name: eq < 0 ? pair : pair.slice(0, eq), length: eq < 0 ? 0 : pair.slice(eq + 1).length };
      }).filter(function (c) { return c.name; });
    }, []);
  }

  function webgl() {
    return safe(function () {
      var canvas = document.createElement("canvas");
      var gl = canvas.getContext("webgl") || canvas.getContext("experimental-webgl");
      if (!gl) return null;
      var debug = gl.getExtension("WEBGL_debug_renderer_info");
      return {
        vendor: debug ? gl.getParameter(debug.UNMASKED_VENDOR_WEBGL) : gl.getParameter(gl.VENDOR),
        renderer: debug ? gl.getParameter(debug.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER),
        version: gl.getParameter(gl.VERSION)
      };
    }, null);
  }

  async function highEntropyUA() {
    if (!navigator.userAgentData) return null;
    var data = {
      brands: navigator.userAgentData.brands || null,
      mobile: navigator.userAgentData.mobile,
      platform: navigator.userAgentData.platform
    };
    if (navigator.userAgentData.getHighEntropyValues) {
      try {
        data.high = await navigator.userAgentData.getHighEntropyValues([
          "architecture", "bitness", "model", "platformVersion", "uaFullVersion", "fullVersionList"
        ]);
      } catch (err) {
        data.error = err.message;
      }
    }
    return data;
  }

  var cookieList = cookies();
  var data = {
    type: "client-audit",
    collected_at: new Date().toISOString(),
    origin: location.origin,
    url: location.href,
    title: document.title,
    referrer: document.referrer || null,
    user_agent: navigator.userAgent,
    user_agent_data: await highEntropyUA(),
    platform: navigator.platform || null,
    vendor: navigator.vendor || null,
    languages: navigator.languages || [navigator.language],
    timezone: safe(function () { return Intl.DateTimeFormat().resolvedOptions(); }, null),
    timezone_offset_minutes: new Date().getTimezoneOffset(),
    screen: {
      width: screen.width,
      height: screen.height,
      avail_width: screen.availWidth,
      avail_height: screen.availHeight,
      color_depth: screen.colorDepth,
      pixel_depth: screen.pixelDepth,
      orientation: safe(function () { return screen.orientation ? screen.orientation.type : null; }, null)
    },
    viewport: {
      inner_width: innerWidth,
      inner_height: innerHeight,
      outer_width: outerWidth,
      outer_height: outerHeight,
      device_pixel_ratio: devicePixelRatio
    },
    hardware: {
      hardware_concurrency: navigator.hardwareConcurrency == null ? null : navigator.hardwareConcurrency,
      device_memory_gb: navigator.deviceMemory == null ? null : navigator.deviceMemory,
      max_touch_points: navigator.maxTouchPoints == null ? null : navigator.maxTouchPoints
    },
    capabilities: {
      cookie_enabled: navigator.cookieEnabled,
      do_not_track: navigator.doNotTrack == null ? null : navigator.doNotTrack,
      global_privacy_control: navigator.globalPrivacyControl == null ? null : navigator.globalPrivacyControl,
      webdriver: navigator.webdriver == null ? null : navigator.webdriver,
      pdf_viewer_enabled: navigator.pdfViewerEnabled == null ? null : navigator.pdfViewerEnabled
    },
    network: safe(function () {
      var c = navigator.connection || navigator.mozConnection || navigator.webkitConnection;
      return c ? { effective_type: c.effectiveType, downlink: c.downlink, rtt: c.rtt, save_data: c.saveData, type: c.type } : null;
    }, null),
    webgl: webgl(),
    storage: {
      estimate: await (async function () {
        try {
          if (!navigator.storage || !navigator.storage.estimate) return null;
          var e = await navigator.storage.estimate();
          return { usage: e.usage, quota: e.quota };
        } catch (err) { return null; }
      })(),
      local_storage_keys: safe(function () { return Object.keys(localStorage); }, null),
      session_storage_keys: safe(function () { return Object.keys(sessionStorage); }, null)
    },
    cookie_count: cookieList.length,
    cookie_names: cookieList.map(function (c) { return c.name; }),
    note: "Only same-origin, non-HttpOnly cookies are visible to JavaScript. Raw values are included only when INCLUDE_RAW_COOKIES is explicitly enabled."
  };
  if (INCLUDE_RAW_COOKIES) data.visible_cookies = document.cookie;

  console.table(data.cookie_names.map(function (name) { return { name: name }; }));
  try {
    var response = await fetch(endpoint, {
      method: "POST",
      mode: "cors",
      credentials: "omit",
      headers: { "Content-Type": "application/json", "X-Hook-Client-Audit": "1" },
      body: JSON.stringify(data)
    });
    console.log("hook client audit:", response.status, response.headers.get("X-Hook-Request-Id"));
  } catch (err) {
    console.error("hook client audit failed:", err);
  }
})();`

type clientAuditData struct {
	BaseURL  string
	Endpoint string
	Version  string
	Year     int
	Snippet  string
}

func (s *Server) serveClientAudit(w http.ResponseWriter, r *http.Request) {
	setPublicHeaders(w)
	baseURL := s.publicBaseURL(r)
	endpoint := baseURL + "/browser-context"
	data := clientAuditData{
		BaseURL:  baseURL,
		Endpoint: endpoint,
		Version:  s.version,
		Year:     time.Now().Year(),
		Snippet:  strings.ReplaceAll(clientAuditSnippet, "__ENDPOINT__", endpoint),
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := s.clientAuditPage.Execute(w, data); err != nil {
		s.log.Error("render client audit page", "err", err)
	}
}
