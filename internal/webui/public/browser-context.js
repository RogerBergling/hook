"use strict";

(function () {
  var button = document.getElementById("browser-context-send");
  if (!button) return;

  var result = document.getElementById("browser-context-result");
  var message = document.getElementById("browser-context-message");
  var requestId = document.getElementById("browser-context-id");
  var preview = document.getElementById("browser-context-preview");
  var includeCookies = document.getElementById("browser-context-cookies");

  function safe(fn, fallback) {
    try { return fn(); } catch (err) { return fallback; }
  }

  function cookiePairs() {
    return safe(function () {
      return document.cookie.split(";").map(function (part) {
        return part.trim();
      }).filter(Boolean).map(function (pair) {
        var eq = pair.indexOf("=");
        return {
          name: eq < 0 ? pair : pair.slice(0, eq),
          length: eq < 0 ? 0 : pair.slice(eq + 1).length
        };
      });
    }, []);
  }

  function webglInfo() {
    return safe(function () {
      var canvas = document.createElement("canvas");
      var gl = canvas.getContext("webgl") || canvas.getContext("experimental-webgl");
      if (!gl) return null;
      var debug = gl.getExtension("WEBGL_debug_renderer_info");
      return {
        vendor: debug ? gl.getParameter(debug.UNMASKED_VENDOR_WEBGL) : gl.getParameter(gl.VENDOR),
        renderer: debug ? gl.getParameter(debug.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER),
        version: gl.getParameter(gl.VERSION),
        shading_language_version: gl.getParameter(gl.SHADING_LANGUAGE_VERSION)
      };
    }, null);
  }

  function connectionInfo() {
    return safe(function () {
      var c = navigator.connection || navigator.mozConnection || navigator.webkitConnection;
      if (!c) return null;
      return {
        effective_type: c.effectiveType || null,
        downlink: c.downlink == null ? null : c.downlink,
        rtt: c.rtt == null ? null : c.rtt,
        save_data: c.saveData == null ? null : c.saveData,
        type: c.type || null
      };
    }, null);
  }

  function storageKeys(name) {
    return safe(function () {
      var storage = window[name];
      if (!storage) return null;
      return Object.keys(storage).slice(0, 100);
    }, null);
  }

  async function highEntropyUserAgent() {
    if (!navigator.userAgentData) return null;
    var data = {
      brands: navigator.userAgentData.brands || null,
      mobile: navigator.userAgentData.mobile,
      platform: navigator.userAgentData.platform
    };
    if (navigator.userAgentData.getHighEntropyValues) {
      try {
        data.high_entropy = await navigator.userAgentData.getHighEntropyValues([
          "architecture", "bitness", "model", "platformVersion", "uaFullVersion", "fullVersionList"
        ]);
      } catch (err) {
        data.high_entropy_error = err.message;
      }
    }
    return data;
  }

  async function storageEstimate() {
    try {
      if (navigator.storage && navigator.storage.estimate) {
        var estimate = await navigator.storage.estimate();
        return { usage: estimate.usage == null ? null : estimate.usage, quota: estimate.quota == null ? null : estimate.quota };
      }
    } catch (err) {
      return null;
    }
    return null;
  }

  async function collect() {
    var cookies = cookiePairs();
    var data = {
      type: "browser-context",
      collected_at: new Date().toISOString(),
      page: {
        origin: location.origin,
        url: location.href,
        title: document.title,
        referrer: document.referrer || null,
        visibility: document.visibilityState,
        character_set: document.characterSet,
        content_type: document.contentType
      },
      user_agent: navigator.userAgent,
      user_agent_data: await highEntropyUserAgent(),
      platform: navigator.platform || null,
      vendor: navigator.vendor || null,
      languages: navigator.languages || [navigator.language],
      language: navigator.language || null,
      timezone: safe(function () {
        return Intl.DateTimeFormat().resolvedOptions();
      }, null),
      timezone_offset_minutes: new Date().getTimezoneOffset(),
      screen: {
        width: screen.width,
        height: screen.height,
        avail_width: screen.availWidth,
        avail_height: screen.availHeight,
        color_depth: screen.colorDepth,
        pixel_depth: screen.pixelDepth,
        is_extended: screen.isExtended == null ? null : screen.isExtended,
        orientation: safe(function () { return screen.orientation ? screen.orientation.type : null; }, null)
      },
      viewport: {
        inner_width: innerWidth,
        inner_height: innerHeight,
        outer_width: outerWidth,
        outer_height: outerHeight,
        device_pixel_ratio: devicePixelRatio,
        visual_viewport: safe(function () {
          if (!window.visualViewport) return null;
          return { width: visualViewport.width, height: visualViewport.height, scale: visualViewport.scale };
        }, null)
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
        pdf_viewer_enabled: navigator.pdfViewerEnabled == null ? null : navigator.pdfViewerEnabled,
        plugins: safe(function () {
          return Array.from(navigator.plugins || []).map(function (p) { return p.name; }).slice(0, 100);
        }, null)
      },
      media: {
        prefers_dark: safe(function () { return matchMedia("(prefers-color-scheme: dark)").matches; }, null),
        prefers_reduced_motion: safe(function () { return matchMedia("(prefers-reduced-motion: reduce)").matches; }, null),
        prefers_contrast: safe(function () {
          if (matchMedia("(prefers-contrast: more)").matches) return "more";
          if (matchMedia("(prefers-contrast: less)").matches) return "less";
          return "no-preference";
        }, null)
      },
      network: connectionInfo(),
      webgl: webglInfo(),
      storage: {
        estimate: await storageEstimate(),
        local_storage_keys: storageKeys("localStorage"),
        session_storage_keys: storageKeys("sessionStorage")
      },
      performance: safe(function () {
        if (!performance.memory) return null;
        return {
          js_heap_size_limit: performance.memory.jsHeapSizeLimit,
          total_js_heap_size: performance.memory.totalJSHeapSize,
          used_js_heap_size: performance.memory.usedJSHeapSize
        };
      }, null),
      cookie_count: cookies.length,
      cookie_names: cookies.map(function (c) { return c.name; }),
      note: "Only non-HttpOnly cookies for this origin are visible to JavaScript. Cross-site cookies and HttpOnly cookies are not readable. Raw values are included only when the visitor opts in."
    };
    if (includeCookies && includeCookies.checked) {
      data.visible_cookies = document.cookie;
    }
    return data;
  }

  button.addEventListener("click", async function () {
    button.disabled = true;
    result.hidden = true;
    preview.hidden = true;
    try {
      var data = await collect();
      preview.textContent = JSON.stringify(data, null, 2);
      preview.hidden = false;
      var response = await fetch("/browser-context", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-Hook-Browser-Context": "1" },
        body: JSON.stringify(data)
      });
      if (!response.ok) throw new Error("server returned " + response.status);
      var id = response.headers.get("X-Hook-Request-Id") || "";
      result.classList.remove("error");
      result.querySelector(".result-icon").textContent = "✓";
      message.textContent = "Browser context stored for the administrator.";
      requestId.textContent = id ? "request " + id : "";
      result.hidden = false;
    } catch (err) {
      result.classList.add("error");
      result.querySelector(".result-icon").textContent = "!";
      message.textContent = "Could not send browser context: " + err.message;
      requestId.textContent = "";
      result.hidden = false;
    } finally {
      button.disabled = false;
    }
  });
})();
