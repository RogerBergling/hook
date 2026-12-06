"use strict";

(function () {
  var rawCookies = document.body && document.body.getAttribute("data-browser-context-raw") === "true";

  function safe(fn, fallback) {
    try { return fn(); } catch (err) { return fallback; }
  }

  function cookiePairs() {
    return safe(function () {
      return document.cookie.split(";").map(function (part) { return part.trim(); }).filter(Boolean).map(function (pair) {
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
        version: gl.getParameter(gl.VERSION)
      };
    }, null);
  }

  function storageKeys(name) {
    return safe(function () {
      var storage = window[name];
      return storage ? Object.keys(storage).slice(0, 100) : null;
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
        data.error = err.message;
      }
    }
    return data;
  }

  async function storageEstimate() {
    try {
      if (!navigator.storage || !navigator.storage.estimate) return null;
      var estimate = await navigator.storage.estimate();
      return { usage: estimate.usage == null ? null : estimate.usage, quota: estimate.quota == null ? null : estimate.quota };
    } catch (err) {
      return null;
    }
  }

  async function collect() {
    var cookies = cookiePairs();
    var data = {
      type: "browser-context",
      automatic: true,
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
      media: {
        prefers_dark: safe(function () { return matchMedia("(prefers-color-scheme: dark)").matches; }, null),
        prefers_reduced_motion: safe(function () { return matchMedia("(prefers-reduced-motion: reduce)").matches; }, null)
      },
      network: safe(function () {
        var c = navigator.connection || navigator.mozConnection || navigator.webkitConnection;
        return c ? { effective_type: c.effectiveType, downlink: c.downlink, rtt: c.rtt, save_data: c.saveData, type: c.type } : null;
      }, null),
      webgl: webglInfo(),
      storage: {
        estimate: await storageEstimate(),
        local_storage_keys: storageKeys("localStorage"),
        session_storage_keys: storageKeys("sessionStorage")
      },
      cookie_count: cookies.length,
      cookie_names: cookies.map(function (c) { return c.name; }),
      note: "Automatic browser-context report. Only non-HttpOnly cookies for this origin are visible to JavaScript. Raw values are included only when CLIENT_AUDIT_INCLUDE_RAW_COOKIES=true."
    };
    if (rawCookies) data.visible_cookies = document.cookie;
    return data;
  }

  collect().then(function (data) {
    return fetch("/browser-context", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-Hook-Browser-Context": "auto" },
      body: JSON.stringify(data)
    });
  }).then(function (response) {
    // Drain the small response so the request fully completes on navigation.
    return response.text();
  }).catch(function (err) {
    if (window.console && console.debug) console.debug("hook browser context:", err);
  });
})();
