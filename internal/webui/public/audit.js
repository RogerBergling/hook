"use strict";

(function () {
  var endpoint = document.body.getAttribute("data-audit-endpoint");
  var rows = document.getElementById("audit-rows");
  var summary = document.getElementById("audit-summary");
  var reveal = document.getElementById("audit-reveal");
  var send = document.getElementById("audit-send");
  var result = document.getElementById("audit-result");
  var sessionName = /session|sess|sid|auth|token|jwt|remember|login/i;
  var visible = [];

  function parseCookies() {
    return document.cookie.split(";").map(function (part) {
      return part.trim();
    }).filter(Boolean).map(function (pair) {
      var eq = pair.indexOf("=");
      var name = eq < 0 ? pair : pair.slice(0, eq);
      var value = eq < 0 ? "" : pair.slice(eq + 1);
      return { name: name, value: value };
    });
  }

  function sha256(value) {
    if (!window.crypto || !crypto.subtle) {
      return Promise.resolve(null);
    }
    return crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)).then(function (digest) {
      return Array.from(new Uint8Array(digest)).map(function (b) {
        return b.toString(16).padStart(2, "0");
      }).join("");
    }).catch(function () {
      return null;
    });
  }

  function cell(text, className) {
    var td = document.createElement("td");
    td.textContent = text;
    if (className) td.className = className;
    return td;
  }

  function render() {
    rows.textContent = "";
    visible.forEach(function (cookie) {
      var tr = document.createElement("tr");
      tr.appendChild(cell(cookie.name, "name"));
      var sessionCell = document.createElement("td");
      var badge = document.createElement("span");
      badge.className = "audit-badge " + (cookie.sessionLike ? "" : "quiet");
      badge.textContent = cookie.sessionLike ? "session-like" : "other";
      sessionCell.appendChild(badge);
      tr.appendChild(sessionCell);
      tr.appendChild(cell(String(cookie.value.length), "num"));
      tr.appendChild(cell(cookie.hash ? cookie.hash.slice(0, 24) + "…" : "n/a", "hash"));
      var valueCell = cell(reveal.checked ? cookie.value : "••••••••", "value");
      tr.appendChild(valueCell);
      rows.appendChild(tr);
    });

    if (visible.length === 0) {
      summary.textContent = "No JavaScript-readable cookies were found on this origin. HttpOnly cookies and cookies for other origins are not visible to this page.";
      send.disabled = false;
      return;
    }
    var sessions = visible.filter(function (c) { return c.sessionLike; }).length;
    summary.textContent = visible.length + " JavaScript-readable cookie" + (visible.length === 1 ? "" : "s") +
      " on this origin" + (sessions ? " — " + sessions + " session-like name" + (sessions === 1 ? "" : "s") + "." : ".");
    send.disabled = false;
  }

  function buildReport() {
    return {
      type: "cookie-exposure-audit",
      origin: location.origin,
      url: location.href,
      user_agent: navigator.userAgent,
      cookie_count: visible.length,
      cookies: visible.map(function (c) {
        return {
          name: c.name,
          length: c.value.length,
          sha256: c.hash,
          readable_by_js: true,
          looks_like_session: c.sessionLike
        };
      }),
      note: "Only non-HttpOnly cookies for this origin are visible to JavaScript. Raw values are not sent."
    };
  }

  function start() {
    var cookies = parseCookies();
    Promise.all(cookies.map(function (cookie) {
      return sha256(cookie.value).then(function (hash) {
        return {
          name: cookie.name,
          value: cookie.value,
          hash: hash,
          sessionLike: sessionName.test(cookie.name)
        };
      });
    })).then(function (items) {
      visible = items;
      render();
    }).catch(function () {
      summary.textContent = "The browser refused to read cookies for this page.";
    });
  }

  reveal.addEventListener("change", render);

  send.addEventListener("click", function () {
    send.disabled = true;
    result.className = "audit-result";
    result.textContent = "sending…";
    fetch(endpoint, {
      method: "POST",
      mode: "cors",
      credentials: "omit",
      headers: {
        "Content-Type": "application/json",
        "X-Hook-Cookie-Audit": "1"
      },
      body: JSON.stringify(buildReport())
    }).then(function (response) {
      var requestID = response.headers.get("X-Hook-Request-Id") || "";
      if (!response.ok) {
        throw new Error("server returned " + response.status);
      }
      result.textContent = "metadata report stored" + (requestID ? " · request " + requestID : "");
      if (window.console) {
        console.table(buildReport().cookies);
      }
    }).catch(function (err) {
      result.className = "audit-result error";
      result.textContent = "could not send report: " + err.message;
    }).finally(function () {
      send.disabled = false;
    });
  });

  start();
})();
