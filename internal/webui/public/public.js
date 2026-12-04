"use strict";

function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) {
    return navigator.clipboard.writeText(text);
  }
  return new Promise(function (resolve, reject) {
    var area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    try {
      document.execCommand("copy") ? resolve() : reject(new Error("copy failed"));
    } catch (err) {
      reject(err);
    } finally {
      document.body.removeChild(area);
    }
  });
}

document.addEventListener("click", function (event) {
  var button = event.target.closest("[data-copy-target]");
  if (!button) return;
  var target = document.getElementById(button.getAttribute("data-copy-target"));
  if (!target) return;
  var label = button.textContent;
  copyText(target.textContent.trim()).then(function () {
    button.textContent = "copied";
    button.classList.add("copied");
    window.setTimeout(function () {
      button.textContent = label;
      button.classList.remove("copied");
    }, 1600);
  }).catch(function () {
    button.textContent = "select & copy";
    window.setTimeout(function () { button.textContent = label; }, 1800);
  });
});

var form = document.getElementById("demo-form");
var result = document.getElementById("demo-result");
var resultMessage = document.getElementById("demo-message");
var resultId = document.getElementById("demo-id");

if (form && result) {
  form.addEventListener("submit", function (event) {
    event.preventDefault();
    var button = form.querySelector("button[type=submit]");
    var data = new FormData(form);
    var includeHeader = data.get("include_header") === "yes";
    var includeCookies = data.get("include_visible_cookies") === "yes";
    var payload = {
      name: String(data.get("name") || ""),
      email: String(data.get("email") || ""),
      message: String(data.get("message") || ""),
      source: "public-page"
    };
    if (includeCookies) {
      // Same-origin, non-HttpOnly cookies only. This is user-initiated; the
      // server already records the Cookie header on every request.
      payload.visible_cookies = document.cookie;
      payload.cookie_note = "document.cookie on the hook origin; cross-site and HttpOnly cookies are not readable";
    }
    var headers = { "Content-Type": "application/json" };
    if (includeHeader) {
      headers["X-Hook-Demo"] = "public-page";
    }
    button.disabled = true;
    button.textContent = "sending…";
    result.hidden = true;

    fetch(form.action, {
      method: "POST",
      headers: headers,
      body: JSON.stringify(payload),
      credentials: "same-origin"
    }).then(function (response) {
      var requestId = response.headers.get("X-Hook-Request-Id") || "";
      if (!response.ok) {
        throw new Error("server returned " + response.status);
      }
      result.classList.remove("error");
      resultMessage.textContent = "Stored for the administrator. Request ID:";
      resultId.textContent = requestId || "(not returned)";
      result.hidden = false;
      form.reset();
    }).catch(function (err) {
      result.classList.add("error");
      resultMessage.textContent = "Could not send the test request: " + err.message;
      resultId.textContent = "";
      result.hidden = false;
    }).finally(function () {
      button.disabled = false;
      button.innerHTML = "send test request <span aria-hidden=\"true\">→</span>";
    });
  });
}
