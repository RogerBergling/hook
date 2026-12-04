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
  var copy = event.target.closest("[data-copy-target]");
  if (copy) {
    var target = document.getElementById(copy.getAttribute("data-copy-target"));
    if (target) {
      var original = copy.textContent;
      copyText(target.textContent).then(function () {
        copy.textContent = "copied";
        window.setTimeout(function () { copy.textContent = original; }, 1500);
      }).catch(function () {
        copy.textContent = "copy failed";
        window.setTimeout(function () { copy.textContent = original; }, 1800);
      });
    }
  }

  var jump = event.target.closest("[data-jump-tab]");
  if (jump) {
    event.preventDefault();
    activateTab(jump.getAttribute("data-jump-tab"));
  }
});

function activateTab(name) {
  var tabs = document.querySelectorAll("[data-tab]");
  var panels = document.querySelectorAll("[data-panel]");
  if (!tabs.length || !panels.length) return;
  tabs.forEach(function (tab) {
    tab.classList.toggle("active", tab.getAttribute("data-tab") === name);
  });
  panels.forEach(function (panel) {
    panel.classList.toggle("active", panel.getAttribute("data-panel") === name);
  });
}

var tabs = document.querySelectorAll("[data-tab]");
tabs.forEach(function (tab) {
  tab.addEventListener("click", function () {
    activateTab(tab.getAttribute("data-tab"));
  });
});

document.querySelectorAll("form[data-confirm]").forEach(function (form) {
  form.addEventListener("submit", function (event) {
    if (!window.confirm(form.getAttribute("data-confirm"))) {
      event.preventDefault();
    }
  });
});

var selectAll = document.getElementById("select-all");
var rowChecks = Array.prototype.slice.call(document.querySelectorAll(".row-check"));
var bulkCount = document.getElementById("bulk-count");

function updateBulkCount() {
  if (!bulkCount) return;
  var count = rowChecks.filter(function (c) { return c.checked; }).length;
  bulkCount.textContent = count + " selected";
  if (selectAll) {
    selectAll.checked = count > 0 && count === rowChecks.length;
    selectAll.indeterminate = count > 0 && count < rowChecks.length;
  }
}

if (selectAll) {
  selectAll.addEventListener("change", function () {
    rowChecks.forEach(function (c) { c.checked = selectAll.checked; });
    updateBulkCount();
  });
}
rowChecks.forEach(function (c) { c.addEventListener("change", updateBulkCount); });
updateBulkCount();

var purgeMode = document.querySelector("[data-purge-mode]");
if (purgeMode) {
  var syncPurge = function () {
    var mode = purgeMode.value;
    document.querySelectorAll("[data-purge-section]").forEach(function (section) {
      section.hidden = section.getAttribute("data-purge-section") !== mode;
    });
  };
  purgeMode.addEventListener("change", syncPurge);
  syncPurge();
}

document.querySelectorAll("[data-local='time']").forEach(function (el) {
  var iso = el.getAttribute("datetime");
  if (!iso) return;
  var date = new Date(iso);
  if (isNaN(date.getTime())) return;
  el.textContent = date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  el.title = date.toLocaleString();
});

document.addEventListener("keydown", function (event) {
  if (event.key !== "/" || event.metaKey || event.ctrlKey || event.altKey) return;
  var tag = document.activeElement ? document.activeElement.tagName : "";
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
  var search = document.querySelector("input[type=search]");
  if (search) {
    event.preventDefault();
    search.focus();
    search.select();
  }
});

var toast = document.getElementById("toast");
var toastText = document.getElementById("toast-text");
var toastLink = document.getElementById("toast-link");
var liveLabel = document.getElementById("live-label");
var toastTimer = null;

function showToast(ev) {
  if (!toast) return;
  if (toastText) {
    toastText.textContent = ev.client_ip + " · " + ev.method + " " + ev.path;
  }
  if (toastLink) {
    toastLink.href = "/requests/" + ev.id;
  }
  toast.hidden = false;
  if (toastTimer) window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(function () { toast.hidden = true; }, 8000);
}

if (window.EventSource) {
  var source = new EventSource("/events");
  source.addEventListener("open", function () {
    if (liveLabel) liveLabel.textContent = "live";
  });
  source.addEventListener("request", function (event) {
    try {
      showToast(JSON.parse(event.data));
    } catch (err) {
      // Ignore malformed events rather than interrupting the page.
    }
  });
  source.addEventListener("error", function () {
    if (liveLabel) liveLabel.textContent = "reconnecting";
  });
}
