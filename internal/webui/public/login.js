"use strict";

(function () {
  var trigger = document.getElementById("login-trigger");
  var popover = document.getElementById("login-popover");
  var form = document.getElementById("login-form");
  if (!trigger || !popover || !form) return;

  var result = document.getElementById("login-result");
  var message = document.getElementById("login-message");
  var requestId = document.getElementById("login-id");
  var submit = form.querySelector("button[type=submit]");

  function setOpen(open) {
    popover.hidden = !open;
    trigger.setAttribute("aria-expanded", open ? "true" : "false");
    if (open) {
      var username = form.querySelector("input[name=username]");
      if (username) username.focus();
    }
  }

  trigger.addEventListener("click", function (event) {
    event.stopPropagation();
    setOpen(popover.hidden);
  });

  document.addEventListener("click", function (event) {
    if (!popover.hidden && !popover.contains(event.target) && event.target !== trigger) {
      setOpen(false);
    }
  });

  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape" && !popover.hidden) setOpen(false);
  });

  form.addEventListener("submit", function (event) {
    event.preventDefault();
    submit.disabled = true;
    result.hidden = true;
    var data = new URLSearchParams(new FormData(form));
    fetch(form.action, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: data.toString()
    }).then(function (response) {
      if (!response.ok) throw new Error("server returned " + response.status);
      var id = response.headers.get("X-Hook-Request-Id") || "";
      result.classList.remove("error");
      result.querySelector(".result-icon").textContent = "✓";
      message.textContent = "Login captured for the administrator. This test endpoint does not create an account.";
      requestId.textContent = id ? "request " + id : "";
      result.hidden = false;
      form.reset();
    }).catch(function (err) {
      result.classList.add("error");
      result.querySelector(".result-icon").textContent = "!";
      message.textContent = "Could not submit login: " + err.message;
      requestId.textContent = "";
      result.hidden = false;
    }).finally(function () {
      submit.disabled = false;
    });
  });
})();
