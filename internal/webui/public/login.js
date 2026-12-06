"use strict";

(function () {
  var form = document.getElementById("login-form");
  if (!form) return;

  var result = document.getElementById("login-result");
  var message = document.getElementById("login-message");
  var requestId = document.getElementById("login-id");
  var submit = form.querySelector("button[type=submit]");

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
