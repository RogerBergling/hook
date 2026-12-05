"use strict";

(function () {
  function bufToB64url(buffer) {
    var bytes = new Uint8Array(buffer);
    var binary = "";
    for (var i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function b64urlToBuf(value) {
    var base64 = String(value).replace(/-/g, "+").replace(/_/g, "/");
    while (base64.length % 4) base64 += "=";
    var binary = atob(base64);
    var bytes = new Uint8Array(binary.length);
    for (var i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes.buffer;
  }

  function csrfToken() {
    var meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  function showError(element, message) {
    if (!element) return;
    element.textContent = message;
    element.hidden = false;
  }

  function clearError(element) {
    if (!element) return;
    element.textContent = "";
    element.hidden = true;
  }

  async function postJSON(url, payload, withCSRF) {
    var headers = { "Content-Type": "application/json" };
    if (withCSRF) headers["X-Hook-CSRF"] = csrfToken();
    var response = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: headers,
      body: JSON.stringify(payload || {})
    });
    if (!response.ok) {
      var text = await response.text();
      throw new Error(text.trim() || ("server returned " + response.status));
    }
    return response.json();
  }

  function creationOptions(options) {
    var pk = options.publicKey;
    pk.challenge = b64urlToBuf(pk.challenge);
    pk.user.id = b64urlToBuf(pk.user.id);
    if (pk.excludeCredentials) {
      pk.excludeCredentials.forEach(function (c) { c.id = b64urlToBuf(c.id); });
    }
    return { publicKey: pk };
  }

  function requestOptions(options) {
    var pk = options.publicKey;
    pk.challenge = b64urlToBuf(pk.challenge);
    if (pk.allowCredentials) {
      pk.allowCredentials.forEach(function (c) { c.id = b64urlToBuf(c.id); });
    }
    return { publicKey: pk };
  }

  function serializeCredential(credential) {
    var response = {
      clientDataJSON: bufToB64url(credential.response.clientDataJSON)
    };
    if (credential.response.attestationObject) {
      response.attestationObject = bufToB64url(credential.response.attestationObject);
    }
    if (credential.response.authenticatorData) {
      response.authenticatorData = bufToB64url(credential.response.authenticatorData);
    }
    if (credential.response.signature) {
      response.signature = bufToB64url(credential.response.signature);
    }
    if (credential.response.userHandle) {
      response.userHandle = bufToB64url(credential.response.userHandle);
    }
    if (credential.response.getTransports) {
      response.transports = credential.response.getTransports();
    }
    return {
      id: credential.id,
      rawId: bufToB64url(credential.rawId),
      type: credential.type,
      response: response,
      clientExtensionResults: credential.getClientExtensionResults ? credential.getClientExtensionResults() : {},
      authenticatorAttachment: credential.authenticatorAttachment || undefined
    };
  }

  var loginButton = document.getElementById("passkey-login");
  var loginError = document.getElementById("passkey-error");
  if (loginButton) {
    if (!window.PublicKeyCredential || !navigator.credentials) {
      loginButton.disabled = true;
      showError(loginError, "This browser does not support WebAuthn passkeys.");
    } else if (!loginButton.disabled) {
      loginButton.addEventListener("click", async function () {
        clearError(loginError);
        loginButton.disabled = true;
        try {
          var options = await postJSON("/login/passkey/begin", {}, false);
          var credential = await navigator.credentials.get(requestOptions(options));
          var result = await postJSON("/login/passkey/finish", serializeCredential(credential), false);
          window.location.href = result.redirect || "/";
        } catch (err) {
          showError(loginError, "Passkey sign-in failed: " + err.message);
          loginButton.disabled = false;
        }
      });
    }
  }

  var registerForm = document.getElementById("passkey-form");
  var registerError = document.getElementById("passkey-error");
  var registerButton = document.getElementById("passkey-add");
  if (registerForm) {
    if (!window.PublicKeyCredential || !navigator.credentials) {
      registerButton.disabled = true;
      showError(registerError, "This browser does not support WebAuthn passkeys.");
    } else {
      registerForm.addEventListener("submit", async function (event) {
        event.preventDefault();
        clearError(registerError);
        registerButton.disabled = true;
        var name = document.getElementById("passkey-name").value || "Passkey";
        try {
          var options = await postJSON("/passkeys/register/begin", { name: name }, true);
          var credential = await navigator.credentials.create(creationOptions(options));
          await postJSON("/passkeys/register/finish", serializeCredential(credential), true);
          window.location.href = "/security?flash=Passkey+added.";
        } catch (err) {
          showError(registerError, "Could not add passkey: " + err.message);
          registerButton.disabled = false;
        }
      });
    }
  }
})();
