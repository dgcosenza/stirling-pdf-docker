(function () {
  "use strict";

  var card = document.getElementById("auth-card");
  var credentialsPanel = document.getElementById("credentials-panel");
  var mfaPanel = document.getElementById("mfa-panel");
  var form = document.getElementById("login-form");
  var mfaForm = document.getElementById("mfa-form");
  var usernameInput = document.getElementById("username");
  var passwordInput = document.getElementById("password");
  var durationSelect = document.getElementById("duration");
  var nextInput = document.getElementById("next-input");
  var toggleBtn = document.getElementById("toggle-password");
  var submitBtn = document.getElementById("submit-btn");
  var alertBox = document.getElementById("login-alert");
  var passkeySection = document.getElementById("passkey-section");
  var passkeyBtn = document.getElementById("passkey-btn");
  var mfaCodeInput = document.getElementById("mfa-code");
  var mfaSubmitBtn = document.getElementById("mfa-submit-btn");
  var mfaPasskeyBtn = document.getElementById("mfa-passkey-btn");
  var mfaCancelBtn = document.getElementById("mfa-cancel-btn");
  var mfaAlertBox = document.getElementById("mfa-alert");

  if (!card || !form || !passwordInput || !submitBtn) {
    return;
  }

  var webauthn = window.StirlingWebAuthn || null;
  var conditionalAbort = null;
  var passkeySupported = false;
  var mfaPasskeyCount = parseInt(card.getAttribute("data-mfa-passkeys") || "0", 10) || 0;
  var currentStep = card.getAttribute("data-initial-mfa") === "1" ? "mfa" : "credentials";

  function setElHidden(el, isHidden) {
    if (!el) {
      return;
    }
    if (isHidden) {
      el.setAttribute("hidden", "");
    } else {
      el.removeAttribute("hidden");
    }
  }

  function showBoxAlert(box, type, message) {
    if (!box) {
      return;
    }
    var textEl = box.querySelector(".alert-text");
    box.className = "mc-alert " + (type === "success" ? "mc-alert-success" : "mc-alert-error");
    box.setAttribute("role", type === "success" ? "status" : "alert");
    if (textEl) {
      textEl.textContent = message;
    } else {
      box.textContent = message;
    }
    box.hidden = false;
  }

  function hideBoxAlert(box) {
    if (box) {
      box.hidden = true;
    }
  }

  function setButtonBusy(btn, busy, busyText, idleText) {
    if (!btn) {
      return;
    }
    btn.disabled = busy;
    var label = btn.querySelector(".btn-label");
    var icon = btn.querySelector(".btn-icon");
    var spinner = btn.querySelector(".mc-spinner");
    if (label) {
      label.textContent = busy ? busyText : idleText;
    }
    setElHidden(icon, busy);
    setElHidden(spinner, !busy);
  }

  function abortConditional() {
    if (conditionalAbort) {
      conditionalAbort.abort();
      conditionalAbort = null;
    }
  }

  function jsonPost(url, payload) {
    return fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "X-Requested-With": "fetch"
      },
      body: JSON.stringify(payload || {})
    }).then(function (response) {
      return response
        .json()
        .catch(function () {
          return {};
        })
        .then(function (data) {
          return { ok: response.ok, status: response.status, data: data };
        });
    });
  }

  function currentDuration() {
    return durationSelect && durationSelect.value ? durationSelect.value : "7d";
  }

  function currentNext() {
    return nextInput && nextInput.value ? nextInput.value : "/";
  }

  function updateMfaPasskeyVisibility() {
    setElHidden(mfaPasskeyBtn, !(passkeySupported && mfaPasskeyCount > 0));
  }

  function switchToMfa(passkeyCount) {
    abortConditional();
    currentStep = "mfa";
    mfaPasskeyCount = passkeyCount || 0;
    hideBoxAlert(alertBox);
    hideBoxAlert(mfaAlertBox);
    setElHidden(credentialsPanel, true);
    setElHidden(mfaPanel, false);
    updateMfaPasskeyVisibility();
    if (mfaCodeInput) {
      mfaCodeInput.value = "";
      mfaCodeInput.focus();
    }
  }

  function switchToCredentials(errorMessage) {
    currentStep = "credentials";
    hideBoxAlert(mfaAlertBox);
    setElHidden(mfaPanel, true);
    setElHidden(credentialsPanel, false);
    passwordInput.value = "";
    if (errorMessage) {
      showBoxAlert(alertBox, "error", errorMessage);
    } else {
      hideBoxAlert(alertBox);
    }
    if (usernameInput) {
      usernameInput.focus();
    } else {
      passwordInput.focus();
    }
    startConditionalPasskey();
  }

  function startConditionalPasskey() {
    if (currentStep !== "credentials" || !webauthn) {
      return;
    }
    webauthn.getPasskeyCapabilities().then(function (caps) {
      passkeySupported = caps.supported;
      setElHidden(passkeySection, !caps.supported);
      updateMfaPasskeyVisibility();
      if (!caps.conditionalGet || currentStep !== "credentials") {
        return;
      }

      abortConditional();
      var controller = new AbortController();
      conditionalAbort = controller;
      var rpId = "";
      var challengeId = "";

      jsonPost("/auth/passkey/login/options", {
        duration: currentDuration(),
        next: currentNext()
      })
        .then(function (optRes) {
          if (controller.signal.aborted || !optRes.ok || !optRes.data || !optRes.data.options) {
            return null;
          }
          rpId = optRes.data.rpId || (optRes.data.options && optRes.data.options.rpId) || "";
          challengeId = optRes.data.challenge_id || "";
          var publicKey = webauthn.parseRequestOptions(optRes.data.options);
          return navigator.credentials.get({
            publicKey: publicKey,
            signal: controller.signal,
            mediation: "conditional"
          });
        })
        .then(function (credential) {
          if (!credential || controller.signal.aborted || !challengeId) {
            return;
          }
          var encoded = webauthn.serializeCredential(credential);
          return jsonPost("/auth/passkey/login/verify", {
            challenge_id: challengeId,
            credential: encoded,
            duration: currentDuration(),
            next: currentNext()
          }).then(function (verifyRes) {
            if (verifyRes.ok && verifyRes.data && verifyRes.data.ok) {
              window.location.replace(verifyRes.data.redirect || "/");
              return;
            }
            if (verifyRes.status === 404) {
              return webauthn.signalUnknownCredential(rpId, encoded.id).then(function () {
                showBoxAlert(
                  alertBox,
                  "error",
                  "That passkey is no longer recognized on this server. Sign in with password or another passkey."
                );
              });
            }
            showBoxAlert(
              alertBox,
              "error",
              (verifyRes.data && verifyRes.data.error) || "Passkey authentication failed."
            );
          });
        })
        .catch(function (err) {
          if (err && (err.name === "NotAllowedError" || err.name === "AbortError")) {
            return;
          }
        });
    });
  }

  if (toggleBtn) {
    var eyeIcon = toggleBtn.querySelector(".icon-eye");
    var eyeOffIcon = toggleBtn.querySelector(".icon-eye-off");

    toggleBtn.addEventListener("click", function () {
      var reveal = passwordInput.type === "password";
      passwordInput.type = reveal ? "text" : "password";
      toggleBtn.setAttribute("aria-pressed", reveal ? "true" : "false");
      var label = reveal ? "Hide password" : "Show password";
      toggleBtn.setAttribute("aria-label", label);
      toggleBtn.setAttribute("title", label);
      setElHidden(eyeIcon, reveal);
      setElHidden(eyeOffIcon, !reveal);
      passwordInput.focus();
    });
  }

  var idleSubmitLabel =
    (submitBtn.querySelector(".btn-label") &&
      submitBtn.querySelector(".btn-label").textContent.trim()) ||
    "Sign in to Stirling-PDF";

  form.addEventListener("submit", function (event) {
    event.preventDefault();
    hideBoxAlert(alertBox);
    abortConditional();

    var username = usernameInput ? usernameInput.value.trim() : "";
    var password = passwordInput.value;

    if (usernameInput && !username) {
      showBoxAlert(alertBox, "error", "Please enter your username or email and password.");
      usernameInput.focus();
      return;
    }

    if (!password) {
      showBoxAlert(
        alertBox,
        "error",
        usernameInput
          ? "Please enter your username or email and password."
          : "Please enter your password."
      );
      passwordInput.focus();
      return;
    }

    setButtonBusy(submitBtn, true, "Verifying credentials", idleSubmitLabel);
    if (passkeyBtn) {
      passkeyBtn.disabled = true;
    }

    var body = new URLSearchParams();
    if (usernameInput) {
      body.set("username", username);
    }
    body.set("password", password);
    body.set("duration", currentDuration());
    body.set("next", currentNext());

    fetch("/auth/login", {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Accept": "application/json",
        "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8",
        "X-Requested-With": "fetch"
      },
      body: body.toString()
    })
      .then(function (response) {
        return response
          .json()
          .catch(function () {
            return {};
          })
          .then(function (data) {
            return { ok: response.ok, status: response.status, data: data };
          });
      })
      .then(function (result) {
        if (result.ok && result.data && result.data.mfa_required) {
          setButtonBusy(submitBtn, false, "Verifying credentials", idleSubmitLabel);
          if (passkeyBtn) {
            passkeyBtn.disabled = false;
          }
          switchToMfa(result.data.passkey_count || 0);
          return;
        }
        if (result.ok && result.data && result.data.ok) {
          window.location.replace(result.data.redirect || "/");
          return;
        }
        setButtonBusy(submitBtn, false, "Verifying credentials", idleSubmitLabel);
        if (passkeyBtn) {
          passkeyBtn.disabled = false;
        }
        var fallback =
          result.status === 429
            ? "Too many failed attempts. Please wait a few minutes before trying again."
            : result.status === 503
              ? "Authentication service is busy. Please try again in a few seconds."
              : "Invalid credentials. Check your details and try again.";
        showBoxAlert(alertBox, "error", (result.data && result.data.error) || fallback);
        passwordInput.value = "";
        passwordInput.focus();
      })
      .catch(function () {
        setButtonBusy(submitBtn, false, "Verifying credentials", idleSubmitLabel);
        if (passkeyBtn) {
          passkeyBtn.disabled = false;
        }
        showBoxAlert(alertBox, "error", "Could not connect to the server. Please try again.");
      });
  });

  if (passkeyBtn && webauthn) {
    passkeyBtn.addEventListener("click", function () {
      hideBoxAlert(alertBox);
      abortConditional();
      var controller = new AbortController();
      conditionalAbort = controller;

      setButtonBusy(passkeyBtn, true, "Waiting for passkey", "Sign in with Passkey");
      submitBtn.disabled = true;

      var rpId = "";
      var challengeId = "";

      jsonPost("/auth/passkey/login/options", {
        duration: currentDuration(),
        next: currentNext()
      })
        .then(function (optRes) {
          if (!optRes.ok || !optRes.data || !optRes.data.options) {
            throw new Error(
              (optRes.data && optRes.data.error) || "Could not start passkey authentication."
            );
          }
          rpId = optRes.data.rpId || (optRes.data.options && optRes.data.options.rpId) || "";
          challengeId = optRes.data.challenge_id || "";
          var publicKey = webauthn.parseRequestOptions(optRes.data.options);
          return navigator.credentials.get({
            publicKey: publicKey,
            signal: controller.signal
          });
        })
        .then(
          function (credential) {
            if (!credential || !challengeId) {
              setButtonBusy(passkeyBtn, false, "Waiting for passkey", "Sign in with Passkey");
              submitBtn.disabled = false;
              startConditionalPasskey();
              return;
            }
            var encoded = webauthn.serializeCredential(credential);
            return jsonPost("/auth/passkey/login/verify", {
              challenge_id: challengeId,
              credential: encoded,
              duration: currentDuration(),
              next: currentNext()
            })
              .then(function (verifyRes) {
                if (verifyRes.ok && verifyRes.data && verifyRes.data.ok) {
                  window.location.replace(verifyRes.data.redirect || "/");
                  return;
                }
                setButtonBusy(passkeyBtn, false, "Waiting for passkey", "Sign in with Passkey");
                submitBtn.disabled = false;
                if (verifyRes.status === 404) {
                  return webauthn.signalUnknownCredential(rpId, encoded.id).then(function () {
                    showBoxAlert(
                      alertBox,
                      "error",
                      "That passkey is no longer recognized on this server. Sign in with password or another passkey."
                    );
                    startConditionalPasskey();
                  });
                }
                showBoxAlert(
                  alertBox,
                  "error",
                  (verifyRes.data && verifyRes.data.error) || "Passkey authentication failed."
                );
                startConditionalPasskey();
              })
              .catch(function () {
                setButtonBusy(passkeyBtn, false, "Waiting for passkey", "Sign in with Passkey");
                submitBtn.disabled = false;
                showBoxAlert(
                  alertBox,
                  "error",
                  "Could not verify passkey with the server. Please try again."
                );
                startConditionalPasskey();
              });
          },
          function (err) {
            setButtonBusy(passkeyBtn, false, "Waiting for passkey", "Sign in with Passkey");
            submitBtn.disabled = false;
            if (err && (err.name === "NotAllowedError" || err.name === "AbortError")) {
              startConditionalPasskey();
              return;
            }
            showBoxAlert(
              alertBox,
              "error",
              (err && err.message) || "Passkey authentication failed."
            );
            startConditionalPasskey();
          }
        );
    });
  }

  if (mfaForm && mfaCodeInput && mfaSubmitBtn) {
    mfaForm.addEventListener("submit", function (event) {
      event.preventDefault();
      hideBoxAlert(mfaAlertBox);
      var code = mfaCodeInput.value.trim();
      if (!code) {
        showBoxAlert(mfaAlertBox, "error", "Enter a 6-digit authenticator code or recovery code.");
        mfaCodeInput.focus();
        return;
      }

      setButtonBusy(mfaSubmitBtn, true, "Verifying code", "Verify and sign in");
      if (mfaPasskeyBtn) {
        mfaPasskeyBtn.disabled = true;
      }

      jsonPost("/auth/mfa", { code: code })
        .then(function (res) {
          if (res.ok && res.data && res.data.ok) {
            window.location.replace(res.data.redirect || "/");
            return;
          }
          setButtonBusy(mfaSubmitBtn, false, "Verifying code", "Verify and sign in");
          if (mfaPasskeyBtn) {
            mfaPasskeyBtn.disabled = false;
          }
          if (res.data && res.data.locked_out) {
            switchToCredentials(
              res.data.error || "Too many failed verification attempts. Please sign in again."
            );
            return;
          }
          showBoxAlert(
            mfaAlertBox,
            "error",
            (res.data && res.data.error) || "Invalid verification code."
          );
          mfaCodeInput.value = "";
          mfaCodeInput.focus();
        })
        .catch(function () {
          setButtonBusy(mfaSubmitBtn, false, "Verifying code", "Verify and sign in");
          if (mfaPasskeyBtn) {
            mfaPasskeyBtn.disabled = false;
          }
          showBoxAlert(mfaAlertBox, "error", "Could not connect to the server. Please try again.");
        });
    });
  }

  if (mfaPasskeyBtn && webauthn) {
    mfaPasskeyBtn.addEventListener("click", function () {
      hideBoxAlert(mfaAlertBox);
      setButtonBusy(mfaPasskeyBtn, true, "Waiting for passkey", "Verify with Passkey");
      if (mfaSubmitBtn) {
        mfaSubmitBtn.disabled = true;
      }

      var challengeId = "";
      jsonPost("/auth/mfa/passkey/options", {})
        .then(function (optRes) {
          if (!optRes.ok || !optRes.data || !optRes.data.options) {
            throw new Error(
              (optRes.data && optRes.data.error) || "Could not start passkey verification."
            );
          }
          challengeId = optRes.data.challenge_id || "";
          var publicKey = webauthn.parseRequestOptions(optRes.data.options);
          return navigator.credentials.get({ publicKey: publicKey });
        })
        .then(
          function (credential) {
            if (!credential || !challengeId) {
              setButtonBusy(mfaPasskeyBtn, false, "Waiting for passkey", "Verify with Passkey");
              if (mfaSubmitBtn) {
                mfaSubmitBtn.disabled = false;
              }
              return;
            }
            var encoded = webauthn.serializeCredential(credential);
            return jsonPost("/auth/mfa/passkey/verify", {
              challenge_id: challengeId,
              credential: encoded
            }).then(function (verifyRes) {
              if (verifyRes.ok && verifyRes.data && verifyRes.data.ok) {
                window.location.replace(verifyRes.data.redirect || "/");
                return;
              }
              setButtonBusy(mfaPasskeyBtn, false, "Waiting for passkey", "Verify with Passkey");
              if (mfaSubmitBtn) {
                mfaSubmitBtn.disabled = false;
              }
              showBoxAlert(
                mfaAlertBox,
                "error",
                (verifyRes.data && verifyRes.data.error) || "Passkey verification failed."
              );
            });
          },
          function (err) {
            setButtonBusy(mfaPasskeyBtn, false, "Waiting for passkey", "Verify with Passkey");
            if (mfaSubmitBtn) {
              mfaSubmitBtn.disabled = false;
            }
            if (err && (err.name === "NotAllowedError" || err.name === "AbortError")) {
              return;
            }
            showBoxAlert(
              mfaAlertBox,
              "error",
              (err && err.message) || "Passkey verification failed."
            );
          }
        );
    });
  }

  if (mfaCancelBtn) {
    mfaCancelBtn.addEventListener("click", function () {
      jsonPost("/auth/mfa/cancel", {})
        .catch(function () {
          return null;
        })
        .then(function () {
          switchToCredentials(null);
        });
    });
  }

  if (webauthn) {
    if (currentStep === "credentials") {
      startConditionalPasskey();
    } else {
      webauthn.getPasskeyCapabilities().then(function (caps) {
        passkeySupported = caps.supported;
        updateMfaPasskeyVisibility();
      });
    }
  }
})();
