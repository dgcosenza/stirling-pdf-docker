(function () {
  "use strict";

  var noticeBox = document.getElementById("sec-notice");
  var totpBadge = document.getElementById("sec-totp-badge");
  var emailForm = document.getElementById("email-form");
  var emailInput = document.getElementById("sec-email-input");
  var emailSaveBtn = document.getElementById("sec-email-save");
  var pkList = document.getElementById("pk-list");
  var pkEmpty = document.getElementById("pk-empty");
  var pkAddPanel = document.getElementById("pk-add-panel");
  var pkUnsupported = document.getElementById("pk-unsupported");
  var pkNameInput = document.getElementById("pk-name-input");
  var pkAddBtn = document.getElementById("pk-add-btn");
  var totpHint = document.getElementById("totp-hint");
  var totpStartBtn = document.getElementById("totp-start-btn");
  var totpSetupPanel = document.getElementById("totp-setup-panel");
  var totpQrImg = document.getElementById("totp-qr-img");
  var totpSecretText = document.getElementById("totp-secret-text");
  var totpCopySecretBtn = document.getElementById("totp-copy-secret");
  var totpConfirmForm = document.getElementById("totp-confirm-form");
  var totpConfirmInput = document.getElementById("totp-confirm-code");
  var totpConfirmBtn = document.getElementById("totp-confirm-btn");
  var totpRecoveryPanel = document.getElementById("totp-recovery-panel");
  var totpRecoveryGrid = document.getElementById("totp-recovery-grid");
  var totpCopyRecoveryBtn = document.getElementById("totp-copy-recovery");
  var totpDisableForm = document.getElementById("totp-disable-form");
  var totpDisablePw = document.getElementById("totp-disable-pw");
  var totpDisableCode = document.getElementById("totp-disable-code");
  var totpDisableBtn = document.getElementById("totp-disable-btn");

  var webauthn = window.StirlingWebAuthn || null;
  var state = null;
  var currentSecret = "";
  var currentRecoveryCodes = [];
  var editingId = null;

  function setHidden(el, hidden) {
    if (!el) {
      return;
    }
    if (hidden) {
      el.setAttribute("hidden", "");
    } else {
      el.removeAttribute("hidden");
    }
  }

  function showNotice(kind, text) {
    if (!noticeBox) {
      return;
    }
    noticeBox.className = "mc-alert " + (kind === "ok" ? "mc-alert-success" : "mc-alert-error");
    noticeBox.setAttribute("role", kind === "ok" ? "status" : "alert");
    var span = noticeBox.querySelector(".alert-text");
    if (span) {
      span.textContent = text;
    } else {
      noticeBox.textContent = text;
    }
    noticeBox.hidden = false;
  }

  function hideNotice() {
    if (noticeBox) {
      noticeBox.hidden = true;
    }
  }

  function apiJson(url, method, payload) {
    var init = {
      method: method || "GET",
      credentials: "same-origin",
      headers: {
        "Accept": "application/json",
        "X-Requested-With": "fetch"
      }
    };
    if (method === "POST") {
      init.headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(payload || {});
    }
    return fetch(url, init).then(function (res) {
      if (res.status === 401) {
        window.location.replace("/auth/login?next=%2Fauth%2Fsecurity");
        return { ok: false, status: 401, data: {} };
      }
      return res
        .json()
        .catch(function () {
          return {};
        })
        .then(function (data) {
          return { ok: res.ok, status: res.status, data: data };
        });
    });
  }

  function formatEpoch(secs) {
    if (!secs) {
      return "Never used";
    }
    var dt = new Date(secs * 1000);
    if (Number.isNaN(dt.getTime())) {
      return "Unknown";
    }
    return dt.toLocaleDateString(undefined, {
      year: "numeric",
      month: "short",
      day: "numeric"
    });
  }

  function copyText(text, btn, defaultLabel) {
    if (!navigator.clipboard || !text) {
      showNotice("err", "Clipboard access is unavailable in this browser.");
      return;
    }
    navigator.clipboard
      .writeText(text)
      .then(function () {
        if (btn) {
          btn.textContent = "Copied";
          window.setTimeout(function () {
            btn.textContent = defaultLabel;
          }, 1800);
        }
      })
      .catch(function () {
        showNotice("err", "Could not copy to clipboard.");
      });
  }

  function renderPasskeys() {
    if (!pkList || !pkEmpty) {
      return;
    }
    while (pkList.firstChild) {
      pkList.removeChild(pkList.firstChild);
    }
    var list = (state && state.passkeys) || [];
    setHidden(pkEmpty, list.length > 0);
    setHidden(pkList, list.length === 0);

    list.forEach(function (pk) {
      var li = document.createElement("li");
      li.className = "mc-pk-item";

      if (editingId === pk.id) {
        var editRow = document.createElement("div");
        editRow.className = "mc-inline-row";

        var input = document.createElement("input");
        input.type = "text";
        input.className = "mc-input mc-input-plain mc-input-sm";
        input.maxLength = 80;
        input.value = pk.name;
        input.setAttribute("aria-label", "Passkey nickname");

        var saveBtn = document.createElement("button");
        saveBtn.type = "button";
        saveBtn.className = "mc-btn-primary mc-btn-sm mc-btn-auto";
        saveBtn.textContent = "Save";
        saveBtn.addEventListener("click", function () {
          var nextName = input.value.trim();
          if (!nextName) {
            return;
          }
          hideNotice();
          apiJson("/auth/security/passkeys/rename", "POST", {
            id: pk.id,
            name: nextName
          }).then(function (res) {
            if (res.ok && res.data && res.data.ok) {
              state.passkeys = res.data.passkeys || [];
              editingId = null;
              renderPasskeys();
              showNotice("ok", "Passkey renamed.");
            } else {
              showNotice("err", (res.data && res.data.error) || "Failed to rename passkey.");
            }
          });
        });

        var cancelBtn = document.createElement("button");
        cancelBtn.type = "button";
        cancelBtn.className = "mc-btn-outline mc-btn-sm mc-btn-auto";
        cancelBtn.textContent = "Cancel";
        cancelBtn.addEventListener("click", function () {
          editingId = null;
          renderPasskeys();
        });

        editRow.appendChild(input);
        editRow.appendChild(saveBtn);
        editRow.appendChild(cancelBtn);
        li.appendChild(editRow);
      } else {
        var row = document.createElement("div");
        row.className = "mc-pk-row";

        var meta = document.createElement("div");
        meta.className = "mc-pk-meta";

        var nameEl = document.createElement("div");
        nameEl.className = "mc-pk-name";
        nameEl.textContent = pk.name;

        var datesEl = document.createElement("div");
        datesEl.className = "mc-pk-dates";
        datesEl.textContent =
          "Added: " + formatEpoch(pk.created_at) + " | Last used: " + formatEpoch(pk.last_used_at);

        meta.appendChild(nameEl);
        meta.appendChild(datesEl);

        var actions = document.createElement("div");
        actions.className = "mc-pk-actions";

        var renameBtn = document.createElement("button");
        renameBtn.type = "button";
        renameBtn.className = "mc-icon-btn";
        renameBtn.title = "Rename passkey";
        renameBtn.setAttribute("aria-label", "Rename passkey " + pk.name);
        renameBtn.textContent = "Edit";
        renameBtn.addEventListener("click", function () {
          editingId = pk.id;
          renderPasskeys();
        });

        var deleteBtn = document.createElement("button");
        deleteBtn.type = "button";
        deleteBtn.className = "mc-icon-btn mc-icon-btn-danger";
        deleteBtn.title = "Delete passkey";
        deleteBtn.setAttribute("aria-label", "Delete passkey " + pk.name);
        deleteBtn.textContent = "Del";
        deleteBtn.addEventListener("click", function () {
          hideNotice();
          apiJson("/auth/security/passkeys/delete", "POST", { id: pk.id }).then(function (res) {
            if (res.ok && res.data && res.data.ok) {
              state.passkeys = res.data.passkeys || [];
              state.rpId = res.data.rpId || state.rpId;
              state.passkeyUserId = res.data.passkeyUserId || state.passkeyUserId;
              renderPasskeys();
              if (webauthn) {
                webauthn.signalAllAcceptedCredentials(
                  state.rpId,
                  state.passkeyUserId,
                  state.passkeys.map(function (item) {
                    return item.id;
                  })
                );
              }
              showNotice("ok", "Passkey removed.");
            } else {
              showNotice("err", (res.data && res.data.error) || "Failed to delete passkey.");
            }
          });
        });

        actions.appendChild(renameBtn);
        actions.appendChild(deleteBtn);
        row.appendChild(meta);
        row.appendChild(actions);
        li.appendChild(row);
      }

      pkList.appendChild(li);
    });
  }

  function renderTotp() {
    if (!state) {
      return;
    }
    var enabled = Boolean(state.totp_enabled);
    if (totpBadge) {
      totpBadge.className = "mc-pill " + (enabled ? "mc-pill-emerald" : "mc-pill-neutral");
      totpBadge.textContent = enabled ? "2FA Active" : "2FA Optional";
    }
    if (totpHint) {
      totpHint.textContent = enabled
        ? "Authenticator app 2FA is active. Recovery codes remaining: " +
          String(state.recovery_codes_remaining || 0) +
          "."
        : "Optional second factor using any TOTP authenticator app. Password sign-in stays single-step until enabled.";
    }
    setHidden(totpStartBtn, enabled || !totpSetupPanel.hidden);
    setHidden(totpDisableForm, !enabled);
  }

  function renderRecoveryCodes(codes) {
    currentRecoveryCodes = codes || [];
    if (!totpRecoveryPanel || !totpRecoveryGrid) {
      return;
    }
    while (totpRecoveryGrid.firstChild) {
      totpRecoveryGrid.removeChild(totpRecoveryGrid.firstChild);
    }
    if (currentRecoveryCodes.length === 0) {
      setHidden(totpRecoveryPanel, true);
      return;
    }
    currentRecoveryCodes.forEach(function (code) {
      var el = document.createElement("code");
      el.className = "mc-recovery-code";
      el.textContent = code;
      totpRecoveryGrid.appendChild(el);
    });
    setHidden(totpRecoveryPanel, false);
  }

  function loadState(syncSignal) {
    apiJson("/auth/security/state", "GET").then(function (res) {
      if (!res.ok || !res.data || !res.data.ok) {
        showNotice("err", (res.data && res.data.error) || "Failed to load security settings.");
        return;
      }
      state = res.data;
      if (emailInput) {
        emailInput.value = state.email || "";
      }
      renderPasskeys();
      renderTotp();
      if (syncSignal && webauthn) {
        webauthn.signalAllAcceptedCredentials(
          state.rpId,
          state.passkeyUserId,
          (state.passkeys || []).map(function (p) {
            return p.id;
          })
        );
      }
    });
  }

  if (emailForm && emailInput && emailSaveBtn) {
    emailForm.addEventListener("submit", function (event) {
      event.preventDefault();
      hideNotice();
      emailSaveBtn.disabled = true;
      apiJson("/auth/security/email", "POST", { email: emailInput.value.trim() })
        .then(function (res) {
          emailSaveBtn.disabled = false;
          if (res.ok && res.data && res.data.ok) {
            if (state) {
              state.email = res.data.email || null;
              state.rpId = res.data.rpId || state.rpId;
              state.passkeyUserId = res.data.passkeyUserId || state.passkeyUserId;
            }
            emailInput.value = res.data.email || "";
            if (webauthn && res.data.accountName) {
              webauthn.signalCurrentUserDetails(
                res.data.rpId,
                res.data.passkeyUserId,
                res.data.accountName,
                res.data.displayName || res.data.accountName
              );
            }
            showNotice("ok", "Login email alias saved.");
          } else {
            showNotice("err", (res.data && res.data.error) || "Failed to save email alias.");
          }
        })
        .catch(function () {
          emailSaveBtn.disabled = false;
          showNotice("err", "Could not connect to the server.");
        });
    });
  }

  if (pkAddBtn && webauthn) {
    pkAddBtn.addEventListener("click", function () {
      hideNotice();
      pkAddBtn.disabled = true;
      pkAddBtn.textContent = "Waiting for authenticator";

      var rpId = "";
      var challengeId = "";

      apiJson("/auth/security/passkeys/register/options", "POST", {})
        .then(function (optRes) {
          if (!optRes.ok || !optRes.data || !optRes.data.options) {
            throw new Error(
              (optRes.data && optRes.data.error) || "Could not start passkey registration."
            );
          }
          rpId =
            optRes.data.rpId ||
            (optRes.data.options && optRes.data.options.rp && optRes.data.options.rp.id) ||
            "";
          challengeId = optRes.data.challenge_id || "";
          var publicKey = webauthn.parseCreationOptions(optRes.data.options);
          return navigator.credentials.create({ publicKey: publicKey });
        })
        .then(
          function (credential) {
            if (!credential || !challengeId) {
              pkAddBtn.disabled = false;
              pkAddBtn.textContent = "Add Passkey";
              return;
            }
            var encoded = webauthn.serializeCredential(credential);
            var label = pkNameInput && pkNameInput.value.trim() ? pkNameInput.value.trim() : "Passkey";

            return apiJson("/auth/security/passkeys/register/verify", "POST", {
              challenge_id: challengeId,
              credential: encoded,
              name: label
            })
              .then(function (verifyRes) {
                pkAddBtn.disabled = false;
                pkAddBtn.textContent = "Add Passkey";
                if (verifyRes.ok && verifyRes.data && verifyRes.data.ok) {
                  if (state) {
                    state.passkeys = verifyRes.data.passkeys || [];
                    state.rpId = verifyRes.data.rpId || state.rpId;
                    state.passkeyUserId = verifyRes.data.passkeyUserId || state.passkeyUserId;
                  }
                  if (pkNameInput) {
                    pkNameInput.value = "";
                  }
                  renderPasskeys();
                  showNotice("ok", "Passkey registered successfully.");
                  return;
                }
                return webauthn.signalUnknownCredential(rpId, encoded.id).then(function () {
                  showNotice(
                    "err",
                    (verifyRes.data && verifyRes.data.error) ||
                      "Passkey registration verification failed."
                  );
                });
              })
              .catch(function () {
                pkAddBtn.disabled = false;
                pkAddBtn.textContent = "Add Passkey";
                return webauthn.signalUnknownCredential(rpId, encoded.id).then(function () {
                  showNotice("err", "Network error while verifying new passkey.");
                });
              });
          },
          function (err) {
            pkAddBtn.disabled = false;
            pkAddBtn.textContent = "Add Passkey";
            if (err && (err.name === "NotAllowedError" || err.name === "AbortError")) {
              return;
            }
            if (err && err.name === "InvalidStateError") {
              showNotice("err", "A passkey for this authenticator is already registered.");
              return;
            }
            showNotice("err", (err && err.message) || "Could not create passkey.");
          }
        );
    });
  }

  if (totpStartBtn) {
    totpStartBtn.addEventListener("click", function () {
      hideNotice();
      renderRecoveryCodes([]);
      totpStartBtn.disabled = true;
      apiJson("/auth/security/totp/start", "POST", {})
        .then(function (res) {
          totpStartBtn.disabled = false;
          if (!res.ok || !res.data || !res.data.ok) {
            showNotice("err", (res.data && res.data.error) || "Failed to initialize 2FA setup.");
            return;
          }
          currentSecret = res.data.secret || "";
          if (totpQrImg && res.data.qr_data_uri) {
            totpQrImg.src = res.data.qr_data_uri;
          }
          if (totpSecretText) {
            totpSecretText.textContent = currentSecret;
          }
          setHidden(totpStartBtn, true);
          setHidden(totpSetupPanel, false);
          if (totpConfirmInput) {
            totpConfirmInput.value = "";
            totpConfirmInput.focus();
          }
        })
        .catch(function () {
          totpStartBtn.disabled = false;
          showNotice("err", "Could not connect to the server.");
        });
    });
  }

  if (totpCopySecretBtn) {
    totpCopySecretBtn.addEventListener("click", function () {
      copyText(currentSecret, totpCopySecretBtn, "Copy");
    });
  }

  if (totpCopyRecoveryBtn) {
    totpCopyRecoveryBtn.addEventListener("click", function () {
      copyText(currentRecoveryCodes.join("\n"), totpCopyRecoveryBtn, "Copy all");
    });
  }

  if (totpConfirmForm && totpConfirmInput && totpConfirmBtn) {
    totpConfirmForm.addEventListener("submit", function (event) {
      event.preventDefault();
      hideNotice();
      var code = totpConfirmInput.value.trim();
      if (!code) {
        showNotice("err", "Enter the 6-digit code from your authenticator app.");
        return;
      }
      totpConfirmBtn.disabled = true;
      apiJson("/auth/security/totp/confirm", "POST", { code: code })
        .then(function (res) {
          totpConfirmBtn.disabled = false;
          if (!res.ok || !res.data || !res.data.ok) {
            showNotice("err", (res.data && res.data.error) || "Invalid 6-digit code.");
            return;
          }
          setHidden(totpSetupPanel, true);
          totpConfirmInput.value = "";
          var codes = res.data.recovery_codes || [];
          renderRecoveryCodes(codes);
          if (state) {
            state.totp_enabled = true;
            state.recovery_codes_remaining = codes.length;
          }
          renderTotp();
          showNotice("ok", "Two-factor authentication enabled. Save your recovery codes now.");
        })
        .catch(function () {
          totpConfirmBtn.disabled = false;
          showNotice("err", "Could not connect to the server.");
        });
    });
  }

  if (totpDisableForm && totpDisableBtn) {
    totpDisableForm.addEventListener("submit", function (event) {
      event.preventDefault();
      hideNotice();
      var pw = totpDisablePw ? totpDisablePw.value : "";
      var code = totpDisableCode ? totpDisableCode.value.trim() : "";
      if (!pw && !code) {
        showNotice("err", "Enter your current password or a valid 6-digit TOTP code.");
        return;
      }
      totpDisableBtn.disabled = true;
      apiJson("/auth/security/totp/disable", "POST", {
        password: pw || null,
        code: code || null
      })
        .then(function (res) {
          totpDisableBtn.disabled = false;
          if (!res.ok || !res.data || !res.data.ok) {
            showNotice("err", (res.data && res.data.error) || "Could not disable 2FA.");
            return;
          }
          if (totpDisablePw) {
            totpDisablePw.value = "";
          }
          if (totpDisableCode) {
            totpDisableCode.value = "";
          }
          renderRecoveryCodes([]);
          if (state) {
            state.totp_enabled = false;
            state.recovery_codes_remaining = 0;
          }
          renderTotp();
          showNotice("ok", "Two-factor authentication disabled.");
        })
        .catch(function () {
          totpDisableBtn.disabled = false;
          showNotice("err", "Could not connect to the server.");
        });
    });
  }

  if (webauthn) {
    webauthn.getPasskeyCapabilities().then(function (caps) {
      setHidden(pkAddPanel, !caps.supported);
      setHidden(pkUnsupported, caps.supported);
    });
  } else {
    setHidden(pkAddPanel, true);
    setHidden(pkUnsupported, false);
  }

  loadState(true);
})();
