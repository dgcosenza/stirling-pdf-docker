(function () {
  "use strict";

  function isValidBase64Url(value) {
    return (
      typeof value === "string" &&
      value.length > 0 &&
      value.length % 4 !== 1 &&
      /^[A-Za-z0-9_-]+$/.test(value)
    );
  }

  function base64UrlToUint8Array(b64url) {
    var padded = b64url.replace(/-/g, "+").replace(/_/g, "/");
    while (padded.length % 4 !== 0) {
      padded += "=";
    }
    var binary = window.atob(padded);
    var out = new Uint8Array(binary.length);
    for (var i = 0; i < binary.length; i += 1) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  }

  function bufferToBase64Url(buf) {
    var bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    var binary = "";
    for (var i = 0; i < bytes.length; i += 1) {
      binary += String.fromCharCode(bytes[i]);
    }
    return window.btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  // Install local standards-compliant polyfills only when browser lacks Newly Available Level 3 methods
  function installPolyfills() {
    var PKC = window.PublicKeyCredential;
    if (!PKC) {
      return;
    }

    if (typeof PKC.getClientCapabilities !== "function") {
      PKC.getClientCapabilities = function () {
        var conditionalPromise =
          typeof PKC.isConditionalMediationAvailable === "function"
            ? PKC.isConditionalMediationAvailable().catch(function () {
                return false;
              })
            : Promise.resolve(false);
        var platformPromise =
          typeof PKC.isUserVerifyingPlatformAuthenticatorAvailable === "function"
            ? PKC.isUserVerifyingPlatformAuthenticatorAvailable().catch(function () {
                return false;
              })
            : Promise.resolve(false);

        return Promise.all([conditionalPromise, platformPromise]).then(function (vals) {
          return {
            conditionalGet: Boolean(vals[0]),
            passkeyPlatformAuthenticator: Boolean(vals[1]),
            userVerifyingPlatformAuthenticator: Boolean(vals[1])
          };
        });
      };
    }

    if (typeof PKC.parseRequestOptionsFromJSON !== "function") {
      PKC.parseRequestOptionsFromJSON = function (json) {
        var opts = Object.assign({}, json);
        opts.challenge = base64UrlToUint8Array(json.challenge);
        if (Array.isArray(json.allowCredentials)) {
          opts.allowCredentials = json.allowCredentials.map(function (c) {
            return Object.assign({}, c, { id: base64UrlToUint8Array(c.id) });
          });
        }
        return opts;
      };
    }

    if (typeof PKC.parseCreationOptionsFromJSON !== "function") {
      PKC.parseCreationOptionsFromJSON = function (json) {
        var opts = Object.assign({}, json);
        opts.challenge = base64UrlToUint8Array(json.challenge);
        if (json.user) {
          opts.user = Object.assign({}, json.user, {
            id: base64UrlToUint8Array(json.user.id)
          });
        }
        if (Array.isArray(json.excludeCredentials)) {
          opts.excludeCredentials = json.excludeCredentials.map(function (c) {
            return Object.assign({}, c, { id: base64UrlToUint8Array(c.id) });
          });
        }
        return opts;
      };
    }

    if (PKC.prototype && typeof PKC.prototype.toJSON !== "function") {
      PKC.prototype.toJSON = function () {
        var resp = this.response;
        var out = {
          id: this.id,
          rawId: bufferToBase64Url(this.rawId),
          type: this.type,
          clientExtensionResults:
            typeof this.getClientExtensionResults === "function"
              ? this.getClientExtensionResults()
              : {}
        };
        if (this.authenticatorAttachment) {
          out.authenticatorAttachment = this.authenticatorAttachment;
        }
        if (resp && resp.attestationObject) {
          var att = {
            clientDataJSON: bufferToBase64Url(resp.clientDataJSON),
            attestationObject: bufferToBase64Url(resp.attestationObject)
          };
          if (typeof resp.getTransports === "function") {
            att.transports = resp.getTransports();
          }
          out.response = att;
        } else if (resp && resp.authenticatorData) {
          var assn = {
            clientDataJSON: bufferToBase64Url(resp.clientDataJSON),
            authenticatorData: bufferToBase64Url(resp.authenticatorData),
            signature: bufferToBase64Url(resp.signature)
          };
          if (resp.userHandle) {
            assn.userHandle = bufferToBase64Url(resp.userHandle);
          }
          out.response = assn;
        }
        return out;
      };
    }
  }

  installPolyfills();

  function getPkc() {
    if (!window.isSecureContext || !window.PublicKeyCredential || !navigator.credentials) {
      return null;
    }
    return window.PublicKeyCredential;
  }

  function getPasskeyCapabilities() {
    var pkc = getPkc();
    if (!pkc) {
      return Promise.resolve({
        supported: false,
        conditionalGet: false,
        platformAuthenticator: false
      });
    }
    if (typeof pkc.getClientCapabilities === "function") {
      return pkc
        .getClientCapabilities()
        .then(function (caps) {
          return {
            supported: true,
            conditionalGet: caps && caps.conditionalGet === true,
            platformAuthenticator: Boolean(
              caps &&
                (caps.passkeyPlatformAuthenticator || caps.userVerifyingPlatformAuthenticator)
            )
          };
        })
        .catch(function () {
          return {
            supported: true,
            conditionalGet: false,
            platformAuthenticator: false
          };
        });
    }
    return Promise.resolve({
      supported: true,
      conditionalGet: false,
      platformAuthenticator: false
    });
  }

  function parseRequestOptions(optionsJson) {
    var pkc = getPkc();
    if (!pkc || typeof pkc.parseRequestOptionsFromJSON !== "function") {
      throw new Error("Passkeys are not supported in this browser");
    }
    return pkc.parseRequestOptionsFromJSON(optionsJson);
  }

  function parseCreationOptions(optionsJson) {
    var pkc = getPkc();
    if (!pkc || typeof pkc.parseCreationOptionsFromJSON !== "function") {
      throw new Error("Passkeys are not supported in this browser");
    }
    return pkc.parseCreationOptionsFromJSON(optionsJson);
  }

  function serializeCredential(credential) {
    if (credential && typeof credential.toJSON === "function") {
      return credential.toJSON();
    }
    throw new Error("Browser does not support PublicKeyCredential.toJSON()");
  }

  function signalUnknownCredential(rpId, credentialId) {
    var pkc = getPkc();
    if (!pkc || typeof pkc.signalUnknownCredential !== "function") {
      return Promise.resolve();
    }
    if (!rpId || !isValidBase64Url(credentialId)) {
      return Promise.resolve();
    }
    try {
      return Promise.resolve(
        pkc.signalUnknownCredential({
          rpId: rpId,
          credentialId: credentialId
        })
      ).catch(function (err) {
        console.warn("WebAuthn signalUnknownCredential warning:", err);
      });
    } catch (err) {
      console.warn("WebAuthn signalUnknownCredential warning:", err);
      return Promise.resolve();
    }
  }

  function signalAllAcceptedCredentials(rpId, userId, credentialIds) {
    var pkc = getPkc();
    if (!pkc || typeof pkc.signalAllAcceptedCredentials !== "function") {
      return Promise.resolve();
    }
    if (
      !rpId ||
      !isValidBase64Url(userId) ||
      !Array.isArray(credentialIds) ||
      !credentialIds.every(isValidBase64Url)
    ) {
      console.warn(
        "WebAuthn signalAllAcceptedCredentials skipped: valid server rpId and Base64URL IDs required"
      );
      return Promise.resolve();
    }
    try {
      return Promise.resolve(
        pkc.signalAllAcceptedCredentials({
          rpId: rpId,
          userId: userId,
          allAcceptedCredentialIds: credentialIds
        })
      ).catch(function (err) {
        console.warn("WebAuthn signalAllAcceptedCredentials warning:", err);
      });
    } catch (err) {
      console.warn("WebAuthn signalAllAcceptedCredentials warning:", err);
      return Promise.resolve();
    }
  }

  function signalCurrentUserDetails(rpId, userId, name, displayName) {
    var pkc = getPkc();
    if (!pkc || typeof pkc.signalCurrentUserDetails !== "function") {
      return Promise.resolve();
    }
    if (!rpId || !isValidBase64Url(userId) || !name) {
      console.warn(
        "WebAuthn signalCurrentUserDetails skipped: valid server rpId, Base64URL userId, and name required"
      );
      return Promise.resolve();
    }
    try {
      return Promise.resolve(
        pkc.signalCurrentUserDetails({
          rpId: rpId,
          userId: userId,
          name: name,
          displayName: displayName || name
        })
      ).catch(function (err) {
        console.warn("WebAuthn signalCurrentUserDetails warning:", err);
      });
    } catch (err) {
      console.warn("WebAuthn signalCurrentUserDetails warning:", err);
      return Promise.resolve();
    }
  }

  window.StirlingWebAuthn = {
    isValidBase64Url: isValidBase64Url,
    getPasskeyCapabilities: getPasskeyCapabilities,
    parseRequestOptions: parseRequestOptions,
    parseCreationOptions: parseCreationOptions,
    serializeCredential: serializeCredential,
    signalUnknownCredential: signalUnknownCredential,
    signalAllAcceptedCredentials: signalAllAcceptedCredentials,
    signalCurrentUserDetails: signalCurrentUserDetails
  };
})();
