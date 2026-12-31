(function () {
  "use strict";

  var STORAGE_KEY = "stirling-color-scheme";
  var meta = document.querySelector('meta[name="color-scheme"]');
  var themeMeta = document.querySelector('meta[name="theme-color"]');
  var root = document.documentElement;

  function readStoredScheme() {
    try {
      var val = window.localStorage.getItem(STORAGE_KEY);
      if (val === "dark" || val === "light") {
        return val;
      }
    } catch (_err) {
      // Ignore storage access errors in restricted browsing contexts
    }
    return null;
  }

  function writeStoredScheme(scheme) {
    try {
      if (scheme === "dark" || scheme === "light") {
        window.localStorage.setItem(STORAGE_KEY, scheme);
      } else {
        window.localStorage.removeItem(STORAGE_KEY);
      }
    } catch (_err) {
      // Ignore storage write errors while still applying theme in memory
    }
  }

  function getSystemScheme() {
    if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {
      return "dark";
    }
    return "light";
  }

  function applyScheme(stored) {
    if (stored === "dark" || stored === "light") {
      if (meta) {
        meta.setAttribute("content", stored);
      }
      root.setAttribute("data-theme", stored);
    } else {
      if (meta) {
        meta.setAttribute("content", "light dark");
      }
      root.removeAttribute("data-theme");
    }

    var effective = stored || getSystemScheme();
    if (themeMeta) {
      themeMeta.setAttribute("content", effective === "dark" ? "#060913" : "#f1f5f9");
    }
  }

  // Apply synchronously in head to prevent flash of wrong color scheme
  applyScheme(readStoredScheme());

  window.addEventListener("storage", function (ev) {
    if (ev.key === STORAGE_KEY) {
      applyScheme(readStoredScheme());
    }
  });

  if (window.matchMedia) {
    var mq = window.matchMedia("(prefers-color-scheme: dark)");
    var onSystemChange = function () {
      if (!readStoredScheme()) {
        applyScheme(null);
      }
    };
    if (typeof mq.addEventListener === "function") {
      mq.addEventListener("change", onSystemChange);
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    var btn = document.getElementById("mc-theme-toggle");
    if (!btn) {
      return;
    }
    btn.addEventListener("click", function () {
      var stored = readStoredScheme();
      var system = getSystemScheme();
      var rendered = stored || system;
      var target = rendered === "dark" ? "light" : "dark";
      if (target === system) {
        writeStoredScheme(null);
        applyScheme(null);
      } else {
        writeStoredScheme(target);
        applyScheme(target);
      }
    });
  });
})();
