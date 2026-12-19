(function () {
  "use strict";

  const FALLBACK_LOCALE = "en";
  const invoke = () => window.__TAURI__.core.invoke;

  let locales = [];
  let activeCode = FALLBACK_LOCALE;
  let activeDirection = "ltr";
  let messages = {};
  let fallbackMessages = {};

  function hasNonEmptyString(map, key) {
    return (
      Object.prototype.hasOwnProperty.call(map, key) &&
      typeof map[key] === "string" &&
      map[key].length > 0
    );
  }

  function hasMessage(key) {
    return hasNonEmptyString(messages, key) || hasNonEmptyString(fallbackMessages, key);
  }

  function interpolate(template, params) {
    if (!params || typeof params !== "object") {
      return template;
    }
    return template.replace(/\{([a-zA-Z0-9_]+)\}/g, (match, name) => {
      if (
        Object.prototype.hasOwnProperty.call(params, name) &&
        params[name] !== undefined &&
        params[name] !== null
      ) {
        return String(params[name]);
      }
      return match;
    });
  }

  function t(key, params) {
    let raw = null;
    if (hasNonEmptyString(messages, key)) {
      raw = messages[key];
    } else if (hasNonEmptyString(fallbackMessages, key)) {
      raw = fallbackMessages[key];
    }
    if (raw === null) {
      return key;
    }
    return interpolate(raw, params);
  }

  function formatError(err) {
    if (err && typeof err === "object" && typeof err.code === "string" && err.code) {
      const key = `error.${err.code}`;
      if (hasMessage(key)) {
        return t(key, err.params || {});
      }
      if (typeof err.message === "string" && err.message) {
        return err.message;
      }
    }
    if (err instanceof Error && err.message) {
      return err.message;
    }
    return String(err ?? "");
  }

  function formatDate(isoStr) {
    if (!isoStr) return "";
    try {
      const d = new Date(isoStr);
      if (Number.isNaN(d.getTime())) {
        return String(isoStr);
      }
      return d.toLocaleString(activeCode, {
        day: "2-digit",
        month: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      });
    } catch {
      return String(isoStr);
    }
  }

  function compareStrings(a, b) {
    return String(a ?? "").localeCompare(String(b ?? ""), activeCode);
  }

  function applyDom(root = document) {
    if (!root || typeof root.querySelectorAll !== "function") {
      return;
    }

    root.querySelectorAll("[data-i18n]").forEach((node) => {
      const key = node.getAttribute("data-i18n");
      if (key) {
        node.textContent = t(key);
      }
    });

    root.querySelectorAll("[data-i18n-title]").forEach((node) => {
      const key = node.getAttribute("data-i18n-title");
      if (key) {
        node.setAttribute("title", t(key));
      }
    });

    root.querySelectorAll("[data-i18n-placeholder]").forEach((node) => {
      const key = node.getAttribute("data-i18n-placeholder");
      if (key) {
        node.setAttribute("placeholder", t(key));
      }
    });

    root.querySelectorAll("[data-i18n-aria-label]").forEach((node) => {
      const key = node.getAttribute("data-i18n-aria-label");
      if (key) {
        node.setAttribute("aria-label", t(key));
      }
    });
  }

  function applyDocumentMeta() {
    document.documentElement.lang = activeCode;
    document.documentElement.dir = activeDirection;
    document.title = `${t("app.title")} — ${t("app.subtitle")}`;
  }

  async function setLocale(code) {
    const targetCode = typeof code === "string" && code.trim() ? code.trim() : FALLBACK_LOCALE;
    const bundle = await invoke()("get_locale_bundle", { code: targetCode });

    activeCode = bundle.code;
    activeDirection = bundle.direction === "rtl" ? "rtl" : "ltr";
    messages = bundle.messages || {};
    fallbackMessages =
      bundle.code === bundle.fallback_code ? messages : bundle.fallback_messages || {};

    applyDocumentMeta();
    applyDom(document);
    return activeCode;
  }

  async function init(preferredCode) {
    const list = await invoke()("get_locales");
    locales = Array.isArray(list) ? list : [];

    let initialCode = FALLBACK_LOCALE;
    if (
      typeof preferredCode === "string" &&
      preferredCode.trim() &&
      locales.some((loc) => loc.code === preferredCode.trim())
    ) {
      initialCode = preferredCode.trim();
    } else if (locales.length > 0 && !locales.some((loc) => loc.code === initialCode)) {
      initialCode = locales[0].code;
    }

    await setLocale(initialCode);
    return activeCode;
  }

  function getLocale() {
    return activeCode;
  }

  function getLocales() {
    return locales.slice();
  }

  window.I18N = {
    init,
    setLocale,
    getLocale,
    getLocales,
    t,
    formatError,
    formatDate,
    compareStrings,
    applyDom,
  };
})();
