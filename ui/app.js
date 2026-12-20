const invoke = window.__TAURI__.core.invoke;
const listen = window.__TAURI__.event.listen;
const I18N = window.I18N;

let snapshot = null;
let currentTab = "all";
let searchQuery = "";
let sourceFilter = "all";
let sortOrder = "status";
let inspectedId = null;
let selectedIds = new Set();
let lastFilteredIds = [];
let pendingDeleteIds = [];
let lastFocusedBeforeModal = null;
let isScanning = false;
let i18nReady = false;
let refreshTimer = null;
const busyEntryIds = new Set();
let bulkBusy = false;

const el = {
  adminBadge: document.getElementById("adminBadge"),
  btnElevate: document.getElementById("btnElevate"),
  guardDot: document.getElementById("guardDot"),
  guardLabel: document.getElementById("guardLabel"),
  toggleGuardMaster: document.getElementById("toggleGuardMaster"),
  btnRescan: document.getElementById("btnRescan"),

  statAllowed: document.getElementById("statAllowed"),
  statDisabled: document.getElementById("statDisabled"),
  statQuarantine: document.getElementById("statQuarantine"),
  statTotal: document.getElementById("statTotal"),

  alertBanner: document.getElementById("alertBanner"),
  alertBannerText: document.getElementById("alertBannerText"),
  btnOpenQuarantine: document.getElementById("btnOpenQuarantine"),
  quarantineTabCount: document.getElementById("quarantineTabCount"),

  entryFilters: document.getElementById("entryFilters"),
  btnCleanupMissing: document.getElementById("btnCleanupMissing"),
  searchInput: document.getElementById("searchInput"),
  sourceFilter: document.getElementById("sourceFilter"),
  sortOrder: document.getElementById("sortOrder"),

  bulkBar: document.getElementById("bulkBar"),
  bulkCountLabel: document.getElementById("bulkCountLabel"),
  btnBulkSelectAll: document.getElementById("btnBulkSelectAll"),
  btnBulkClear: document.getElementById("btnBulkClear"),
  btnBulkAllow: document.getElementById("btnBulkAllow"),
  btnBulkDisable: document.getElementById("btnBulkDisable"),
  btnBulkBlock: document.getElementById("btnBulkBlock"),
  btnBulkDelete: document.getElementById("btnBulkDelete"),

  viewEntries: document.getElementById("viewEntries"),
  viewEvents: document.getElementById("viewEvents"),
  viewSettings: document.getElementById("viewSettings"),
  entriesContainer: document.getElementById("entriesContainer"),
  eventsContainer: document.getElementById("eventsContainer"),

  entryInspector: document.getElementById("entryInspector"),
  inspectorName: document.getElementById("inspectorName"),
  inspectorBadges: document.getElementById("inspectorBadges"),
  btnCloseInspector: document.getElementById("btnCloseInspector"),
  inspectorBody: document.getElementById("inspectorBody"),
  inspectorFooter: document.getElementById("inspectorFooter"),

  settingLanguage: document.getElementById("settingLanguage"),
  setTheme: document.getElementById("setTheme"),
  setAutoBlock: document.getElementById("setAutoBlock"),
  setScanTasks: document.getElementById("setScanTasks"),
  setMinimizeTray: document.getElementById("setMinimizeTray"),
  setSelfAutostart: document.getElementById("setSelfAutostart"),
  setPollInterval: document.getElementById("setPollInterval"),
  dataDirPath: document.getElementById("dataDirPath"),
  btnOpenDataDir: document.getElementById("btnOpenDataDir"),
  btnImportJson: document.getElementById("btnImportJson"),
  btnExportJson: document.getElementById("btnExportJson"),
  importJsonInput: document.getElementById("importJsonInput"),
  btnClearEvents: document.getElementById("btnClearEvents"),

  confirmModal: document.getElementById("confirmModal"),
  confirmTitle: document.getElementById("confirmTitle"),
  confirmBody: document.getElementById("confirmBody"),
  confirmWarning: document.getElementById("confirmWarning"),
  btnConfirmCancel: document.getElementById("btnConfirmCancel"),
  btnConfirmOk: document.getElementById("btnConfirmOk"),

  toastContainer: document.getElementById("toastContainer"),
};

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function shortHash(hash) {
  if (!hash) return "—";
  return hash.length > 16 ? `${hash.slice(0, 16)}…` : hash;
}

function applyTheme(theme) {
  const valid = theme === "dark" || theme === "light" || theme === "system" ? theme : "system";
  document.documentElement.dataset.theme = valid;
  if (el.setTheme && el.setTheme.value !== valid) {
    el.setTheme.value = valid;
  }
}

function copyText(text) {
  if (!text) return;
  if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
    showToast(I18N.t("toast.copy_failed"), "warn");
    return;
  }
  navigator.clipboard
    .writeText(text)
    .then(() => showToast(I18N.t("toast.command_copied"), "ok"))
    .catch(() => showToast(I18N.t("toast.copy_failed"), "warn"));
}

/**
 * Word-level diff highlighting for tampered startup commands.
 * Returns { oldHtml, newHtml } with removed/added tokens wrapped in span.diff-del / span.diff-ins.
 */
function buildWordDiff(oldStr, newStr) {
  const a = String(oldStr || "").split(/(\s+)/).filter(Boolean);
  const b = String(newStr || "").split(/(\s+)/).filter(Boolean);

  // Fallback for very long command lines to keep UI instant
  if (a.length * b.length > 25000) {
    return {
      oldHtml: `<span class="diff-del">${escapeHtml(oldStr)}</span>`,
      newHtml: `<span class="diff-ins">${escapeHtml(newStr)}</span>`,
    };
  }

  const m = a.length;
  const n = b.length;
  const dp = Array.from({ length: m + 1 }, () => new Uint16Array(n + 1));

  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      if (a[i] === b[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
      }
    }
  }

  let oldHtml = "";
  let newHtml = "";
  let i = 0;
  let j = 0;

  while (i < m && j < n) {
    if (a[i] === b[j]) {
      const safe = escapeHtml(a[i]);
      oldHtml += safe;
      newHtml += safe;
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      oldHtml += /^\s+$/.test(a[i])
        ? escapeHtml(a[i])
        : `<span class="diff-del">${escapeHtml(a[i])}</span>`;
      i++;
    } else {
      newHtml += /^\s+$/.test(b[j])
        ? escapeHtml(b[j])
        : `<span class="diff-ins">${escapeHtml(b[j])}</span>`;
      j++;
    }
  }
  while (i < m) {
    oldHtml += /^\s+$/.test(a[i])
      ? escapeHtml(a[i])
      : `<span class="diff-del">${escapeHtml(a[i])}</span>`;
    i++;
  }
  while (j < n) {
    newHtml += /^\s+$/.test(b[j])
      ? escapeHtml(b[j])
      : `<span class="diff-ins">${escapeHtml(b[j])}</span>`;
    j++;
  }

  return { oldHtml, newHtml };
}

function getSourceLabel(item) {
  if (item.source) {
    return I18N.t(`source.${item.source}`);
  }
  return item.source_label || "";
}

function getCriticalInfo(entry) {
  if (!entry.critical_key) {
    return null;
  }
  return {
    badge: I18N.t(`critical.${entry.critical_key}.badge`),
    hint: I18N.t(`critical.${entry.critical_key}.hint`),
  };
}

function resolveEvent(ev) {
  if (ev.kind) {
    const rawParams = ev.params && typeof ev.params === "object" ? ev.params : {};
    const resolvedParams = { ...rawParams };
    if (typeof rawParams.source_key === "string" && rawParams.source_key) {
      resolvedParams.source = I18N.t(`source.${rawParams.source_key}`);
    }
    const action = I18N.t(`event.${ev.kind}.action`, resolvedParams);
    const details = I18N.t(`event.${ev.kind}.details`, resolvedParams);
    const entryName = ev.entry_name_key
      ? I18N.t(`event.actor.${ev.entry_name_key}`)
      : ev.entry_name || "";
    return { action, entryName, details };
  }
  return {
    action: ev.action || "",
    entryName: ev.entry_name || "",
    details: ev.details || "",
  };
}

function populateLanguageSelect() {
  const locales = I18N.getLocales();
  el.settingLanguage.replaceChildren();
  for (const loc of locales) {
    const opt = document.createElement("option");
    opt.value = loc.code;
    opt.textContent = loc.is_complete
      ? loc.native_name
      : I18N.t("settings.language_incomplete", {
          name: loc.native_name,
          percent: loc.completeness,
        });
    el.settingLanguage.appendChild(opt);
  }
  el.settingLanguage.value = (snapshot && snapshot.active_locale) || I18N.getLocale();
}

function showToast(message, type = "info") {
  const node = document.createElement("div");
  node.className = `toast ${type}`;
  node.textContent = message;
  el.toastContainer.appendChild(node);
  setTimeout(() => node.remove(), 4200);
}

function openDeleteConfirm(entries) {
  const list = Array.isArray(entries) ? entries : [entries];
  if (!list.length) return;
  pendingDeleteIds = list.map((item) => item.id);
  lastFocusedBeforeModal = document.activeElement;

  if (list.length === 1) {
    const entry = list[0];
    el.confirmTitle.textContent = I18N.t("modal.delete_title", { name: entry.name });
    el.confirmBody.textContent = I18N.t("modal.delete_body", { location: entry.location });
    const critical = getCriticalInfo(entry);
    if (critical) {
      el.confirmWarning.textContent = I18N.t("modal.delete_warning", { hint: critical.hint });
      el.confirmWarning.classList.remove("hidden");
    } else {
      el.confirmWarning.classList.add("hidden");
    }
  } else {
    el.confirmTitle.textContent = I18N.t("modal.delete_bulk_title", { count: list.length });
    el.confirmBody.textContent = I18N.t("modal.delete_bulk_body", { count: list.length });
    const criticalItem = list.find((e) => Boolean(e.critical_key));
    if (criticalItem) {
      const info = getCriticalInfo(criticalItem);
      el.confirmWarning.textContent = I18N.t("modal.delete_warning", { hint: info.hint });
      el.confirmWarning.classList.remove("hidden");
    } else {
      el.confirmWarning.classList.add("hidden");
    }
  }

  el.confirmModal.classList.remove("hidden");
  el.btnConfirmCancel.focus();
}

function closeDeleteConfirm() {
  pendingDeleteIds = [];
  el.confirmModal.classList.add("hidden");
  if (lastFocusedBeforeModal && typeof lastFocusedBeforeModal.focus === "function") {
    lastFocusedBeforeModal.focus();
  }
  lastFocusedBeforeModal = null;
}

function switchTab(tab) {
  currentTab = tab;
  document.querySelectorAll(".tab").forEach((btn) => {
    const active = btn.dataset.tab === tab;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
  });

  const isEntriesTab = ["all", "allowed", "disabled", "quarantine"].includes(tab);
  el.entryFilters.classList.toggle("hidden", !isEntriesTab);
  el.viewEntries.classList.toggle("hidden", !isEntriesTab);
  el.viewEvents.classList.toggle("hidden", tab !== "events");
  el.viewSettings.classList.toggle("hidden", tab !== "settings");

  render();
}

function statusBadge(status, presentInSystem) {
  switch (status) {
    case "Allowed":
      return presentInSystem
        ? `<span class="badge badge-ok">${escapeHtml(I18N.t("status.allowed"))}</span>`
        : `<span class="badge badge-muted">${escapeHtml(I18N.t("status.allowed_missing"))}</span>`;
    case "Disabled":
      return `<span class="badge badge-muted">${escapeHtml(I18N.t("status.disabled"))}</span>`;
    case "Blocked":
      return `<span class="badge badge-danger">${escapeHtml(I18N.t("status.blocked"))}</span>`;
    case "Pending":
      return `<span class="badge badge-warn">${escapeHtml(I18N.t("status.pending"))}</span>`;
    case "Tampered":
      return `<span class="badge badge-danger">${escapeHtml(I18N.t("status.tampered"))}</span>`;
    default:
      return `<span class="badge badge-muted">${escapeHtml(status)}</span>`;
  }
}

function renderBulkBar() {
  const count = selectedIds.size;
  el.bulkBar.classList.toggle("hidden", count === 0);
  if (count > 0) {
    el.bulkCountLabel.textContent = I18N.t("bulk.selected", { count });
    el.btnBulkAllow.disabled = bulkBusy;
    el.btnBulkDisable.disabled = bulkBusy;
    el.btnBulkBlock.disabled = bulkBusy;
    el.btnBulkDelete.disabled = bulkBusy;
  }
}

function renderEntryActions(item, isInspector = false) {
  const disabledAttr = busyEntryIds.has(item.id) || bulkBusy ? "disabled" : "";
  const labelRestoreOrig = I18N.t("action.restore_original");
  const labelAcceptNew = I18N.t("action.accept_new");
  const labelAllow = I18N.t("action.allow");
  const labelDisable = I18N.t("action.disable");
  const labelBlock = I18N.t("action.block");
  const labelDelete = I18N.t("action.delete");
  const labelDeleteForeverTip = I18N.t("action.delete_forever_tooltip");
  const labelDeleteTip = I18N.t("action.delete_tooltip");
  const labelToggleDisable = I18N.t("card.toggle_disable_tooltip");
  const labelToggleEnable = I18N.t("card.toggle_enable_tooltip");

  if (item.status === "Tampered") {
    const restoreBtn =
      item.can_restore_original && item.original_command
        ? `<button class="btn btn-success btn-sm" data-action="restore-tampered" data-id="${escapeHtml(item.id)}" ${disabledAttr}>${escapeHtml(labelRestoreOrig)}</button>`
        : "";
    return `
      ${restoreBtn}
      <button class="btn btn-amber btn-sm" data-action="accept-tampered" data-id="${escapeHtml(item.id)}" ${disabledAttr}>${escapeHtml(labelAcceptNew)}</button>
      <button class="btn btn-danger btn-sm" data-action="delete" data-id="${escapeHtml(item.id)}" title="${escapeHtml(labelDeleteForeverTip)}" ${disabledAttr}>${isInspector ? escapeHtml(labelDelete) : "✕"}</button>
    `;
  }

  if (item.status === "Pending") {
    return `
      <button class="btn btn-success btn-sm" data-action="allow" data-id="${escapeHtml(item.id)}" ${disabledAttr}>${escapeHtml(labelAllow)}</button>
      <button class="btn btn-amber btn-sm" data-action="block" data-id="${escapeHtml(item.id)}" ${disabledAttr}>${escapeHtml(labelBlock)}</button>
      <button class="btn btn-danger btn-sm" data-action="delete" data-id="${escapeHtml(item.id)}" title="${escapeHtml(labelDeleteForeverTip)}" ${disabledAttr}>${isInspector ? escapeHtml(labelDelete) : "✕"}</button>
    `;
  }

  if (item.status === "Blocked") {
    return `
      <button class="btn btn-success btn-sm" data-action="allow" data-id="${escapeHtml(item.id)}" ${disabledAttr}>${escapeHtml(labelAllow)}</button>
      <button class="btn btn-danger btn-sm" data-action="delete" data-id="${escapeHtml(item.id)}" title="${escapeHtml(labelDeleteForeverTip)}" ${disabledAttr}>${isInspector ? escapeHtml(labelDelete) : "✕"}</button>
    `;
  }

  if (isInspector) {
    const primaryBtn =
      item.status === "Allowed"
        ? `<button class="btn btn-amber btn-sm" data-action="disable" data-id="${escapeHtml(item.id)}" ${disabledAttr}>${escapeHtml(labelDisable)}</button>`
        : `<button class="btn btn-success btn-sm" data-action="allow" data-id="${escapeHtml(item.id)}" ${disabledAttr}>${escapeHtml(labelAllow)}</button>`;
    return `
      ${primaryBtn}
      <button class="btn btn-danger btn-sm" data-action="delete" data-id="${escapeHtml(item.id)}" ${disabledAttr}>${escapeHtml(labelDelete)}</button>
    `;
  }

  const checked = item.status === "Allowed" ? "checked" : "";
  return `
    <label class="switch" title="${escapeHtml(checked ? labelToggleDisable : labelToggleEnable)}">
      <input type="checkbox" data-action="toggle" data-id="${escapeHtml(item.id)}" ${checked} ${disabledAttr} />
      <span class="slider"></span>
    </label>
    <button class="btn btn-ghost btn-sm" data-action="delete" data-id="${escapeHtml(item.id)}" title="${escapeHtml(labelDeleteTip)}" ${disabledAttr}>✕</button>
  `;
}

function renderInspector() {
  if (!snapshot || !inspectedId) {
    el.entryInspector.classList.add("hidden");
    return;
  }

  const item = snapshot.entries.find((e) => e.id === inspectedId);
  if (!item) {
    inspectedId = null;
    el.entryInspector.classList.add("hidden");
    return;
  }

  const prevScroll = el.inspectorBody.scrollTop;
  el.entryInspector.classList.remove("hidden");
  el.inspectorName.textContent = item.name;

  const critical = getCriticalInfo(item);
  const labelUac = I18N.t("card.uac_badge");
  const labelUacTip = I18N.t("card.uac_tooltip");
  const adminBadge =
    item.requires_admin && !snapshot.is_admin
      ? `<span class="source-tag" title="${escapeHtml(labelUacTip)}">${escapeHtml(labelUac)}</span>`
      : "";
  const criticalBadge = critical
    ? `<span class="hint-tag" title="${escapeHtml(critical.hint)}">${escapeHtml(critical.badge)}</span>`
    : "";

  el.inspectorBadges.innerHTML = `
    ${statusBadge(item.status, item.present_in_system)}
    <span class="source-tag">${escapeHtml(getSourceLabel(item))}</span>
    ${adminBadge}
    ${criticalBadge}
  `;

  let sectionsHtml = "";

  if (critical) {
    sectionsHtml += `<div class="inspector-hint-box">${escapeHtml(critical.hint)}</div>`;
  }

  if (item.status === "Tampered") {
    let diffContent = "";
    if (item.original_command) {
      const { oldHtml, newHtml } = buildWordDiff(item.original_command, item.command);
      diffContent = `
        <div class="diff-line"><strong>${escapeHtml(I18N.t("card.tamper_old"))}</strong> ${oldHtml}</div>
        <div class="diff-line"><strong>${escapeHtml(I18N.t("card.tamper_new"))}</strong> ${newHtml}</div>
      `;
    } else if (item.original_content_hash) {
      diffContent = `
        <div class="diff-line"><strong>${escapeHtml(I18N.t("card.tamper_file"))}</strong> ${escapeHtml(shortHash(item.original_content_hash))} → ${escapeHtml(shortHash(item.content_hash))}</div>
      `;
    }
    if (diffContent) {
      sectionsHtml += `
        <div class="inspector-section">
          <div class="inspector-label">${escapeHtml(I18N.t("inspector.tamper_title"))}</div>
          <div class="tamper-diff">${diffContent}</div>
        </div>
      `;
    }
  }

  const labelCopy = I18N.t("action.copy");
  const labelCopyTip = I18N.t("action.copy_tooltip");
  const labelReveal = I18N.t("action.reveal");
  const labelRevealTip = I18N.t("action.reveal_tooltip");

  sectionsHtml += `
    <div class="inspector-section">
      <div class="inspector-section-head">
        <span class="inspector-label">${escapeHtml(I18N.t("inspector.command"))}</span>
        <div class="entry-meta-actions">
          <button class="mini-btn" data-action="copy" data-copy="${escapeHtml(item.command)}" title="${escapeHtml(labelCopyTip)}">${escapeHtml(labelCopy)}</button>
          <button class="mini-btn" data-action="reveal" data-id="${escapeHtml(item.id)}" title="${escapeHtml(labelRevealTip)}">${escapeHtml(labelReveal)}</button>
        </div>
      </div>
      <div class="inspector-code-box">${escapeHtml(item.command || I18N.t("card.no_command"))}</div>
    </div>

    <div class="inspector-section">
      <div class="inspector-section-head">
        <span class="inspector-label">${escapeHtml(I18N.t("inspector.location"))}</span>
        <div class="entry-meta-actions">
          <button class="mini-btn" data-action="copy" data-copy="${escapeHtml(item.location)}" title="${escapeHtml(labelCopyTip)}">${escapeHtml(labelCopy)}</button>
        </div>
      </div>
      <div class="inspector-code-box">${escapeHtml(item.location)}</div>
    </div>
  `;

  const metaRows = [
    [I18N.t("inspector.meta_source"), getSourceLabel(item), false],
    item.reg_value_type
      ? [I18N.t("inspector.meta_reg_type"), item.reg_value_type, true]
      : null,
    [I18N.t("inspector.meta_first_seen"), I18N.formatDate(item.first_seen), true],
    [I18N.t("inspector.meta_last_seen"), I18N.formatDate(item.last_seen), true],
    item.content_hash
      ? [I18N.t("inspector.meta_hash"), item.content_hash, true]
      : null,
    item.quarantine_path
      ? [I18N.t("inspector.meta_quarantine"), item.quarantine_path, true]
      : null,
  ].filter(Boolean);

  sectionsHtml += `
    <div class="inspector-section">
      <div class="inspector-meta-grid">
        ${metaRows
          .map(
            ([k, v, mono]) => `
            <span class="inspector-meta-key">${escapeHtml(k)}</span>
            <span class="inspector-meta-val${mono ? " mono" : ""}">${escapeHtml(v)}</span>
          `
          )
          .join("")}
      </div>
    </div>
  `;

  el.inspectorBody.innerHTML = sectionsHtml;
  el.inspectorBody.scrollTop = prevScroll;
  el.inspectorFooter.innerHTML = renderEntryActions(item, true);
}

function renderEntries() {
  if (!snapshot) return;

  const existingIds = new Set(snapshot.entries.map((e) => e.id));
  for (const id of [...selectedIds]) {
    if (!existingIds.has(id)) selectedIds.delete(id);
  }

  const q = searchQuery.trim().toLowerCase();
  const filtered = snapshot.entries.filter((item) => {
    if (currentTab === "allowed" && item.status !== "Allowed") return false;
    if (currentTab === "disabled" && item.status !== "Disabled") return false;
    if (
      currentTab === "quarantine" &&
      !["Blocked", "Pending", "Tampered"].includes(item.status)
    ) {
      return false;
    }
    if (sourceFilter !== "all" && item.source_category !== sourceFilter) return false;

    if (q) {
      const hay = `${item.name} ${item.command} ${item.location} ${getSourceLabel(item)}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const rank = { Tampered: 0, Blocked: 1, Pending: 2, Allowed: 3, Disabled: 4 };
  filtered.sort((a, b) => {
    if (sortOrder === "name") {
      return I18N.compareStrings(a.name, b.name);
    }
    if (sortOrder === "recent") {
      const cmp = String(b.last_seen || "").localeCompare(String(a.last_seen || ""));
      if (cmp !== 0) return cmp;
      return I18N.compareStrings(a.name, b.name);
    }
    const r = (rank[a.status] ?? 9) - (rank[b.status] ?? 9);
    if (r !== 0) return r;
    return I18N.compareStrings(a.name, b.name);
  });

  lastFilteredIds = filtered.map((item) => item.id);
  renderBulkBar();

  const prevScroll = el.entriesContainer.scrollTop;

  if (filtered.length === 0) {
    el.entriesContainer.innerHTML = `<div class="empty-state">${escapeHtml(I18N.t("empty.entries"))}</div>`;
    renderInspector();
    return;
  }

  const labelNoCommand = I18N.t("card.no_command");
  const labelUac = I18N.t("card.uac_badge");
  const labelUacTip = I18N.t("card.uac_tooltip");
  const labelInspectTip = I18N.t("card.inspect_tooltip");

  el.entriesContainer.innerHTML = filtered
    .map((item) => {
      const statusClass = `status-${item.status.toLowerCase()}`;
      const isInspected = item.id === inspectedId ? "selected" : "";
      const isChecked = selectedIds.has(item.id) ? "checked" : "";
      const critical = getCriticalInfo(item);
      const hintHtml = critical
        ? `<span class="hint-tag" title="${escapeHtml(critical.hint)}">${escapeHtml(critical.badge)}</span>`
        : "";
      const adminNeedHtml =
        item.requires_admin && !snapshot.is_admin
          ? `<span class="source-tag" title="${escapeHtml(labelUacTip)}">${escapeHtml(labelUac)}</span>`
          : "";

      let inlineTamper = "";
      if (item.status === "Tampered") {
        if (item.original_command) {
          const { oldHtml, newHtml } = buildWordDiff(item.original_command, item.command);
          inlineTamper = `
            <div class="tamper-diff tamper-diff-inline">
              <div class="diff-line"><strong>${escapeHtml(I18N.t("card.tamper_old"))}</strong> ${oldHtml}</div>
              <div class="diff-line"><strong>${escapeHtml(I18N.t("card.tamper_new"))}</strong> ${newHtml}</div>
            </div>
          `;
        } else if (item.original_content_hash) {
          inlineTamper = `
            <div class="tamper-diff tamper-diff-inline">
              <div class="diff-line"><strong>${escapeHtml(I18N.t("card.tamper_file"))}</strong> ${escapeHtml(shortHash(item.original_content_hash))} → ${escapeHtml(shortHash(item.content_hash))}</div>
            </div>
          `;
        }
      }

      const cmdDisplay = item.command || labelNoCommand;

      return `
        <article class="entry-card ${statusClass} ${isInspected}" data-entry-id="${escapeHtml(item.id)}" title="${escapeHtml(labelInspectTip)}">
          <div class="entry-select-wrap">
            <input type="checkbox" class="entry-select-box" data-action="select" data-id="${escapeHtml(item.id)}" ${isChecked} aria-label="${escapeHtml(item.name)}" />
          </div>
          <div class="entry-main">
            <div class="entry-top">
              <span class="entry-name" title="${escapeHtml(item.name)}">${escapeHtml(item.name)}</span>
              ${statusBadge(item.status, item.present_in_system)}
              <span class="source-tag">${escapeHtml(getSourceLabel(item))}</span>
              ${adminNeedHtml}
              ${hintHtml}
            </div>
            <div class="entry-command-preview" title="${escapeHtml(cmdDisplay)}">${escapeHtml(cmdDisplay)}</div>
            ${inlineTamper}
          </div>
          <div class="entry-actions">${renderEntryActions(item, false)}</div>
        </article>
      `;
    })
    .join("");

  el.entriesContainer.scrollTop = prevScroll;
  renderInspector();
}

function renderEvents() {
  if (!snapshot) return;
  const prevScroll = el.eventsContainer.scrollTop;
  if (!snapshot.events.length) {
    el.eventsContainer.innerHTML = `<div class="empty-state">${escapeHtml(I18N.t("empty.events"))}</div>`;
    return;
  }

  el.eventsContainer.innerHTML = snapshot.events
    .map((ev) => {
      const levelLower = String(ev.level || "info").toLowerCase();
      const badgeClass =
        levelLower === "block" || levelLower === "error"
          ? "badge-danger"
          : levelLower === "warn"
            ? "badge-warn"
            : "badge-ok";
      const levelLabel = I18N.t(`level.${levelLower}`);
      const resolved = resolveEvent(ev);
      return `
        <div class="event-row">
          <span class="event-time">${escapeHtml(I18N.formatDate(ev.timestamp))}</span>
          <span class="badge ${badgeClass}">${escapeHtml(levelLabel)}</span>
          <strong>${escapeHtml(resolved.action)} (${escapeHtml(resolved.entryName)})</strong>
          <span class="event-details">${escapeHtml(resolved.details)}</span>
        </div>
      `;
    })
    .join("");
  el.eventsContainer.scrollTop = prevScroll;
}

function renderSettings() {
  if (!snapshot) return;
  el.settingLanguage.value = snapshot.active_locale || I18N.getLocale();
  el.setTheme.value = snapshot.settings.theme || "system";
  el.setAutoBlock.checked = snapshot.settings.auto_block_new;
  el.setScanTasks.checked = snapshot.settings.scan_scheduled_tasks;
  el.setMinimizeTray.checked = snapshot.settings.minimize_to_tray;
  el.setSelfAutostart.checked = snapshot.self_autostart;
  if (document.activeElement !== el.setPollInterval) {
    el.setPollInterval.value = snapshot.settings.poll_interval_secs;
  }
  el.dataDirPath.textContent = snapshot.data_dir;
}

function render() {
  if (!snapshot || !i18nReady) return;

  applyTheme(snapshot.settings.theme || "system");

  // Admin status
  if (snapshot.is_admin) {
    el.adminBadge.textContent = I18N.t("header.admin");
    el.adminBadge.className = "badge badge-ok";
    el.btnElevate.classList.add("hidden");
  } else {
    el.adminBadge.textContent = I18N.t("header.standard_user");
    el.adminBadge.className = "badge badge-warn";
    el.btnElevate.classList.remove("hidden");
  }

  // Guard status
  const active = snapshot.settings.guard_enabled;
  el.toggleGuardMaster.checked = active;
  el.guardLabel.textContent = active ? I18N.t("header.guard_active") : I18N.t("header.guard_paused");
  el.guardDot.classList.toggle("paused", !active);

  // Scan button label
  el.btnRescan.textContent = isScanning ? I18N.t("header.scanning") : I18N.t("header.scan");

  // Stats
  const quarantineCount =
    snapshot.stats.blocked + snapshot.stats.pending + snapshot.stats.tampered;
  el.statAllowed.textContent = snapshot.stats.allowed;
  el.statDisabled.textContent = snapshot.stats.disabled;
  el.statQuarantine.textContent = quarantineCount;
  el.statTotal.textContent = snapshot.stats.total;

  // Missing allowed cleanup button
  const missing = snapshot.stats.missing_allowed || 0;
  el.btnCleanupMissing.textContent = I18N.t("filter.cleanup_missing", { count: missing });
  el.btnCleanupMissing.classList.toggle("hidden", missing === 0);

  // Quarantine banner & tab counter
  el.alertBanner.classList.toggle("hidden", quarantineCount === 0);
  el.alertBannerText.textContent = I18N.t("banner.body", { count: quarantineCount });
  el.quarantineTabCount.textContent = quarantineCount;
  el.quarantineTabCount.classList.toggle("hidden", quarantineCount === 0);

  if (currentTab === "events") {
    renderEvents();
  } else if (currentTab === "settings") {
    renderSettings();
  } else {
    renderEntries();
  }
}

async function refreshSnapshot() {
  try {
    snapshot = await invoke("get_snapshot");
    render();
  } catch (err) {
    showToast(I18N.t("toast.load_error", { error: I18N.formatError(err) }), "block");
  }
}

function scheduleRefresh() {
  if (refreshTimer) {
    clearTimeout(refreshTimer);
  }
  refreshTimer = setTimeout(() => {
    refreshTimer = null;
    refreshSnapshot();
  }, 120);
}

async function runEntryAction(action, id) {
  if (!id || busyEntryIds.has(id)) return;
  busyEntryIds.add(id);
  renderEntries();
  try {
    if (action === "allow") {
      const prevStatus = snapshot?.entries.find((e) => e.id === id)?.status;
      snapshot = await invoke("allow_entry", { id });
      showToast(
        I18N.t(prevStatus === "Disabled" ? "toast.entry_enabled" : "toast.entry_allowed"),
        "ok"
      );
    } else if (action === "disable") {
      snapshot = await invoke("disable_entry", { id });
      showToast(I18N.t("toast.entry_disabled"), "warn");
    } else if (action === "block") {
      snapshot = await invoke("block_entry", { id });
      showToast(I18N.t("toast.entry_blocked"), "warn");
    } else if (action === "accept-tampered") {
      snapshot = await invoke("accept_tampered", { id });
      showToast(I18N.t("toast.tamper_accepted"), "ok");
    } else if (action === "restore-tampered") {
      snapshot = await invoke("restore_tampered", { id });
      showToast(I18N.t("toast.tamper_restored"), "ok");
    }
  } catch (err) {
    showToast(I18N.formatError(err), "block");
    await refreshSnapshot();
  } finally {
    busyEntryIds.delete(id);
    render();
  }
}

async function runBulkAction(action, ids) {
  if (!ids.length || bulkBusy) return;
  bulkBusy = true;
  renderBulkBar();
  renderEntries();
  try {
    snapshot = await invoke("bulk_action", { ids, action });
    selectedIds.clear();
    showToast(I18N.t("toast.bulk_done", { count: ids.length }), action === "allow" ? "ok" : "warn");
  } catch (err) {
    showToast(I18N.formatError(err), "block");
    await refreshSnapshot();
    if (snapshot) {
      const expectedStatus =
        action === "allow" ? "Allowed" : action === "disable" ? "Disabled" : action === "block" ? "Blocked" : null;
      const byId = new Map(snapshot.entries.map((e) => [e.id, e]));
      for (const id of ids) {
        const current = byId.get(id);
        if (!current || (expectedStatus && current.status === expectedStatus)) {
          selectedIds.delete(id);
        }
      }
    }
  } finally {
    bulkBusy = false;
    render();
  }
}

async function saveCurrentSettings(silent = false) {
  if (!snapshot) return;
  const rawPoll = el.setPollInterval.value.trim() === "" ? NaN : Number(el.setPollInterval.value);
  const poll = Math.max(1, Math.min(60, Number.isFinite(rawPoll) ? Math.round(rawPoll) : 5));
  el.setPollInterval.value = poll;
  const theme = el.setTheme.value || "system";
  applyTheme(theme);

  const updated = {
    ...snapshot.settings,
    guard_enabled: snapshot.settings.guard_enabled,
    auto_block_new: el.setAutoBlock.checked,
    scan_scheduled_tasks: el.setScanTasks.checked,
    minimize_to_tray: el.setMinimizeTray.checked,
    poll_interval_secs: poll,
    language: snapshot.settings.language,
    theme,
  };
  try {
    snapshot = await invoke("update_settings", { settings: updated });
    render();
    if (!silent) {
      showToast(I18N.t("toast.save_ok"), "ok");
    }
  } catch (err) {
    showToast(I18N.t("toast.save_error", { error: I18N.formatError(err) }), "block");
    await refreshSnapshot();
  }
}

// Navigation & Filters
document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
});

document.querySelectorAll(".stat-card").forEach((card) => {
  card.addEventListener("click", () => switchTab(card.dataset.jumpTab));
});

el.btnOpenQuarantine.addEventListener("click", () => switchTab("quarantine"));

el.btnCleanupMissing.addEventListener("click", async () => {
  el.btnCleanupMissing.disabled = true;
  try {
    snapshot = await invoke("cleanup_missing_entries");
    render();
    showToast(I18N.t("toast.cleanup_ok"), "ok");
  } catch (err) {
    showToast(I18N.formatError(err), "block");
  } finally {
    el.btnCleanupMissing.disabled = false;
  }
});

el.searchInput.addEventListener("input", (e) => {
  searchQuery = e.target.value;
  renderEntries();
});

el.sourceFilter.addEventListener("change", (e) => {
  sourceFilter = e.target.value;
  renderEntries();
});

el.sortOrder.addEventListener("change", (e) => {
  sortOrder = e.target.value;
  renderEntries();
});

// Bulk Bar listeners
el.btnBulkSelectAll.addEventListener("click", () => {
  for (const id of lastFilteredIds) {
    selectedIds.add(id);
  }
  renderEntries();
});

el.btnBulkClear.addEventListener("click", () => {
  selectedIds.clear();
  renderEntries();
});

el.btnBulkAllow.addEventListener("click", () => runBulkAction("allow", [...selectedIds]));
el.btnBulkDisable.addEventListener("click", () => runBulkAction("disable", [...selectedIds]));
el.btnBulkBlock.addEventListener("click", () => runBulkAction("block", [...selectedIds]));
el.btnBulkDelete.addEventListener("click", () => {
  if (!snapshot) return;
  const targets = snapshot.entries.filter((e) => selectedIds.has(e.id));
  if (targets.length) {
    openDeleteConfirm(targets);
  }
});

// Topbar actions
el.btnRescan.addEventListener("click", async () => {
  if (isScanning) return;
  isScanning = true;
  el.btnRescan.disabled = true;
  el.btnRescan.textContent = I18N.t("header.scanning");
  try {
    snapshot = await invoke("rescan_now");
    render();
    showToast(I18N.t("toast.scan_ok"), "ok");
  } catch (err) {
    showToast(I18N.t("toast.scan_error", { error: I18N.formatError(err) }), "block");
  } finally {
    isScanning = false;
    el.btnRescan.disabled = false;
    el.btnRescan.textContent = I18N.t("header.scan");
  }
});

el.toggleGuardMaster.addEventListener("change", async (e) => {
  if (!snapshot) return;
  el.toggleGuardMaster.disabled = true;
  const updated = { ...snapshot.settings, guard_enabled: e.target.checked };
  try {
    snapshot = await invoke("update_settings", { settings: updated });
    render();
    showToast(
      e.target.checked ? I18N.t("toast.guard_enabled") : I18N.t("toast.guard_paused"),
      e.target.checked ? "ok" : "warn"
    );
  } catch (err) {
    showToast(I18N.t("toast.guard_error", { error: I18N.formatError(err) }), "block");
    await refreshSnapshot();
  } finally {
    el.toggleGuardMaster.disabled = false;
  }
});

el.btnElevate.addEventListener("click", async () => {
  el.btnElevate.disabled = true;
  try {
    await invoke("relaunch_as_admin");
  } catch (err) {
    showToast(I18N.formatError(err), "warn");
  } finally {
    el.btnElevate.disabled = false;
  }
});

// Shared click handler for entry action buttons (both list rows and inspector drawer)
async function handleEntryButtonClick(btn) {
  const { action, id } = btn.dataset;

  if (action === "copy") {
    copyText(btn.dataset.copy);
    return;
  }

  if (action === "reveal") {
    try {
      await invoke("open_entry_location", { id });
    } catch (err) {
      showToast(I18N.formatError(err), "warn");
    }
    return;
  }

  if (action === "delete") {
    const entry = snapshot?.entries.find((item) => item.id === id);
    if (entry) {
      openDeleteConfirm(entry);
    }
    return;
  }

  await runEntryAction(action, id);
}

el.entriesContainer.addEventListener("click", async (e) => {
  const btn = e.target.closest("button[data-action]");
  if (btn) {
    e.stopPropagation();
    await handleEntryButtonClick(btn);
    return;
  }

  if (e.target.closest("input, label.switch")) {
    return;
  }

  const card = e.target.closest(".entry-card[data-entry-id]");
  if (card) {
    const id = card.dataset.entryId;
    inspectedId = inspectedId === id ? null : id;
    renderEntries();
  }
});

el.entriesContainer.addEventListener("change", async (e) => {
  const selectBox = e.target.closest('input[data-action="select"]');
  if (selectBox) {
    const id = selectBox.dataset.id;
    if (selectBox.checked) {
      selectedIds.add(id);
    } else {
      selectedIds.delete(id);
    }
    renderBulkBar();
    return;
  }

  const input = e.target.closest('input[data-action="toggle"]');
  if (!input) return;
  const id = input.dataset.id;
  await runEntryAction(input.checked ? "allow" : "disable", id);
});

el.entryInspector.addEventListener("click", async (e) => {
  const btn = e.target.closest("button[data-action]");
  if (!btn) return;
  await handleEntryButtonClick(btn);
});

el.btnCloseInspector.addEventListener("click", () => {
  inspectedId = null;
  renderEntries();
});

// Confirmation modal + focus trap + Escape handling
el.btnConfirmCancel.addEventListener("click", closeDeleteConfirm);

el.confirmModal.addEventListener("click", (e) => {
  if (e.target === el.confirmModal) {
    closeDeleteConfirm();
  }
});

document.addEventListener("keydown", (e) => {
  const modalOpen = !el.confirmModal.classList.contains("hidden");
  if (modalOpen) {
    if (e.key === "Escape") {
      e.preventDefault();
      closeDeleteConfirm();
      return;
    }
    if (e.key === "Tab") {
      const focusable = [el.btnConfirmCancel, el.btnConfirmOk];
      const idx = focusable.indexOf(document.activeElement);
      e.preventDefault();
      if (e.shiftKey) {
        focusable[(idx <= 0 ? focusable.length : idx) - 1].focus();
      } else {
        focusable[(idx + 1) % focusable.length].focus();
      }
    }
    return;
  }

  if (e.key === "Escape" && inspectedId) {
    inspectedId = null;
    renderEntries();
  }
});

el.btnConfirmOk.addEventListener("click", async () => {
  const ids = [...pendingDeleteIds];
  closeDeleteConfirm();
  if (!ids.length) return;

  if (ids.length === 1) {
    const id = ids[0];
    busyEntryIds.add(id);
    renderEntries();
    try {
      snapshot = await invoke("delete_entry", { id });
      selectedIds.delete(id);
      if (inspectedId === id) inspectedId = null;
      showToast(I18N.t("toast.entry_deleted"), "warn");
    } catch (err) {
      showToast(I18N.formatError(err), "block");
      await refreshSnapshot();
    } finally {
      busyEntryIds.delete(id);
      render();
    }
  } else {
    await runBulkAction("delete", ids);
  }
});

// Events view
el.btnClearEvents.addEventListener("click", async () => {
  el.btnClearEvents.disabled = true;
  try {
    snapshot = await invoke("clear_events");
    render();
    showToast(I18N.t("toast.events_cleared"), "ok");
  } catch (err) {
    showToast(I18N.formatError(err), "block");
  } finally {
    el.btnClearEvents.disabled = false;
  }
});

// Settings listeners
el.settingLanguage.addEventListener("change", async (e) => {
  if (!snapshot) return;
  const selectedCode = e.target.value;
  el.settingLanguage.disabled = true;
  const updated = { ...snapshot.settings, language: selectedCode };
  try {
    snapshot = await invoke("update_settings", { settings: updated });
    const resolved = snapshot.active_locale || snapshot.settings.language || selectedCode;
    await I18N.setLocale(resolved);
    populateLanguageSelect();
    render();
    const activeInfo = I18N.getLocales().find((l) => l.code === resolved);
    const langName = activeInfo ? activeInfo.native_name : resolved;
    showToast(I18N.t("toast.language_changed", { language: langName }), "ok");
  } catch (err) {
    el.settingLanguage.value = I18N.getLocale();
    showToast(I18N.formatError(err), "block");
    try {
      await refreshSnapshot();
    } finally {
      el.settingLanguage.value = I18N.getLocale();
    }
  } finally {
    el.settingLanguage.disabled = false;
  }
});

el.setTheme.addEventListener("change", () => saveCurrentSettings());
el.setAutoBlock.addEventListener("change", () => saveCurrentSettings());
el.setScanTasks.addEventListener("change", () => saveCurrentSettings());
el.setMinimizeTray.addEventListener("change", () => saveCurrentSettings());
el.setPollInterval.addEventListener("change", () => saveCurrentSettings());

el.setSelfAutostart.addEventListener("change", async (e) => {
  el.setSelfAutostart.disabled = true;
  try {
    snapshot = await invoke("toggle_self_autostart", { enable: e.target.checked });
    render();
    showToast(
      e.target.checked
        ? I18N.t("toast.self_autostart_enabled")
        : I18N.t("toast.self_autostart_disabled"),
      "ok"
    );
  } catch (err) {
    showToast(I18N.formatError(err), "block");
    await refreshSnapshot();
  } finally {
    el.setSelfAutostart.disabled = false;
  }
});

el.btnOpenDataDir.addEventListener("click", async () => {
  try {
    await invoke("open_data_folder");
  } catch (err) {
    showToast(I18N.formatError(err), "warn");
  }
});

el.btnExportJson.addEventListener("click", async () => {
  el.btnExportJson.disabled = true;
  try {
    const json = await invoke("export_whitelist");
    const blob = new Blob([json], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "autorunguard-whitelist.json";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    showToast(I18N.t("toast.export_ok"), "ok");
  } catch (err) {
    showToast(I18N.formatError(err), "block");
  } finally {
    el.btnExportJson.disabled = false;
  }
});

el.btnImportJson.addEventListener("click", () => {
  el.importJsonInput.value = "";
  el.importJsonInput.click();
});

el.importJsonInput.addEventListener("change", async (e) => {
  const file = e.target.files && e.target.files[0];
  if (!file) return;
  el.btnImportJson.disabled = true;
  try {
    const json = await file.text();
    snapshot = await invoke("import_whitelist", { json });
    const resolved = snapshot.active_locale || snapshot.settings.language;
    if (resolved && resolved !== I18N.getLocale()) {
      await I18N.setLocale(resolved);
      populateLanguageSelect();
    }
    selectedIds.clear();
    inspectedId = null;
    render();
    showToast(I18N.t("toast.import_ok", { count: snapshot.entries.length }), "ok");
  } catch (err) {
    showToast(I18N.formatError(err), "block");
  } finally {
    el.btnImportJson.disabled = false;
    el.importJsonInput.value = "";
  }
});

// Live backend events (bound only after i18n is ready)
function bindBackendListeners() {
  listen("state-updated", () => {
    scheduleRefresh();
  });

  // Note: state-updated already triggers scheduleRefresh(), so guard-alert only displays the toast.
  listen("guard-alert", (event) => {
    const payload = event.payload || {};
    const title = payload.title || I18N.t("toast.alert_default_title");
    showToast(`${title}: ${payload.message || ""}`, payload.level || "block");
  });
}

// Initial load
async function bootstrap() {
  let loadErr = null;
  try {
    snapshot = await invoke("get_snapshot");
  } catch (err) {
    loadErr = err;
  }

  if (snapshot?.settings?.theme) {
    applyTheme(snapshot.settings.theme);
  }

  try {
    await I18N.init(snapshot?.active_locale);
    i18nReady = true;
    populateLanguageSelect();
  } catch (i18nErr) {
    console.error("Failed to initialize i18n:", i18nErr);
    if (loadErr) {
      showToast(`Failed to load state: ${I18N.formatError(loadErr)}`, "block");
    }
    return;
  }

  bindBackendListeners();

  if (snapshot) {
    render();
  }
  if (loadErr) {
    showToast(I18N.t("toast.load_error", { error: I18N.formatError(loadErr) }), "block");
  }
}

bootstrap();
