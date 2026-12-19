const invoke = window.__TAURI__.core.invoke;
const listen = window.__TAURI__.event.listen;
const I18N = window.I18N;

let snapshot = null;
let currentTab = "all";
let searchQuery = "";
let sourceFilter = "all";
let pendingDeleteId = null;
let isScanning = false;
let i18nReady = false;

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

  viewEntries: document.getElementById("viewEntries"),
  viewEvents: document.getElementById("viewEvents"),
  viewSettings: document.getElementById("viewSettings"),
  entriesContainer: document.getElementById("entriesContainer"),
  eventsContainer: document.getElementById("eventsContainer"),

  settingLanguage: document.getElementById("settingLanguage"),
  setAutoBlock: document.getElementById("setAutoBlock"),
  setScanTasks: document.getElementById("setScanTasks"),
  setMinimizeTray: document.getElementById("setMinimizeTray"),
  setSelfAutostart: document.getElementById("setSelfAutostart"),
  setPollInterval: document.getElementById("setPollInterval"),
  dataDirPath: document.getElementById("dataDirPath"),
  btnOpenDataDir: document.getElementById("btnOpenDataDir"),
  btnExportJson: document.getElementById("btnExportJson"),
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
    .replace(/"/g, "&quot;");
}

function shortHash(hash) {
  if (!hash) return "—";
  return hash.length > 12 ? `${hash.slice(0, 12)}…` : hash;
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

function openDeleteConfirm(entry) {
  pendingDeleteId = entry.id;
  el.confirmTitle.textContent = I18N.t("modal.delete_title", { name: entry.name });
  el.confirmBody.textContent = I18N.t("modal.delete_body", { location: entry.location });
  const critical = getCriticalInfo(entry);
  if (critical) {
    el.confirmWarning.textContent = I18N.t("modal.delete_warning", { hint: critical.hint });
    el.confirmWarning.classList.remove("hidden");
  } else {
    el.confirmWarning.classList.add("hidden");
  }
  el.confirmModal.classList.remove("hidden");
  el.btnConfirmCancel.focus();
}

function closeDeleteConfirm() {
  pendingDeleteId = null;
  el.confirmModal.classList.add("hidden");
}

function switchTab(tab) {
  currentTab = tab;
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.tab === tab);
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

function renderEntries() {
  if (!snapshot) return;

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

  // Sort: Tampered/Blocked/Pending first, then Allowed, then Disabled
  const rank = { Tampered: 0, Blocked: 1, Pending: 2, Allowed: 3, Disabled: 4 };
  filtered.sort((a, b) => {
    const r = (rank[a.status] ?? 9) - (rank[b.status] ?? 9);
    if (r !== 0) return r;
    return I18N.compareStrings(a.name, b.name);
  });

  if (filtered.length === 0) {
    el.entriesContainer.innerHTML = `<div class="empty-state">${escapeHtml(I18N.t("empty.entries"))}</div>`;
    return;
  }

  const labelNoCommand = I18N.t("card.no_command");
  const labelCopy = I18N.t("action.copy");
  const labelCopyTip = I18N.t("action.copy_tooltip");
  const labelReveal = I18N.t("action.reveal");
  const labelRevealTip = I18N.t("action.reveal_tooltip");
  const labelUac = I18N.t("card.uac_badge");
  const labelUacTip = I18N.t("card.uac_tooltip");
  const labelTamperOld = I18N.t("card.tamper_old");
  const labelTamperNew = I18N.t("card.tamper_new");
  const labelTamperFile = I18N.t("card.tamper_file");
  const labelRestoreOrig = I18N.t("action.restore_original");
  const labelAcceptNew = I18N.t("action.accept_new");
  const labelAllow = I18N.t("action.allow");
  const labelBlock = I18N.t("action.block");
  const labelDelete = I18N.t("action.delete");
  const labelDeleteForeverTip = I18N.t("action.delete_forever_tooltip");
  const labelDeleteTip = I18N.t("action.delete_tooltip");
  const labelToggleDisable = I18N.t("card.toggle_disable_tooltip");
  const labelToggleEnable = I18N.t("card.toggle_enable_tooltip");

  el.entriesContainer.innerHTML = filtered
    .map((item) => {
      const statusClass = `status-${item.status.toLowerCase()}`;
      const critical = getCriticalInfo(item);
      const hintHtml = critical
        ? `<span class="hint-tag" title="${escapeHtml(critical.hint)}">${escapeHtml(critical.badge)}</span>`
        : "";
      const adminNeedHtml =
        item.requires_admin && !snapshot.is_admin
          ? `<span class="source-tag" title="${escapeHtml(labelUacTip)}">${escapeHtml(labelUac)}</span>`
          : "";

      let diffHtml = "";
      if (item.status === "Tampered") {
        if (item.original_command) {
          diffHtml = `
            <div class="tamper-diff">
              <div><strong>${escapeHtml(labelTamperOld)}</strong> ${escapeHtml(item.original_command)}</div>
              <div><strong>${escapeHtml(labelTamperNew)}</strong> ${escapeHtml(item.command)}</div>
            </div>
          `;
        } else if (item.original_content_hash) {
          diffHtml = `
            <div class="tamper-diff">
              <div><strong>${escapeHtml(labelTamperFile)}</strong> ${escapeHtml(shortHash(item.original_content_hash))} → ${escapeHtml(shortHash(item.content_hash))}</div>
            </div>
          `;
        }
      }

      let actionsHtml = "";
      if (item.status === "Tampered") {
        const restoreBtn =
          item.can_restore_original && item.original_command
            ? `<button class="btn btn-success btn-sm" data-action="restore-tampered" data-id="${escapeHtml(item.id)}">${escapeHtml(labelRestoreOrig)}</button>`
            : "";
        actionsHtml = `
          ${restoreBtn}
          <button class="btn btn-amber btn-sm" data-action="accept-tampered" data-id="${escapeHtml(item.id)}">${escapeHtml(labelAcceptNew)}</button>
          <button class="btn btn-ghost btn-sm" data-action="delete" data-id="${escapeHtml(item.id)}" title="${escapeHtml(labelDeleteForeverTip)}">✕</button>
        `;
      } else if (item.status === "Pending") {
        actionsHtml = `
          <button class="btn btn-success btn-sm" data-action="allow" data-id="${escapeHtml(item.id)}">${escapeHtml(labelAllow)}</button>
          <button class="btn btn-amber btn-sm" data-action="block" data-id="${escapeHtml(item.id)}">${escapeHtml(labelBlock)}</button>
          <button class="btn btn-danger btn-sm" data-action="delete" data-id="${escapeHtml(item.id)}">${escapeHtml(labelDelete)}</button>
        `;
      } else if (item.status === "Blocked") {
        actionsHtml = `
          <button class="btn btn-success btn-sm" data-action="allow" data-id="${escapeHtml(item.id)}">${escapeHtml(labelAllow)}</button>
          <button class="btn btn-danger btn-sm" data-action="delete" data-id="${escapeHtml(item.id)}">${escapeHtml(labelDelete)}</button>
        `;
      } else {
        const checked = item.status === "Allowed" ? "checked" : "";
        actionsHtml = `
          <label class="switch" title="${escapeHtml(checked ? labelToggleDisable : labelToggleEnable)}">
            <input type="checkbox" data-action="toggle" data-id="${escapeHtml(item.id)}" ${checked} />
            <span class="slider"></span>
          </label>
          <button class="btn btn-ghost btn-sm" data-action="delete" data-id="${escapeHtml(item.id)}" title="${escapeHtml(labelDeleteTip)}">✕</button>
        `;
      }

      return `
        <article class="entry-card ${statusClass}">
          <div class="entry-main">
            <div class="entry-top">
              <span class="entry-name">${escapeHtml(item.name)}</span>
              ${statusBadge(item.status, item.present_in_system)}
              <span class="source-tag">${escapeHtml(getSourceLabel(item))}</span>
              ${adminNeedHtml}
              ${hintHtml}
            </div>
            <div class="entry-command-row">
              <div class="entry-command">${escapeHtml(item.command || labelNoCommand)}</div>
              <div class="entry-meta-actions">
                <button class="mini-btn" data-action="copy" data-copy="${escapeHtml(item.command)}" title="${escapeHtml(labelCopyTip)}">${escapeHtml(labelCopy)}</button>
                <button class="mini-btn" data-action="reveal" data-id="${escapeHtml(item.id)}" title="${escapeHtml(labelRevealTip)}">${escapeHtml(labelReveal)}</button>
              </div>
            </div>
            <div class="entry-location">${escapeHtml(item.location)}</div>
            ${diffHtml}
          </div>
          <div class="entry-actions">${actionsHtml}</div>
        </article>
      `;
    })
    .join("");
}

function renderEvents() {
  if (!snapshot) return;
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
}

function renderSettings() {
  if (!snapshot) return;
  el.settingLanguage.value = snapshot.active_locale || I18N.getLocale();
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

async function saveCurrentSettings(silent = false) {
  if (!snapshot) return;
  const poll = Math.max(1, Math.min(60, Number(el.setPollInterval.value) || 2));
  el.setPollInterval.value = poll;
  const updated = {
    ...snapshot.settings,
    guard_enabled: snapshot.settings.guard_enabled,
    auto_block_new: el.setAutoBlock.checked,
    scan_scheduled_tasks: el.setScanTasks.checked,
    minimize_to_tray: el.setMinimizeTray.checked,
    poll_interval_secs: poll,
    language: snapshot.settings.language,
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

// Event listeners
document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
});

document.querySelectorAll(".stat-card").forEach((card) => {
  card.addEventListener("click", () => switchTab(card.dataset.jumpTab));
});

el.btnOpenQuarantine.addEventListener("click", () => switchTab("quarantine"));

el.btnCleanupMissing.addEventListener("click", async () => {
  try {
    snapshot = await invoke("cleanup_missing_entries");
    render();
    showToast(I18N.t("toast.cleanup_ok"), "ok");
  } catch (err) {
    showToast(I18N.formatError(err), "block");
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

el.btnRescan.addEventListener("click", async () => {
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
  }
});

el.btnElevate.addEventListener("click", async () => {
  try {
    await invoke("relaunch_as_admin");
  } catch (err) {
    showToast(I18N.formatError(err), "warn");
  }
});

el.entriesContainer.addEventListener("click", async (e) => {
  const btn = e.target.closest("button[data-action]");
  if (!btn) return;
  const { action, id } = btn.dataset;

  if (action === "copy") {
    const text = btn.dataset.copy;
    if (text && navigator.clipboard) {
      navigator.clipboard.writeText(text).then(() => showToast(I18N.t("toast.command_copied"), "ok"));
    }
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

  try {
    if (action === "allow") {
      snapshot = await invoke("allow_entry", { id });
      showToast(I18N.t("toast.entry_allowed"), "ok");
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
    render();
  } catch (err) {
    showToast(I18N.formatError(err), "block");
    await refreshSnapshot();
  }
});

el.btnConfirmCancel.addEventListener("click", closeDeleteConfirm);

el.confirmModal.addEventListener("click", (e) => {
  if (e.target === el.confirmModal) {
    closeDeleteConfirm();
  }
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !el.confirmModal.classList.contains("hidden")) {
    closeDeleteConfirm();
  }
});

el.btnConfirmOk.addEventListener("click", async () => {
  const id = pendingDeleteId;
  closeDeleteConfirm();
  if (!id) return;
  try {
    snapshot = await invoke("delete_entry", { id });
    render();
    showToast(I18N.t("toast.entry_deleted"), "warn");
  } catch (err) {
    showToast(I18N.formatError(err), "block");
    await refreshSnapshot();
  }
});

el.entriesContainer.addEventListener("change", async (e) => {
  const input = e.target.closest('input[data-action="toggle"]');
  if (!input) return;
  const id = input.dataset.id;
  try {
    if (input.checked) {
      snapshot = await invoke("allow_entry", { id });
      showToast(I18N.t("toast.entry_enabled"), "ok");
    } else {
      snapshot = await invoke("disable_entry", { id });
      showToast(I18N.t("toast.entry_disabled"), "warn");
    }
    render();
  } catch (err) {
    showToast(I18N.formatError(err), "block");
    await refreshSnapshot();
  }
});

el.btnClearEvents.addEventListener("click", async () => {
  try {
    snapshot = await invoke("clear_events");
    render();
    showToast(I18N.t("toast.events_cleared"), "ok");
  } catch (err) {
    showToast(I18N.formatError(err), "block");
  }
});

// Language selector
el.settingLanguage.addEventListener("change", async (e) => {
  if (!snapshot) return;
  const selectedCode = e.target.value;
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
  }
});

// Auto-save settings immediately on change (no unsaved-state wipe on background refresh)
el.setAutoBlock.addEventListener("change", () => saveCurrentSettings());
el.setScanTasks.addEventListener("change", () => saveCurrentSettings());
el.setMinimizeTray.addEventListener("change", () => saveCurrentSettings());
el.setPollInterval.addEventListener("change", () => saveCurrentSettings());

el.setSelfAutostart.addEventListener("change", async (e) => {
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
  try {
    const json = await invoke("export_whitelist");
    const blob = new Blob([json], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "autorunguard-whitelist.json";
    a.click();
    URL.revokeObjectURL(url);
    showToast(I18N.t("toast.export_ok"), "ok");
  } catch (err) {
    showToast(I18N.formatError(err), "block");
  }
});

// Live backend events (bound only after i18n is ready)
function bindBackendListeners() {
  listen("state-updated", () => {
    refreshSnapshot();
  });

  listen("guard-alert", (event) => {
    const payload = event.payload || {};
    const title = payload.title || I18N.t("toast.alert_default_title");
    showToast(`${title}: ${payload.message || ""}`, payload.level || "block");
    refreshSnapshot();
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
