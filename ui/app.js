const invoke = window.__TAURI__.core.invoke;
const listen = window.__TAURI__.event.listen;

let snapshot = null;
let currentTab = "all";
let searchQuery = "";
let sourceFilter = "all";
let pendingDeleteId = null;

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
  alertBannerCount: document.getElementById("alertBannerCount"),
  btnOpenQuarantine: document.getElementById("btnOpenQuarantine"),
  quarantineTabCount: document.getElementById("quarantineTabCount"),

  entryFilters: document.getElementById("entryFilters"),
  btnCleanupMissing: document.getElementById("btnCleanupMissing"),
  missingCount: document.getElementById("missingCount"),
  searchInput: document.getElementById("searchInput"),
  sourceFilter: document.getElementById("sourceFilter"),

  viewEntries: document.getElementById("viewEntries"),
  viewEvents: document.getElementById("viewEvents"),
  viewSettings: document.getElementById("viewSettings"),
  entriesContainer: document.getElementById("entriesContainer"),
  eventsContainer: document.getElementById("eventsContainer"),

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

function formatTime(iso) {
  if (!iso) return "";
  try {
    const d = new Date(iso);
    return d.toLocaleString("ru-RU", {
      day: "2-digit",
      month: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch {
    return iso;
  }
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
  el.confirmTitle.textContent = `Удалить «${entry.name}» навсегда?`;
  el.confirmBody.textContent = `Запись будет безвозвратно удалена из системы (${entry.location}), из Whitelist и из карантина.`;
  if (entry.critical_hint) {
    el.confirmWarning.textContent = `Внимание: ${entry.critical_hint}`;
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
        ? `<span class="badge badge-ok">Whitelist</span>`
        : `<span class="badge badge-muted">Whitelist (нет в системе)</span>`;
    case "Disabled":
      return `<span class="badge badge-muted">Отключено</span>`;
    case "Blocked":
      return `<span class="badge badge-danger">Заблокировано</span>`;
    case "Pending":
      return `<span class="badge badge-warn">Ожидает решения</span>`;
    case "Tampered":
      return `<span class="badge badge-danger">Подмена!</span>`;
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
      const hay = `${item.name} ${item.command} ${item.location} ${item.source_label}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  // Sort: Tampered/Blocked/Pending first, then Allowed, then Disabled
  const rank = { Tampered: 0, Blocked: 1, Pending: 2, Allowed: 3, Disabled: 4 };
  filtered.sort((a, b) => {
    const r = (rank[a.status] ?? 9) - (rank[b.status] ?? 9);
    if (r !== 0) return r;
    return a.name.localeCompare(b.name, "ru");
  });

  if (filtered.length === 0) {
    el.entriesContainer.innerHTML = `<div class="empty-state">Записей по текущему фильтру нет.</div>`;
    return;
  }

  el.entriesContainer.innerHTML = filtered
    .map((item) => {
      const statusClass = `status-${item.status.toLowerCase()}`;
      const badgeLabel = item.critical_badge || "Системный компонент";
      const hintHtml = item.critical_hint
        ? `<span class="hint-tag" title="${escapeHtml(item.critical_hint)}">${escapeHtml(badgeLabel)}</span>`
        : "";
      const adminNeedHtml =
        item.requires_admin && !snapshot.is_admin
          ? `<span class="source-tag" title="Для изменения этой записи нужны права администратора">UAC</span>`
          : "";

      let diffHtml = "";
      if (item.status === "Tampered") {
        if (item.original_command) {
          diffHtml = `
            <div class="tamper-diff">
              <div><strong>Было:</strong> ${escapeHtml(item.original_command)}</div>
              <div><strong>Стало:</strong> ${escapeHtml(item.command)}</div>
            </div>
          `;
        } else if (item.original_content_hash) {
          diffHtml = `
            <div class="tamper-diff">
              <div><strong>Файл изменён (SHA-256):</strong> ${escapeHtml(shortHash(item.original_content_hash))} → ${escapeHtml(shortHash(item.content_hash))}</div>
            </div>
          `;
        }
      }

      let actionsHtml = "";
      if (item.status === "Tampered") {
        const restoreBtn =
          item.can_restore_original && item.original_command
            ? `<button class="btn btn-success btn-sm" data-action="restore-tampered" data-id="${escapeHtml(item.id)}">Вернуть оригинал</button>`
            : "";
        actionsHtml = `
          ${restoreBtn}
          <button class="btn btn-amber btn-sm" data-action="accept-tampered" data-id="${escapeHtml(item.id)}">Принять новое</button>
          <button class="btn btn-ghost btn-sm" data-action="delete" data-id="${escapeHtml(item.id)}" title="Удалить запись навсегда">✕</button>
        `;
      } else if (item.status === "Pending") {
        actionsHtml = `
          <button class="btn btn-success btn-sm" data-action="allow" data-id="${escapeHtml(item.id)}">Разрешить</button>
          <button class="btn btn-amber btn-sm" data-action="block" data-id="${escapeHtml(item.id)}">Заблокировать</button>
          <button class="btn btn-danger btn-sm" data-action="delete" data-id="${escapeHtml(item.id)}">Удалить</button>
        `;
      } else if (item.status === "Blocked") {
        actionsHtml = `
          <button class="btn btn-success btn-sm" data-action="allow" data-id="${escapeHtml(item.id)}">Разрешить</button>
          <button class="btn btn-danger btn-sm" data-action="delete" data-id="${escapeHtml(item.id)}">Удалить</button>
        `;
      } else {
        const checked = item.status === "Allowed" ? "checked" : "";
        actionsHtml = `
          <label class="switch" title="${checked ? "Отключить автозапуск" : "Вернуть в Whitelist"}">
            <input type="checkbox" data-action="toggle" data-id="${escapeHtml(item.id)}" ${checked} />
            <span class="slider"></span>
          </label>
          <button class="btn btn-ghost btn-sm" data-action="delete" data-id="${escapeHtml(item.id)}" title="Удалить из списка и системы">✕</button>
        `;
      }

      return `
        <article class="entry-card ${statusClass}">
          <div class="entry-main">
            <div class="entry-top">
              <span class="entry-name">${escapeHtml(item.name)}</span>
              ${statusBadge(item.status, item.present_in_system)}
              <span class="source-tag">${escapeHtml(item.source_label)}</span>
              ${adminNeedHtml}
              ${hintHtml}
            </div>
            <div class="entry-command-row">
              <div class="entry-command">${escapeHtml(item.command || "(нет команды)")}</div>
              <div class="entry-meta-actions">
                <button class="mini-btn" data-action="copy" data-copy="${escapeHtml(item.command)}" title="Скопировать команду">Копировать</button>
                <button class="mini-btn" data-action="reveal" data-id="${escapeHtml(item.id)}" title="Показать файл в Проводнике">Папка</button>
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
    el.eventsContainer.innerHTML = `<div class="empty-state">Журнал событий пуст.</div>`;
    return;
  }

  el.eventsContainer.innerHTML = snapshot.events
    .map((ev) => {
      const badgeClass =
        ev.level === "block" || ev.level === "error"
          ? "badge-danger"
          : ev.level === "warn"
            ? "badge-warn"
            : "badge-ok";
      return `
        <div class="event-row">
          <span class="event-time">${escapeHtml(formatTime(ev.timestamp))}</span>
          <span class="badge ${badgeClass}">${escapeHtml(ev.level.toUpperCase())}</span>
          <strong>${escapeHtml(ev.action)} (${escapeHtml(ev.entry_name)})</strong>
          <span class="event-details">${escapeHtml(ev.details)}</span>
        </div>
      `;
    })
    .join("");
}

function renderSettings() {
  if (!snapshot) return;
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
  if (!snapshot) return;

  // Admin status
  if (snapshot.is_admin) {
    el.adminBadge.textContent = "Администратор";
    el.adminBadge.className = "badge badge-ok";
    el.btnElevate.classList.add("hidden");
  } else {
    el.adminBadge.textContent = "Обычные права";
    el.adminBadge.className = "badge badge-warn";
    el.btnElevate.classList.remove("hidden");
  }

  // Guard status
  const active = snapshot.settings.guard_enabled;
  el.toggleGuardMaster.checked = active;
  el.guardLabel.textContent = active ? "Охрана активна" : "На паузе";
  el.guardDot.classList.toggle("paused", !active);

  // Stats
  const quarantineCount =
    snapshot.stats.blocked + snapshot.stats.pending + snapshot.stats.tampered;
  el.statAllowed.textContent = snapshot.stats.allowed;
  el.statDisabled.textContent = snapshot.stats.disabled;
  el.statQuarantine.textContent = quarantineCount;
  el.statTotal.textContent = snapshot.stats.total;

  // Missing allowed cleanup button
  const missing = snapshot.stats.missing_allowed || 0;
  el.missingCount.textContent = missing;
  el.btnCleanupMissing.classList.toggle("hidden", missing === 0);

  // Quarantine banner & tab counter
  el.alertBanner.classList.toggle("hidden", quarantineCount === 0);
  el.alertBannerCount.textContent = quarantineCount;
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
    showToast(`Ошибка загрузки состояния: ${err}`, "block");
  }
}

async function saveCurrentSettings(silent = false) {
  if (!snapshot) return;
  const poll = Math.max(1, Math.min(60, Number(el.setPollInterval.value) || 2));
  el.setPollInterval.value = poll;
  const updated = {
    guard_enabled: snapshot.settings.guard_enabled,
    auto_block_new: el.setAutoBlock.checked,
    scan_scheduled_tasks: el.setScanTasks.checked,
    minimize_to_tray: el.setMinimizeTray.checked,
    poll_interval_secs: poll,
  };
  try {
    snapshot = await invoke("update_settings", { settings: updated });
    render();
    if (!silent) {
      showToast("Настройки сохранены", "ok");
    }
  } catch (err) {
    showToast(`Ошибка сохранения: ${err}`, "block");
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
    showToast("Отсутствующие записи очищены из Whitelist", "ok");
  } catch (err) {
    showToast(String(err), "block");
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
  el.btnRescan.disabled = true;
  el.btnRescan.textContent = "Сканирую...";
  try {
    snapshot = await invoke("rescan_now");
    render();
    showToast("Сканирование автозапуска завершено", "ok");
  } catch (err) {
    showToast(`Ошибка сканирования: ${err}`, "block");
  } finally {
    el.btnRescan.disabled = false;
    el.btnRescan.textContent = "Сканировать";
  }
});

el.toggleGuardMaster.addEventListener("change", async (e) => {
  if (!snapshot) return;
  const updated = { ...snapshot.settings, guard_enabled: e.target.checked };
  try {
    snapshot = await invoke("update_settings", { settings: updated });
    render();
    showToast(
      e.target.checked ? "Охрана автозапуска включена" : "Охрана поставлена на паузу",
      e.target.checked ? "ok" : "warn"
    );
  } catch (err) {
    showToast(`Не удалось обновить статус: ${err}`, "block");
    await refreshSnapshot();
  }
});

el.btnElevate.addEventListener("click", async () => {
  try {
    await invoke("relaunch_as_admin");
  } catch (err) {
    showToast(String(err), "warn");
  }
});

el.entriesContainer.addEventListener("click", async (e) => {
  const btn = e.target.closest("button[data-action]");
  if (!btn) return;
  const { action, id } = btn.dataset;

  if (action === "copy") {
    const text = btn.dataset.copy;
    if (text && navigator.clipboard) {
      navigator.clipboard.writeText(text).then(() => showToast("Команда скопирована", "ok"));
    }
    return;
  }

  if (action === "reveal") {
    try {
      await invoke("open_entry_location", { id });
    } catch (err) {
      showToast(String(err), "warn");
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
      showToast("Запись добавлена в Whitelist и восстановлена", "ok");
    } else if (action === "block") {
      snapshot = await invoke("block_entry", { id });
      showToast("Запись заблокирована и помещена в карантин", "warn");
    } else if (action === "accept-tampered") {
      snapshot = await invoke("accept_tampered", { id });
      showToast("Новая команда принята в Whitelist", "ok");
    } else if (action === "restore-tampered") {
      snapshot = await invoke("restore_tampered", { id });
      showToast("Оригинальная команда восстановлена", "ok");
    }
    render();
  } catch (err) {
    showToast(String(err), "block");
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
    showToast("Запись удалена навсегда", "warn");
  } catch (err) {
    showToast(String(err), "block");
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
      showToast("Автозапуск включён (Whitelist)", "ok");
    } else {
      snapshot = await invoke("disable_entry", { id });
      showToast("Автозапуск отключён (сохранён в резерве)", "warn");
    }
    render();
  } catch (err) {
    showToast(String(err), "block");
    await refreshSnapshot();
  }
});

el.btnClearEvents.addEventListener("click", async () => {
  try {
    snapshot = await invoke("clear_events");
    render();
    showToast("Журнал очищен", "ok");
  } catch (err) {
    showToast(String(err), "block");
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
        ? "AutorunGuard добавлен в автозапуск"
        : "AutorunGuard убран из автозапуска",
      "ok"
    );
  } catch (err) {
    showToast(String(err), "block");
    await refreshSnapshot();
  }
});

el.btnOpenDataDir.addEventListener("click", async () => {
  try {
    await invoke("open_data_folder");
  } catch (err) {
    showToast(String(err), "warn");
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
    showToast("Whitelist экспортирован в JSON", "ok");
  } catch (err) {
    showToast(String(err), "block");
  }
});

// Live backend events
listen("state-updated", () => {
  refreshSnapshot();
});

listen("guard-alert", (event) => {
  const payload = event.payload || {};
  showToast(`${payload.title || "Охранник"}: ${payload.message || ""}`, payload.level || "block");
  refreshSnapshot();
});

// Initial load
refreshSnapshot();
