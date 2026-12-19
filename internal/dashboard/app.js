// File purpose: Coordinates dashboard controls and cancellable API operations.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

import { createPlaylistEditor, playlistSummary } from "./playlists.js";
import { createDiagnostics } from "./diagnostics.js";
import { operatorRoles, showAdministration } from "./admin.js";
import { createAPI, isCancelled } from "./api.js";
import { displayFrames } from "./display.js";
import {
  eventOutcomes,
  terminalOutcome,
  canOperate,
  operationLabel,
} from "./events.js";
const apiClient = createAPI(undefined, () => {
  logout();
  notify("Authentication failed. Connect again.", true);
});
const visibleRefreshInterval = 30000;
let tenants = [], tenant = null, controllerAdmin = false;
let adminController;
const tenantBase = () => `/api/v1/tenants/${encodeURIComponent(tenant.id)}`;
const broadcastLabel = () => `${tenant.name} · ${agents.length} ${agents.length === 1 ? "display" : "displays"}`;
const displayName = (agent) => agent.friendly_name || agent.hostname || agent.agent_id;
const confirmationTarget = () => broadcast ? broadcastLabel() : `${displayName(selected)} (${selected.agent_id}) in ${tenant.name}`;

let roles = new Set();
let connected = false, active = false,
  accountID = null,
  agents = [],
  selected = null,
  broadcast = false,
  schedule = null,
  scheduleReady = false,
  scheduleDirty = false,
  scheduleMutation = null,
  refreshTimer,
  toastTimer;
let displayRequest = null;
let displayStopPromise = Promise.resolve();
let displayGeneration = 0;
let pendingSelection = null;
// Each panel applies only its newest read, including reloads after operator edits.
let stateLoadRevision = 0,
  cecLoadRevision = 0,
  scheduleLoadRevision = 0;

// $ resolves a dashboard element by its unique identifier.
const $ = (id) => document.getElementById(id);
const api = apiClient.request;
const diagnostics = createDiagnostics(api);
const playlists = createPlaylistEditor({
  api, command, notify, displayName, trackEvent, isCancelled,
  refreshState: () => !broadcast && selected && loadState(),
});

function syncDiagnostics() {
  const allowed = roles.has("system_operator");
  $("diagnostics-nav").classList.toggle("hidden", !allowed);
  const eligible = allowed && view === "diagnostics" && tenant && !broadcast && selected && online(selected) && pendingSelection === null;
  diagnostics(eligible ? tenantBase() + "/agents/" + encodeURIComponent(selected.agent_id) + "/diagnostics" : "",
    broadcast ? "Select a single display to read its logs." : "Select an online display.");
}

// Navigation never changes the authenticated target or resets an editor.
let view = "fleet";
const compact = matchMedia("(max-width: 980px)");

function setMenu(open) {
  document.body.classList.toggle("menu-open", compact.matches && open);
  document.body.classList.toggle("collapsed", !compact.matches && !open);
  document.querySelector("main").inert = compact.matches && open;
  $("menu").setAttribute("aria-expanded", String(open));
  if (compact.matches && open) $("close-menu").focus();
}

function closeMenu() {
  setMenu(false);
  $("menu").focus();
}

setMenu(!compact.matches);
compact.addEventListener("change", () => setMenu(!compact.matches));
$("menu").addEventListener("click", () => setMenu($("menu").getAttribute("aria-expanded") !== "true"));
$("close-menu").addEventListener("click", closeMenu);
$("backdrop").addEventListener("click", closeMenu);
$("theme").addEventListener("click", () => {
  const dark = document.documentElement.classList.toggle("dark");
  $("theme").setAttribute("aria-pressed", String(dark));
});

// The fleet and the header dialog share one search, filter and target list.
const targetDialog = $("target-dialog");
$("current-target").addEventListener("click", () => {
  targetDialog.showModal();
  (broadcast ? $("target-single") : $("search")).focus();
});
$("close-target").addEventListener("click", () => targetDialog.close());

function showView(next) {
  targetDialog.close();
  view = next;
  syncDiagnostics();
  renderWorkspace();
  loadAdministration();
  document.querySelectorAll("[data-view]").forEach((button) => {
    if (button.dataset.view === view) {
      button.setAttribute("aria-current", "page");
      $("view-title").textContent = button.textContent.trim();
      $("purpose").textContent = button.dataset.purpose;
    } else {
      button.removeAttribute("aria-current");
    }
  });
  document.querySelectorAll("[data-panel]").forEach((panel) => {
    panel.classList.toggle("hidden", panel.dataset.panel !== view);
  });
  // Keep one live summary beside both the preview and the playlist editor.
  $(view === "playlists" ? "playlist-summary" : "preview").append($("content-state"));
  const fleet = view === "fleet";
  $("workspace").classList.toggle("fleet", fleet);
  const host = fleet ? $("workspace") : targetDialog;
  if ($("targets").parentElement !== host) {
    if (fleet) host.prepend($("targets"));
    else host.append($("targets"));
  }
  if (compact.matches) setMenu(false);
  if (view !== "fleet") {
    if (displayRequest) stopDisplay();
    else collapseDisplay();
  } else if (online(selected) && !broadcast && pendingSelection === null) {
    startDisplay(selected.agent_id);
  }
  window.scrollTo(0, 0);
}

document.querySelectorAll("[data-view]").forEach((button) => {
  button.addEventListener("click", () => {
    showView(button.dataset.view);
    ($("dashboard").classList.contains("hidden") ? $("token") : $("view-title")).focus();
  });
});

$("picker").addEventListener("click", () => {
  const open = $("picker").getAttribute("aria-expanded") !== "true";
  $("picker").setAttribute("aria-expanded", String(open));
  if (open) $("search").focus();
});
$("search").addEventListener("input", renderAgents);
$("filter").addEventListener("change", renderAgents);

// Reuse the locale formatter across rows and filter changes.
const timestamp = new Intl.DateTimeFormat(undefined, {
  hour: "2-digit",
  minute: "2-digit",
  month: "short",
  day: "numeric",
});
const time = (value) => value ? timestamp.format(new Date(value)) : "Unknown";

// uptime converts a duration in seconds into a compact two-part label.
const uptime = (seconds) => {
  const value = Number(seconds);
  if (!Number.isFinite(value) || value < 0) return "uptime unknown";
  const units = [
    [86400, "d"],
    [3600, "h"],
    [60, "m"],
  ];
  let remaining = Math.floor(value),
    parts = [];
  for (const [size, label] of units) {
    if (remaining >= size) {
      parts.push(`${Math.floor(remaining / size)}${label}`);
      remaining %= size;
    }
    if (parts.length === 2) break;
  }
  return `uptime ${parts.length ? parts.join(" ") : `${remaining}s`}`;
};

// online requires both controller presence and an authenticated agent session.
const online = (agent) => agent?.status === "online" && agent.is_authenticated;

// renderSelectedAgent synchronizes the selected display header with fleet state.
function renderSelectedAgent() {
  if (!selected) return;
  $("selected-title").textContent = displayName(selected);
  $("selected-subtitle").textContent = [
    selected.friendly_name && (selected.hostname || "Hostname unknown"),
    selected.version || "Version unknown",
    `ID ${selected.agent_id}`,
    uptime(selected.uptime_seconds),
    `last seen ${time(selected.last_seen)}`,
  ].filter(Boolean).join(" · ");
  renderStatus($("selected-status"), selected);
}

// targetPath resolves an operation against the selected display or broadcast scope.
const targetPath = (path) =>
  broadcast
    ? `${tenantBase()}/agents/broadcast/${path}`
    : selected
      ? `${tenantBase()}/agents/${encodeURIComponent(selected.agent_id)}/${path}`
      : null;

// sentence normalizes a message for notifications and status text.
const sentence = (value) => {
  const text = String(value || "").trim();
  return text ? text[0].toUpperCase() + text.slice(1) : "";
};

// notify displays one temporary dashboard notification.
function notify(message, error = false) {
  const el = $("toast");
  el.textContent = sentence(message);
  el.className = `toast show${error ? " error" : ""}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (el.className = "toast"), 6200);
}

// activity prepends one bounded entry to the browser-session activity list.
function activity(text) {
  const box = $("activity");
  const empty = box.querySelector(".empty");
  if (empty) empty.remove();
  const item = document.createElement("div");
  item.className = "activity-item";
  item.innerHTML = '<span class="dot"></span><div><p></p><time></time></div>';
  item.querySelector("p").textContent = sentence(text);
  item.querySelector("time").textContent = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  box.prepend(item);
  while (box.children.length > 50) box.lastElementChild.remove();
  return item;
}

// trackEvent polls a controller event until every target reaches a final outcome.
async function trackEvent(eventID, target, operation) {
  const eventPath = `${tenantBase()}/events/${encodeURIComponent(eventID)}`;
  const item = activity(`${operation} accepted by controller for ${target}`);
  for (let attempt = 0; attempt < 30; attempt += 1) {
    await apiClient.delay(2000);
    try {
      const event = await (await api(eventPath)).json();
      const receipts = eventOutcomes(event);
      if (!receipts.length) continue;
      const summary = receipts
        .map(
          (receipt) =>
            `${receipt.agent_id}: ${sentence(receipt.status)}${receipt.error || receipt.reason ? ` — ${sentence(receipt.error || receipt.reason)}` : ""}`,
        )
        .join(" · ");
      item.querySelector("p").textContent = `${operation} · ${summary}`;
      item.querySelector("time").textContent = time(event.updated_at);
      if (receipts.every(terminalOutcome)) return;
    } catch (_) {
      return;
    }
  }
}

function renderStatus(badge, agent) {
  const connected = online(agent);
  badge.className = `status ${connected ? "online" : "offline"}`;
  badge.querySelector(".status-label").textContent = agent ? (connected ? "Online" : "Offline") : "—";
}

// Filtering only affects the list. It never changes the command target.
function renderAgents() {
  const box = $("agents");
  const query = $("search").value.trim().toLowerCase();
  const status = $("filter").value;
  const visible = agents.filter((agent) =>
    (status === "all" || (status === "online") === Boolean(online(agent))) &&
    [agent.agent_id, agent.friendly_name, agent.hostname].some(
      (name) => name?.toLowerCase().includes(query),
    ),
  );
  const count = visible.length === agents.length
    ? agents.length
    : `${visible.length} of ${agents.length}`;
  $("agent-count").textContent = `${count} display${agents.length === 1 ? "" : "s"}`;
  if (!visible.length) {
    box.innerHTML = agents.length
      ? '<div class="empty">No matching displays. Try another search or status.</div>'
      : '<div class="empty">No displays are available to this account.</div>';
    return;
  }
  const focusedID = document.activeElement?.dataset.id;
  const template = $("agent-row").content.firstElementChild;
  const rows = document.createDocumentFragment();
  for (const agent of visible) {
    const row = template.cloneNode(true);
    row.dataset.id = agent.agent_id;
    row.setAttribute("aria-pressed", String(selected?.agent_id === agent.agent_id));
    row.querySelector(".agent-name").textContent = displayName(agent);
    row.querySelector(".agent-meta").textContent =
      [agent.friendly_name && (agent.hostname || "Hostname unknown"), agent.version || "Version unknown", agent.agent_id.slice(0, 8)].filter(Boolean).join(" · ");
    row.title = [agent.agent_id, agent.friendly_name, agent.hostname, agent.version, time(agent.last_seen)]
      .filter(Boolean).join(" · ");
    renderStatus(row.querySelector(".status"), agent);
    row.addEventListener("click", () => {
      $("picker").setAttribute("aria-expanded", "false");
      if (selected?.agent_id === agent.agent_id && pendingSelection === null) {
        refreshVisibleDetails(agent.agent_id);
        if (online(selected)) startDisplay(agent.agent_id);
      } else {
        select(agent);
      }
      if (targetDialog.open) targetDialog.close();
      else if ($("picker").offsetWidth) $("picker").focus();
    });
    rows.append(row);
  }
  box.replaceChildren(rows);
  if (focusedID) {
    Array.from(box.children).find((row) => row.dataset.id === focusedID)?.focus({ preventScroll: true });
  }
}

// renderMetrics summarizes online and attention counts for the current fleet.
function renderMetrics() {
  const up = agents.filter(online).length;
  $("total").textContent = agents.length;
  $("online").textContent = up;
  $("attention").textContent = agents.length - up;
}

// renderCECStatus keeps the compact power indicator synchronized in both previews.
function renderCECStatus(state, summary, detail) {
  document.querySelectorAll("[data-cec-badge]").forEach((badge) => {
    badge.dataset.state = state;
    badge.querySelector("[data-cec-summary]").textContent = summary;
    badge.querySelector("[data-cec-detail]").textContent = detail;
    badge.setAttribute("aria-label", `HDMI-CEC: ${summary}. ${detail}`);
  });
}

// resetSchedule restores the schedule form to its unloaded defaults.
function resetSchedule() {
  schedule = null;
  scheduleReady = false;
  scheduleDirty = false;
  scheduleMutation = null;
  for (const id of ["power-on", "power-off"]) $(id).value = $(id).defaultValue;
  $("schedule-enabled").checked = $("schedule-enabled").defaultChecked;
  $("schedule-reminder").checked = $("schedule-reminder").defaultChecked;
  document.querySelectorAll("#schedule-days input").forEach((input) => {
    input.checked = input.defaultChecked;
  });
}

// clearSelectedView removes all state belonging to the previous display.
function clearSelectedView() {
  stopDisplay();
  resetSchedule();
  $("picker").setAttribute("aria-expanded", "true");
  $("selected-title").textContent = "Select a display";
  $("selected-subtitle").textContent = "Choose a display from the fleet list";
  renderStatus($("selected-status"), null);
  $("content-title").textContent = "Content state";
  $("content-detail").textContent =
    "Choose a display to inspect its desired content.";
  renderCECStatus("unknown", "CEC · —", "Select a display to view its CEC status.");
  $("schedule-note").textContent =
    "Select a display to edit its weekly schedule";
  setTargetControls();
}

// select switches target scope and loads all display-specific panels together.
async function select(agent) {
  apiClient.resetTarget();
  const stopped = stopDisplay();
  const transition = displayGeneration;
  pendingSelection = transition;
  setTargetControls();
  await stopped;
  if (pendingSelection === transition) pendingSelection = null;
  if (transition !== displayGeneration || !connected) return;
  // A refresh may have changed fleet state or loaded the old target during cleanup.
  apiClient.resetTarget();
  selected = agents.find((current) => current.agent_id === agent.agent_id) || null;
  if (!selected) {
    clearSelectedView();
    renderAgents();
    return;
  }
  resetSchedule();
  renderAgents();
  renderSelectedAgent();
  setTargetControls();
  $("content-title").textContent = "Loading content state…";
  $("content-detail").textContent =
    "Retrieving controller-authoritative configuration.";
  renderCECStatus("unknown", "CEC · Loading…", "Retrieving display status.");
  await Promise.all([
    loadState(),
    loadSchedule(),
    loadCECStatus(agent.agent_id),
  ]);
  if (selected?.agent_id === agent.agent_id && online(selected) && !displayRequest) startDisplay(agent.agent_id);
}

// stopDisplay cancels capture and removes the canvas belonging to the current view.
function stopDisplay() {
  displayGeneration += 1;
  collapseDisplay();
  const request = displayRequest;
  displayRequest = null;
  request?.controller.abort();
  const screen = $("screen-content");
  if (screen) screen.innerHTML = '<div class="screen-empty"><strong>No live view</strong><span>Select an online display to connect.</span></div>';
  if (request) displayStopPromise = request.finished;
  return displayStopPromise;
}

// startDisplay reads JPEG frames for the lifetime of one authenticated GET request.
async function startDisplay(agentID) {
  if (displayRequest || view !== "fleet" || broadcast) return;
  const generation = ++displayGeneration;
  await displayStopPromise;
  if (view !== "fleet" || generation !== displayGeneration || selected?.agent_id !== agentID || broadcast || !connected || !online(selected)) return;
  const screen = $("screen-content");
  screen.innerHTML = '<div class="screen-empty"><strong>Connecting…</strong><span>Opening the read-only display stream.</span></div>';
  let finish;
  const request = { controller: new AbortController(), finished: new Promise(resolve => { finish = resolve; }) };
  displayRequest = request;
  let reason = "The display stream ended.";
  try {
    const response = await api(`${tenantBase()}/agents/${encodeURIComponent(agentID)}/display/stream`, { signal: request.controller.signal });
    if (response.headers.get("Content-Type") !== "application/octet-stream" || !response.body)
      throw new Error("Invalid display stream response.");
    const canvas = document.createElement("canvas");
    canvas.setAttribute("role", "img");
    canvas.setAttribute("aria-label", `Read-only live display for ${agentID}`);
    canvas.tabIndex = 0;
    canvas.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        expandDisplay();
      }
    });
    const context = canvas.getContext("2d", { alpha: false });
    if (!context) throw new Error("Canvas display rendering is unavailable.");
    let receivedFrame = 0;
    let displayedFrame = 0;
    const pending = new Set();

    // drawFrame releases every decoded bitmap and ignores stale or reordered frames.
    async function drawFrame(frame, frameNumber) {
      const bitmap = await createImageBitmap(new Blob([frame], { type: "image/jpeg" }));
      try {
        response.check();
        if (displayRequest !== request || generation !== displayGeneration || frameNumber <= displayedFrame) return;
        if (canvas.width !== bitmap.width || canvas.height !== bitmap.height) {
          canvas.width = bitmap.width;
          canvas.height = bitmap.height;
        }
        context.drawImage(bitmap, 0, 0);
        displayedFrame = frameNumber;
        if (!canvas.isConnected) screen.replaceChildren(canvas);
      } finally {
        bitmap.close();
      }
    }

    try {
      for await (const frame of displayFrames(response.body)) {
        response.check();
        if (displayRequest !== request || generation !== displayGeneration) break;
        if (pending.size >= 2) continue;
        const decoding = drawFrame(frame, ++receivedFrame).catch(error => {
          if (!isCancelled(error)) {
            reason = error.message;
            request.controller.abort();
          }
        }).finally(() => pending.delete(decoding));
        pending.add(decoding);
      }
    } finally {
      request.controller.abort();
      await Promise.allSettled(pending);
    }
  } catch (error) {
    if (!isCancelled(error)) reason = error.message;
  } finally {
    request.controller.abort();
    if (displayRequest === request) {
      displayRequest = null;
      screen.innerHTML = '<div class="screen-empty"><strong>Live view disconnected</strong><span></span></div>';
      screen.querySelector("span").textContent = reason;
    }
    finish();
  }
}

// expandDisplay restores the former large preview behavior for the live view.
function expandDisplay() {
  if (!$("screen-content").querySelector("canvas")) return;
  $("screen").classList.add("expanded");
  $("screen").setAttribute("aria-expanded", "true");
  document.body.classList.add("display-expanded");
  $("close-display").focus();
}

// collapseDisplay restores the live view to its dashboard card.
function collapseDisplay() {
  if (!$("screen").classList.contains("expanded")) return;
  $("screen").classList.remove("expanded");
  $("screen-content").querySelector("canvas")?.focus({ preventScroll: true });
  $("screen").setAttribute("aria-expanded", "false");
  document.body.classList.remove("display-expanded");
}

$("screen-content").addEventListener("click", expandDisplay, { capture: true });
$("close-display").addEventListener("click", collapseDisplay);
document.addEventListener("keydown", (event) => {
  if (event.key !== "Escape") return;
  if (document.body.classList.contains("menu-open")) closeMenu();
  else collapseDisplay();
});

// loadState renders the controller-authoritative content configuration.
async function loadState(options = {}) {
  if (!selected) return;
  const revision = ++stateLoadRevision;
  try {
    const state = await (
      await api(`${tenantBase()}/agents/${encodeURIComponent(selected.agent_id)}/state`, options)
    ).json();
    if (revision !== stateLoadRevision) return;
    const c = state.content || {};
    if (!broadcast) playlists.loadDisplay(selected.agent_id, state);
    $("content-title").textContent =
      c.mode === "playlist"
        ? `Playlist · revision ${state.revision}`
        : `Status page · revision ${state.revision}`;
    $("content-detail").textContent =
      c.mode === "playlist"
        ? [playlistSummary(c), ...c.urls.map((url, i) =>
          c.urls.length === 1 ? url : (c.durations?.[i] || c.interval) + "s · " + url)].join("\n")
        : "The built-in local status page is active.";
  } catch (e) {
    if (isCancelled(e) || revision !== stateLoadRevision) return;
    $("content-title").textContent = "Content state unavailable";
    $("content-detail").textContent = e.message;
  }
}

// loadCECStatus renders the latest HDMI-CEC capability and power state.
async function loadCECStatus(agentID = selected?.agent_id, options = {}) {
  if (!agentID) return;
  const revision = ++cecLoadRevision;
  try {
    const status = await (
      await api(`${tenantBase()}/agents/${encodeURIComponent(agentID)}/display/status`, options)
    ).json();
    if (revision !== cecLoadRevision || selected?.agent_id !== agentID) return;
    if (!status.enabled) {
      renderCECStatus(
        "disabled",
        "CEC · Disabled",
        "CEC is disabled in this agent configuration.",
      );
      return;
    }
    const power = sentence(status.power_status || "unknown");
    const normalizedPower = String(status.power_status || "unknown").toLowerCase();
    const state = normalizedPower === "on"
      ? "on"
      : ["standby", "off"].includes(normalizedPower)
        ? "standby"
        : "unknown";
    renderCECStatus(
      state,
      `CEC · ${power}`,
      `Last checked ${status.checked_at ? time(status.checked_at) : "never"}`,
    );
  } catch (e) {
    if (isCancelled(e) || revision !== cecLoadRevision) return;
    if (selected?.agent_id === agentID) {
      renderCECStatus("error", "CEC · Unavailable", sentence(e.message));
    }
  }
}

// command submits one target operation and starts durable outcome tracking.
async function command(path, options = {}) {
  const endpoint = targetPath(path);
  if (!endpoint) return null;
  const operation =
    operationLabel(path, options.method) || sentence(path.replaceAll("/", " "));
  const target = broadcast ? broadcastLabel() : displayName(selected);
  try {
    const res = await api(endpoint, options);
    const data = res.status === 204 ? {} : await res.json();
    notify(
      data.event_id
        ? `${operation} accepted by controller`
        : `${operation} completed`,
    );
    if (data.event_id)
      trackEvent(data.event_id, target, operation).catch((error) => {
        if (!isCancelled(error)) notify(error.message, true);
      });
    else
      activity(`${operation} completed for ${target}`);
    return data;
  } catch (e) {
    if (isCancelled(e)) return;
    notify(`${operation} failed: ${e.message}`, true);
    return null;
  }
}

// setTargetControls applies scope, role, readiness, and connectivity constraints.
function setTargetControls() {
  syncDiagnostics();
  const ready = Boolean(tenant && (broadcast ? agents.length > 0 : selected && pendingSelection === null));
  $("target-broadcast").disabled = !tenant || !agents.length;
  $("broadcast-title").textContent = tenant ? broadcastLabel() : "";
  document
    .querySelectorAll(
      "[data-action], [data-alert], [data-operation], [data-serial-command], #reload-content, #sync-playback, #send-banner",
    )
    .forEach((el) => {
      const action =
        el.dataset.action ||
        el.dataset.alert ||
        el.dataset.operation ||
        (el.dataset.serialCommand ? "serial" : undefined) ||
        (el.id === "reload-content" || el.id === "sync-playback"
          ? "playlist"
          : "banner");
      const requiresOnline =
        /^(display\/|sound\/|serial$|banner$|restart$|reboot$|shutdown$)/.test(
          action,
        );
      el.disabled =
        !ready ||
        !canOperate(roles, action) ||
        (requiresOnline && !broadcast && !online(selected));
    });
  playlists.scope({
    base: tenant && roles.has("content_manager") ? tenantBase() : null,
    target: broadcast ? "*" : selected?.agent_id,
    agents, pending: pendingSelection !== null,
  });
  const scheduleDisabled =
    !ready || broadcast || !scheduleReady || Boolean(scheduleMutation) || !roles.has("schedule_manager");
  $("save-schedule").disabled = scheduleDisabled;
  $("delete-schedule").disabled = scheduleDisabled || !schedule;
  document
    .querySelectorAll("#schedule-panel .schedule-config input")
    .forEach((input) => (input.disabled = scheduleDisabled));
  $("target-single").setAttribute("aria-pressed", String(!broadcast));
  $("target-broadcast").setAttribute("aria-pressed", String(broadcast));
  $("inventory").classList.toggle("hidden", broadcast);
  $("broadcast-scope").classList.toggle("hidden", !broadcast);
  const label = selected
    ? `${displayName(selected)} · ${selected.agent_id.slice(0, 8)} · ${online(selected) ? "Online" : "Offline"}`
    : "Select a display";
  $("picker").querySelector("span").textContent = label;
  $("current-target").classList.toggle("broadcast", broadcast);
  $("target-label").textContent = broadcast ? `Broadcast · ${broadcastLabel()}`
    : tenant && selected ? `${tenant.name} · ${label}` : label;
  $("current-target").title = `Change target · ${$("target-label").textContent}`;
  $("sync-playback-at").disabled = $("sync-playback").disabled;
  $("agent-detail").classList.toggle("hidden", broadcast);
  $("broadcast-detail").classList.toggle("hidden", !broadcast);
  $("content-state").classList.toggle("hidden", broadcast);
  document
    .querySelectorAll("#schedule-panel .schedule-config")
    .forEach((element) => element.classList.toggle("hidden", broadcast));
  $("schedule-broadcast-note").classList.toggle("hidden", !broadcast);
}

// loadSchedule loads the selected display's optional weekly power schedule.
async function loadSchedule(options = {}) {
  if (!selected) return;
  const revision = ++scheduleLoadRevision;
  resetSchedule();
  setTargetControls();
  $("schedule-note").textContent = "Loading weekly schedule…";
  try {
    const response = await (
      await api(
        `${tenantBase()}/agents/${encodeURIComponent(selected.agent_id)}/schedules`,
        options,
      )
    ).json();
    if (revision !== scheduleLoadRevision) return;
    const values = Array.isArray(response) ? response : [];
    schedule = values[0] || null;
    scheduleReady = true;
    if (schedule) {
      $("power-on").value = schedule.power_on;
      $("power-off").value = schedule.power_off;
      $("schedule-enabled").checked = schedule.enabled;
      $("schedule-reminder").checked = schedule.reminder_enabled !== false;
      document
        .querySelectorAll("#schedule-days input")
        .forEach(
          (input) => (input.checked = schedule.days.includes(input.value)),
        );
      $("schedule-note").textContent = "Weekly schedule loaded";
    } else {
      $("schedule-note").textContent = "No weekly schedule configured";
    }
  } catch (e) {
    if (isCancelled(e) || revision !== scheduleLoadRevision) return;
    $("schedule-note").textContent = sentence(e.message);
  }
  setTargetControls();
}

// saveSchedule validates and persists the weekly schedule form.
function saveSchedule() {
  const days = [
    ...document.querySelectorAll("#schedule-days input:checked"),
  ].map((input) => input.value);
  const body = {
    days,
    power_on: $("power-on").value,
    power_off: $("power-off").value,
    enabled: $("schedule-enabled").checked,
    reminder_enabled: $("schedule-reminder").checked,
  };
  if (!days.length) return notify("Select at least one day.", true);
  return mutateSchedule({ method: "POST", body: JSON.stringify(body) }, "Power schedule saved");
}

function deleteSchedule() {
  if (schedule && confirm("Remove this weekly power schedule?"))
    return mutateSchedule({ method: "DELETE" }, "Power schedule removed");
}

async function mutateSchedule(options, message) {
  if (!selected || broadcast || !scheduleReady || scheduleMutation) return;
  const mutation = {};
  scheduleMutation = mutation;
  setTargetControls();
  try {
    const id = selected.agent_id;
    await api(`${tenantBase()}/agents/${encodeURIComponent(id)}/schedules`, options);
    notify(message);
    activity(`${message} for ${id}`);
    await loadSchedule();
  } catch (e) {
    if (isCancelled(e)) return;
    notify(e.message, true);
  } finally {
    if (scheduleMutation === mutation) {
      scheduleMutation = null;
      setTargetControls();
    }
  }
}

let refreshRevision = 0;
let refreshController;

// refreshVisibleDetails reloads read-only data for the currently visible target.
async function refreshVisibleDetails(agentID, options) {
  if (!agentID || broadcast || selected?.agent_id !== agentID) return;
  const scheduleIsBeingEdited = scheduleDirty || scheduleMutation || $("schedule-panel").contains(
    document.activeElement,
  );
  await Promise.all([
    loadState(options),
    loadCECStatus(agentID, options),
    scheduleIsBeingEdited ? Promise.resolve() : loadSchedule(options),
  ]);
}

// Discard tenant-owned drafts, streams and command tracking before switching.
function clearTenant() {
  apiClient.resetTarget();
  targetDialog.close();
  tenant = null;
  playlists.scope({ base: null, agents: [] });
  roles.clear();
  diagnostics();
  pendingSelection = null;
  agents = [];
  selected = null;
  schedule = null;
  broadcast = false;
  clearSelectedView();
  renderAgents();
  renderMetrics();
  for (const input of $("tenant-operations").querySelectorAll("textarea, input")) {
    if (input.type === "checkbox") input.checked = input.defaultChecked;
    else input.value = input.defaultValue;
  }
  for (const select of $("tenant-operations").querySelectorAll("select"))
    select.selectedIndex = 0;
  clearTimeout(toastTimer);
  $("toast").textContent = "";
  $("toast").className = "toast";
  $("server").textContent = "Unknown";
  $("server-note").textContent = "Connect to inspect controller readiness";
  $("activity").innerHTML =
    '<div class="empty">Commands will appear here.</div>';
}

const controllerViews = ["tenants", "accounts"];
const tenantViews = ["inventory", "enrollment", "settings", "sounds"];

function isAdminView() {
  return controllerViews.includes(view) || tenantViews.includes(view) || view === "permissions";
}

function canView(next) {
  if (controllerViews.includes(next)) return controllerAdmin;
  if (next === "permissions") return controllerAdmin || roles.has("tenant_admin");
  if (tenantViews.includes(next)) return roles.has("tenant_admin");
  if (next === "diagnostics") return roles.has("system_operator");
  return operatorRoles.some((role) => roles.has(role));
}

function syncNavigation() {
  const tenantAdmin = roles.has("tenant_admin");
  $("admin-nav").classList.toggle("hidden", !controllerAdmin && !tenantAdmin);
  $("controller-title").classList.toggle("hidden", !controllerAdmin);
  $("tenant-title").classList.toggle("hidden", !tenantAdmin);
  $("workspace-title").classList.toggle("hidden", !canView("fleet"));
  $("controls-title").classList.toggle("hidden", !canView("fleet"));
  for (const button of document.querySelectorAll("[data-view]"))
    button.classList.toggle("hidden", !canView(button.dataset.view));
}

function landingView() {
  if (canView("fleet")) return "fleet";
  if (roles.has("tenant_admin")) return "inventory";
  if (controllerAdmin) return tenant ? "permissions" : "tenants";
  return "fleet";
}

function renderWorkspace() {
  $("tenant-name").textContent = tenant?.name || "Control center";
  $("tenant-context").textContent = tenant?.name || "";
  $("tenant-operations").classList.toggle("hidden", !tenant || isAdminView());
  $("administration").classList.toggle("hidden", !isAdminView());
  $("tenant-empty").classList.toggle("hidden", Boolean(tenant) || isAdminView());
  $("tenant-prompt").textContent = tenants.length
    ? "Choose a tenant to view its displays."
    : controllerAdmin ? "Create your first tenant to start enrolling displays."
    : "No tenant assignments. Contact a controller admin for access.";
  $("tenant-start").classList.toggle("hidden", !tenants.length && !controllerAdmin);
  $("tenant-start").textContent = tenants.length ? "Choose tenant" : "Manage tenants";
  $("current-target").classList.toggle("hidden", !tenant || view === "fleet" || isAdminView());
}

function loadAdministration() {
  adminController?.abort();
  $("administration").replaceChildren();
  if (!isAdminView() || !canView(view)) return;
  adminController = new AbortController();
  showAdministration($("administration"), view, tenant, accountID, controllerAdmin, api, adminController.signal, async () => {
    if (await refresh()) loadAdministration();
  }, notify, refresh);
}

$("tenant-start").addEventListener("click", () => {
  if (!tenants.length && controllerAdmin) return showView("tenants");
  setMenu(true);
  $("tenant-picker").focus();
});

$("tenant-picker").addEventListener("change", () => {
  refreshController?.abort();
  clearTenant();
  tenant = tenants.find((item) => item.id === $("tenant-picker").value) || null;
  roles = new Set(tenant?.roles || []);
  syncNavigation();
  showView(isAdminView() && canView(view) && !controllerViews.includes(view) ? view : landingView());
  refresh();
});

async function refresh() {
  if (!connected) return;
  refreshController?.abort();
  refreshController = new AbortController();
  const options = { signal: refreshController.signal };
  const revision = ++refreshRevision;
  try {
    const headers = active ? { "X-NeoDSE-Activity": "1" } : {};
    active = false;
    const session = await (await api("/api/v1/session", { ...options, headers })).json();
    if (revision !== refreshRevision) return;
    // Display IDs are meaningful only within the authenticated account.
    if (accountID !== null && accountID !== session.service_account_id) {
      logout();
      notify("The account changed. Connect again.", true);
      return;
    }
    const initial = accountID === null;
    accountID = session.service_account_id;
    $("account-id").textContent = accountID;
    const previousAdmin = controllerAdmin;
    const previousRoles = roles;
    controllerAdmin = session.global_roles.includes("controller_admin");
    tenants = session.tenants;
    const current = tenants.find((item) => item.id === tenant?.id);
    const next = current || (initial && tenants.length === 1 ? tenants[0] : null);
    const nextRoles = new Set(next?.roles || []);
    const changed = tenant?.id !== next?.id || previousAdmin !== controllerAdmin || previousRoles.size !== nextRoles.size ||
      [...previousRoles].some((role) => !nextRoles.has(role));
    if (tenant && changed) clearTenant();
    tenant = next;
    roles = nextRoles;
    $("connection-role").textContent = "Roles: " +
      ([...session.global_roles, ...roles].map((role) => sentence(role.replaceAll("_", " "))).join(", ") || "—");
    $("connection-dot").className = "dot online";
    $("connection-label").textContent = "Connected securely";
    syncNavigation();
    const picker = $("tenant-picker");
    picker.replaceChildren(new Option("Choose a tenant", ""),
      ...tenants.map((item) => new Option(item.name, item.id)));
    picker.value = tenant?.id || "";
    picker.disabled = !tenants.length;
    if (initial || (!canView(view) && view !== landingView())) showView(landingView());
    else if (changed && isAdminView()) loadAdministration();
    syncDiagnostics();
    renderWorkspace();
    setTargetControls();
    if (!tenant || !canView("fleet")) return true;
    const [agentRes, systemRes] = await Promise.all([
      api(`${tenantBase()}/agents`, options),
      api(`${tenantBase()}/system/status`, options).catch(() => null),
    ]);
    const [nextAgents, system] = await Promise.all([
      agentRes.json(), systemRes ? systemRes.json() : null,
    ]);
    if (revision !== refreshRevision) return;
    agents = nextAgents;
    $("server").textContent = system?.status === "ready" ? "Ready" : "Degraded";
    $("server-note").textContent = system
      ? `Database: ${system.database ? "ready" : "unavailable"}`
      : "status unavailable";
    renderMetrics();
    if (selected) {
      const replacement = agents.find((a) => a.agent_id === selected.agent_id);
      if (replacement) {
        selected = replacement;
        renderSelectedAgent();
      } else {
        apiClient.resetTarget();
        selected = null;
        clearSelectedView();
      }
    }
    setTargetControls();
    renderAgents();
    if (selected && !broadcast) {
      const agentID = selected.agent_id;
      await refreshVisibleDetails(agentID, options);
      if (options.signal.aborted || revision !== refreshRevision) return;
      if (selected?.agent_id === agentID && !broadcast) {
        if (!online(selected)) {
          if (displayRequest) stopDisplay();
        } else if (!displayRequest && pendingSelection === null) {
          startDisplay(agentID);
        }
      }
    }
    return true;
  } catch (e) {
    if (isCancelled(e) || revision !== refreshRevision) return;
    $("connection-dot").className = "dot";
    $("connection-label").textContent = "Connection failed";
    $("server").textContent = "Degraded";
    $("server-note").textContent = "Controller readiness unavailable";
    notify(e.message, true);
  }
}
function revealToken(visible) {
  $("token").type = visible ? "text" : "password";
  $("reveal").setAttribute("aria-pressed", String(visible));
}
$("reveal").addEventListener("click", () => revealToken($("token").type === "password"));

function showSession(connected) {
  $("setup").classList.toggle("hidden", connected);
  $("tenant-switch").classList.toggle("hidden", !connected);
  syncNavigation();
  $("current-target").classList.toggle("hidden", !connected || !tenant || isAdminView() || view === "fleet");
  for (const id of ["dashboard", "account", "refresh"]) {
    $(id).classList.toggle("hidden", !connected);
  }
}

let challenge = "", challengeTimer, enrolledSession = "";

function loginFields() {
  const form = $("provider").selectedOptions[0]?.dataset.form;
  const bearer = form === "token";
  const setup = form === "setup";
  $("totp-options").classList.toggle("hidden", bearer);
  $("totp-action").value = "";
  $("username-line").classList.toggle("hidden", bearer);
  $("setup-line").classList.toggle("hidden", !setup);
  $("login-note").classList.toggle("hidden", bearer);
  $("token-note").classList.toggle("hidden", !bearer);
  $("login-note").textContent = setup ? "Use at least 15 characters for your new password." : "Sign out when you finish using this browser.";
  $("credential-label").textContent = bearer ? "Bearer token" : setup ? "New password" : "Password";
  $("token").placeholder = bearer ? "Paste bearer token" : $("credential-label").textContent;
  $("token").autocomplete = bearer ? "off" : setup ? "new-password" : "current-password";
  $("token").value = $("setup-code").value = "";
  revealToken(false);
}
$("provider").addEventListener("change", loginFields);
for (const event of ["pointerdown", "keydown", "wheel"]) {
  document.addEventListener(event, () => { active = true; }, { passive: true });
}

function connecting(busy) {
  $("connect").querySelector("span").textContent = busy ? "Connecting…" : "Connect";
  for (const id of ["connect", "provider", "username", "setup-code", "token", "reveal", "totp-action", "totp-verify", "totp-cancel", "totp-saved"]) $(id).disabled = busy;
}

async function connect(csrf) {
  accountID = tenant = null;
  connected = true;
  apiClient.setSession(csrf);
  if (await refresh()) {
    clearTimeout(toastTimer);
    $("toast").className = "toast";
    showSession(true);
    $("view-title").focus();
    clearInterval(refreshTimer);
    refreshTimer = setInterval(refresh, visibleRefreshInterval);
  } else if (connected) {
    logout();
  }
}

function clearVerification() {
  clearTimeout(challengeTimer);
  challenge = enrolledSession = "";
  $("totp-secret").value = $("totp-code").value = $("recovery-code").value = "";
  $("totp-qr").removeAttribute("src");
  $("totp-step").classList.add("hidden");
  $("totp-backup").classList.add("hidden");
  $("login-primary").classList.remove("hidden");
}

async function signInStep(result, action) {
  if (result.challenge) {
    if (!challenge) {
      challengeTimer = setTimeout(() => {
        clearVerification();
        notify("Verification expired. Sign in again.", true);
      }, 300000);
    }
    challenge = result.challenge;
    const enroll = Boolean(result.totp_secret);
    const disable = action === "disable";
    $("login-primary").classList.add("hidden");
    $("totp-step").classList.remove("hidden");
    $("totp-heading").textContent = enroll ? "Set up your authenticator" :
      disable ? "Turn off two-step verification" : "Two-step verification";
    $("totp-hint").textContent = enroll ?
      "Scan the QR code or enter the setup key in your authenticator app. Then enter its six-digit code." :
      disable ? "Enter the six-digit code from your current authenticator to turn off two-step verification." :
      "Enter the six-digit code from your current authenticator. If you lost it, enter your recovery code to set up a replacement.";
    $("totp-enrollment").classList.toggle("hidden", !enroll);
    if (enroll) {
      $("totp-secret").value = result.totp_secret;
      $("totp-qr").src = result.qr;
    }
    $("totp-code").inputMode = enroll || disable ? "numeric" : "text";
    $("totp-code").focus();
    return;
  }
  clearVerification();
  if (result.recovery_code) {
    enrolledSession = result.csrf;
    $("login-primary").classList.add("hidden");
    $("totp-backup").classList.remove("hidden");
    $("recovery-code").value = result.recovery_code;
    $("recovery-code").focus();
    return;
  }
  await connect(result.csrf);
}

$("totp-cancel").addEventListener("click", () => {
  clearVerification();
  $("token").focus();
});
$("totp-code").addEventListener("keydown", (event) => {
  if (event.key === "Enter") $("totp-verify").click();
});
$("totp-verify").addEventListener("click", async () => {
  const code = $("totp-code").value.trim();
  if (!challenge || !code) return notify("Enter a verification code.", true);
  $("totp-code").value = "";
  connecting(true);
  try {
    await signInStep(await apiClient.browserSession("POST", { challenge, code }));
  } catch (error) {
    if (error.status !== 400) clearVerification();
    notify(error.message, true);
  } finally {
    connecting(false);
  }
});
$("totp-saved").addEventListener("click", async () => {
  const csrf = enrolledSession;
  clearVerification();
  connecting(true);
  try {
    await connect(csrf);
  } finally {
    connecting(false);
  }
});

$("connect").addEventListener("click", async () => {
  const provider = $("provider").value;
  const form = $("provider").selectedOptions[0]?.dataset.form;
  const password = $("token").value;
  const username = $("username").value.trim();
  const code = $("setup-code").value.trim();
  const action = $("totp-action").value;
  if (!provider || !password || (form !== "token" && !username) || (form === "setup" && !code))
    return notify("Complete the sign-in fields.", true);
  connecting(true);
  loginFields();
  try {
    const result = await apiClient.browserSession("POST", {
      provider, username: form === "token" ? "" : username,
      password: form === "token" ? password.trim() : password,
      totp_action: action || undefined,
      setup_code: form === "setup" ? code : undefined,
    });
    if (form === "setup") {
      $("provider").selectedIndex = 0;
      loginFields();
    }
    await signInStep(result, action);
  } catch (error) {
    notify(error.message, true);
  } finally {
    connecting(false);
  }
});
for (const id of ["username", "setup-code", "token"]) {
  $(id).addEventListener("keydown", (event) => {
    if (event.key === "Enter") $("connect").click();
  });
}
$("refresh").addEventListener("click", async () => {
  if (await refresh() && isAdminView()) loadAdministration();
});

// logout invalidates authenticated work and clears account-owned UI state.
function logout() {
  clearVerification();
  refreshController?.abort();
  refreshController = undefined;
  apiClient.setSession("");
  roles = new Set();
  connected = active = false;
  $("username").value = $("setup-code").value = "";
  accountID = null;
  $("account-id").textContent = "";
  clearInterval(refreshTimer);
  controllerAdmin = false;
  tenants = [];
  $("tenant-picker").replaceChildren();
  clearTenant();
  $("token").value = "";
  revealToken(false);
  showSession(false);
  showView("fleet");
  $("token").focus();
  $("connection-dot").className = "dot";
  $("connection-label").textContent = "Not connected";
  $("connection-role").textContent = "Role: —";
}
$("logout").addEventListener("click", async () => {
  const ending = connected && apiClient.browserSession("DELETE");
  logout();
  if (!ending) return;
  connecting(true);
  try {
    await ending;
  } catch {
    notify("Could not confirm server logout. Close this browser and clear its site data.", true);
  } finally {
    connecting(false);
  }
});
$("target-single").addEventListener("click", async () => {
  if (!broadcast) return;
  apiClient.resetTarget();
  broadcast = false;
  setTargetControls();
  if (targetDialog.open) $("search").focus();
  const stopped = stopDisplay();
  const transition = displayGeneration;
  await stopped;
  if (transition !== displayGeneration || broadcast || !selected) return;
  // Entering broadcast may have cancelled pending single-display reads.
  refreshVisibleDetails(selected.agent_id);
  if (online(selected)) startDisplay(selected.agent_id);
});
$("target-broadcast").addEventListener("click", async () => {
  if (broadcast || !tenant || !agents.length) return;
  apiClient.resetTarget();
  broadcast = true;
  pendingSelection = null;
  setTargetControls();
  targetDialog.close();
  await stopDisplay();
});
$("reload-content").addEventListener("click", () =>
  command("playlist/reload", { method: "POST" }),
);
$("sync-playback").addEventListener("click", () => {
  const selectedTime = $("sync-playback-at").value;
  if (!selectedTime)
    return notify("Choose a synchronization time.", true);
  command("playlist/sync", {
    method: "POST",
    body: JSON.stringify({ start_at: selectedTime }),
  }).then((data) => data && !broadcast && loadState());
});
document.querySelectorAll("[data-action]").forEach((el) =>
  el.addEventListener("click", () => {
    const action = el.dataset.action;
    if (action === "playlist" && !confirm("Restore the waiting screen and unlink " + confirmationTarget() + "?")) return;
    if (
      action === "display/off" &&
      !confirm(
        `Power off ${confirmationTarget()}?`,
      )
    )
      return;
    command(action, { method: el.dataset.method || "POST" }).then(
      (data) => {
        if (!data || action !== "playlist") return;
        playlists.reload();
        if (!broadcast) loadState();
      },
    );
  }),
);
document
  .querySelectorAll("[data-alert]")
  .forEach((el) =>
    el.addEventListener("click", () =>
      command(el.dataset.alert, { method: "POST" }),
    ),
  );
document.querySelectorAll("[data-operation]").forEach((el) =>
  el.addEventListener("click", () => {
    const operation = el.dataset.operation;
    if (
      !confirm(
        `${operation[0].toUpperCase() + operation.slice(1)} ${confirmationTarget()}?`,
      )
    )
      return;
    command(operation, { method: "POST" });
  }),
);
// limitBannerMessage counts Unicode characters instead of UTF-16 code units.
function limitBannerMessage(event) {
  if (event.isComposing) return;
  const input = $("banner-message");
  const characters = Array.from(input.value);
  if (characters.length > 256) input.value = characters.slice(0, 256).join("");
}
$("banner-message").addEventListener("input", limitBannerMessage);
$("banner-message").addEventListener("compositionend", limitBannerMessage);
$("send-banner").addEventListener("click", () => {
  const message = $("banner-message").value.trim(),
    duration_seconds = Number($("banner-duration").value);
  if (!message) return notify("Enter a banner message.", true);
  if (Array.from(message).length > 256)
    return notify("Banner messages must be at most 256 characters.", true);
  if (
    !Number.isInteger(duration_seconds) ||
    duration_seconds < 1 ||
    duration_seconds > 300
  )
    return notify("Banner duration must be 1–300 seconds.", true);
  command("banner", {
    method: "POST",
    body: JSON.stringify({
      message,
      severity: $("banner-severity").value,
      duration_seconds,
    }),
  });
});
// sendSerialAction constructs the only permitted dashboard serial payload.
function sendSerialAction(operation, state) {
  const body = { command: operation };
  if (state) body.state = state;
  if (operation === "beacon" && state === "blink") {
    const period = Number($("beacon-period").value);
    if (!Number.isInteger(period) || period < 100 || period > 60000)
      return notify("Blink period must be 100–60000 milliseconds.", true);
    body.period_ms = period;
  }
  if (operation === "relay") {
    const relayID = Number($("relay-id").value);
    if (!Number.isInteger(relayID) || relayID < 1 || relayID > 32)
      return notify("Relay ID must be 1–32.", true);
    body.relay_id = relayID;
  }
  command("serial", { method: "POST", body: JSON.stringify(body) });
}
document.querySelectorAll("[data-serial-command]").forEach((el) =>
  el.addEventListener("click", () =>
    sendSerialAction(el.dataset.serialCommand, el.dataset.serialState),
  ),
);
$("save-schedule").addEventListener("click", saveSchedule);
$("delete-schedule").addEventListener("click", deleteSchedule);
document.querySelectorAll("#schedule-panel .schedule-config input").forEach((input) =>
  input.addEventListener("input", () => { scheduleDirty = true; }),
);

connecting(true);
apiClient.browserSession("GET").then(async (state) => {
  if (state.require_totp) {
    $("totp-action").options[0].textContent = "Sign in with authenticator";
    $("totp-action").querySelector('[value="disable"]').remove();
  }
  for (const { id, label, form } of state.methods) {
    const option = new Option(label, id);
    option.dataset.form = form;
    $("provider").add(option);
  }
  loginFields();
  if (state.csrf) await connect(state.csrf);
}).catch(() => notify("Could not load sign-in methods. Reload to retry.", true))
  .finally(() => connecting(false));
