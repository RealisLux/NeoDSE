// File purpose: Coordinates dashboard controls and cancellable API operations.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

import { createPlaylistEditor, playlistSummary } from "./playlists.js";
import { createDiagnostics } from "./diagnostics.js";
import { operatorRoles, showAdministration } from "./admin.js";
import { createAPI, isCancelled } from "./api.js";
import { displayFrames, displayName, displayLabel, displayLabels } from "./display.js";
import {
  eventOutcomes, createActivity,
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
let groups = [], group = null, mixedSchedule = false;
const recipientCount = () => group ? group.members.length : agents.length;
function targetSummary(item = group) {
  const count = item ? item.members.length : agents.length;
  const name = item ? item.name : tenant.name;
  const label = name + " · " + count + (count === 1 ? " display" : " displays");
  if (!item) return label;
  const members = new Set(item.members);
  return label + " · " + agents.filter((a) => members.has(a.agent_id) && online(a)).length + " online";
}
let labels = new Map();
const confirmationTarget = () => broadcast ? targetSummary() : `${labels.get(selected.agent_id)} in ${tenant.name}`;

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
  command, notify, confirmationTarget, refreshState: () => loadState({}, true),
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
  displayPicker(group ? "group" : broadcast ? "broadcast" : "single");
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
    ($("dashboard").classList.contains("hidden") ? $("password") : $("view-title")).focus();
  });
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

function displayDetails(agent) {
  return [
    agent.friendly_name && agent.friendly_name !== agent.hostname && (agent.hostname || "Hostname unknown"),
    agent.version || "Version unknown",
    labels.get(agent.agent_id) !== displayLabel(agent) && agent.agent_id,
  ].filter(Boolean).join(" · ");
}

// renderSelectedAgent synchronizes the selected display header with fleet state.
function renderSelectedAgent() {
  if (!selected) return;
  $("selected-title").textContent = displayName(selected);
  $("selected-subtitle").textContent = [
    displayDetails(selected),
    uptime(selected.uptime_seconds),
    `last seen ${time(selected.last_seen)}`,
  ].filter(Boolean).join(" · ");
  renderStatus($("selected-status"), selected);
}

// Every control uses the same target. Group requests carry the reviewed revision.
const targetPath = (path) => group
  ? tenantBase() + "/groups/" + group.id + "/" + path + "?revision=" + group.revision
  : broadcast ? tenantBase() + "/agents/broadcast/" + path
  : selected ? tenantBase() + "/agents/" + encodeURIComponent(selected.agent_id) + "/" + path : null;

function displayPicker(mode) {
  for (const option of ["single", "group", "broadcast"])
    $("target-" + option).setAttribute("aria-pressed", String(mode === option));
  $("inventory").classList.toggle("hidden", mode !== "single");
  $("group-list").classList.toggle("hidden", mode !== "group");
  $("broadcast-scope").classList.toggle("hidden", mode !== "broadcast");
  if (mode !== "group") return;
  $("group-list").replaceChildren();
  if (!groups.length) $("group-list").textContent = "No display groups in this tenant.";
  for (const item of groups) {
    const button = document.createElement("button");
    button.className = "button";
    button.textContent = targetSummary(item);
    button.setAttribute("aria-pressed", String(item.id === group?.id));
    button.onclick = () => selectMany(item);
    $("group-list").append(button);
  }
}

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

const historyLog = createActivity();
const activity = historyLog.add;

async function trackEvent(eventID, target, operation, durable) {
  const path = tenantBase() + "/events/" + encodeURIComponent(eventID);
  const { update, signal } = activity(operation, target, durable ? "Saved" : "Pending");
  for (let attempt = 0; !signal.aborted; attempt++) {
    await apiClient.delay(attempt < 30 ? 2000 : 30000, signal);
    try {
      const event = await (await api(path, { signal })).json();
      const receipts = eventOutcomes(event);
      if (!receipts.length) continue;
      const pending = receipts.some((r) => !terminalOutcome(r));
      const uncertain = receipts.some((r) => r.status === "uncertain");
      const failed = receipts.some((r) => ["failed", "rejected", "unsupported"].includes(r.status));
      const expired = receipts.some((r) => r.status === "expired");
      const status = uncertain ? "Uncertain" : pending ? (durable ? "Pending connection" : "Pending") :
        failed ? "Failed" : expired ? "Expired" : durable ? "Applied" : "Completed";
      update(status, receipts.map((r) => (labels.get(r.agent_id) || r.agent_id) + ": " + sentence(r.status) +
        (r.error || r.reason ? " — " + sentence(r.error || r.reason) : "")), event.updated_at);
      if (!pending) return;
    } catch (error) {
      if (!isCancelled(error)) update("Failed", ["Tracking stopped. " + error.message]);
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
    row.querySelector(".agent-meta").textContent = displayDetails(agent);
    row.title = [labels.get(agent.agent_id), agent.version, time(agent.last_seen)]
      .filter(Boolean).join(" · ");
    renderStatus(row.querySelector(".status"), agent);
    row.addEventListener("click", () => {
      if (selected?.agent_id === agent.agent_id && pendingSelection === null) {
        refreshVisibleDetails(agent.agent_id);
        if (online(selected)) startDisplay(agent.agent_id);
      } else {
        select(agent);
      }
      if (targetDialog.open) targetDialog.close();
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
  scheduleReady = mixedSchedule = false;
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
  $("selected-title").textContent = "Select a display";
  $("selected-subtitle").textContent = "Choose a display in the header";
  renderStatus($("selected-status"), null);
  $("content-title").textContent = "Content state";
  $("content-detail").textContent =
    "Choose a display to inspect its desired content.";
  renderCECStatus("unknown", "CEC · —", "Select a display to view its CEC status.");
  $("schedule-note").textContent =
    "Select a target to edit its weekly schedule";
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
    canvas.setAttribute("aria-label", `Read-only live display for ${labels.get(agentID)}`);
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
  if (event.key !== "Escape" || profileDialog.open) return;
  if (document.body.classList.contains("menu-open")) closeMenu();
  else collapseDisplay();
});

// loadState renders the controller-authoritative content configuration.
async function loadState(options = {}, force = false) {
  if (!broadcast && !selected) return;
  const revision = ++stateLoadRevision;
  try {
    const state = await (
      await api(targetPath("state"), options)
    ).json();
    if (revision !== stateLoadRevision) return;
    const c = state.content || {};
    playlists.loadDisplay(state, force);
    if (broadcast) {
      if (!scheduleDirty && !scheduleMutation) fillSchedule(state.schedule, state.mixed_schedule);
      return;
    }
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
    if (broadcast) {
      $("playlist-note").textContent = "Unable to load this target. " + sentence(e.message);
      $("schedule-note").textContent = $("playlist-note").textContent;
      return;
    }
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
  const target = broadcast ? targetSummary() : labels.get(selected.agent_id);
  const durable = path === "playlist" || path === "playlist/sync";
  if (broadcast && !["playlist", "display/off", "restart", "reboot", "shutdown"].includes(path) &&
      !confirm(operation + " for " + target + "?")) return null;
  try {
    const res = await api(endpoint, options);
    const data = res.status === 204 ? {} : await res.json();
    notify(
      data.event_id
        ? `${operation} accepted by controller`
        : `${operation} completed`,
    );
    if (data.event_id)
      trackEvent(data.event_id, target, operation, durable).catch((error) => {
        if (!isCancelled(error)) notify(error.message, true);
      });
    else
      activity(operation, target, durable ? "Saved" : "Completed");
    return data;
  } catch (e) {
    if (isCancelled(e)) return;
    activity(operation, target, "Failed", e.message);
    notify(`${operation} failed: ${e.message}`, true);
    return null;
  }
}

// setTargetControls applies scope, role, readiness, and connectivity constraints.
function setTargetControls() {
  syncDiagnostics();
  const ready = Boolean(tenant && (broadcast ? Boolean(group || agents.length || groups.length) : selected && pendingSelection === null));
  $("target-broadcast").disabled = !tenant || (!agents.length && !groups.length);
  $("broadcast-title").textContent = tenant ? targetSummary(null) : "";
  document
    .querySelectorAll(
      "[data-action], [data-alert], [data-operation], [data-serial-command], #reload-content, #sync-playback, #send-banner, #send-border",
    )
    .forEach((el) => {
      const action =
        el.dataset.action ||
        el.dataset.alert ||
        el.dataset.operation ||
        (el.dataset.serialCommand ? "serial" : undefined) ||
        (el.id === "reload-content" || el.id === "sync-playback"
          ? "playlist"
          : el.id === "send-border" ? "border" : "banner");
      const requiresOnline =
        /^(display\/|sound\/|serial$|banner$|border$|restart$|reboot$|shutdown$)/.test(
          action,
        );
      el.disabled =
        !ready ||
        !canOperate(roles, action) ||
        (requiresOnline && (broadcast ? !recipientCount() : !online(selected)));
    });
  playlists.scope(ready && roles.has("content_manager") ? targetPath("playlist") : null);
  const scheduleDisabled =
    !ready || !scheduleReady || Boolean(scheduleMutation) || !roles.has("schedule_manager");
  $("save-schedule").disabled = scheduleDisabled;
  $("delete-schedule").disabled = scheduleDisabled || (!broadcast && !schedule);
  document
    .querySelectorAll("#schedule-panel .schedule-config input")
    .forEach((input) => (input.disabled = scheduleDisabled));
  if (!targetDialog.open) displayPicker(group ? "group" : broadcast ? "broadcast" : "single");
  $("scope-title").textContent = broadcast && tenant ? targetSummary() : "";
  const label = selected
    ? `${labels.get(selected.agent_id)} · ${online(selected) ? "Online" : "Offline"}`
    : "Select a display";
  $("current-target").classList.toggle("broadcast", broadcast);
  $("target-label").textContent = broadcast ? `${group ? "Group" : "Broadcast"} · ${targetSummary()}`
    : tenant && selected ? `${tenant.name} · ${label}` : label;
  $("current-target").title = `Change target · ${$("target-label").textContent}`;
  $("sync-playback-at").disabled = $("sync-playback").disabled;
  $("agent-detail").classList.toggle("hidden", broadcast);
  $("broadcast-detail").classList.toggle("hidden", !broadcast);
  $("content-state").classList.toggle("hidden", broadcast);
}

function fillSchedule(value, mixed = false) {
  resetSchedule();
  schedule = value || null;
  mixedSchedule = !!mixed;
  scheduleReady = true;
  if (schedule) {
    $("power-on").value = schedule.power_on;
    $("power-off").value = schedule.power_off;
    $("schedule-enabled").checked = schedule.enabled;
    $("schedule-reminder").checked = schedule.reminder_enabled !== false;
    document.querySelectorAll("#schedule-days input").forEach((field) => {
      field.checked = schedule.days.includes(field.value);
    });
  }
  $("schedule-note").textContent = mixed ? "Mixed schedules · Saving replaces schedules across this scope." :
    schedule ? "Weekly schedule loaded" : "No weekly schedule configured";
  setTargetControls();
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
    fillSchedule(response[0]);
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
  if ((broadcast || schedule) && confirm("Remove the weekly schedule for " + confirmationTarget() + "?"))
    return mutateSchedule({ method: "DELETE" }, "Power schedule removed");
}

async function mutateSchedule(options, message) {
  if ((!selected && !broadcast) || !scheduleReady || scheduleMutation) return;
  if (broadcast && options.method === "POST" &&
      !confirm("Replace " + (mixedSchedule ? "different schedules" : "the schedule") + " for " + confirmationTarget() + "?")) return;
  const mutation = {};
  scheduleMutation = mutation;
  setTargetControls();
  try {
    const id = confirmationTarget();
    await api(targetPath("schedules"), options);
    notify(message);
    activity(message, id, "Saved");
    scheduleMutation = null;
    scheduleDirty = false;
    if (broadcast) await loadState();
    else await loadSchedule();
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
  group = null;
  groups = [];
  $("group-list").replaceChildren();
  playlists.scope(null);
  roles.clear();
  diagnostics();
  pendingSelection = null;
  agents = [];
  labels.clear();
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
  historyLog.clear();
}

const controllerViews = ["tenants", "accounts"];
const tenantViews = ["groups", "inventory", "enrollment", "settings", "sounds"];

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
  $("current-target").classList.toggle("hidden", !tenant || isAdminView());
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
    renderProfile(session);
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
    const [agentRes, systemRes, groupRes] = await Promise.all([
      api(`${tenantBase()}/agents`, options),
      api(`${tenantBase()}/system/status`, options).catch(() => null),
      api(tenantBase() + "/groups", options),
    ]);
    const [nextAgents, system, nextGroups] = await Promise.all([
      agentRes.json(), systemRes ? systemRes.json() : null, groupRes.json(),
    ]);
    if (revision !== refreshRevision) return;
    agents = nextAgents;
    labels = displayLabels(agents);
    groups = nextGroups;
    if (group && !groups.some((item) => item.id === group.id && item.revision === group.revision)) {
      apiClient.resetTarget();
      group = selected = null;
      broadcast = false;
      targetDialog.close();
      clearSelectedView();
      notify("Group membership changed. Select the group again to review it.", true);
    }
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
    if (broadcast) await loadState(options);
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
function revealPassword(visible) {
  $("password").type = visible ? "text" : "password";
  $("reveal").setAttribute("aria-pressed", String(visible));
}
$("reveal").addEventListener("click", () => revealPassword($("password").type === "password"));

function showSession(connected) {
  $("setup").classList.toggle("hidden", connected);
  $("tenant-switch").classList.toggle("hidden", !connected);
  syncNavigation();
  $("current-target").classList.toggle("hidden", !connected || !tenant || isAdminView());
  for (const id of ["dashboard", "account", "refresh"]) {
    $(id).classList.toggle("hidden", !connected);
  }
}

const profileDialog = $("profile-dialog");
const passwordForm = $("profile-password-form");
let profile, requireTOTP = false;
let challenge = "", challengeTimer, enrolledSession = "", profileAction = "";

function renderProfile(session) {
  profile = session.profile;
  $("account-name").textContent = $("profile-name").textContent = profile.username;
  $("profile-change-password").classList.toggle("hidden", profile.provider !== "local");
  $("profile-directory").classList.toggle("hidden", profile.provider === "local");
  const list = $("profile-roles");
  list.replaceChildren();
  function addRoles(scope, assigned) {
    if (!assigned?.length) return;
    const title = document.createElement("dt"), names = document.createElement("dd");
    title.textContent = scope;
    names.textContent = assigned.map((role) =>
      role === "cec_manager" ? "CEC manager" : sentence(role.replaceAll("_", " "))).join(", ");
    list.append(title, names);
  }
  addRoles("Controller", session.global_roles);
  for (const item of session.tenants) addRoles(item.name, item.roles);
  if (!list.childElementCount) list.textContent = "No roles assigned.";
  $("profile-status").textContent = requireTOTP ? "On · Required by controller policy" : profile.totp_enabled ? "On" : "Off";
  $("profile-enroll").textContent = profile.totp_enabled ? "Replace authenticator" : "Set up authenticator";
  $("profile-disable").classList.toggle("hidden", requireTOTP || !profile.totp_enabled);
}

function loginFields() {
  $("provider-line").classList.toggle("hidden", $("provider").options.length < 2);
  $("login-note").textContent = $("provider").value === "local"
    ? "For first sign-in, enter your temporary password or setup code."
    : "Use your directory username and password.";
  $("password").value = "";
  revealPassword(false);
}
$("provider").addEventListener("change", loginFields);
for (const event of ["pointerdown", "keydown", "wheel"]) {
  document.addEventListener(event, () => { active = true; }, { passive: true });
}

function connecting(busy) {
  $("connect").querySelector("span").textContent = busy ? "Connecting…" : "Connect";
  for (const id of [
    "connect", "provider", "username", "password", "reveal",
    "new-password", "confirm-password", "change-password", "cancel-password",
    "profile-enroll", "profile-disable", "profile-password", "close-profile",
    "current-password", "profile-new-password", "profile-confirm-password", "profile-save-password", "profile-cancel-password",
    "totp-verify", "totp-cancel", "totp-saved",
  ]) $(id).disabled = busy;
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
  challenge = enrolledSession = profileAction = "";
  $("profile-password").value = $("profile-error").textContent = "";
  $("profile-heading").textContent = "My profile";
  passwordForm.reset();
  passwordForm.classList.add("hidden");
  $("profile-settings").classList.remove("hidden");
  $("close-profile").classList.remove("hidden");
  $("totp-secret").value = $("totp-code").value = $("recovery-code").value = "";
  $("totp-qr").removeAttribute("src");
  $("password-step").classList.add("hidden");
  $("new-password").value = $("confirm-password").value = "";
  $("totp-step").classList.add("hidden");
  $("totp-backup").classList.add("hidden");
  $("login-primary").classList.remove("hidden");
}

function cancelVerification() {
  profileDialog.close();
  clearVerification();
  if (!connected) $("password").focus();
}

$("profile").onclick = () => {
  clearVerification();
  profileDialog.showModal();
};
$("close-profile").onclick = $("totp-cancel").onclick = cancelVerification;
profileDialog.oncancel = (event) => {
  event.preventDefault();
  if (!$("close-profile").disabled && !$("recovery-code").value) cancelVerification();
};

function newPasswordError(password, confirmation) {
  if (Array.from(password).length < 15) return "Use at least 15 characters.";
  if (new TextEncoder().encode(password).length > 1024 || password.includes("\0"))
    return "Use at most 1024 bytes and no null characters.";
  if (password !== confirmation) return "Passwords do not match.";
  return "";
}

$("profile-change-password").onclick = () => {
  clearVerification();
  $("profile-heading").textContent = "Change password";
  $("profile-settings").classList.add("hidden");
  passwordForm.classList.remove("hidden");
  $("current-password").focus();
};
$("profile-cancel-password").onclick = () => {
  clearVerification();
  $("profile-change-password").focus();
};
passwordForm.onsubmit = async (event) => {
  event.preventDefault();
  const current = $("current-password").value, next = $("profile-new-password").value;
  const error = $("profile-error");
  error.textContent = current === next ? "Choose a different password." :
    newPasswordError(next, $("profile-confirm-password").value);
  if (error.textContent) return;
  passwordForm.reset();
  connecting(true);
  try {
    await apiClient.browserSession("POST", { current_password: current, new_password: next });
    logout();
    notify("Password changed. Sign in with your new password.");
  } catch (failure) {
    if (isCancelled(failure)) return;
    if (failure.status === 401) {
      logout();
      notify(failure.message, true);
    } else {
      error.textContent = sentence(failure.message);
    }
  } finally {
    connecting(false);
    if (connected) $("current-password").focus();
    else $("username").focus();
  }
};

async function changeAuthenticator(action) {
  const password = $("profile-password").value;
  if (!password) {
    $("profile-error").textContent = "Enter your current password.";
    $("profile-password").focus();
    return;
  }
  $("profile-password").value = $("profile-error").textContent = "";
  profileAction = action;
  connecting(true);
  try {
    await signInStep(await apiClient.browserSession("POST", {
      provider: profile.provider, username: profile.username, password, totp_action: action,
    }));
  } catch (error) {
    if (!isCancelled(error)) $("profile-error").textContent = sentence(error.message);
  } finally {
    connecting(false);
  }
}
$("profile-enroll").onclick = () => changeAuthenticator("enroll");
$("profile-disable").onclick = () => changeAuthenticator("disable");
$("profile-password").onkeydown = (event) => {
  if (event.key === "Enter") $("profile-enroll").click();
};

async function signInStep(result) {
  if (result.challenge) {
    if (!challenge) {
      challengeTimer = setTimeout(() => {
        cancelVerification();
        notify("Verification expired. Try again.", true);
      }, 300000);
    }
    challenge = result.challenge;
    if (result.password_change_required) {
      $("login-primary").classList.add("hidden");
      $("password-step").classList.remove("hidden");
      $("new-password").focus();
      return;
    }
    const enroll = Boolean(result.totp_secret);
    const disable = profileAction === "disable";
    $("profile-settings").classList.add("hidden");
    $("close-profile").classList.add("hidden");
    $("profile-error").textContent = "";
    $("totp-cancel").textContent = connected ? "Cancel" : "Back to sign in";
    $("totp-step").classList.remove("hidden");
    $("profile-heading").textContent = enroll ? "Set up your authenticator" :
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
    if (!profileDialog.open) profileDialog.showModal();
    $("totp-code").focus();
    return;
  }
  clearVerification();
  if (connected) {
    // The controller retires all prior cookies after a factor change.
    apiClient.setSession(result.csrf);
    refresh();
  }
  if (result.recovery_code) {
    if (!connected) enrolledSession = result.csrf;
    $("profile-settings").classList.add("hidden");
    $("close-profile").classList.add("hidden");
    $("profile-heading").textContent = "Save your recovery code";
    $("totp-backup").classList.remove("hidden");
    $("recovery-code").value = result.recovery_code;
    if (!profileDialog.open) profileDialog.showModal();
    $("recovery-code").focus();
    return;
  }
  profileDialog.close();
  if (connected) notify("Two-step verification turned off.");
  else await connect(result.csrf);
}

$("totp-code").addEventListener("keydown", (event) => {
  if (event.key === "Enter") $("totp-verify").click();
});
$("totp-verify").addEventListener("click", async () => {
  const code = $("totp-code").value.trim();
  if (!challenge || !code) {
    $("profile-error").textContent = "Enter a verification code.";
    return;
  }
  $("totp-code").value = "";
  connecting(true);
  try {
    await signInStep(await apiClient.browserSession("POST", { challenge, code }));
  } catch (error) {
    if (isCancelled(error)) return;
    if (error.status === 400) {
      $("profile-error").textContent = sentence(error.message);
      $("totp-code").focus();
    } else {
      cancelVerification();
      notify(error.message, true);
    }
  } finally {
    connecting(false);
  }
});
$("totp-saved").addEventListener("click", async () => {
  const csrf = enrolledSession;
  profileDialog.close();
  clearVerification();
  if (connected) return notify("Two-step verification enabled.");
  connecting(true);
  try {
    await connect(csrf);
  } finally {
    connecting(false);
  }
});

$("connect").addEventListener("click", async () => {
  const provider = $("provider").value;
  const password = $("password").value;
  const username = $("username").value.trim();
  if (!provider || !password || !username) return notify("Complete the sign-in fields.", true);
  connecting(true);
  loginFields();
  try {
    await signInStep(await apiClient.browserSession("POST", { provider, username, password }));
  } catch (error) {
    notify(error.message, true);
  } finally {
    connecting(false);
  }
});
$("cancel-password").onclick = clearVerification;
$("change-password").onclick = async () => {
  const password = $("new-password").value;
  const error = newPasswordError(password, $("confirm-password").value);
  if (error) return notify(error, true);
  const pending = challenge;
  connecting(true);
  clearVerification();
  try {
    await signInStep(await apiClient.browserSession("POST", { challenge: pending, new_password: password }));
  } catch (error) {
    notify(error.message, true);
  } finally {
    connecting(false);
  }
};
for (const id of ["username", "password", "new-password", "confirm-password"]) {
  $(id).addEventListener("keydown", (event) => {
    if (event.key === "Enter") $(id.endsWith("-password") ? "change-password" : "connect").click();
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
  $("username").value = "";
  accountID = null;
  profileDialog.close();
  profile = null;
  for (const id of ["account-name", "profile-name", "profile-roles", "profile-status"]) $(id).textContent = "";
  $("profile-enroll").textContent = "Set up authenticator";
  $("profile-disable").classList.add("hidden");
  clearInterval(refreshTimer);
  controllerAdmin = false;
  tenants = [];
  $("tenant-picker").replaceChildren();
  clearTenant();
  $("password").value = "";
  revealPassword(false);
  showSession(false);
  showView("fleet");
  $("password").focus();
  $("connection-dot").className = "dot";
  $("connection-label").textContent = "Not connected";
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
  displayPicker("single");
  $("search").focus();
  if (!broadcast) return;
  apiClient.resetTarget();
  group = null;
  broadcast = false;
  resetSchedule();
  setTargetControls();
  if (selected) await select(selected);
});
$("target-group").onclick = () => displayPicker("group");
$("target-broadcast").onclick = () => selectMany(null);

async function selectMany(next) {
  if (!tenant || (!next && !agents.length && !groups.length)) return;
  apiClient.resetTarget();
  group = next;
  broadcast = true;
  pendingSelection = null;
  resetSchedule();
  targetDialog.close();
  setTargetControls();
  await Promise.all([stopDisplay(), loadState()]);
}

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
  }).then((data) => data && loadState({}, true));
});
document.querySelectorAll("[data-action]").forEach((el) =>
  el.addEventListener("click", () => {
    const action = el.dataset.action;
    if (action === "playlist" && !confirm("Restore the waiting screen for " + confirmationTarget() + "?")) return;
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
        loadState({}, true);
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
$("send-border").onclick = () => {
  const duration = $("border-duration");
  if (duration.reportValidity()) command("border", {method: "POST", body: JSON.stringify({
    severity: $("border-severity").value, duration_seconds: duration.valueAsNumber,
  })});
};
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
  requireTOTP = state.require_totp;
  for (const { id, label, form } of state.methods) {
    const option = new Option(label, id);
    option.dataset.form = form;
    $("provider").add(option);
  }
  loginFields();
  if (state.csrf) await connect(state.csrf);
}).catch(() => notify("Could not load sign-in methods. Reload to retry.", true))
  .finally(() => connecting(false));
