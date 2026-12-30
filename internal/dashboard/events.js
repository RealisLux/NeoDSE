// File purpose: Labels dashboard operations, checks their capabilities and reports durable controller outcomes.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

// eventOutcomes returns the controller's authoritative per-target outcomes,
// which take precedence over incomplete receipt histories.
export function eventOutcomes(event) {
  return event.deliveries ?? [];
}

// terminalOutcome reports whether an event target has reached a final state.
export const terminalOutcome = (outcome) =>
  [
    "accepted",
    "completed",
    "failed",
    "expired",
    "unsupported",
    "rejected",
  ].includes(outcome.status);

export const durableContent = (path) => path === "playlist" || path === "playlist/sync";

function outcomeLabel(status, path) {
  if (status === "accepted") {
    if (durableContent(path)) return "Applied";
    // Visible alerts complete. Only a hidden alert settles at acceptance.
    if (path === "banner" || path === "border") return "Hidden";
    return ["reboot", "shutdown"].includes(path) ? "Accepted · verify host" : "Accepted";
  }
  if (status === "queued" && durableContent(path)) return "Pending connection";
  return ({
    completed: "Completed", failed: "Failed", expired: "Expired", rejected: "Rejected",
    unsupported: "Unsupported", uncertain: "Uncertain", received: "Received",
  })[status] || "Pending";
}

export function summarizeEvent(event, path, labels) {
  const outcomes = eventOutcomes(event);
  const counts = new Map();
  const lines = outcomes.map((row) => {
    const status = outcomeLabel(row.status, path);
    counts.set(status, (counts.get(status) || 0) + 1);
    return (labels.get(row.agent_id) || row.agent_id) + ": " + status +
      (row.reason ? " — " + row.reason : "");
  });
  if (counts.size > 1)
    lines.unshift([...counts].map(([label, count]) => count + " " + label).join(" · "));
  const status = counts.size > 1 ? "Mixed" : counts.keys().next().value || "Pending";
  return { status, lines, done: outcomes.length > 0 && outcomes.every(terminalOutcome) };
}

// Poll briefly at high frequency, then back off. A lost response never implies
// that a committed command failed or that it is safe to submit again.
export async function trackEvent(api, entry, submission, id) {
  const { update, signal } = entry;
  const url = submission.base + "/events/" + encodeURIComponent(id);
  const reference = "Event " + id;
  let last = durableContent(submission.path) ? "Saved" : "Pending";
  let details = [reference];
  update(last, details);
  try {
    for (let attempt = 0; attempt < 38; attempt++) {
      await api.delay(attempt < 30 ? 2000 : 30000, signal);
      const timeout = AbortSignal.timeout(15000);
      const response = await api.request(url, { signal: AbortSignal.any([signal, timeout]) });
      const event = await response.json();
      if (!eventOutcomes(event).length) continue;
      const { status, lines, done } = summarizeEvent(event, submission.path, submission.labels);
      last = status;
      details = [reference, ...lines];
      update(status, details, event.updated_at, status === "Hidden" ? event.deliveries[0].reason : "");
      if (done) return;
    }
    update("Tracking unavailable", ["Polling limit reached. Last result: " + last, ...details]);
  } catch (error) {
    if (!signal.aborted && !submission.tenant.aborted)
      update("Tracking unavailable", ["Last result: " + last, ...details, error.message]);
  }
}

// operationLabel maps an API operation to its user-facing activity description.
export const operationLabel = (path, method = "POST") =>
  ({
    "display/on": "Power on",
    "display/off": "Power off",
    "display/active": "Select active HDMI source",
    playlist: method === "DELETE" ? "Restore waiting screen" : "Publish content",
    "playlist/reload": "Reload web content",
    "playlist/sync": "Synchronize playback",
    "sound/info": "Info sound",
    "sound/warning": "Warning sound",
    "sound/critical": "Critical sound",
    "display/mute": "Mute audio",
    "display/volup": "Increase volume",
    "display/voldown": "Decrease volume",
    banner: "Visual banner",
    border: "Screen border",
    serial: "Peripheral command",
    restart: "Restart display UI",
    reboot: "Reboot agent",
    shutdown: "Shut down agent",
  })[path];

// canOperate checks whether the active capabilities authorize a dashboard operation.
export function canOperate(capabilities, path) {
  if (/^(restart|reboot|shutdown)$/.test(path))
    return capabilities.has("system");
  if (/^display\//.test(path)) return capabilities.has("cec");
  if (/^(sound\/|serial$|banner$|border$)/.test(path)) return capabilities.has("alert");
  return (durableContent(path) || path === "playlist/reload") && capabilities.has("content");
}

// Keep activity scoped to one tenant session. Targets can change while deliveries settle.
export function createActivity() {
  const get = (name) => document.getElementById("activity" + (name ? "-" + name : ""));
  const list = get(), operation = get("operation"), status = get("status");
  const dialog = get("dialog"), notices = get("notices");
  const entries = [];
  for (const label of ["Saved", "Pending", "Pending connection", "Uncertain", "Received", "Accepted", "Accepted · verify host", "Applied", "Completed", "Hidden", "Failed", "Rejected", "Unsupported", "Expired", "Mixed", "Tracking unavailable"])
    status.add(new Option(label, label));

  function render() {
    const query = get("search").value.toLowerCase();
    const visible = entries.filter((e) => (!operation.value || operation.value === e.operation)
      && (!status.value || status.value === e.status)
      && e.row.textContent.toLowerCase().includes(query));
    const top = list.scrollTop;
    list.replaceChildren(...visible.map((e) => e.row));
    if (!visible.length) {
      const empty = document.createElement("div");
      empty.className = "empty";
      empty.textContent = entries.length ? "No entries match these filters." : "Commands will appear here.";
      list.append(empty);
    }
    get("count").textContent = visible.length + " of " + entries.length + " entries";
    list.scrollTop = get("follow").checked ? list.scrollHeight : top;
  }

  function clear() {
    for (const item of entries) item.controller.abort();
    entries.length = 0;
    dialog.close();
    operation.options.length = 1;
    status.value = get("search").value = "";
    get("follow").checked = true;
    render();
  }

  function openLog() {
    dialog.showModal();
    if (get("follow").checked) list.scrollTop = list.scrollHeight;
  }

  // Update one notification per command. Hiding it leaves delivery tracking intact.
  function createNotice(name, target, signal) {
    const notice = get("notice").content.firstElementChild.cloneNode(true);
    notice.querySelector("strong").textContent = name;
    notice.querySelector("span").textContent = target;
    let timer;
    function dismiss() {
      clearTimeout(timer);
      notice.remove();
    }
    signal.addEventListener("abort", dismiss, { once: true });
    notice.querySelector(".icon-button").onclick = dismiss;
    notice.querySelector(".notice-body").onclick = openLog;
    return (value, time, reason) => {
      notice.dataset.status = value;
      notice.querySelector("time").textContent = time;
      notice.querySelector("b").textContent = value;
      notice.querySelector("small").textContent = reason;
      if (!notice.isConnected) notices.append(notice);
      if (notices.childElementCount > 3) notices.firstElementChild.remove();
      clearTimeout(timer);
      timer = setTimeout(dismiss, 6200);
    };
  }

  function add(name, target, initial, details = "") {
    const row = document.createElement("details");
    row.className = "activity-item";
    const summary = document.createElement("summary");
    const field = (tag, value) => {
      const node = document.createElement(tag);
      node.textContent = value;
      summary.append(node);
      return node;
    };
    const time = field("time", "");
    field("span", name);
    field("span", target);
    const badge = field("b", "");
    const body = document.createElement("div");
    row.append(summary, body);
    const item = { operation: name, row, controller: new AbortController() };
    const notify = createNotice(name, target, item.controller.signal);
    entries.push(item);
    if (entries.length > 100) entries.shift().controller.abort();
    if (!Array.from(operation.options).some((o) => o.value === name)) operation.add(new Option(name, name));
    function update(value, lines, when, reason = "") {
      if (item.controller.signal.aborted) return;
      // An unchanged poll must not bring back a dismissed notification.
      const changed = item.status !== value;
      const date = when ? new Date(when) : new Date();
      time.textContent = date.toLocaleTimeString([], { hour12: false });
      time.title = date.toLocaleString();
      badge.textContent = item.status = row.dataset.status = value;
      if (changed) notify(value, time.textContent, reason);
      body.replaceChildren(...lines.map((text) => {
        const line = document.createElement("p");
        line.textContent = text;
        return line;
      }));
      render();
    }
    update(initial, [details || name + " · " + target]);
    function fail(error) {
      update(error.status ? "Failed" : "Uncertain", [error.message], undefined, error.message);
    }
    return { update, fail, signal: item.controller.signal };
  }
  get("clear").onclick = clear;
  get("open").onclick = openLog;
  get("close").onclick = () => dialog.close();
  for (const key of ["search", "operation", "status", "follow"]) get(key).oninput = render;
  clear();
  return { add, clear };
}
