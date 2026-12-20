// File purpose: Labels dashboard operations, checks their roles and reports durable controller outcomes.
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

// canOperate checks whether the active roles authorize a dashboard operation.
export function canOperate(roles, path) {
  if (/^(restart|reboot|shutdown)$/.test(path))
    return roles.has("system_operator");
  if (/^display\//.test(path)) return roles.has("cec_manager");
  if (/^(sound\/|serial$|banner$|border$)/.test(path)) return roles.has("alert_operator");
  return /^(playlist|playlist\/reload|playlist\/sync)$/.test(path) && roles.has("content_manager");
}

// Keep activity scoped to one tenant session. Targets can change while deliveries settle.
export function createActivity() {
  const get = (name) => document.getElementById("activity" + (name ? "-" + name : ""));
  const list = get(), operation = get("operation"), status = get("status");
  const entries = [];
  for (const label of ["Saved", "Pending", "Pending connection", "Uncertain", "Applied", "Completed", "Failed", "Expired"])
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
    operation.options.length = 1;
    status.value = get("search").value = "";
    render();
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
    entries.push(item);
    if (entries.length > 100) entries.shift().controller.abort();
    if (!Array.from(operation.options).some((o) => o.value === name)) operation.add(new Option(name, name));
    function update(value, lines, when) {
      if (item.controller.signal.aborted) return;
      const date = when ? new Date(when) : new Date();
      time.textContent = date.toLocaleTimeString([], { hour12: false });
      time.title = date.toLocaleString();
      badge.textContent = item.status = row.dataset.status = value;
      body.replaceChildren(...lines.map((text) => {
        const line = document.createElement("p");
        line.textContent = text;
        return line;
      }));
      render();
    }
    update(initial, [details || name + " · " + target]);
    return { update, signal: item.controller.signal };
  }
  get("clear").onclick = clear;
  for (const key of ["search", "operation", "status", "follow"]) get(key).oninput = render;
  clear();
  return { add, clear };
}
