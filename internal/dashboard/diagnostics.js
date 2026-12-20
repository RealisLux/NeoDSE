// File purpose: Shows a bounded, cancellable stream for the current display.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

export function createDiagnostics(api) {
  const get = (name) => document.getElementById("logs-" + name);
  const list = get("list"), toggle = get("toggle"), status = get("status");
  let path = "", active = null;
  const rows = [];

  function render() {
    const search = get("search").value.trim().toLowerCase();
    const service = get("service").value, level = get("level").value;
    const visible = rows.filter(({ entry }) =>
      (!service || entry.service === service) && (!level || entry.level === level) &&
      entry.message.toLowerCase().includes(search));
    const position = list.scrollTop;
    list.replaceChildren(...visible.map(({ node }) => node));
    if (!visible.length) {
      const empty = document.createElement("div");
      empty.className = "empty";
      empty.textContent = rows.length ? "No entries match these filters." :
        active ? "Waiting for journal entries…" : "Choose View logs to load recent messages.";
      list.append(empty);
    }
    get("count").textContent = visible.length + " of " + rows.length + " entries";
    list.scrollTop = get("follow").checked ? list.scrollHeight : position;
  }

  function append(entry) {
    // The level column already conveys the journal's leading severity marker.
    entry.message = entry.message.replace(/^[|!]\s+/, "");
    const node = document.createElement("div");
    node.className = "log-entry";
    node.dataset.level = entry.level;
    const add = (tag, text) => {
      const field = document.createElement(tag);
      field.textContent = text;
      node.append(field);
      return field;
    };
    const date = new Date(entry.time_us / 1000);
    add("time", date.toLocaleTimeString([], { hour12: false })).title = date.toLocaleString();
    add("span", { agent: "Agent", gtk: "GTK", weston: "Weston" }[entry.service]);
    add("b", entry.level.toUpperCase());
    add("code", entry.message);
    rows.push({ node, entry });
    if (rows.length > 500) rows.shift();
  }

  function stop(message) {
    active?.abort();
    active = null;
    status.textContent = message;
    toggle.textContent = "View logs";
    render();
  }

  async function start() {
    if (!path || active) return;
    const controller = new AbortController();
    active = controller;
    toggle.textContent = "Stop";
    status.textContent = "Connecting to display…";
    rows.length = 0;
    render();
    try {
      const response = await api(path, { signal: controller.signal });
      if (!response.body || response.headers.get("Content-Type") !== "application/x-ndjson")
        throw new Error("Invalid diagnostics response.");
      if (active !== controller) return;
      status.textContent = "Live · Showing recent and incoming messages";
      const reader = response.body.getReader(), decoder = new TextDecoder();
      let buffer = "";
      while (active === controller) {
        const { value, done } = await reader.read();
        response.check();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split("\n");
        buffer = lines.pop();
        if (buffer.length > 8192) throw new Error("Oversized diagnostic entry.");
        let changed = false;
        for (const line of lines) {
          if (!line) continue;
          append(JSON.parse(line));
          changed = true;
        }
        if (changed) render();
      }
      if (active === controller) stop("Stream ended. Reopen to refresh.");
    } catch (error) {
      if (active === controller) stop(controller.signal.aborted ? "Stopped" : error.message);
    }
  }

  toggle.onclick = () => active ? stop("Stopped · Entries remain in this view") : start();
  get("clear").onclick = () => { rows.length = 0; render(); };
  for (const field of ["level", "service", "search", "follow"]) get(field).oninput = render;
  window.addEventListener("pagehide", () => stop("Stopped"));
  return (next = "", hint = "Select an online display.") => {
    if (path === next && path) return;
    path = next;
    toggle.disabled = !path;
    rows.length = 0;
    get("level").value = get("service").value = get("search").value = "";
    stop(path ? "Ready · View recent messages and follow live updates" : hint);
  };
}
