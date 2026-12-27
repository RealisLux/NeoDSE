// File purpose: Edits ordered pages, durations and scope publication.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

const $ = (id) => document.getElementById(id);
const seconds = (n) => Number.isInteger(n) && n >= 5 && n <= 86400;

function clockSummary(clock) {
  const minutes = clock.interval_minutes;
  const frequency = minutes < 60 ? minutes + " min" : minutes === 60 ? "hour" : minutes / 60 + " hours";
  const offset = clock.offset_minutes ? " · +" + clock.offset_minutes + " min" : "";
  return "Clock every " + frequency + offset + " · " + clock.duration_seconds + "s";
}

export function playlistSummary(content) {
  const count = content.urls.length;
  const total = content.urls.reduce((sum, _, i) => sum + (content.durations?.[i] || content.interval), 0);
  const loop = count === 1 ? "1 page, shown continuously" : count + " pages · " + total + "s per loop";
  return content.overlays?.clock ? loop + "\n" + clockSummary(content.overlays.clock) : loop;
}

export function createPlaylistEditor({ command, notify, refreshState, confirmationTarget }) {
  const editor = $("playlist-editor"), interval = $("interval"), publish = $("publish");
  const rows = $("playlist-rows");
  const overlays = $("playlist-overlays"), clock = $("playlist-clock");
  const frequency = $("playlist-clock-interval"), offset = $("playlist-clock-offset");
  const duration = $("playlist-clock-duration");
  let scheduledStart = 0;
  let version = "unloaded";
  let label = "";
  let target = null, dirty = false, busy = false, drag, mixed = false, loaded = false;
  const pages = () => Array.from(rows.children);

  function clockValue() {
    return {
      interval_minutes: Number(frequency.value), offset_minutes: offset.valueAsNumber,
      duration_seconds: duration.valueAsNumber, show_seconds: $("playlist-clock-seconds").checked,
      show_date: $("playlist-clock-date").checked,
    };
  }

  function updateClock() {
    $("playlist-clock-options").classList.toggle("hidden", !clock.checked);
    $("playlist-clock-summary").textContent = !clock.checked ? "" :
      offset.validity.valid && duration.validity.valid ? "· " + clockSummary(clockValue()) : "· Check clock schedule";
  }

  function timing() {
    const list = pages(), single = list.length === 1;
    $("playlist-default").classList.toggle("hidden", single);
    $("playlist-hint").classList.toggle("hidden", single);
    $("playlist-add").disabled = list.length >= 6;
    let total = 0;
    const bar = $("playlist-bar");
    bar.replaceChildren();
    list.forEach((row, i) => {
      const url = row.querySelector(".page-url"), duration = row.querySelector(".page-time input");
      url.id = i ? "page-url-" + i : "urls";
      url.setAttribute("aria-label", "Page " + (i + 1) + " URL");
      row.querySelector(".playlist-grip").textContent = "⠿ " + (i + 1);
      row.querySelector(".page-time").classList.toggle("hidden", single);
      duration.setAttribute("aria-label", "Page " + (i + 1) + " seconds, blank for default");
      duration.placeholder = interval.value;
      const buttons = row.querySelectorAll("button");
      buttons[0].disabled = i === 0;
      buttons[1].disabled = i === list.length - 1;
      buttons[2].disabled = single;
      buttons.forEach((b) => b.setAttribute("aria-label", b.title + ", page " + (i + 1)));
      const value = duration.value ? duration.valueAsNumber : interval.valueAsNumber;
      total += seconds(value) && duration.validity.valid ? value : NaN;
      const segment = document.createElement("span");
      segment.style.flex = String(value);
      segment.style.background = row.style.getPropertyValue("--page-color");
      segment.title = "Page " + (i + 1) + " · " + value + "s";
      bar.append(segment);
    });
    const valid = seconds(interval.valueAsNumber) && Number.isFinite(total);
    bar.classList.toggle("hidden", single || !valid);
    $("playlist-total").textContent = single ? "Shown continuously" :
      valid ? list.length + " pages · " + total + "s per loop" : "Check page durations";
  }

  function move(row, to) {
    const from = pages().indexOf(row);
    if (to < 0 || to >= rows.children.length || from === to) return;
    rows.insertBefore(row, rows.children[to + (to > from ? 1 : 0)] || null);
    dirty = true;
    timing();
    row.querySelector("button:enabled")?.focus();
  }

  function addPage(url = "", duration = 0) {
    const row = $("playlist-page").content.firstElementChild.cloneNode(true);
    const colors = ["var(--accent)", "var(--green)", "var(--amber)", "#b560a5", "#387cac", "#9372de"];
    row.style.setProperty("--page-color", colors.find((color) =>
      !pages().some((p) => p.style.getPropertyValue("--page-color") === color)));
    row.querySelector(".page-url").value = url;
    row.querySelector(".page-time input").value = duration || "";
    row.querySelectorAll("[data-move]").forEach((button) => {
      button.onclick = () => move(row, pages().indexOf(row) + Number(button.dataset.move));
    });
    row.querySelector("[data-remove]").onclick = () => {
      row.remove();
      dirty = true;
      timing();
    };
    row.querySelector(".playlist-grip").ondragstart = (event) => {
      drag = row;
      event.dataTransfer.setData("text/plain", String(pages().indexOf(row)));
      event.dataTransfer.effectAllowed = "move";
    };
    row.ondragover = (event) => {
      if (!drag) return;
      event.preventDefault();
      row.classList.add("drag-over");
    };
    row.ondragleave = () => row.classList.remove("drag-over");
    row.ondragend = () => {
      drag = null;
      pages().forEach((p) => p.classList.remove("drag-over"));
    };
    row.ondrop = (event) => {
      event.preventDefault();
      row.classList.remove("drag-over");
      if (drag && drag.parentNode === rows) move(drag, pages().indexOf(row));
      drag = null;
    };
    rows.append(row);
    return row;
  }

  $("playlist-add").onclick = () => {
    if (rows.children.length >= 6) return;
    const row = addPage();
    dirty = true;
    timing();
    row.querySelector(".page-url").focus();
  };
  editor.addEventListener("input", (e) => {
    dirty = true;
    if (overlays.contains(e.target)) {
      updateClock();
      return;
    }
    if (e.target.type === "number") timing();
  });

  function content() {
    const urls = [], durations = [];
    for (const row of pages()) {
      const url = row.querySelector(".page-url"), duration = row.querySelector(".page-time input");
      if (!url.reportValidity() || !/^https?:\/\//i.test(url.value.trim())) {
        notify("Enter an HTTP(S) URL for every page.", true);
        url.focus();
        return;
      }
      urls.push(url.value.trim());
      if (rows.children.length > 1 && !duration.reportValidity()) return;
      durations.push(duration.valueAsNumber || 0);
    }
    const result = { urls };
    if (urls.length > 1) {
      if (!interval.reportValidity()) return;
      result.interval = interval.valueAsNumber;
      if (durations.some(Boolean)) result.durations = durations;
    }
    const allow = $("playlist-allow").value.split("\n").map((s) => s.trim()).filter(Boolean);
    if (allow.length) result.proxy_allow = allow;
    if (clock.checked) {
      if (!offset.validity.valid || !duration.validity.valid) overlays.open = true;
      if (!offset.reportValidity() || !duration.reportValidity()) return;
      result.overlays = { clock: clockValue() };
    }
    if (scheduledStart) result.start_at = scheduledStart;
    return result;
  }

  function show(content) {
    scheduledStart = content?.start_at || 0;
    const start = $("playlist-start");
    start.classList.toggle("hidden", !scheduledStart);
    start.textContent = scheduledStart
      ? "Saved start time · " + new Date(scheduledStart * 1000).toLocaleString(undefined, { timeZoneName: "short" })
      : "";
    const saved = content?.overlays?.clock;
    clock.checked = Boolean(saved);
    frequency.value = saved?.interval_minutes ?? 60;
    offset.value = saved?.offset_minutes ?? 0;
    duration.value = saved?.duration_seconds ?? 15;
    $("playlist-clock-seconds").checked = saved?.show_seconds ?? true;
    $("playlist-clock-date").checked = saved?.show_date ?? false;
    updateClock();
    interval.value = content?.interval || 15;
    $("playlist-allow").value = (content?.proxy_allow || []).join("\n");
    rows.replaceChildren();
    (content?.urls || [""]).forEach((url, i) => addPage(url, content?.durations?.[i]));
    dirty = false;
    timing();
  }

  function scope(next) {
    if (next !== target) {
      target = next;
      version = "unloaded";
      label = "";
      busy = mixed = loaded = false;
      show();
    }
    editor.disabled = !target || busy || !loaded;
    publish.disabled = editor.disabled;
    publish.textContent = label ? "Publish to " + label : "Publish";
    $("sync-playback").disabled = $("sync-playback-at").disabled = editor.disabled;
    document.querySelector('[data-action="playlist"]').disabled = editor.disabled;
    $("playlist-note").textContent = mixed ? "Playlists differ. Publishing replaces them across the selected scope." :
      target ? "Publishing saves content for offline displays too." : "Select a target with content management access.";
  }

  function loadDisplay(state, force = false) {
    if (!target) return;
    loaded = true;
    mixed = state.mixed_content;
    if (force || (!dirty && !busy && !editor.contains(document.activeElement))) {
      version = state.content_version || state.generation + "-" + state.revision;
      label = confirmationTarget(state);
      show(state.content);
    }
    scope(target);
  }

  publish.onclick = async () => {
    if (editor.disabled) return;
    const draft = content();
    if (!draft) return;
    const origins = new Set();
    for (const url of [...draft.urls, ...(draft.proxy_allow || [])]) {
      if (!/^https?:\/\//i.test(url) || !URL.canParse(url))
        return notify("Enter a valid HTTP(S) URL for each page and supporting origin.", true);
      origins.add(new URL(url).origin);
    }
    if (!confirm("Replace content and web permissions on " + label +
      "?\n\nAllowed web origins\n" + [...origins].join("\n"))) return;
    const current = target;
    busy = true;
    scope(target);
    try {
      if (await command("playlist", { method: "PUT", body: JSON.stringify(draft) }) && current === target) {
        dirty = false;
        await refreshState();
      }
    } finally {
      if (current === target) {
        busy = false;
        scope(target);
      }
    }
  };
  show();
  return { scope, loadDisplay, version: () => version, target: () => label };
}
