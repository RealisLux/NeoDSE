// File purpose: Edits ordered pages, durations and tenant playlist assignments.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

const $ = (id) => document.getElementById(id);
const seconds = (n) => Number.isInteger(n) && n >= 10 && n <= 86400;

export function playlistSummary(content) {
  const count = content.urls.length;
  if (count === 1) return "1 page, shown continuously";
  const total = content.urls.reduce((sum, _, i) => sum + (content.durations?.[i] || content.interval), 0);
  return count + " pages · " + total + "s per loop";
}

export function createPlaylistEditor({ api, command, notify, displayName, trackEvent, refreshState, isCancelled }) {
  const editor = $("playlist-editor"), rows = $("playlist-rows"), source = $("playlist-source");
  const name = $("playlist-name"), interval = $("interval"), publish = $("publish");
  const displays = $("playlist-displays");
  let base, target, agents = [], library = [], active, display, dirty = false;
  let sourceID = "", allowLinks = false;
  let generation = 0, reading = 0, busy = false, pending = false, drag;
  const broadcast = () => target === "*";
  const named = () => Boolean(name.value.trim() || active);
  const pages = () => Array.from(rows.children);
  const choices = () => Array.from(displays.querySelectorAll("select"));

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
    if (e.target === source) return;
    dirty = true;
    if (e.target.type === "number") timing();
  });

  function updateButtons() {
    editor.disabled = !base || pending || busy;
    const destinations = choices();
    const links = destinations.filter((s) => s.value === "link").length;
    const copies = destinations.filter((s) => s.value === "copy").length;
    $("playlist-count").textContent = links + " linked · " + copies + (copies === 1 ? " copy" : " copies");
    publish.disabled = editor.disabled || (broadcast() ? !agents.length : !named() && !copies);
    publish.textContent = broadcast() ? "Publish to all displays" :
      named() ? (copies + links ? "Save and publish" : "Save playlist") : "Publish";
    $("playlist-note").textContent = broadcast() ? "Broadcast replaces all playlists in this tenant and removes their links." :
      active ? "Editing shared playlist · revision " + active.revision :
      named() ? "Choose Link on each screen that should follow future updates." :
      "Name this playlist to save it in the library and link screens.";
  }

  function assignments(keep = false) {
    allowLinks = named();
    const owners = new Map();
    for (const item of library) for (const id of item.links) owners.set(id, item);
    const members = new Set(active?.links);
    const previous = new Map(keep ? choices().map((s) => [s.dataset.id, s.value]) : []);
    displays.replaceChildren();
    for (const agent of broadcast() || !base ? [] : agents) {
      const id = agent.agent_id, linked = owners.get(id);
      const label = document.createElement("label"), text = document.createElement("span");
      text.textContent = (displayName(agent) === id ? id : displayName(agent) + " · " + id)
        + (linked ? " · Linked to " + linked.name : "");
      const select = document.createElement("select");
      select.className = "field";
      select.dataset.id = id;
      const member = members.has(id);
      select.add(new Option(member ? "Unlink, keep current" : "No change", "skip"));
      if (named()) select.add(new Option(member ? "Keep linked" : "Link playlist", "link"));
      select.add(new Option("Copy once", "copy"));
      let value = previous.get(id) ?? (member ? "link" : !active && id === target ? "copy" : "skip");
      if (!named() && value === "link") value = "copy";
      select.value = value;
      select.onchange = () => { dirty = true; updateButtons(); };
      label.append(text, select);
      displays.append(label);
    }
    updateButtons();
  }
  name.oninput = () => {
    if (allowLinks === named()) return;
    assignments(true);
    $("playlist-targets").open = true;
  };

  function show(id = "") {
    sourceID = id;
    active = library.find((p) => p.id === id);
    source.value = id;
    const content = active?.content || (id === "" ? display?.content : null);
    name.value = active?.name || "";
    $("playlist-delete").classList.toggle("hidden", !active);
    $("playlist-allow").value = (content?.proxy_allow || []).join("\n");
    $("playlist-proxy").open = Boolean($("playlist-allow").value);
    $("playlist-targets").open = Boolean(active);
    interval.value = content?.interval || 15;
    rows.replaceChildren();
    (content?.urls || [""]).forEach((url, i) => addPage(url, content?.durations?.[i]));
    dirty = false;
    timing();
    assignments();
  }

  function populate(preferred) {
    source.replaceChildren(new Option(target ? "Current display · independent edit" : "Independent copies", ""),
      new Option("New playlist", "new"),
      ...library.map((p) => new Option(p.name + " · " + p.links.length + " linked", p.id)));
    const linked = library.find((p) => p.links.includes(target));
    show(preferred ?? linked?.id ?? "");
  }

  async function reload(preferred) {
    const read = ++reading;
    if (!base || broadcast()) return;
    try {
      const items = await (await api(base + "/playlists")).json();
      if (read !== reading) return;
      library = items;
      if (!dirty) populate(preferred);
      else {
        const value = source.value;
        source.replaceChildren(...Array.from(source.options).slice(0, 2),
          ...items.map((p) => new Option(p.name + " · " + p.links.length + " linked", p.id)));
        source.value = value;
        assignments(true);
      }
    } catch (e) {
      if (!isCancelled(e) && read === reading) notify(e.message, true);
    }
  }

  function scope(next) {
    const changed = base !== next.base || target !== next.target;
    const fleetChanged = agents.length !== next.agents.length ||
      agents.some((a, i) => a.agent_id !== next.agents[i].agent_id || displayName(a) !== displayName(next.agents[i]));
    ({ base, agents, target, pending } = next);
    if (changed) {
      generation++;
      busy = false;
      display = null;
      library = [];
      $("playlist-library").classList.toggle("hidden", broadcast());
      $("playlist-targets").classList.toggle("hidden", broadcast());
      populate();
      reload();
    } else if (fleetChanged) assignments(true);
    else updateButtons();
  }

  function loadDisplay(id, state) {
    if (!base || id !== target) return;
    if (display && display.revision === state.revision && display.generation === state.generation) return;
    display = state;
    if (!dirty && !sourceID) show();
  }

  source.onchange = () => {
    if (dirty && !confirm("Discard your playlist edits?")) {
      source.value = sourceID;
      return;
    }
    show(source.value);
  };
  $("playlist-refresh").onclick = () => {
    if (dirty && !confirm("Discard your playlist edits and refresh?")) return;
    dirty = false;
    reload();
    refreshState();
  };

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
    return result;
  }

  async function mutate(action) {
    if (busy || editor.disabled) return;
    const scopeID = generation;
    busy = true;
    updateButtons();
    try {
      await action();
    } catch (e) {
      if (!isCancelled(e) && scopeID === generation) notify(e.message, true);
    } finally {
      if (scopeID === generation) {
        busy = false;
        updateButtons();
      }
    }
  }

  $("playlist-delete").onclick = () => {
    if (!active || !confirm("Delete " + active.name + "? Linked screens keep their current content.")) return;
    mutate(async () => {
      await api(base + "/playlists/" + active.id + "?revision=" + active.revision, { method: "DELETE" });
      dirty = false;
      notify("Playlist deleted");
      await reload("");
    });
  };

  publish.onclick = () => {
    const draft = content();
    if (!draft) return;
    if (active && !name.value.trim()) return notify("Enter a playlist name.", true);
    const links = [], copies = [], plan = [];
    for (const choice of choices()) {
      const id = choice.dataset.id;
      if (choice.value === "link") links.push(id);
      else if (choice.value === "copy") copies.push(id);
      else if (!active?.links.includes(id)) continue;
      plan.push(choice.selectedOptions[0].text + " · " + choice.previousElementSibling.textContent);
    }
    // The library and inventory are separate reads. Never silently drop a member
    // that was added after this browser last refreshed its inventory.
    if (active && active.links.some((id) => !agents.some((agent) => agent.agent_id === id))) {
      return notify("Display membership changed. Refresh the dashboard and library before publishing.", true);
    }
    const direct = broadcast() || (!named() && copies.length === 1 && copies[0] === target);
    const review = broadcast() ? $("playlist-note").textContent : plan.join("\n");
    const note = broadcast() || copies.length || links.length
      ? "Publication replaces content, links and web permissions on the selected screens."
      : "No screen content will change.";
    if (!confirm((review || "Save playlist") + "\n\n" + note + " Continue?")) return;
    mutate(async () => {
      let preferred = "";
      if (direct) {
        if (!await command("playlist", { method: "PUT", body: JSON.stringify(draft) })) return;
      } else {
        const playlist = { name: name.value.trim(), links, content: { mode: "playlist", ...draft } };
        if (active) Object.assign(playlist, { id: active.id, revision: active.revision });
        const data = await (await api(base + "/playlists", {
          method: "POST", body: JSON.stringify({ playlist, copies }),
        })).json();
        preferred = data.playlist.id || "";
        notify(data.event_id ? "Publication accepted" : "Playlist saved");
        if (data.event_id) trackEvent(data.event_id, playlist.name || "Selected displays", "Publish content")
          .catch((e) => { if (!isCancelled(e)) notify(e.message, true); });
      }
      dirty = false;
      await Promise.all([reload(preferred), refreshState()]);
    });
  };
  populate();
  return { scope, loadDisplay, reload };
}
