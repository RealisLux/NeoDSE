// File purpose: Edits tenant defaults, per-display overrides and tenant sound libraries.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

import { displayLabels } from "./display.js";

const groups = {
  General: [
    ["log_level", "Agent logging", ["info", "verbose", "debug"]],
    ["diagnostics_retention_minutes", "Diagnostics history (minutes, 0 disables access)", [0, 1440]],
    ["disconnect_grace_seconds", "Disconnect delay (seconds)", [0, 3600]],
  ],
  Output: [
    ["weston_scale", "Output scale (×)", [1, 3, 0.1]],
    ["weston_transform", "Rotation", ["normal", "rotate-90", "rotate-180", "rotate-270"]],
  ],
  Appearance: [
    ["zoom", "Web content zoom"], ["artwork_scale", "Waiting screen artwork scale"],
    ["animation", "Animate activity dots"], ["logo", "Status logo"], ["logo_scale", "Logo scale"],
    ["clock", "Corner clock"], ["clock_scale", "Corner clock scale"], ["show_name", "Display name"],
    ["name_scale", "Name scale"], ["device_info", "Device information"],
    ["status_message", "Status diagnostics"], ["status_overlays", "Overlays on waiting screen"],
    ["fullscreen_clock", "Enable full-screen clock"],
    ["fullscreen_clock_interval", "Frequency", [
      [15, "Every 15 minutes"], [30, "Every 30 minutes"], [60, "Every hour"],
      [120, "Every 2 hours"], [180, "Every 3 hours"], [360, "Every 6 hours"],
    ]],
    ["fullscreen_clock_offset", "Minute offset (0–59)", [0, 59]],
    ["fullscreen_clock_duration", "Duration (seconds, 1–300)", [1, 300]],
    ["fullscreen_clock_seconds", "Show seconds"],
    ["fullscreen_clock_date", "Show date"],
  ],
  Alerts: [
    ["banner_scale", "Banner scale"], ["border_width", "Border width (px)", [1, 64]],
    ["border_flash", "Flash border"], ["alert_symbol", "Center symbol with border"],
    ["sound_info", "Information sound"], ["sound_warning", "Warning sound"], ["sound_critical", "Critical sound"],
  ],
  Hardware: [
    ["cec_enabled", "HDMI-CEC"], ["cec_adapter", "CEC adapter"],
    ["serial_enabled", "Serial peripheral"], ["serial_port", "Serial port"],
    ["baudrate", "Baud rate", [1, 115200]], ["response_timeout_ms", "Response timeout (ms)", [100, 60000]],
  ],
};

async function encodeAudio(file) {
  if (!file || file.size > 1768096 || !file.size) throw new Error("Select a WAV file of up to ten seconds.");
  const data = new Uint8Array(await file.arrayBuffer());
  let binary = "";
  for (let i = 0; i < data.length; i += 8192) binary += String.fromCharCode(...data.subarray(i, i + 8192));
  return btoa(binary);
}

export async function displayConfiguration(context) {
  const { panel, view, tenant, api, read, signal, report, notify, refreshFleet, element, button, input } = context;
  const base = `/api/v1/tenants/${tenant.id}`;
  const library = base + "/sounds";
  const request = (path, method, body) => api(path, { method, signal, body: JSON.stringify(body) });

  async function busy(task) {
    if (panel.inert || signal.aborted) return;
    panel.inert = true;
    try {
      await task();
    } catch (error) {
      report(error);
    } finally {
      panel.inert = false;
    }
  }

  if (view === "sounds") {
    let preview;
    function release() {
      if (preview) URL.revokeObjectURL(preview);
      preview = null;
    }
    signal.addEventListener("abort", release, { once: true });
    async function renderLibrary() {
      const sounds = await read(library);
      signal.throwIfAborted();
      release();
      const form = element("form", "", "admin-editor");
      panel.replaceChildren(element("h2", tenant.name), element("p",
        "Upload mono or stereo 16-bit PCM WAV files at 44.1 kHz, up to ten seconds each. Assign sounds in Display settings → Alerts."), form);
      const name = input(form, "Sound name");
      name.required = true;
      name.maxLength = 96;
      const file = input(form, "WAV file");
      file.type = "file";
      file.accept = ".wav,audio/wav";
      file.required = true;
      form.append(element("button", "Upload sound", "button"));
      form.addEventListener("submit", (event) => {
        event.preventDefault();
        busy(async () => {
          await request(library, "POST", { name: name.value.trim(), wav: await encodeAudio(file.files[0]) });
          await renderLibrary();
          notify("Sound uploaded");
        });
      });
      panel.append(element("h3", `Custom sounds (${sounds.length}/64)`));
      const player = element("audio");
      player.controls = true;
      for (const sound of sounds) {
        const path = library + "/" + sound.id;
        const row = element("div", "", "admin-row");
        row.append(element("strong", sound.name), element("span", `${Math.ceil(sound.bytes / 1024)} KiB`),
          button("Preview", () => busy(async () => {
            const blob = await (await api(path, { signal })).blob();
            signal.throwIfAborted();
            release();
            preview = URL.createObjectURL(blob);
            player.src = preview;
            row.after(player);
            player.play().catch(() => {}); // Browsers may require the native play control.
          })),
          button("Delete", () => busy(async () => {
            if (!confirm(`Delete ${sound.name} from ${tenant.name}?`)) return;
            await request(path, "DELETE");
            await renderLibrary();
            notify("Sound deleted");
          })));
        panel.append(row);
      }
    }
    return renderLibrary();
  }

  const [agents, sounds] = await Promise.all([read(base + "/inventory"), read(library)]);
  signal.throwIfAborted();
  const destination = element("select", "", "field");
  destination.setAttribute("aria-label", "Settings for");
  destination.append(new Option("Tenant defaults", ""));
  for (const [id, label] of displayLabels(agents)) destination.append(new Option(label, id));
  const form = element("form", "", "settings-form");
  panel.append(element("h2", tenant.name), destination, form);
  let generation = 0;

  async function render() {
    const current = ++generation;
    const id = destination.value;
    const path = id ? `${base}/agents/${id}/settings` : base + "/display-settings";
    form.replaceChildren();
    form.onsubmit = null;
    const cfg = await read(path);
    signal.throwIfAborted();
    if (generation !== current) return;
    const fields = [];
    const inherited = id ? "tenant" : "built-in";
    let name;
    if (id) {
      name = input(form, "Friendly name", cfg.friendly_name);
      name.maxLength = 32;
      const line = element("div", "", "admin-row");
      const state = element("p");
      state.setAttribute("role", "status");
      function showStatus(data) {
        const status = data.status;
        state.textContent = !status ? "Offline · Applies on reconnect" :
          status.applied === data.revision ? "Settings applied" :
          status.revision === data.revision && status.issue ? status.issue : "Waiting for display";
        if (status?.devices?.length) state.textContent += " · Devices " + status.devices.join(", ");
      }
      showStatus(cfg);
      line.append(state, button("Check status", () => busy(async () => {
        const latest = await read(path);
        if (latest.version !== cfg.version) throw new Error("Settings changed. Refresh to load the latest values.");
        showStatus(latest);
      })));
      form.append(line);
    }
    form.append(element("p", `Inherited values follow ${inherited} settings. Clear the checkbox to set a custom value.`));
    for (const [title, entries] of Object.entries(groups)) {
      const section = element("details");
      section.open = title === "General";
      section.append(element("summary", title));
      if (title === "Output") {
        section.append(element("p", "Choose 1× to 3× in steps of 0.1. The default is 1×. GTK and WebKit apply fractional scaling. Changing clockwise rotation or moving between the 1×, 2× and 3× Weston scales briefly interrupts playback and live view."));
      }
      for (const [key, label, options] of entries) {
        if (key === "fullscreen_clock") {
          section.append(element("h3", "Full-screen clock"),
            element("p", "Covers the playlist while playback continues. Intervals start at local midnight plus the minute offset. For example, every hour with offset 5 shows the clock at 09:05, 10:05 and so on."));
        }
        const row = element("div", "", "setting-line");
        const value = cfg.values[key];
        const choices = typeof value === "boolean" ? [["true", "On"], ["false", "Off"]] :
          key.startsWith("sound_") ? [
            ["info", "Built-in information"], ["warning", "Built-in warning"], ["critical", "Built-in critical"],
            ...sounds.map((sound) => [sound.id, sound.name]),
          ] : key === "fullscreen_clock_interval" ? options :
          typeof value === "string" && options ? options.map((item) => [item, item]) : null;
        const control = element(choices ? "select" : "input", "", "field");
        control.id = "setting-" + key;
        const caption = element("label", label);
        caption.htmlFor = control.id;
        if (choices) {
          for (const [item, text] of choices) {
            const caption = key === "weston_transform" ? (item === "normal" ? "0° (normal)" : item.slice(7) + "°") : text;
            control.append(new Option(caption, item));
          }
        } else if (typeof value === "number") {
          control.type = "number";
          const [min, max] = options || [0.5, 3];
          Object.assign(control, { min, max, step: options ? options[2] ?? 1 : "any" });
        } else {
          control.pattern = key === "cec_adapter" ? "cec[0-9]{1,3}" : "tty(USB|ACM|S|AMA)[0-9]{1,3}";
          control.placeholder = key === "cec_adapter" ? "cec0" : "ttyUSB0";
        }
        control.required = true;
        control.value = String(value);
        row.append(caption, control);
        const inherit = input(row, `Use ${inherited}`, !Object.hasOwn(cfg.overrides, key), true);
        function sync() {
          control.disabled = inherit.checked;
          if (inherit.checked) control.value = String(cfg.inherited[key]);
        }
        inherit.addEventListener("change", sync);
        sync();
        fields.push({ key, control, inherit, sync, type: typeof value });
        section.append(row);
      }
      form.append(section);
    }
    const actions = element("div", "", "admin-row");
    actions.append(element("button", "Save settings", "button"),
      button(`Reset to ${inherited} defaults`, () => {
        for (const field of fields) {
          field.inherit.checked = true;
          field.sync();
        }
      }));
    form.append(actions);
    form.onsubmit = (event) => {
      event.preventDefault();
      busy(async () => {
        const overrides = {};
        for (const { key, control, inherit, type } of fields) {
          if (!inherit.checked) overrides[key] = type === "number" ? Number(control.value) :
            type === "boolean" ? control.value === "true" : control.value;
        }
        const next = { ...cfg.inherited, ...overrides };
        const restart = next.weston_transform !== cfg.values.weston_transform ||
          Math.floor(next.weston_scale) !== Math.floor(cfg.values.weston_scale);
        const warnings = [];
        if (!id) warnings.push(`Save defaults for displays in ${tenant.name}? Individual overrides will be preserved.`);
        if (restart) warnings.push("Restarting Weston on affected displays will interrupt playback and live view. Continue?");
        if (warnings.length && !confirm(warnings.join("\n\n"))) return;
        const result = await (await request(path, "PUT", {
          version: cfg.version, overrides, friendly_name: name?.value.trim(),
        })).json();
        signal.throwIfAborted();
        if (id) {
          const agent = agents.find((item) => item.agent_id === id);
          agent.friendly_name = result.friendly_name;
          const labels = displayLabels(agents);
          for (const option of destination.options) {
            if (option.value) option.textContent = labels.get(option.value);
          }
        }
        await render();
        notify("Settings saved");
        await refreshFleet();
      });
    };
  }
  destination.addEventListener("change", () => render().catch(report));
  form.addEventListener("invalid", (event) => {
    const section = event.target.closest("details");
    if (section) section.open = true;
  }, true);
  await render();
}
