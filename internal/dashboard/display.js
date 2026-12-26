// File purpose: Decodes bounded JPEG frames from the authenticated HTTP display stream.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

import { isCancelled } from "./api.js";

export const displayName = (agent) => agent.friendly_name || agent.hostname || agent.agent_id;

export function displayLabel(agent) {
  const name = displayName(agent);
  return agent.hostname && name !== agent.hostname ? name + " (" + agent.hostname + ")" : name;
}

// Duplicate names and hostnames still need an unambiguous command target.
export function displayLabels(agents) {
  const labels = new Map(), counts = new Map();
  for (const agent of agents) {
    const label = displayLabel(agent);
    labels.set(agent.agent_id, label);
    counts.set(label, (counts.get(label) || 0) + 1);
  }
  for (const [id, label] of labels) {
    if (counts.get(label) > 1) labels.set(id, label + " · " + id);
  }
  return labels;
}

const maxFrameBytes = 2 * 1024 * 1024;

// displayFrames handles arbitrary HTTP chunk boundaries without buffering a whole stream.
export async function* displayFrames(body) {
  const reader = body.getReader();
  let chunk = new Uint8Array(0);
  let offset = 0;

  // readExactly fills one bounded record, distinguishing clean EOF from truncation.
  async function readExactly(size, allowEOF = false) {
    const bytes = new Uint8Array(size);
    let filled = 0;
    while (filled < size) {
      if (offset === chunk.length) {
        const result = await reader.read();
        if (result.done) {
          if (allowEOF && filled === 0) return null;
          throw new Error("The display stream ended during a frame.");
        }
        chunk = result.value;
        offset = 0;
        if (!chunk.length) continue;
      }
      const count = Math.min(size - filled, chunk.length - offset);
      bytes.set(chunk.subarray(offset, offset + count), filled);
      offset += count;
      filled += count;
    }
    return bytes;
  }

  try {
    while (true) {
      const header = await readExactly(4, true);
      if (!header) return;
      const size = new DataView(header.buffer).getUint32(0);
      if (size === 0 || size > maxFrameBytes)
        throw new Error("Invalid display frame size.");
      yield await readExactly(size);
    }
  } finally {
    try { await reader.cancel(); } finally { reader.releaseLock(); }
  }
}

// Capture starts only on an explicit click. A new capture waits for all previous
// frames to be released, even if the user navigates while decoding a JPEG.
export function createPreview(api) {
  const $ = (id) => document.getElementById(id);
  const toggle = $("live-preview");
  let displayRequest = null;
  let displayStopPromise = Promise.resolve();
  let displayGeneration = 0;

  // stopDisplay cancels capture and removes the canvas belonging to the current view.
  function stopDisplay() {
    displayGeneration += 1;
    collapseDisplay();
    const request = displayRequest;
    displayRequest = null;
    toggle.textContent = "Start live preview";
    request?.controller.abort();
    const screen = $("screen-content");
    if (screen) screen.innerHTML = '<div class="screen-empty"><strong>No live view</strong><span>Start a live preview to view this display.</span></div>';
    if (request) displayStopPromise = request.finished;
    return displayStopPromise;
  }

  // startDisplay reads JPEG frames for the lifetime of one authenticated GET request.
  async function startDisplay(path, label) {
    if (displayRequest || toggle.disabled) return;
    const generation = ++displayGeneration;
    await displayStopPromise;
    if (generation !== displayGeneration || toggle.disabled) return;
    const screen = $("screen-content");
    screen.innerHTML = '<div class="screen-empty"><strong>Connecting…</strong><span>Opening the read-only display stream.</span></div>';
    let finish;
    const request = { controller: new AbortController(), finished: new Promise(resolve => { finish = resolve; }) };
    displayRequest = request;
    toggle.textContent = "Stop live preview";
    let reason = "The display stream ended.";
    try {
      const response = await api(path, { signal: request.controller.signal });
      if (response.headers.get("Content-Type") !== "application/octet-stream" || !response.body)
        throw new Error("Invalid display stream response.");
      const canvas = document.createElement("canvas");
      canvas.setAttribute("role", "img");
      canvas.setAttribute("aria-label", `Read-only live display for ${label}`);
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
        toggle.textContent = "Start live preview";
        collapseDisplay();
        screen.innerHTML = '<div class="screen-empty"><strong>Live view disconnected</strong><span></span></div>';
        screen.querySelector("span").textContent = reason;
      }
      finish();
    }
  }

  // expandDisplay enlarges the live view.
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
  function configure(path, label) {
    toggle.disabled = !path;
    if (!path && displayRequest) stopDisplay();
    toggle.onclick = () => displayRequest ? stopDisplay() : startDisplay(path, label);
  }
  return { configure, stop: stopDisplay, collapse: collapseDisplay };
}
