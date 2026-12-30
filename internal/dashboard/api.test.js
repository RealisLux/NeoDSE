// File purpose: Exercises request cancellation and durable outcome presentation.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

import { test } from "node:test";
import assert from "node:assert/strict";
import { createAPI } from "./api.js";
import {
  eventOutcomes,
  terminalOutcome,
  canOperate,
  summarizeEvent,
  trackEvent,
  operationLabel,
} from "./events.js";

test("changing target cancels selection reads and preserves submitted operations", async () => {
  const requests = [];
  const api = createAPI(async (path, options) => {
    requests.push({ path, ...options });
    return new Response('{"ok":true}', {
      headers: { "Content-Type": "application/json" },
    });
  });
  api.setSession("session-secret");
  const selected = await api.selected("/api/v1/tenants/demo/agents/display/state");
  const session = await api.request("/api/v1/session");
  const submitted = await api.request("/api/v1/tenants/demo/agents/display/reboot", { method: "POST" });
  const delay = api.delay(60000, api.selection);
  const cancelled = assert.rejects(delay, { name: "AbortError" });
  api.resetTarget();
  await cancelled;
  assert.equal(requests[2].signal.aborted, false);

  assert.equal(requests[0].signal.aborted, true);
  assert.equal(requests[1].signal.aborted, false);
  await assert.rejects(selected.json(), { name: "AbortError" });
  assert.deepEqual(await session.json(), { ok: true });
  api.resetTenant();
  await assert.rejects(submitted.json(), { name: "AbortError" });
});

test("logout and credential replacement invalidate response bodies already in flight", async () => {
  let finishBody;
  const api = createAPI(async () => ({
    ok: true,
    status: 200,
    json: () =>
      new Promise((resolve) => {
        finishBody = resolve;
      }),
  }));
  api.setSession("old");
  const response = await api.request("/api/v1/session");
  const body = response.json();
  api.setSession("new");
  finishBody({ roles: ["administrator"] });
  await assert.rejects(body, { name: "AbortError" });
  assert.throws(response.check, { name: "AbortError" });
});

test("logout discards a late authenticator setup response", async () => {
  let complete;
  const api = createAPI(() => new Promise(resolve => { complete = resolve; }));
  api.setSession("viewer");
  const pending = api.browserSession("POST", { totp_action: "enroll" });
  api.setSession("");
  complete(new Response('{"challenge":"stale","totp_secret":"setup-key"}', { status: 202 }));
  await assert.rejects(pending, { name: "AbortError" });
});

test("session cleanup cancels discovery and recovery replies but preserves revocation", async () => {
  const pending = new Map();
  const api = createAPI((url, options) => new Promise(resolve => {
    assert.equal(url, "/api/v1/auth/session");
    assert.equal(options.headers["X-NeoDSE-CSRF"], "previous");
    pending.set(options.method, resolve);
  }));
  api.setSession("previous");
  const discovery = api.browserSession("GET");
  const factor = api.browserSession("POST", { challenge: "old", code: "123456" });
  const logout = api.browserSession("DELETE");
  api.setSession("");
  pending.get("GET")(Response.json({ csrf: "expired" }));
  pending.get("POST")(Response.json({ recovery_code: "stale" }));
  pending.get("DELETE")(new Response(null, { status: 204 }));
  await Promise.all([
    assert.rejects(discovery, { name: "AbortError" }),
    assert.rejects(factor, { name: "AbortError" }),
    logout,
  ]);
});

test("HTTP failures expose structured messages without dropping authentication", async () => {
  const api = createAPI(async (_, options) => {
    assert.equal(options.mode, "same-origin");
    assert.equal(options.headers.Authorization, undefined);
    assert.equal(options.headers["X-NeoDSE-CSRF"], "secret");
    assert.equal(options.headers["Content-Type"], "application/json");
    return new Response('{"message":"agent offline"}', { status: 409 });
  });
  api.setSession("secret");
  await assert.rejects(
    api.request("/api/v1/tenants/demo/agents/display/reboot", {
      method: "POST",
      body: "{}",
    }),
    /agent offline/,
  );
});

test("delivery uncertainty remains visible alongside historical receipts", () => {
  const event = {
    deliveries: [{ agent_id: "display", status: "uncertain" }],
    receipts: [{ agent_id: "display", status: "received" }],
  };
  assert.deepEqual(eventOutcomes(event), event.deliveries);
  assert.equal(terminalOutcome(eventOutcomes(event)[0]), false);
  for (const status of [
    "completed",
    "failed",
    "expired",
    "rejected",
    "unsupported",
    "accepted",
  ])
    assert.equal(terminalOutcome({ status }), true);
});

test("role controls follow controller capabilities", () => {
  const roles = new Set(["content"]);
  assert.equal(canOperate(roles, "playlist"), true);
  for (const operation of [
    "reboot",
    "shutdown",
    "restart",
    "display/mute",
    "display/off",
    "sound/info",
    "serial",
    "banner",
    "border",
    "unknown",
  ])
    assert.equal(canOperate(roles, operation), false);
  assert.equal(canOperate(new Set(["controller_admin", "tenant_admin"]), "reboot"), false);
  assert.equal(canOperate(new Set(["system"]), "restart"), true);
  const alerts = new Set(["alert"]);
  for (const operation of ["banner", "border", "sound/info", "sound/warning", "sound/critical", "serial"])
    assert.equal(canOperate(alerts, operation), true);
  for (const operation of ["playlist", "playlist/reload", "playlist/sync", "display/off", "reboot"])
    assert.equal(canOperate(alerts, operation), false);
});

test("empty deliveries never infer success from historical receipts", () => {
  assert.deepEqual(eventOutcomes({
    deliveries: [],
    receipts: [{ agent_id: "display", status: "completed" }],
  }), []);
  assert.deepEqual(eventOutcomes({}), []);
});

test("audio controls use the current display API routes", () => {
  for (const operation of ["mute", "volup", "voldown"]) {
    const path = `display/${operation}`;
    assert.ok(operationLabel(path));
    assert.equal(canOperate(new Set(["cec"]), path), true);
    assert.equal(canOperate(new Set(["viewer"]), path), false);
  }
});

test("playlist activity distinguishes publication from status-page restore", () => {
  assert.equal(operationLabel("playlist", "PUT"), "Publish content");
  assert.equal(operationLabel("playlist", "DELETE"), "Restore waiting screen");
  assert.equal(operationLabel("serial"), "Peripheral command");
});

test("current authorization failure closes the session; stale failures do not", async () => {
  let complete;
  let closed = 0;
  const api = createAPI(
    () =>
      new Promise((resolve) => {
        complete = resolve;
      }),
    () => {
      closed++;
      api.setSession("");
    },
  );
  api.setSession("old");
  const stale = api.request("/api/v1/session");
  const rejectedStale = assert.rejects(stale, { name: "AbortError" });
  api.setSession("new");
  complete(new Response("{}", { status: 401 }));
  await rejectedStale;
  assert.equal(closed, 0);
  const current = api.request("/api/v1/session");
  const rejectedCurrent = assert.rejects(current, { name: "AbortError" });
  complete(new Response("{}", { status: 401 }));
  await rejectedCurrent;
  assert.equal(closed, 1);
});

test("refresh cancellation does not cancel independent target requests", async () => {
  const requests = [];
  const api = createAPI(async (_path, options) => {
    requests.push(options.signal);
    return new Response("{}");
  });
  const refresh = new AbortController();
  const previous = await api.request("/api/v1/session", {
    signal: refresh.signal,
  });
  const selected = await api.selected("/api/v1/tenants/demo/agents/display/state");
  refresh.abort();
  assert.equal(requests[0].aborted, true);
  assert.equal(requests[1].aborted, false);
  await assert.rejects(previous.json(), { name: "AbortError" });
  assert.deepEqual(await selected.json(), {});
});

// Stale stream responses must close capture even if fetch resolves after cancellation.
test("a late display stream response is cancelled after target selection changes", async () => {
  let complete;
  let cancelled = false;
  const api = createAPI(() => new Promise(resolve => { complete = resolve; }));
  api.setSession("viewer");
  const pending = api.selected("/api/v1/tenants/demo/agents/alpha/display/stream");
  const rejected = assert.rejects(pending, { name: "AbortError" });
  api.resetTarget();
  complete(new Response(new ReadableStream({ cancel() { cancelled = true; } })));
  await rejected;
  assert.equal(cancelled, true);
});

test("mixed results distinguish host acceptance from completion", () => {
  const labels = new Map([["a", "Lobby"]]);
  const event = { deliveries: [{ agent_id: "a", status: "accepted" }] };
  assert.equal(summarizeEvent(event, "playlist", labels).status, "Applied");
  assert.equal(summarizeEvent(event, "reboot", labels).status, "Accepted · verify host");
  event.deliveries.push({ agent_id: "b", status: "rejected", reason: "offline" });
  const { status, lines, done } = summarizeEvent(event, "shutdown", labels);
  assert.equal(status, "Mixed");
  assert.equal(done, true);
  assert.deepEqual(lines, [
    "1 Accepted · verify host · 1 Rejected", "Lobby: Accepted · verify host", "b: Rejected — offline",
  ]);
});

test("hidden alerts settle per display even when other displays show them", () => {
  for (const path of ["banner", "border"]) {
    const event = { deliveries: [{ agent_id: "a", status: "accepted", reason: "Overlays disabled" }] };
    const labels = new Map([["a", "Lobby"]]);
    assert.deepEqual(summarizeEvent(event, path, labels), {
      status: "Hidden", done: true, lines: ["Lobby: Hidden — Overlays disabled"],
    });
    event.deliveries.push({ agent_id: "b", status: "completed" });
    assert.deepEqual(summarizeEvent(event, path, labels), {
      status: "Mixed", done: true, lines: ["1 Hidden · 1 Completed", "Lobby: Hidden — Overlays disabled", "b: Completed"],
    });
  }
});

test("lost tracking preserves the last observation and event handle", async () => {
  const tenant = new AbortController(), entry = new AbortController(), results = [];
  let reads = 0;
  const api = {
    delay() {},
    request(url) {
      assert.equal(url, "/lab/events/evt-1");
      if (reads++) throw new Error("unavailable");
      return { json: () => ({ deliveries: [{ agent_id: "a", status: "uncertain" }] }) };
    },
  };
  await trackEvent(api, { update: (...args) => results.push(args), signal: entry.signal },
    { path: "reboot", base: "/lab", tenant: tenant.signal, labels: new Map() }, "evt-1");
  assert.equal(results.at(-1)[0], "Tracking unavailable");
  assert.deepEqual(results.at(-1)[1], ["Last result: Uncertain", "Event evt-1", "a: Uncertain", "unavailable"]);
});
