// File purpose: Exercises real dashboard DOM transitions against controlled API replies.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

(() => {
  const originalFetch = window.fetch;
  const requests = [];
  let lastSettingsEdit, diagnosticsSignal, playlistRequest, sessionActivity;
  const serialBodies = [];
  const holds = new Map();
  let degraded = false;
  let offline = false;
  let unauthorized = false;
  let agentsUnavailable = false;
  let hideAlpha = false;
  let outcome = "completed";
  let nextEvent = 0;
  const events = new Map();
  const operatorExpiry = "2090-07-12T18:35:42Z";
  let savedAccount, enrolled = false;
  const profile = (username) => ({ username, provider: username === "directory" ? "example" : "local", totp_enabled: enrolled });

  // json creates a JSON response for the controlled browser API.
  const json = (value, status = 200) =>
    new Response(JSON.stringify(value), {
      status,
      headers: { "Content-Type": "application/json" },
    });

  // Browser checks accept destructive-operation confirmations deterministically.
  let confirmation, accept = true;
  window.confirm = (message) => { confirmation = message; return accept; };

  // The fetch stub models authorization, fleet state, and command outcomes.
  window.fetch = async (path, options = {}) => {
    if (!path.startsWith("/api/")) return originalFetch(path, options);
    const key = `${options.method || "GET"} ${path}`;
    requests.push(key);
    if (path.endsWith("/serial") && options.body)
      serialBodies.push(JSON.parse(options.body));
    if (unauthorized) return json({ message: "unauthorized" }, 401);
    if (holds.has(key)) {
      const hold = holds.get(key);
      holds.delete(key);
      hold.called = true;
      hold.signal = options.signal;
      hold.version = options.headers["X-NeoDSE-Version"];
      hold.csrf = options.headers["X-NeoDSE-CSRF"];
      return hold.promise; // Deliberately ignore abort to test response invalidation.
    }
    if (path === "/api/v1/auth/session") {
      if (options.method === "POST") {
        const data = JSON.parse(options.body);
        if (data.current_password) {
          if (options.headers["X-NeoDSE-CSRF"] !== "session-viewer" || Object.keys(data).length !== 2 ||
              data.new_password !== "replacement password") return json({ message: "invalid request" }, 400);
          if (data.current_password !== "fixture-password") return json({ message: "current password is incorrect" }, 400);
          return new Response(null, { status: 204 });
        }
        if (data.password === "temporary")
          return json({ challenge: "change", password_change_required: true }, 202);
        if (data.challenge === "change")
          return data.new_password === "new password for viewer" && !data.password ?
            json({ csrf: "session-viewer" }) : json({ message: "invalid password" }, 400);
        if (data.totp_action) {
          if (data.username !== "viewer" || data.provider !== "local" || data.password !== "fixture-password" ||
              options.headers["X-NeoDSE-CSRF"] !== "session-viewer") return json({ message: "wrong credentials" }, 401);
          if (enrolled) return json({ challenge: data.totp_action }, 202);
          return json({ challenge: "pending", totp_secret: "setup-key", qr: "data:image/png;base64," }, 202);
        }
        if (data.challenge === "enroll" && data.code === "654321")
          return json({ challenge: "pending", totp_secret: "new-key", qr: "data:image/png;base64," }, 202);
        if (data.challenge === "pending") {
          if (data.code !== "012345" || data.password) return json({ message: "invalid code" }, 400);
          enrolled = true;
          return json({ csrf: "session-viewer", recovery_code: "backup" });
        }
        if (data.challenge === "disable" || data.challenge === "signin") {
          if (data.code !== "654321") return json({ message: "invalid code" }, 400);
          enrolled = data.challenge !== "disable";
          return json({ csrf: "session-viewer" });
        }
        if (enrolled && data.username === "viewer") return json({ challenge: "signin" }, 202);
        return json({ csrf: "session-" + (data.username) });
      }
      if (options.method === "DELETE") return new Response(null, { status: 204 });
      return json({ require_totp: false, methods: [
        { id: "example", label: "Directory", form: "password" },
        { id: "local", label: "Local", form: "password" },
      ] });
    }
    const login = options.headers["X-NeoDSE-CSRF"].slice(8);
    const controller = ["admin", "empty", "multi-admin", "controller"].includes(login);
    const global_roles = controller ? ["controller_admin"] : [];
    const allRoles = ["tenant_admin", "viewer", "content_manager", "alert_operator", "cec_manager", "system_operator", "schedule_manager", "support"];
    const roles = login === "controller" ? [] : controller ? allRoles :
      [login === "content" || login === "multi" ? "content_manager" : login];
    const tenants = login === "unassigned" ? [] : [{ id: "demo", name: "Production", roles }];
    if (login === "multi" || login === "multi-admin") tenants.push({ id: "lab", name: "Lab", roles: ["viewer"] });
    for (const tenant of tenants) {
      const fixture = {
        viewer: "view", support: "support", schedule_manager: "schedules",
        content_manager: "content", system_operator: "system", cec_manager: "cec", alert_operator: "alert",
      };
      tenant.capabilities = tenant.roles.map(role => fixture[role] || role);
      if (tenant.roles.some(role => fixture[role])) tenant.capabilities.push("targets", "groups");
      if (controller || tenant.roles.includes("tenant_admin")) tenant.capabilities.push("members");
    }
    if (path === "/api/v1/session") {
      sessionActivity = options.headers["X-NeoDSE-Activity"];
      return json({ service_account_id: "account-" + login, profile: profile(login), global_roles, tenants });
    }
    if (path === "/api/v1/tenants") return json(tenants);
    if (path === "/api/v1/service-accounts" && options.method === "POST") {
      savedAccount = JSON.parse(options.body);
      return json({ token: "secret-once" }, 201);
    }
    if (path === "/api/v1/service-accounts/operator" && options.method === "PUT") {
      savedAccount = JSON.parse(options.body);
      return json(savedAccount);
    }
    if (path === "/api/v1/service-accounts")
      return json([{ id: "operator", name: "Operator", expires_at: operatorExpiry },
        { id: "account-" + login, name: "Admin", global_roles }]);
    if (path.endsWith("/groups")) return json(login === "empty" ? [] :
      [{ id: "lobby", name: "Lobby", revision: 2, members: ["alpha"] }]);
    if (path.includes("/groups/")) path = path.split("?")[0];
    if (path.endsWith("/playlist") && options.method === "PUT") playlistRequest = JSON.parse(options.body);
    if (path === "/api/v1/tenants/demo/sounds")
      return json([{ id: "bell", name: "Lobby bell", bytes: 4096 }]);
    if (path === "/api/v1/tenants/demo/display-settings" || path === "/api/v1/tenants/demo/agents/alpha/settings") {
      const display = path.endsWith("/alpha/settings");
      const inherited = { diagnostics_retention_minutes: 60, weston_scale: 1, weston_transform: "normal", clock: true, border_width: 6, zoom: 1, log_level: "info", sound_info: "info" };
      if (options.method === "PUT") lastSettingsEdit = JSON.parse(options.body);
      const overrides = display && lastSettingsEdit ? lastSettingsEdit.overrides : {};
      return json({ version: "etag", revision: "current", inherited, overrides, values: { ...inherited, ...overrides },
        friendly_name: display ? "Left lobby" : "", status: display ? { applied: "current" } : null });
    }
    if (path === "/api/v1/tenants/demo/pairings/preview")
      return json({ request_id: "reviewed", hostname: "hall-pi", version: "v1.2", expires_at: Date.now()/1000 + 300 });
    if (path === "/api/v1/tenants/demo/pairings/approve") {
      const body = JSON.parse(options.body);
      if (body.request_id !== "reviewed" || body.code !== "K7MP-4XRT" || body.replace_agent_id || body.friendly_name !== "Hall")
        return json({ message: "incorrect approval" }, 400);
      return json({ agent_id: "generated-id", friendly_name: body.friendly_name });
    }
    if (path === "/api/v1/tenants/demo/members")
      return json([{ account_id: "operator", name: "Operator", roles: ["viewer"] },
        { account_id: "account-" + login, name: "Admin", roles }]);
    if (path === "/api/v1/tenants/demo/members/operator")
      return new Response(null, { status: 204 });
    if (path === "/api/v1/tenants/lab/agents")
      return json([{ agent_id: "gamma", status: "offline" }]);
    if (path === "/api/v1/tenants/lab/system/status") return json({ status: "ready", database: true });
    if (path === "/api/v1/tenants/demo/system/status") {
      return degraded
        ? json({ message: "unavailable" }, 503)
        : json({ status: "ready", database: true });
    }
    if (path === "/api/v1/tenants/demo/agents" && agentsUnavailable)
      return json({ message: "unavailable" }, 503);
    if (path === "/api/v1/tenants/demo/agents" || path === "/api/v1/tenants/demo/inventory")
      return json(
        login === "empty"
          ? []
          : (hideAlpha ? ["beta"] : ["alpha", "beta"]).map((agent_id) => ({
              agent_id,
              friendly_name: agent_id === "alpha" ? "Left lobby" : "",
              hostname: agent_id === "alpha" ? "lobby-pi" : agent_id,
              version: "v1.2",
              status: offline ? "offline" : "online",
              is_authenticated: !offline,
              last_seen: new Date().toISOString(),
              uptime_seconds: 60,
            })),
      );
    if (path.startsWith("/api/v1/tenants/demo/events/"))
      return json(events.get(path.split("/").at(-1)));
    const target = path.split("/")[6];
    if (path.endsWith("/state"))
      return json({
        generation: "test", content_version: target === "lobby" || target === "broadcast" ? "content-1" : undefined,
        schedule_version: "schedule-1",
        playlist_compliance: target === "lobby" ? { alpha: "compliant" } : undefined,
        displays: target === "lobby" ? 1 : 2, defaults: target === "lobby" ? 1 : 3,
        revision: target === "alpha" ? 11 : 22,
        content: {
          mode: "playlist",
          urls: [`https://${target}-private.example/`],
        },
      });
    if (path.endsWith("/schedule"))
      return json(
        target === "alpha"
          ? {
                version: "schedule-1",
                days: ["sunday"],
                power_on: "05:00",
                power_off: "23:00",
                enabled: false,
                reminder_enabled: true,
              }
          : null,
      );
    if (path.endsWith("/diagnostics")) {
      diagnosticsSignal = options.signal;
      const messages = ["agent", "gtk", "weston"].map((service, i) => JSON.stringify({
        time_us: Date.now() * 1000, service, level: ["info", "warning", "error"][i],
        message: ["| ", "! ", ""][i] + service + " message <b>test</b> | keep!",
      })).join("\n") + "\n";
      const bytes = new TextEncoder().encode(messages);
      return new Response(new ReadableStream({ start(controller) {
        controller.enqueue(bytes.slice(0, 19));
        controller.enqueue(bytes.slice(19));
        options.signal.addEventListener("abort", () => controller.close(), { once: true });
      } }), { headers: { "Content-Type": "application/x-ndjson" } });
    }
    if (path.endsWith("/display/stream"))
      return originalFetch("/browser-test/display", options);
    if (path.endsWith("/display/status"))
      return json({ enabled: true, power_status: "on", checked_at: new Date().toISOString() });
    const event_id = `event-${++nextEvent}`;
    events.set(event_id, {
      deliveries: [{ agent_id: target, status: outcome,
        reason: outcome === "accepted" ? "Waiting screen overlays are disabled" : "" }],
      updated_at: new Date().toISOString(),
    });
    return json({ event_id }, 202);
  };

  // $ resolves a fixture element by identifier.
  const $ = (id) => document.getElementById(id);

  const latestNotice = () => $("activity-notices").lastElementChild;

  // pause yields while asynchronous dashboard work progresses.
  const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  // assert fails the current check with a focused diagnostic.
  const assert = (condition, message) => {
    if (!condition) throw new Error(message);
  };

  // until waits for an observable condition with a fixed deadline.
  const until = async (condition, description) => {
    const deadline = Date.now() + 5000;
    while (!condition()) {
      if (Date.now() > deadline) throw new Error(`Timed out: ${description}`);
      await pause(10);
    }
  };

  // hold suspends one API response to exercise cancellation and stale replies.
  const hold = (key) => {
    let resolve;
    const entry = {
      called: false,
      promise: new Promise((r) => {
        resolve = r;
      }),
    };

    // release completes the suspended response with a controlled body.
    entry.release = (body, status = 200) => {
      holds.delete(key);
      resolve(json(body, status));
    };
    holds.set(key, entry);
    return entry;
  };

  const startLogin = async (role) => {
    $("logout").click();
    await until(() => !$("connect").disabled, "login ready");
    $("provider").value = "local";
    $("username").value = role;
    $("provider").dispatchEvent(new Event("change"));
    $("password").value = "fixture-password";
    $("connect").click();
  };

  const login = async (role = "admin") => {
    await startLogin(role);
    await until(() => !$("dashboard").classList.contains("hidden"), "login");
  };

  // Wait only for the data that this role is authorized to load.
  const select = async (id) => {
    const content = !document.querySelector('[data-view="playlists"]').classList.contains("hidden");
    const path = `GET /api/v1/tenants/demo/agents/${encodeURIComponent(id)}/${content ? "state" : "display/status"}`;
    const previous = requests.filter(request => request === path).length;
    document.querySelector(`[data-id="${id}"]`).click();
    await until(
      () => requests.filter(request => request === path).length > previous
        && (!content || $("content-detail").textContent.includes(`${id}-private`)),
      `select ${id}`,
    );
  };

  // The load handler runs the complete browser regression scenario.
  window.addEventListener("load", async () => {
    const passed = [],
      failures = [];

    // test records one scenario outcome without stopping subsequent checks.
    const test = async (name, run) => {
      window.webkit.messageHandlers.test_result.postMessage(JSON.stringify({ running: name }));
      try {
        await run();
        passed.push(name);
      } catch (error) {
        failures.push(`${name}: ${error.message}`);
      }
    };
    try {
      await test("discovered password method establishes and revokes a browser session", async () => {
        await until(() => !$("connect").disabled && $("provider").value === "example", "provider discovery");
        $("username").value = "directory";
        $("password").value = "test-password";
        $("connect").click();
        await until(() => !$("dashboard").classList.contains("hidden"), "sign in");
        assert($("password").value === "", "password retained");
        $("profile").click();
        assert(!$("profile-change-password").getClientRects().length && $("profile-directory").getClientRects().length,
          "directory user offered local password change");
        $("close-profile").click();
        $("logout").click();
        await until(() => requests.includes("DELETE /api/v1/auth/session"), "session revocation");
      });
      await test("temporary passwords require a new password before dashboard access", async () => {
        await until(() => !$("connect").disabled, "ready");
        $("provider").value = "local";
        $("provider").dispatchEvent(new Event("change"));
        $("username").value = "viewer";
        $("password").value = "temporary";
        $("connect").click();
        await until(() => !$("password-step").classList.contains("hidden"), "password change");
        assert(!$("password").value && $("dashboard").classList.contains("hidden"), "premature session");
        $("new-password").value = $("confirm-password").value = "new password for viewer";
        $("change-password").click();
        await until(() => !$("dashboard").classList.contains("hidden"), "sign in");
        assert(!$("new-password").value && !$("confirm-password").value, "new password retained");
        $("logout").click();
      });
      await test("failed identity verification revokes the issued session and warns on revocation failure", async () => {
        const identity = hold("GET /api/v1/session");
        await startLogin("viewer");
        await until(() => identity.called, "session check");
        const ending = hold("DELETE /api/v1/auth/session");
        identity.release({ message: "unavailable" }, 503);
        await until(() => ending.called, "failed login revocation");
        assert(ending.csrf === "session-viewer" && $("dashboard").classList.contains("hidden"),
          "failed identity retained access or used the wrong session");
        ending.release({ message: "unavailable" }, 503);
        await until(() => !$("connect").disabled, "revocation result");
        assert($("toast").textContent.includes("Could not confirm server logout"), "missing logout warning");
      });
      await test("local profile password validation, retry, cancellation and sign-out", async () => {
        await login("viewer");
        $("profile").click();
        assert($("profile-change-password").getClientRects().length, "missing password control");
        $("profile-change-password").click();
        const fields = ["current-password", "profile-new-password", "profile-confirm-password"].map($);
        const fill = (current, next, repeat = next) => {
          fields[0].value = current;
          fields[1].value = next;
          fields[2].value = repeat;
        };
        const cleared = () => fields.every((field) => !field.value);
        fill("fixture-password", "replacement password");
        $("profile-cancel-password").click();
        assert(cleared() && $("profile-settings").getClientRects().length, "cancel retained passwords");
        $("profile-change-password").click();
        const start = requests.length;
        for (const [password, repeat, message] of [
          ["short", "short", "15 characters"],
          ["é".repeat(513), "é".repeat(513), "1024 bytes"],
          ["fixture-password", "fixture-password", "different"],
          ["replacement password", "other", "do not match"],
        ]) {
          fill("fixture-password", password, repeat);
          $("profile-save-password").click();
          assert($("profile-error").textContent.includes(message), "missing validation for " + message);
        }
        assert(!requests.slice(start).includes("POST /api/v1/auth/session"), "submitted invalid password");
        fill("wrong", "replacement password");
        $("profile-save-password").click();
        await until(() => $("profile-error").textContent.includes("incorrect"), "current password check");
        assert(cleared() && $("profile-dialog").open, "failed change retained credentials or closed profile");
        fill("fixture-password", "replacement password");
        $("profile-save-password").click();
        await until(() => $("dashboard").classList.contains("hidden"), "password change sign-out");
        assert(cleared() && !$("profile-dialog").open && $("toast").textContent.includes("Password changed"),
          "missing password change confirmation or cleanup");
      });
      await test("profile enrollment rechecks credentials and clears secrets", async () => {
        assert(!$("totp-action"), "optional enrollment on sign-in screen");
        await login("viewer");
        assert($("account-name").textContent === "viewer" && !$("account").textContent.includes("Viewer"), "sidebar identity");
        $("profile").click();
        assert($("profile-dialog").open && $("profile-roles").textContent.includes("Viewer") &&
          $("profile-disable").classList.contains("hidden"), "profile roles or status");
        $("profile-password").value = "wrong";
        $("profile-enroll").click();
        await until(() => $("profile-error").textContent.includes("Wrong credentials"), "password check");
        $("profile-password").value = "fixture-password";
        $("profile-enroll").click();
        await until(() => $("totp-secret").value === "setup-key", "enrollment");
        $("totp-cancel").click();
        assert(!$("profile-dialog").open && !$("totp-secret").value && !$("profile-password").value, "cancel retained secrets");
        $("profile").click();
        $("profile-password").value = "fixture-password";
        $("profile-enroll").click();
        await until(() => $("totp-secret").value === "setup-key", "enrollment retry");
        assert(!$("profile-password").value && !$("dashboard").classList.contains("hidden"), "profile sign-in state");
        $("totp-code").value = "wrong";
        $("totp-verify").click();
        await until(() => !$("totp-verify").disabled && !$("totp-code").value, "retry");
        $("totp-code").value = "012345";
        $("totp-verify").click();
        await until(() => $("recovery-code").value === "backup", "recovery");
        assert(!$("totp-secret").value && !$("totp-qr").hasAttribute("src"), "setup key retained");
        $("totp-saved").click();
        assert(!$("recovery-code").value && !$("profile-dialog").open, "backup retained");
      });
      await test("enrolled sign-in requires a code and profile can turn verification off", async () => {
        $("logout").click();
        await until(() => !$("connect").disabled, "login ready");
        $("username").value = "viewer";
        $("password").value = "fixture-password";
        $("connect").click();
        await until(() => $("profile-dialog").open, "login challenge");
        assert($("dashboard").classList.contains("hidden") && !$("totp-secret").value, "premature access");
        $("totp-code").value = "654321";
        $("totp-verify").click();
        await until(() => !$("dashboard").classList.contains("hidden"), "verified");
        $("profile").click();
        assert($("profile-enroll").textContent.includes("Replace") && !$("profile-disable").classList.contains("hidden"), "enrolled controls");
        $("profile-password").value = "fixture-password";
        $("profile-enroll").click();
        await until(() => !$("totp-step").classList.contains("hidden"), "verify old authenticator");
        assert(!$("totp-secret").value, "replacement key issued before verification");
        $("totp-code").value = "654321";
        $("totp-verify").click();
        await until(() => $("totp-secret").value === "new-key", "replacement key");
        $("totp-code").value = "012345";
        $("totp-verify").click();
        await until(() => $("recovery-code").value === "backup", "replacement recovery");
        $("totp-saved").click();
        $("profile").click();
        $("profile-password").value = "fixture-password";
        $("profile-disable").click();
        await until(() => !$("totp-step").classList.contains("hidden"), "disable verification");
        $("totp-code").value = "654321";
        $("totp-verify").click();
        await until(() => !$("profile-dialog").open && $("profile-status").textContent === "Off", "disabled");
      });
      await test("first enrollment monitors session expiry before revealing the workspace", async () => {
        const original = window.setInterval;
        let poll;
        window.setInterval = (fn, ms) => {
          if (ms === 30000) poll = fn;
          return original(fn, ms);
        };
        try {
          const first = hold("POST /api/v1/auth/session");
          await startLogin("viewer");
          first.release({ challenge: "pending", totp_secret: "first-key", qr: "data:image/png;base64," }, 202);
          await until(() => $("totp-secret").value === "first-key", "first enrollment");
          $("totp-code").value = "012345";
          $("totp-verify").click();
          await until(() => $("recovery-code").value === "backup" && poll, "recovery monitoring");
          const before = requests.length;
          document.dispatchEvent(new Event("pointerdown"));
          await poll();
          assert(!sessionActivity, "recovery monitoring extended the idle timeout");
          assert($("dashboard").classList.contains("hidden") &&
            requests.slice(before).join() === "GET /api/v1/session", "workspace opened before acknowledgement");
          unauthorized = true;
          await poll();
          assert(!$("profile-dialog").open && !$("recovery-code").value && !$("totp-secret").value,
            "expired session retained recovery data");
        } finally {
          unauthorized = enrolled = false;
          window.setInterval = original;
        }
      });
      await test("leaving the page clears verification and discards late responses", async () => {
        await login("viewer");
        $("profile").click();
        $("profile-password").value = "fixture-password";
        $("profile-enroll").click();
        await until(() => $("totp-secret").value, "setup key");
        const pending = hold("POST /api/v1/auth/session");
        $("totp-code").value = "012345";
        $("totp-verify").click();
        await until(() => pending.called, "pending verification");
        window.dispatchEvent(new Event("pagehide"));
        pending.release({ csrf: "stale", recovery_code: "late secret" });
        await until(() => !$("connect").disabled, "page cleanup");
        assert(pending.signal.aborted && !$("profile-dialog").open && !$("totp-secret").value &&
          !$("totp-qr").hasAttribute("src") && !$("recovery-code").value, "page exit retained credentials");
      });
      await test("an expired verification cannot restore secrets or leave a new session open", async () => {
        await login("viewer");
        const original = window.setTimeout;
        let expire;
        window.setTimeout = (fn, ms, ...args) => {
          if (ms === 300000) expire = fn;
          return original(fn, ms, ...args);
        };
        try {
          $("profile").click();
          $("profile-password").value = "fixture-password";
          $("profile-enroll").click();
          await until(() => expire && $("totp-secret").value, "setup key and expiry timer");
        } finally {
          window.setTimeout = original;
        }
        const pending = hold("POST /api/v1/auth/session");
        $("totp-code").value = "012345";
        $("totp-verify").click();
        await until(() => pending.called, "pending verification");
        expire();
        assert(!$("profile-dialog").open && !$("totp-secret").value &&
          !$("totp-qr").hasAttribute("src"), "verification expired with a setup key still visible");
        const ending = hold("DELETE /api/v1/auth/session");
        pending.release({ csrf: "late-session", recovery_code: "late secret" });
        await until(() => ending.called, "late session revocation");
        ending.release({});
        await until(() => !$("connect").disabled, "revoked session");
        assert(ending.csrf === "late-session" && !$("recovery-code").value &&
          $("dashboard").classList.contains("hidden"), "late verification restored access");
      });
      await test("tenant switching clears private state and cancels old requests", async () => {
        const start = requests.length;
        await login("unassigned");
        assert($("tenant-empty").textContent.includes("No tenant assignments"), "missing empty state");
        await login("multi");
        assert($("admin-nav").classList.contains("hidden"), "operator saw administrator controls");
        assert($("profile-roles").textContent.includes("ProductionContent manager") &&
          $("profile-roles").textContent.includes("LabViewer"), "roles missing before tenant selection");
        assert(!requests.slice(start).some((key) => key.includes("/agents")), "unscoped agent request");
        const choose = (id) => {
          $("tenant-picker").value = id;
          $("tenant-picker").dispatchEvent(new Event("change"));
        };
        choose("demo");
        await until(() => document.querySelector('[data-id="alpha"]'), "first tenant");
        await select("alpha");
        $("target-broadcast").click();
        await until(() => !$("playlist-editor").disabled, "broadcast state");
        $("urls").value = "https://private.example/";
        $("urls").dispatchEvent(new Event("input", { bubbles: true }));
        accept = false;
        try {
          choose("lab");
          assert(confirmation.includes("Discard unsaved") && $("tenant-picker").value === "demo" &&
            $("urls").value === "https://private.example/", "cancelled tenant switch lost draft");
        } finally {
          accept = true;
        }
        const pending = hold("PUT /api/v1/tenants/demo/agents/broadcast/playlist");
        $("publish").click();
        await until(() => pending.called, "tenant broadcast");
        assert(latestNotice().dataset.status === "Pending", "missing broadcast activity");
        $("activity-open").click();
        choose("lab");
        await until(() => document.querySelector('[data-id="gamma"]'), "second tenant");
        assert(pending.signal.aborted, "pending broadcast not aborted");
        pending.release({ event_id: "stale" }, 202);
        await pause(50);
        assert(!$("urls").value && !$("content-detail").textContent.includes("private"), "tenant data retained");
        assert($("target-single").getAttribute("aria-pressed") === "true", "broadcast stayed active");
        $("target-broadcast").click();
        assert($("publish").disabled && $("broadcast-title").textContent.includes("Lab"), "wrong tenant permissions");
        assert(!requests.includes("GET /api/v1/tenants/lab/events/stale"), "event crossed tenant boundary");
        assert(!$("activity-dialog").open && !latestNotice() && !$("activity").querySelector(".activity-item"), "activity crossed tenant boundary");
      });
      await test("revocation drops the current tenant without selecting a replacement", async () => {
        await login("content");
        await select("alpha");
        const next = hold("GET /api/v1/session");
        $("refresh").click();
        await until(() => next.called, "revocation refresh");
        next.release({ service_account_id: "account-content", profile: profile("content"), global_roles: [],
          tenants: [{ id: "lab", name: "Lab", roles: ["viewer"] }] });
        await until(() => !$("tenant-empty").classList.contains("hidden"), "cleared tenant");
        assert(!$("tenant-picker").value && !$("content-detail").textContent.includes("private"),
          "revocation retained a display or changed tenants");
      });
      await test("administration only sessions never request operational state", async () => {
        const start = requests.length;
        await login("controller");
        await until(() => document.querySelector(".permissions-row"), "controller grants");
        const nav = (view) => document.querySelector('[data-view="' + view + '"]');
        assert(nav("fleet").classList.contains("hidden") && nav("inventory").classList.contains("hidden"), "controller gained tenant access");
        const boxes = (name) => [...document.querySelectorAll('.permissions-row[aria-label="' + name + '"] input')];
        assert(boxes("Admin").every((field) => !field.disabled), "controller cannot assign own roles");
        assert(boxes("Operator")[0].disabled === false && boxes("Operator")[1].disabled, "controller can edit other operators");
        const revoked = hold("GET /api/v1/session");
        $("refresh").click();
        await until(() => revoked.called, "controller refresh");
        revoked.release({ service_account_id: "account-controller", profile: profile("controller"), global_roles: ["controller_admin"], tenants: [] });
        await until(() => !document.querySelector(".permissions-row"), "deleted tenant still exposed permissions");
        const split = requests.length;
        await login("tenant_admin");
        await until(() => $("administration").textContent.includes("Left lobby"), "tenant inventory");
        assert(nav("accounts").classList.contains("hidden") && nav("fleet").classList.contains("hidden"), "tenant gained account or operation controls");
        nav("permissions").click();
        await until(() => boxes("Admin").length, "tenant grants");
        assert(boxes("Admin").every((field) => field.disabled), "tenant admin can edit self");
        assert(boxes("Operator")[0].disabled && !boxes("Operator")[1].disabled, "tenant admin delegation");
        assert(!requests.slice(split).some((key) => key.includes("service-accounts")), "global account data fetched");
        assert(!requests.slice(start).some((key) => key.includes("/agents") || key.includes("/system/status")), "operational data fetched");
      });
      await test("administrator manages global accounts and selected tenant grants", async () => {
        await login();
        const open = (name) => document.querySelector(`[data-view="${name}"]`).click();
        open("tenants");
        await until(() => $("administration").textContent.includes("Production"), "tenant list");
        open("accounts");
        await until(() => $("administration").querySelector("button"), "account list");
        $("administration").querySelector("button").click();
        $("administration").querySelector("input").value = "Operator";
        const expiry = $("administration").querySelector('input[type="datetime-local"]');
        assert(expiry && expiry.disabled && !expiry.value, "local accounts default to no expiry");
        const kind = $("administration").querySelector("select");
        kind.value = "api";
        kind.dispatchEvent(new Event("change"));
        assert(Math.abs(Date.parse(expiry.value) - Date.now() - 90 * 86400000) < 60000, "token expiry default");
        assert(!expiry.disabled && expiry.required, "enable account expiry picker");
        expiry.value = "2090-01-02T12:30";
        $("administration").querySelector("form").requestSubmit();
        await until(() => document.querySelector(".admin-secret[open]"), "one-time token");
        assert(savedAccount.expires_at === new Date(2090, 0, 2, 12, 30).toISOString(), "local expiry conversion");
        document.querySelector(".admin-secret button:last-child").click();
        await until(() => !document.querySelector(".admin-secret"), "dismiss token");
        open("permissions");
        await until(() => document.querySelector(".admin-row input"), "permission matrix");
        const roles = document.querySelector(".admin-row").querySelectorAll("input");
        assert(roles.length === 8 && roles[1].checked, "incorrect role assignments");
        roles[2].click();
        document.querySelector(".admin-row").requestSubmit();
        await until(() => requests.includes("PUT /api/v1/tenants/demo/members/operator"), "save tenant roles");
      });
      await test("account expiry keeps the original instant and can be cleared", async () => {
        await login();
        document.querySelector('[data-view="accounts"]').click();
        const panel = $("administration");
        for (const clear of [false, true]) {
          await until(() => panel.querySelector(".admin-row button"), "edit account");
          panel.querySelector(".admin-row button").click();
          const expiry = panel.querySelector('input[type="datetime-local"]');
          assert(new Date(expiry.value).getTime() === Date.parse(operatorExpiry) - 42000, "incorrect expiry displayed");
          if (clear) panel.querySelector('input[type="checkbox"]').click();
          assert(expiry.disabled === clear, "incorrect expiry picker state");
          savedAccount = null;
          const form = panel.querySelector("form");
          form.requestSubmit();
          await until(() => savedAccount, clear ? "clear expiry" : "save expiry");
          assert(savedAccount.expires_at === (clear ? null : operatorExpiry), "expiry changed unexpectedly");
          assert(!!savedAccount.no_expiry === clear, "no-expiry choice must be explicit");
        }
      });
      await test("settings inherit, override and reset without changing playlist scope", async () => {
        await login();
        document.querySelector('[data-view="settings"]').click();
        await until(() => $("setting-clock"), "tenant default form");
        const target = document.querySelector('[aria-label="Settings for"]');
        target.value = "alpha";
        target.dispatchEvent(new Event("change"));
        await until(() => $("administration").textContent.includes("Settings applied"), "applied display settings");
        const clock = $("setting-clock");
        assert(clock.disabled && clock.value === "true", "missing inherited value");
        clock.closest(".setting-line").querySelector("input").click();
        clock.value = "false";
        const scale = $("setting-weston_scale");
        scale.closest(".setting-line").querySelector('input[type="checkbox"]').click();
        scale.value = "0.9";
        assert(!scale.checkValidity(), "accepted an output scale below 1");
        scale.value = "1.25";
        assert(!scale.checkValidity(), "accepted output precision finer than a tenth");
        scale.value = "1.5";
        const rotation = $("setting-weston_transform");
        rotation.closest(".setting-line").querySelector('input[type="checkbox"]').click();
        assert(rotation.options.length === 4, "unexpected Weston transforms");
        rotation.value = "rotate-90";
        const sound = $("setting-sound_info");
        sound.closest(".setting-line").querySelector("input").click();
        sound.value = "bell";
        document.querySelector(".settings-form").requestSubmit();
        await until(() => lastSettingsEdit && $("setting-clock") !== clock &&
          !document.querySelector(".admin-panel").inert, "save overrides");
        assert(lastSettingsEdit.version === "etag" && lastSettingsEdit.overrides.clock === false &&
          lastSettingsEdit.overrides.weston_scale === 1.5 && lastSettingsEdit.overrides.weston_transform === "rotate-90" &&
          lastSettingsEdit.overrides.sound_info === "bell" && Object.keys(lastSettingsEdit.overrides).length === 4, "sparse overrides");
        document.querySelector(".settings-form .admin-row:last-child button:last-child").click();
        assert($("setting-weston_transform").value === "normal" && $("setting-weston_scale").disabled, "reset output settings");
        assert($("setting-clock").disabled && $("setting-clock").value === "true", "reset to inherited value");
        document.querySelector('[data-view="sounds"]').click();
        await until(() => $("administration").textContent.includes("Lobby bell"), "tenant sound list");
        assert($("administration").querySelector('input[type="file"]'), "upload control unavailable");
      });
      await test("switching tenants cancels a pending pairing review", async () => {
        await login("multi-admin");
        const choose = (id) => {
          $("tenant-picker").value = id;
          $("tenant-picker").dispatchEvent(new Event("change"));
        };
        choose("demo");
        await until(() => document.querySelector('[data-id="alpha"]'), "first tenant");
        document.querySelector('[data-view="enrollment"]').click();
        const panel = $("administration");
        const preview = hold("POST /api/v1/tenants/demo/pairings/preview");
        panel.querySelector("input").value = "K7MP-4XRT";
        panel.querySelector("form").requestSubmit();
        await until(() => preview.called, "pending preview");
        choose("lab");
        preview.release({ hostname: "stale-host", version: "old" });
        await until(() => document.querySelector('[data-id="gamma"]'), "new destination");
        assert(preview.signal.aborted && !panel.querySelector("input") &&
          document.querySelector('[data-view="enrollment"]').classList.contains("hidden") &&
          !panel.textContent.includes("stale-host"), "previous review survived tenant switch");
      });
      await test("administrator reviews and approves a display in the selected tenant", async () => {
        await login();
        document.querySelector('[data-view="enrollment"]').click();
        const panel = $("administration");
        panel.querySelector("input").value = "K7MP-4XRT";
        panel.querySelector("form").requestSubmit();
        await until(() => panel.textContent.includes("hall-pi · v1.2"), "review display");
        assert(panel.textContent.includes("Production") && panel.querySelector("select").options.length === 3 && panel.querySelectorAll("select")[1].options[1].textContent === "Lobby", "tenant destinations");
        const [target, group] = panel.querySelectorAll("select");
        for (const replacement of [true, false]) {
          target.value = replacement ? "alpha" : "";
          target.dispatchEvent(new Event("change"));
          assert(group.disabled === replacement && Boolean(group.getClientRects().length) !== replacement,
            "replacement exposed a group choice or new enrollment hid it");
        }
        panel.querySelector("input").value = "Hall";
        panel.querySelector("form").requestSubmit();
        await until(() => panel.textContent.includes("Hall (hall-pi)"), "approval result");
      });
      await test("readiness and administrator controls", async () => {
        await login();
        await select("alpha");
        assert($("selected-title").textContent === "Left lobby", "friendly name missing");
        assert(
          $("selected-subtitle").textContent.startsWith("lobby-pi · v1.2") && !$("selected-subtitle").textContent.includes("alpha"),
          "incorrect display details",
        );
        assert($("server").textContent === "Ready", "readiness was not shown");
        assert($("schedule-panel").textContent.includes("HDMI-CEC in Display settings → Hardware"), "screen setup guidance missing");
        assert(
          !document.querySelector('[data-operation="reboot"]').disabled,
          "administrator reboot disabled",
        );
      });
      await test("refresh reloads every visible display component", async () => {
        const paths = [
          "GET /api/v1/tenants/demo/agents/alpha/state",
          "GET /api/v1/tenants/demo/agents/alpha/schedule",
          "GET /api/v1/tenants/demo/agents/alpha/display/status",
        ];
        const before = new Map(
          paths.map((path) => [
            path,
            requests.filter((request) => request === path).length,
          ]),
        );
        $("refresh").click();
        await until(
          () =>
            paths.every(
              (path) =>
                requests.filter((request) => request === path).length >
                before.get(path),
            ),
          "visible component refresh",
        );
      });
      await test("refresh preserves an unsaved schedule after focus moves away", async () => {
        await login();
        await select("alpha");
        await until(() => !$("save-schedule").disabled, "loaded schedule");
        $("power-on").value = "06:30";
        $("power-on").dispatchEvent(new Event("input", { bubbles: true }));
        $("schedule-reminder").click();
        const monday = document.querySelector('#schedule-days input[value="monday"]');
        monday.click();
        $("refresh").focus();
        const path = "GET /api/v1/tenants/demo/agents/alpha/schedule";
        const count = requests.filter(request => request === path).length;
        const stateCount = requests.filter(request => request === "GET /api/v1/tenants/demo/agents/alpha/state").length;
        $("refresh").click();
        await until(() => requests.filter(request => request === "GET /api/v1/tenants/demo/agents/alpha/state").length > stateCount,
          "refresh while a schedule draft exists");
        await pause(100);
        assert($("power-on").value === "06:30", "refresh discarded an unsaved power-on time");
        assert(!$("schedule-reminder").checked && monday.checked,
          "refresh discarded unsaved reminder or weekday settings");
        assert(requests.filter(request => request === path).length === count,
          "refresh reloaded the schedule over an unsaved draft");
        $("save-schedule").click();
        await until(() => requests.filter(request => request === path).length > count
          && $("schedule-note").textContent === "Weekly schedule loaded", "saved schedule reconciliation");
        const savedCount = requests.filter(request => request === path).length;
        $("refresh").focus();
        $("refresh").click();
        await until(() => requests.filter(request => request === path).length > savedCount,
          "schedule refresh after saving a draft");
      });
      await test("schedule requests disable edits and failed mutations preserve drafts", async () => {
        await login();
        await select("alpha");
        await until(() => !$("save-schedule").disabled, "loaded schedule");
        const loaded = hold("GET /api/v1/tenants/demo/agents/alpha/schedule");
        try {
          $("refresh").focus();
          $("refresh").click();
          await until(() => loaded.called, "pending schedule read");
          assert($("power-on").disabled && $("save-schedule").disabled,
            "schedule remained editable during an outstanding read");
        } finally {
          loaded.release({ days: ["sunday"], power_on: "05:00", power_off: "23:00", enabled: false, reminder_enabled: true });
        }
        await until(() => !$("save-schedule").disabled, "schedule read completed");
        $("power-on").value = "06:45";
        $("power-on").dispatchEvent(new Event("input", { bubbles: true }));
        for (const [method, button] of [["PUT", "save-schedule"], ["DELETE", "delete-schedule"]]) {
          const pending = hold(`${method} /api/v1/tenants/demo/agents/alpha/schedule`);
          try {
            $(button).click();
            await until(() => pending.called, `pending schedule ${method}`);
            assert(latestNotice().dataset.status === "Pending", "schedule submission missing from activity");
            assert($("power-on").disabled && $("schedule-reminder").disabled
              && $("save-schedule").disabled && $("delete-schedule").disabled,
              `schedule remained editable during ${method}`);
            const path = "GET /api/v1/tenants/demo/agents/alpha/schedule";
            const count = requests.filter(request => request === path).length;
            const stateCount = requests.filter(request => request === "GET /api/v1/tenants/demo/agents/alpha/state").length;
            $("refresh").focus();
            $("refresh").click();
            await until(() => requests.filter(request => request === "GET /api/v1/tenants/demo/agents/alpha/state").length > stateCount,
              `refresh during schedule ${method}`);
            assert(requests.filter(request => request === path).length === count,
              `refresh reloaded a pending schedule ${method}`);
          } finally {
            pending.release({ message: `${method} rejected` }, 500);
          }
          await until(() => !$("save-schedule").disabled && latestNotice().textContent.includes(`${method} rejected`),
            `failed schedule ${method}`);
          assert($("power-on").value === "06:45", `failed ${method} discarded the draft`);
          assert(latestNotice().dataset.status === "Failed", "failed schedule missing from activity");
        }
      });
      await test("live JPEG renders on canvas, expands and clears on logout", async () => {
        await login();
        await select("alpha");
        $("live-preview").click();
        await until(() => {
          const canvas = $("screen-content").querySelector("canvas");
          return canvas?.width === 8 && canvas.height === 6 &&
            canvas.getContext("2d").getImageData(0, 0, 1, 1).data[3] === 255;
        }, "decoded JPEG from a real HTTP stream");
        const canvas = $("screen-content").querySelector("canvas");
        await until(() => canvas.getContext("2d").getImageData(0, 0, 1, 1).data[0] > 240,
          "next JPEG drawn into the same canvas");
        assert($("screen-content").querySelector("canvas") === canvas, "frame replaced the canvas");
        assert(canvas.getAttribute("role") === "img" && canvas.getAttribute("aria-label").includes("lobby-pi"),
          "live canvas lacks an accessible label");
        $("screen-content").click();
        assert($("screen").classList.contains("expanded"), "display did not expand");
        $("close-display").click();
        assert(!$("screen").classList.contains("expanded"), "display did not close");
        await select("beta");
        $("live-preview").click();
        await until(() => $("screen-content").querySelector("canvas")?.getAttribute("aria-label").includes("beta"), "replacement display frame");
        document.querySelector('[data-id="alpha"]').click();
        $("logout").click();
        await pause(100);
        assert($("selected-title").textContent === "Select a display", "pending selection survived logout");
        assert(!$("screen-content").querySelector("canvas"), "logout retained a private frame");
        await login();
      });
      await test("logout discards and releases a bitmap decoded late", async () => {
        const originalDecode = window.createImageBitmap;
        let bitmap;
        let release;
        let held = false;
        window.createImageBitmap = async (...args) => {
          if (held) return originalDecode(...args);
          held = true;
          bitmap = await originalDecode(...args);
          await new Promise(resolve => { release = resolve; });
          return bitmap;
        };
        try {
          await login();
          await select("alpha");
          $("live-preview").click();
          await until(() => release, "pending bitmap decode");
          $("logout").click();
          release();
          await until(() => bitmap.width === 0, "decoded bitmap release");
          assert(!$("screen-content").querySelector("canvas"), "late bitmap restored a private canvas");
        } finally {
          release?.();
          window.createImageBitmap = originalDecode;
        }
        await login();
      });
      await test("schedule belongs to the new target", async () => {
        const pending = hold("GET /api/v1/tenants/demo/agents/beta/schedule");
        try {
          await select("beta");
          await until(() => pending.called, "schedule request");
          assert(
            $("save-schedule").disabled,
            "schedule can be saved before target loads",
          );
          assert(
            $("power-on").value === "08:00",
            "previous target's schedule remained in form",
          );
        } finally {
          pending.release(null);
        }
        await until(
          () => $("schedule-note").textContent.includes("No weekly"),
          "empty schedule",
        );
      });
      await test("logout clears previous account data and drafts", async () => {
        await select("alpha");
        $("urls").value = "https://private-draft.example/";
        $("banner-message").value = "private banner";
        $("sync-playback-at").value = "2030-01-01T12:00";
        $("relay-id").value = "7";
        $("beacon-period").value = "3000";
        await login("empty");
        assert(
          !$("dashboard").textContent.includes("alpha-private"),
          "previous account content remains visible",
        );
        assert(
          $("selected-title").textContent === "Select a display",
          "previous target remains selected visually",
        );
        assert(
          !$("urls").value && !$("banner-message").value && !$("sync-playback-at").value
            && $("relay-id").value === $("relay-id").defaultValue
            && $("beacon-period").value === $("beacon-period").defaultValue,
          "previous account draft retained",
        );
      });
      await test("playlist order, durations and direct publication", async () => {
        await login("content_manager");
        await select("alpha");
        document.querySelector('[data-view="playlists"]').click();
        const rows = $("playlist-rows");
        const input = (field, value) => {
          field.value = value;
          field.dispatchEvent(new Event("input", { bubbles: true }));
        };
        assert($("urls").value.includes("alpha-private"), "current playlist missing");
        assert($("publish").textContent === "Publish to Left lobby (lobby-pi) in Production", "publish target label");
        $("playlist-add").click();
        const second = rows.lastElementChild;
        input(second.querySelector(".page-url"), "https://ops.example/");
        input(second.querySelector(".page-time input"), "42");
        second.querySelector('[data-move="-1"]').click();
        assert($("urls").value === "https://ops.example/", "page did not move");
        assert($("playlist-total").textContent.includes("57s"), "incorrect loop duration");
        playlistRequest = null;
        $("playlist-overlays").open = true;
        $("playlist-clock").click();
        assert($("playlist-clock-interval").value === "60" && $("playlist-clock-duration").value === "15" &&
          $("playlist-clock-offset").value === "0" && !$("playlist-clock-seconds") && !$("playlist-clock-date") &&
          Array.from($("playlist-clock-interval").options, o => o.value).join() === "5,10,15,30,60", "clock defaults");
        input($("playlist-clock-duration"), "61");
        $("publish").click();
        assert(!playlistRequest && !$("playlist-clock-duration").checkValidity(), "invalid clock published");
        input($("playlist-clock-duration"), "20");
        input($("playlist-clock-interval"), "10");
        input($("playlist-clock-offset"), "5");
        assert($("playlist-total").textContent.includes("57s"), "clock changed the loop");
        input($("playlist-allow"), "wrong-origin");
        $("publish").click();
        assert(!playlistRequest && $("toast").textContent.includes("supporting origin"), "bad origin was not rejected");
        input($("playlist-allow"), "https://cdn.example/private");
        $("publish").click();
        assert(confirmation.includes("https://cdn.example") && !confirmation.includes("/private"),
          "publication must confirm origins without disclosing URL paths");
        await until(() => playlistRequest && !$("publish").disabled, "direct publication");
        assert(!("start_at" in playlistRequest), "playlist without a saved start should use controller time");
        assert(playlistRequest.durations.join() === "42,0" && playlistRequest.urls[0] === "https://ops.example/",
          "duration separated from page");
        const clock = playlistRequest.overlays.clock;
        assert(clock.interval_minutes === 10 && clock.offset_minutes === 5 && clock.duration_seconds === 20 &&
          Object.keys(clock).length === 3 && !$("playlist-clock").checked, "clock publication or reset");
        assert($("playlist-total").textContent.includes("continuously"), "single-page timer retained");
        playlistRequest = null;
        document.querySelector('[data-view="fleet"]').click();
      });
      await test("synchronized start survives republication and page edits", async () => {
        await login("content_manager");
        await select("alpha");
        document.querySelector('[data-view="playlists"]').click();
        const path = "GET /api/v1/tenants/demo/agents/alpha/state";
        const start = 1900000020;
        const saved = { generation: "test", revision: 12, content: {
          mode: "playlist", urls: ["https://example.test/"], start_at: start,
        } };
        const sync = hold(path);
        $("sync-playback-at").value = "2030-03-17T17:47";
        $("sync-playback").click();
        await until(() => sync.called, "refresh after synchronization");
        sync.release(saved);
        const label = $("playlist-start");
        await until(() => !label.classList.contains("hidden") && label.textContent.includes("2030"), "saved start time");

        const refresh = hold(path);
        playlistRequest = null;
        $("publish").click();
        await until(() => refresh.called, "refresh after republication");
        refresh.release(saved);
        await until(() => !$("publish").disabled, "republished playlist");
        assert(playlistRequest.start_at === start, "unchanged publication reset the start");

        $("playlist-add").click();
        const row = $("playlist-rows").lastElementChild;
        row.querySelector(".page-url").value = "https://example.test/second";
        row.querySelector('[data-move="-1"]').click();
        $("playlist-add").click();
        $("playlist-rows").lastElementChild.querySelector("[data-remove]").click();
        $("interval").value = "25";
        $("interval").dispatchEvent(new Event("input", { bubbles: true }));
        playlistRequest = null;
        $("publish").click();
        await until(() => playlistRequest && !$("publish").disabled, "edited publication");
        assert(playlistRequest.start_at === start && playlistRequest.interval === 25 &&
          playlistRequest.urls[0].endsWith("/second"), "page edits reset the start");
        assert(!label.textContent, "stale start time after loading a playlist without one");
        playlistRequest = null;
      });
      await test("sync and restore protect drafts on cancellation and failure", async () => {
        await login("content_manager");
        await select("alpha");
        const draft = "https://draft.example/";
        $("urls").value = draft;
        $("urls").dispatchEvent(new Event("input", { bubbles: true }));
        $("sync-playback-at").value = "2030-03-17T17:47";
        const path = "/api/v1/tenants/demo/agents/alpha/playlist";
        for (const [id, key] of [["sync-playback", "POST " + path + "/sync"], ["restore-content", "DELETE " + path]]) {
          const pending = hold(key);
          accept = false;
          try {
            $(id).click();
            assert(confirmation.includes("Discard unsaved") && !pending.called && $("urls").value === draft,
              "cancel discarded draft or submitted " + id);
          } finally {
            accept = true;
          }
          $(id).click();
          await until(() => pending.called, id);
          assert(pending.version === "test-11" && $("playlist-editor").disabled &&
            $("sync-playback").disabled && $("restore-content").disabled, "write lost version or allowed edits");
          pending.release({ message: "unavailable" }, 503);
          await until(() => !$("publish").disabled, "failed " + id);
          assert($("urls").value === draft, "failed " + id + " lost the draft");
        }
        const refreshed = hold("GET /api/v1/tenants/demo/agents/alpha/state");
        $("sync-playback").click();
        await until(() => refreshed.called, "refresh after synchronization");
        assert($("playlist-editor").disabled && $("urls").value === draft, "draft changed before refresh");
        refreshed.release({ generation: "test", revision: 12, content: {
          mode: "playlist", urls: ["https://saved.example/"], start_at: 1800000000,
        } });
        await until(() => !$("publish").disabled, "synchronized playlist");
        assert($("urls").value === "https://saved.example/" && $("playlist-start").textContent,
          "confirmed synchronization did not load the new playlist");
      });
      await test("reselecting a display isolates its next playlist write", async () => {
        await login("content_manager");
        await select("alpha");
        const path = "DELETE /api/v1/tenants/demo/agents/alpha/playlist";
        const old = hold(path);
        $("restore-content").click();
        await until(() => old.called, "initial restore");
        await select("beta");
        await select("alpha");
        const current = hold(path);
        $("restore-content").click();
        await until(() => current.called, "current restore");
        old.release({ event_id: "old-restore" }, 202);
        await until(() => $("activity").textContent.includes("old-restore"), "previous delivery");
        assert($("playlist-editor").disabled, "late response enabled the new editor");
        current.release({ event_id: "new-restore" }, 202);
        await until(() => !$("playlist-editor").disabled, "restored editor");
      });
      await test("playlist details render controller values as text", async () => {
        await login();
        const state = hold("GET /api/v1/tenants/demo/agents/alpha/state");
        document.querySelector('[data-id="alpha"]').click();
        await until(() => state.called, "playlist state request");
        const url = "https://example.test/?label=<em>display</em>";
        state.release({ revision: 2, content: { mode: "playlist", urls: [url, url], interval: 30, start_at: 1800000000,
          overlays: { clock: { interval_minutes: 30, offset_minutes: 10, duration_seconds: 25 } } } });
        await until(() => $("content-detail").textContent.includes(url), "literal playlist URL");
        assert(!$("content-detail").childElementCount, "playlist details created HTML elements");
        document.querySelector('[data-view="playlists"]').click();
        assert($("playlist-clock").checked && $("playlist-clock-interval").value === "30" &&
          $("playlist-clock-offset").value === "10" && $("playlist-clock-duration").value === "25", "saved playlist clock missing");
        $("playlist-clock").click();
        playlistRequest = null;
        $("publish").click();
        await until(() => playlistRequest && !$("publish").disabled, "disable playlist clock");
        assert(!playlistRequest.overlays && playlistRequest.start_at === 1800000000, "clock removal changed the playlist start");
        playlistRequest = null;
      });
      await test("stale edits send the reviewed version and offer a reload", async () => {
        await login();
        await select("alpha");
        await until(() => !$("save-schedule").disabled, "schedule loaded");
        for (const [path, button, version] of [["playlist", "publish", "test-11"], ["schedule", "save-schedule", "schedule-1"]]) {
          const edit = hold("PUT /api/v1/tenants/demo/agents/alpha/" + path);
          confirmation = "";
          $(button).click();
          await until(() => edit.called, "conditional " + path + " write");
          edit.release({ message: "stale" }, 409);
          assert(edit.version === version, "missing " + path + " version");
          await until(() => confirmation.includes("reload") && !$(button).disabled, "reload after " + path + " conflict");
        }
      });
      await test("late target response cannot replace current content", async () => {
        await login();
        const pending = hold("GET /api/v1/tenants/demo/agents/alpha/state");
        document.querySelector('[data-id="alpha"]').click();
        await until(() => pending.called, "old state request");
        await select("beta");
        pending.release({
          revision: 999,
          content: { mode: "playlist", urls: ["https://stale.example/"] },
        });
        await pause(100);
        assert(
          $("content-title").textContent.includes("22"),
          "stale target overwrote current revision",
        );
      });
      await test("publication continues for the submitted target after a selection change", async () => {
        await select("alpha");
        const pending = hold("PUT /api/v1/tenants/demo/agents/alpha/playlist");
        $("urls").value = "https://new.example/";
        $("publish").click();
        await until(() => pending.called, "publish request");
        await select("beta");
        const count = requests.filter(
          (path) => path === "GET /api/v1/tenants/demo/agents/beta/state",
        ).length;
        assert(!pending.signal.aborted, "target change cancelled a submitted write");
        pending.release({ event_id: "published-alpha" });
        await until(() => $("activity").textContent.includes("published-alpha"), "submitted event retained");
        await pause(100);
        assert(
          requests.filter((path) => path === "GET /api/v1/tenants/demo/agents/beta/state")
            .length === count,
          "old operation started a request under the new target",
        );
      });
      await test("degraded readiness", async () => {
        degraded = true;
        $("refresh").click();
        await until(
          () => $("server").textContent === "Degraded",
          "degraded readiness",
        );
        degraded = false;
      });
      await test("inventory failures preserve authenticated retry and logout, with operations unavailable", async () => {
        try {
          agentsUnavailable = true;
          await login();
          await until(() => $("server").textContent === "Degraded", "initial inventory failure");
          assert($("account-name").textContent === "admin" && $("logout").getClientRects().length &&
            $("refresh").getClientRects().length && $("current-target").disabled, "no authenticated retry");
          agentsUnavailable = false;
          $("refresh").click();
          await until(() => !$("current-target").disabled, "inventory retry");
          await select("alpha");
          agentsUnavailable = true;
          $("refresh").click();
          await until(() => $("connection-label").textContent === "Connection failed", "failed fleet refresh");
          assert($("server").textContent === "Degraded" && $("publish").disabled && $("reload-content").disabled &&
            $("live-preview").disabled && $("send-banner").disabled && $("save-schedule").disabled,
            "stale readiness or operations survived API failure");
        } finally {
          agentsUnavailable = false;
        }
      });
      await test("a temporary session lookup failure preserves drafts until refresh succeeds", async () => {
        await login("content_manager");
        await select("alpha");
        const draft = "https://unsaved.example/";
        $("urls").value = draft;
        $("urls").dispatchEvent(new Event("input", { bubbles: true }));
        const check = hold("GET /api/v1/session");
        $("refresh").click();
        await until(() => check.called, "session check");
        check.release({ message: "unavailable" }, 503);
        await until(() => $("connection-label").textContent === "Connection failed", "interrupted refresh");
        assert(!$("dashboard").classList.contains("hidden") && $("publish").disabled &&
          $("urls").value === draft, "interrupted refresh lost draft or left controls active");
        $("refresh").click();
        await until(() => !$("publish").disabled, "refresh retry");
        assert($("urls").value === draft, "successful refresh overwrote draft");
      });
      await test("old power measurements are not presented as current", async () => {
        await login();
        const read = hold("GET /api/v1/tenants/demo/agents/alpha/display/status");
        document.querySelector('[data-id="alpha"]').click();
        await until(() => read.called, "power status request");
        read.release({ enabled: true, power_status: "on", checked_at: new Date(Date.now() - 180_000).toISOString() });
        await until(() => document.querySelector("[data-cec-summary]").textContent.includes("Stale"), "stale power status");
        assert(document.querySelector("[data-cec-badge]").dataset.state === "unknown", "old power marked on");
      });
      await test("superseded refresh cannot overwrite current target details", async () => {
        await login();
        await select("alpha");
        const paths = [
          "GET /api/v1/tenants/demo/agents/alpha/state",
          "GET /api/v1/tenants/demo/agents/alpha/schedule",
          "GET /api/v1/tenants/demo/agents/alpha/display/status",
        ];
        const pending = paths.map(hold);
        try {
          $("refresh").click();
          await until(() => pending.every(entry => entry.called), "old detail requests");
          const counts = paths.map(path => requests.filter(request => request === path).length);
          $("refresh").click();
          await until(() => paths.every((path, index) =>
            requests.filter(request => request === path).length > counts[index])
            && $("schedule-note").textContent === "Weekly schedule loaded", "new detail responses");
          pending[0].release({ revision: 1, content: { mode: "playlist", urls: ["https://stale.example/"] } });
          pending[1].release({ days: ["monday"], power_on: "00:01", power_off: "00:02", enabled: true });
          pending[2].release({ enabled: true, power_status: "standby" });
          await pause(100);
          assert($("content-title").textContent.includes("11"), "old refresh overwrote current content revision");
          assert($("power-on").value === "05:00", "old refresh overwrote current schedule");
          assert(document.querySelector("[data-cec-badge]").dataset.state === "on", "old refresh overwrote current CEC status");
          assert(pending.every(entry => entry.signal.aborted), "old detail requests remained active");
        } finally {
          pending.forEach(entry => entry.release({}));
        }
      });
      await test("publication reconciliation supersedes an older refresh read", async () => {
        await login();
        await select("alpha");
        const pending = hold("GET /api/v1/tenants/demo/agents/alpha/state");
        try {
          $("refresh").click();
          await until(() => pending.called, "pending refresh content");
          const count = requests.filter(path => path === "GET /api/v1/tenants/demo/agents/alpha/state").length;
          $("urls").value = "https://new.example/";
          $("publish").click();
          await until(() => requests.filter(path => path === "GET /api/v1/tenants/demo/agents/alpha/state").length > count,
            "publication content reconciliation");
          await pause(100);
          pending.release({ revision: 1, content: { mode: "playlist", urls: ["https://stale.example/"] } });
          await pause(100);
          assert($("content-title").textContent.includes("11"), "older refresh overwrote publication reconciliation");
        } finally {
          pending.release({});
        }
      });
      await test("refresh replacement preserves pending operator commands", async () => {
        await login();
        await select("alpha");
        const publication = hold("PUT /api/v1/tenants/demo/agents/alpha/playlist");
        const snapshot = hold("GET /api/v1/session");
        try {
          $("urls").value = "https://new.example/";
          $("publish").click();
          await until(() => publication.called, "pending publication");
          $("refresh").click();
          await until(() => snapshot.called, "old refresh snapshot");
          $("refresh").click();
          await until(() => snapshot.signal.aborted
            && $("schedule-note").textContent === "Weekly schedule loaded", "replacement refresh");
          assert(!publication.signal.aborted, "refresh replacement cancelled an operator command");
          const count = requests.filter(path => path === "GET /api/v1/tenants/demo/agents/alpha/state").length;
          publication.release({});
          await until(() => requests.filter(path => path === "GET /api/v1/tenants/demo/agents/alpha/state").length > count,
            "publication content reconciliation");
        } finally {
          publication.release({});
          snapshot.release({ roles: ["viewer"] });
        }
      });
      await test("superseded refresh is cancelled", async () => {
        await login();
        const pending = hold("GET /api/v1/session");
        $("refresh").click();
        await until(() => pending.called, "superseded refresh");
        $("refresh").click();
        await until(() => pending.signal.aborted, "refresh cancellation");
        pending.release({ roles: ["viewer"] });
        await pause(100);
        assert(
          $("profile-roles").textContent.includes("Controller admin"),
          "old refresh changed current roles",
        );
      });
      await test("all role controls", async () => {
        const controls = [
          "#publish",
          "#send-banner",
          "#save-schedule",
          '[data-action="display/on"]',
          '[data-alert="sound/info"]',
          '[data-serial-command="beacon"]',
          '[data-operation="reboot"]',
        ];
        const expected = {
          admin: [0, 1, 2, 3, 4, 5, 6],
          schedule_manager: [2],
          viewer: [],
          support: [],
          content_manager: [0],
          cec_manager: [3],
          alert_operator: [1, 4, 5],
          system_operator: [6],
        };
        for (const [role, enabled] of Object.entries(expected)) {
          const start = requests.length;
          await login(role);
          await select("beta");
          if (enabled.includes(2)) await until(() => !$("save-schedule").disabled, "role schedule");
          const reads = requests.slice(start);
          assert(reads.some(key => key.endsWith("/state")) === enabled.includes(0), role + " private state");
          assert(reads.some(key => key.endsWith("/schedule")) === enabled.includes(2), role + " schedule");
          assert(!reads.some(key => key.endsWith("/display/stream")), "automatic capture");
          assert($("live-preview").disabled === !["admin", "viewer"].includes(role), role + " preview access");
          for (const [i, selector] of controls.entries()) {
            assert(
              document.querySelector(selector).disabled ===
                !enabled.includes(i),
              `${role}: wrong control ${selector}`,
            );
          }
        }
      });
      await test("structured peripheral controls", async () => {
        await login("alert_operator");
        await select("beta");
        $("beacon-period").value = "500";
        document
          .querySelector('[data-serial-command="beacon"][data-serial-state="blink"]')
          .click();
        await until(() => serialBodies.length > 0, "serial command");
        assert(
          JSON.stringify(serialBodies.at(-1)) ===
            JSON.stringify({
              command: "beacon",
              state: "blink",
              period_ms: 500,
            }),
          "dashboard did not send the structured blink action",
        );
      });
      await test("scope removal clears selected data", async () => {
        await login();
        await select("alpha");
        hideAlpha = true;
        $("refresh").click();
        await until(
          () => $("selected-title").textContent === "Select a display",
          "removed scope",
        );
        assert(
          !$("content-detail").textContent.includes("alpha-private"),
          "removed scope retained content",
        );
        assert(
          $("save-schedule").disabled,
          "removed scope retained schedule controls",
        );
        hideAlpha = false;
      });
      await test("offline hardware controls", async () => {
        offline = true;
        await login();
        await select("alpha");
        assert(
          document.querySelector('[data-operation="reboot"]').disabled,
          "offline reboot enabled",
        );
        assert($("send-banner").disabled, "offline banner enabled");
        assert($("reload-content").disabled && !$("publish").disabled && !$("sync-playback").disabled,
          "offline target should allow saved playlist changes only");
        $("target-broadcast").click();
        await until(() => !$("publish").disabled, "offline broadcast");
        assert($("reload-content").disabled, "reload enabled for offline broadcast");
        offline = false;
        $("refresh").click();
        await until(() => !$("reload-content").disabled, "reload enabled after reconnect");
      });
      await test("live viewing follows the selected display's connectivity", async () => {
        try {
          offline = true;
          await login();
          await select("alpha");
          assert(!$("screen-content").querySelector("canvas"), "offline selection opened a live view");
          offline = false;
          $("refresh").click();
          await until(() => !$("live-preview").disabled, "reconnected preview available");
          assert(!$("screen-content").querySelector("canvas"), "capture started without request");
          $("live-preview").click();
          await until(() => $("screen-content").querySelector("canvas"), "reconnected display live view");
          offline = true;
          $("refresh").click();
          await until(() => !$("screen-content").querySelector("canvas"), "offline live view cleanup");
        } finally {
          offline = false;
        }
      });
      await test("refresh during capture cleanup preserves a pending selection", async () => {
        await login();
        const original = window.createImageBitmap;
        const releases = [];
        let holdBitmaps = true;
        window.createImageBitmap = async (...args) => {
          const bitmap = await original(...args);
          if (holdBitmaps) await new Promise(resolve => releases.push(resolve));
          return bitmap;
        };
        try {
          await select("alpha");
          $("live-preview").click();
          await until(() => releases.length, "pending bitmap");
          document.querySelector('[data-id="beta"]').click();
          $("refresh").click();
          await pause(100);
          holdBitmaps = false;
          releases.forEach(release => release());
          await until(() => $("content-detail").textContent.includes("beta-private"), "selection after cleanup");
          assert($("selected-title").textContent === "beta", "refresh superseded the selected display");
        } finally {
          holdBitmaps = false;
          releases.forEach(release => release());
          window.createImageBitmap = original;
        }
      });
      await test("pending selection uses refreshed display connectivity", async () => {
        await login();
        const original = window.createImageBitmap;
        const releases = [];
        let holdBitmaps = true;
        window.createImageBitmap = async (...args) => {
          const bitmap = await original(...args);
          if (holdBitmaps) await new Promise(resolve => releases.push(resolve));
          return bitmap;
        };
        try {
          await select("alpha");
          $("live-preview").click();
          await until(() => releases.length, "pending bitmap");
          document.querySelector('[data-id="beta"]').click();
          offline = true;
          $("refresh").click();
          await until(() => $("selected-status").classList.contains("offline"), "offline fleet refresh");
          const streamCount = requests.filter(path => path.endsWith("/display/stream")).length;
          holdBitmaps = false;
          releases.forEach(release => release());
          await until(() => $("content-detail").textContent.includes("beta-private"), "pending offline selection");
          await pause(100);
          assert($("selected-title").textContent === "beta", "pending selection changed target");
          assert($("selected-status").classList.contains("offline"), "pending selection restored stale connectivity");
          assert(requests.filter(path => path.endsWith("/display/stream")).length === streamCount, "pending selection opened an offline display stream");
        } finally {
          offline = false;
          holdBitmaps = false;
          releases.forEach(release => release());
          window.createImageBitmap = original;
        }
      });
      await test("pending selection cancels previous-target refresh replies", async () => {
        await login();
        const original = window.createImageBitmap;
        const releases = [];
        let holdBitmaps = true;
        let delayedState;
        window.createImageBitmap = async (...args) => {
          const bitmap = await original(...args);
          if (holdBitmaps) await new Promise(resolve => releases.push(resolve));
          return bitmap;
        };
        try {
          await select("alpha");
          $("live-preview").click();
          await until(() => releases.length, "pending bitmap");
          document.querySelector('[data-id="beta"]').click();
          delayedState = hold("GET /api/v1/tenants/demo/agents/alpha/state");
          $("refresh").click();
          await until(() => delayedState.called, "previous-target refresh response");
          holdBitmaps = false;
          releases.forEach(release => release());
          await until(() => $("content-detail").textContent.includes("beta-private"), "replacement selection state");
          delayedState.release({ revision: 99, content: { mode: "playlist", urls: ["https://stale-alpha.example/"] } });
          await pause(100);
          assert(delayedState.signal.aborted, "previous-target refresh request remained current");
          assert($("content-detail").textContent.includes("beta-private"), "previous-target refresh overwrote replacement state");
        } finally {
          delayedState?.release({});
          holdBitmaps = false;
          releases.forEach(release => release());
          window.createImageBitmap = original;
        }
      });
      await test("pending selection cannot restore a display removed from scope", async () => {
        await login();
        const original = window.createImageBitmap;
        const releases = [];
        let holdBitmaps = true;
        window.createImageBitmap = async (...args) => {
          const bitmap = await original(...args);
          if (holdBitmaps) await new Promise(resolve => releases.push(resolve));
          return bitmap;
        };
        try {
          await select("beta");
          $("live-preview").click();
          await until(() => releases.length, "pending bitmap");
          document.querySelector('[data-id="alpha"]').click();
          hideAlpha = true;
          $("refresh").click();
          await until(() => !document.querySelector('[data-id="alpha"]'), "removed display scope");
          const streamCount = requests.filter(path => path.endsWith("/display/stream")).length;
          holdBitmaps = false;
          releases.forEach(release => release());
          await until(() => $("selected-title").textContent === "Select a display", "removed pending selection cleanup");
          assert(!$("content-detail").textContent.includes("alpha-private"), "removed display restored its private state");
          assert(requests.filter(path => path.endsWith("/display/stream")).length === streamCount, "removed pending selection opened a display stream");
        } finally {
          hideAlpha = false;
          holdBitmaps = false;
          releases.forEach(release => release());
          window.createImageBitmap = original;
        }
      });
      await test("pending capture cannot start after an offline refresh", async () => {
        await login();
        const original = window.createImageBitmap;
        const releases = [];
        let holdBitmaps = true;
        window.createImageBitmap = async (...args) => {
          const bitmap = await original(...args);
          if (holdBitmaps) await new Promise(resolve => releases.push(resolve));
          return bitmap;
        };
        try {
          await select("alpha");
          $("live-preview").click();
          await until(() => releases.length, "pending bitmap");
          $("target-broadcast").click();
          $("target-single").click();
          $("refresh").click();
          await pause(100);
          offline = true;
          $("refresh").click();
          await until(() => $("selected-status").classList.contains("offline"), "offline refresh");
          const streamCount = requests.filter(path => path.endsWith("/display/stream")).length;
          holdBitmaps = false;
          releases.forEach(release => release());
          await pause(100);
          assert(requests.filter(path => path.endsWith("/display/stream")).length === streamCount, "capture started for an offline display");
        } finally {
          offline = false;
          holdBitmaps = false;
          releases.forEach(release => release());
          window.createImageBitmap = original;
        }
      });
      await test("banner messages are limited to 256 Unicode characters", async () => {
        await login();
        await select("beta");
        const input = $("banner-message");
        const countBanners = () => requests.filter(path => path.endsWith("/banner")).length;
        for (const character of ["a", "é", "界", "😀"]) {
          input.value = character.repeat(257);
          input.dispatchEvent(new Event("input"));
          assert(input.value === character.repeat(256), "banner input character limit");
          const before = countBanners();
          const activityBefore = $("activity").querySelectorAll(".activity-item").length;
          $("send-banner").click();
          await until(() => countBanners() === before + 1, "256-character banner sent");
          await until(() => $("activity").querySelectorAll(".activity-item").length > activityBefore,
            "banner response processed");
        }
        assert($("activity-notices").childElementCount === 3, "unbounded notification stack");
        const before = countBanners();
        input.value = "😀".repeat(257);
        $("send-banner").click();
        await pause(100);
        assert(countBanners() === before, "oversized banner submitted");
        assert($("toast").textContent.includes("256 characters"), "missing banner length error");
      });
      await test("display diagnostics scope, streaming, filters and cleanup", async () => {
        await login("viewer");
        assert($("diagnostics-nav").classList.contains("hidden"), "viewer gained diagnostic access");
        await login("system_operator");
        assert($("diagnostics-nav").classList.contains("hidden"), "host operator gained diagnostic access");
        await login("support");
        await select("alpha");
        $("diagnostics-nav").click();
        assert(!$("diagnostics-nav").classList.contains("hidden") && !$("logs-toggle").disabled, "diagnostics unavailable");
        $("logs-toggle").click();
        await until(() => $("logs-list").children.length === 3, "initial diagnostic batch");
        assert(!$("logs-list").querySelector("code b"), "message became HTML");
        for (const line of $("logs-list").querySelectorAll("code"))
          assert(!/^[|!]/.test(line.textContent) && line.textContent.endsWith("| keep!"), "diagnostic punctuation");
        for (const [id, value] of [["service", "gtk"], ["level", "warning"], ["search", "gtk message"]]) {
          const input = $("logs-" + id);
          input.value = value;
          input.dispatchEvent(new Event("input"));
          assert($("logs-list").children.length === 1 && $("logs-list").textContent.includes("gtk message"), "diagnostics filter");
          input.value = "";
          input.dispatchEvent(new Event("input"));
        }
        $("logs-toggle").click();
        assert(diagnosticsSignal.aborted, "stop retained a diagnostic stream");
        $("logs-toggle").click();
        await until(() => !diagnosticsSignal.aborted && $("logs-list").children.length === 3, "restart diagnostics");
        document.querySelector('[data-view="fleet"]').click();
        assert(diagnosticsSignal.aborted && !$("logs-list").textContent.includes("gtk message"), "navigation leaked diagnostics");
        $("diagnostics-nav").click();
        $("logs-toggle").click();
        await until(() => !diagnosticsSignal.aborted && $("logs-list").children.length === 3, "reopen diagnostics");
        await select("beta");
        assert(diagnosticsSignal.aborted && !$("logs-list").textContent.includes("gtk message"), "target change leaked diagnostics");
      });
      await test("live activity follows commands across views and targets", async () => {
        await login();
        assert(!document.querySelector('[data-view="history"], [data-panel="history"]'), "separate history view remains");
        await select("beta");
        document.querySelector('[data-view="notifications"]').click();
        const pending = hold("POST /api/v1/tenants/demo/agents/beta/banner");
        $("banner-message").value = "test";
        $("send-banner").click();
        const latest = latestNotice();
        assert(latest.getClientRects().length && latest.dataset.status === "Pending" &&
          latest.textContent.includes("Visual banner") && latest.textContent.includes("beta"), "missing live submission");
        document.querySelector('[data-view="fleet"]').click();
        await select("alpha");
        window.scrollTo(0, document.body.scrollHeight);
        const rect = latest.getBoundingClientRect();
        assert(innerWidth - rect.right <= 20 && innerHeight - rect.bottom <= 20, "notification left the bottom-right corner");
        pending.release({ message: "Unavailable" }, 503);
        await until(() => latest.dataset.status === "Failed", "live failure");
        assert(latest.textContent.includes("beta") && latest.textContent.includes("Unavailable") &&
          $("activity-notices").childElementCount === 1 && !$("toast").classList.contains("show"),
          "incorrect or duplicate failure notification");
        latest.querySelector(".notice-body").click();
        assert($("activity-dialog").open && $("activity").textContent.includes("Unavailable"),
          "activity details unavailable");
        $("activity-close").click();
        latest.querySelector(".icon-button").click();
        assert(!latestNotice() && $("activity").textContent.includes("Unavailable"), "dismissal lost history");
        $("send-banner").click();
        assert(latestNotice(), "missing next notification");
        $("logout").click();
        assert(!latestNotice() && !$("activity").querySelector(".activity-item"), "logout retained activity");
      });
      await test("durable command outcomes", async () => {
        await login();
        for (const state of [
          "accepted",
          "completed",
          "rejected",
          "expired",
          "uncertain",
        ]) {
          await select("beta");
          outcome = state;
          const label = state === "accepted" ? "hidden" : state;
          $("banner-message").value = "test";
          $("send-banner").click();
          await until(
            () =>
              $("activity")
                .lastElementChild?.textContent.toLowerCase()
                .includes(`beta: ${label}`),
            state,
          );
          assert(latestNotice().dataset.status.toLowerCase() === label, "live outcome " + label);
          if (label === "hidden")
            assert(latestNotice().textContent.includes("Waiting screen overlays are disabled"), "missing visibility reason");
        }
      });
      await test("activity filters and clear work across results", async () => {
        $("activity-open").click();
        const status = $("activity-status");
        status.value = "Rejected";
        status.dispatchEvent(new Event("input"));
        assert($("activity").querySelectorAll(".activity-item").length === 1, "rejected delivery filter");
        $("activity-search").value = "other display";
        $("activity-search").dispatchEvent(new Event("input"));
        assert($("activity-count").textContent.startsWith("0 of 5"), "search filter");
        $("activity-clear").click();
        assert(!status.value && !$("activity-search").value &&
          $("activity-count").textContent.startsWith("0 of 0"), "clear activity");
        assert(!latestNotice() && !$("activity-dialog").open,
          "clear retained live activity");
      });
      await test("navigation preserves the target and drafts but releases hidden live views", async () => {
        const open = (name) => {
          const button = document.querySelector(`[data-view="${name}"]`);
          button.click();
          assert(button.getAttribute("aria-current") === "page", "missing current page");
          assert(!$("targets").getClientRects().length,
            `unexpected target column on ${name}`);
          assert(Boolean($("current-target").getClientRects().length),
            `unexpected header target on ${name}`);
          for (const panel of document.querySelectorAll("[data-panel]")) {
            assert(Boolean(panel.getClientRects().length) === (panel.dataset.panel === name),
              `unexpected visibility for ${panel.dataset.panel} on ${name}`);
          }
        };
        await login();
        await select("alpha");
        $("live-preview").click();
        await until(() => $("screen-content").querySelector("canvas"), "live preview");
        open("playlists");
        assert(!$("screen-content").querySelector("canvas"), "hidden stream still displayed");
        assert($("content-detail").getClientRects().length, "playlist missing its current content summary");
        $("urls").value = "https://draft.example/";
        open("power");
        const controls = $("schedule-panel").querySelector(".cec-controls");
        assert(controls.getBoundingClientRect().top - controls.previousElementSibling.getBoundingClientRect().bottom >= 16,
          "screen controls too close to HDMI-CEC guidance");
        $("power-on").value = "09:00";
        $("power-on").dispatchEvent(new Event("input"));
        open("notifications");
        $("banner-message").value = "Draft message";
        open("peripherals");
        open("notifications");
        assert($("banner-message").value === "Draft message", "banner draft lost");
        open("power");
        assert($("power-on").value === "09:00", "schedule draft lost");
        open("playlists");
        assert($("urls").value === "https://draft.example/", "playlist draft lost");
        assert($("current-target").textContent.includes("lobby-pi"), "target changed during navigation");
        const streams = () => requests.filter(request => request.endsWith("/display/stream")).length;
        const before = streams();
        open("fleet");
        await pause(100);
        assert(streams() === before && !$("screen-content").querySelector("canvas"),
          "navigation restarted capture without a request");
        $("live-preview").click();
        await until(() => $("screen-content").querySelector("canvas"), "resumed live preview");
      });
      await test("one shared selector follows the operator between views", async () => {
        await login();
        const picker = $("targets");
        await select("alpha");
        document.querySelector('[data-view="notifications"]').click();
        $("banner-message").value = "Draft";
        $("current-target").click();
        assert($("target-dialog").open && $("target-dialog").contains(picker), "missing shared selector");
        assert(document.activeElement === $("search"), "search did not receive focus");
        await select("beta");
        assert(!$("target-dialog").open && $("current-target").textContent.includes("beta"),
          "header did not reflect selection");
        assert($("banner-message").value === "Draft", "changing the target cleared a draft");
        $("current-target").click();
        $("target-broadcast").click();
        document.querySelector('[data-view="playlists"]').click();
        assert(!$("target-dialog").open && $("current-target").textContent.includes("Production"),
          "broadcast did not persist");
        document.querySelector('[data-view="fleet"]').click();
        assert($("target-dialog").contains(picker) && $("broadcast-detail").getClientRects().length,
          "fleet did not restore the selector in broadcast mode");
        $("target-single").click();
        assert($("selected-title").textContent === "beta", "previous display lost");
      });
      await test("group compliance follows saved settings while preserving playlist drafts", async () => {
        await login("content_manager");
        document.querySelector('[data-view="playlists"]').click();
        const path = "GET /api/v1/tenants/demo/groups/lobby/state?revision=2";
        const current = hold(path);
        $("current-target").click();
        $("target-group").click();
        $("group-list").querySelector("button").click();
        await until(() => current.called, "group state");
        current.release({ displays: 2, defaults: 1, content_version: "first", mixed_content: true,
          playlist_compliance: { alpha: "compliant", beta: "modified" } });
        const panel = $("playlist-compliance");
        await until(() => panel.textContent.includes("1 of 2 displays compliant"), "group comparison");
        panel.open = true;
        const rows = panel.querySelectorAll("li");
        assert(rows[0].textContent.includes("beta") && rows[0].textContent.includes("Locally modified") &&
          rows[1].textContent.includes("Left lobby") && $("playlist-note").textContent.includes("differ"), "member details");
        $("urls").value = "https://draft.example/";
        $("urls").dispatchEvent(new Event("input", { bubbles: true }));
        const refresh = hold(path);
        $("refresh").click();
        await until(() => refresh.called, "group refresh");
        refresh.release({ displays: 2, defaults: 1, content_version: "second", mixed_content: false,
          playlist_compliance: { alpha: "compliant", beta: "compliant" } });
        await until(() => panel.textContent.includes("2 of 2 displays compliant"), "compliance refresh");
        assert(panel.open && $("urls").value === "https://draft.example/", "draft lost during refresh");
        $("current-target").click();
        $("target-broadcast").click();
        await until(() => panel.classList.contains("hidden") && !panel.querySelector("li"), "old group cleared");
      });
      await test("tenant administrators can check a group's saved playlist status", async () => {
        await login("tenant_admin");
        document.querySelector('[data-view="groups"]').click();
        const check = () => Array.from($("administration").querySelectorAll("button")).find(b => b.textContent === "Check playlist");
        await until(check, "playlist check button");
        const read = hold("GET /api/v1/tenants/demo/groups/lobby/state?revision=2");
        check().click();
        await until(() => read.called, "group check");
        read.release({ playlist_compliance: { alpha: "no_default" } });
        await until(() => $("administration").textContent.includes("Left lobby") &&
          $("administration").textContent.includes("No group default"), "group compliance in administration");
      });
      await test("groups share a target across playlists, borders and schedules", async () => {
        await login();
        $("current-target").click();
        $("target-group").click();
        $("group-list").querySelector("button").click();
        await until(() => !$("playlist-editor").disabled && !$("save-schedule").disabled, "group loaded");
        assert($("current-target").textContent.includes("Lobby"), "group label");
        $("send-border").click();
        $("save-schedule").click();
        $("publish").click();
        for (const path of ["border","schedule","playlist"])
          await until(() => requests.some((r) => r.endsWith("/groups/lobby/" + path + "?revision=2")), path);
      });
      await test("broadcast publishes a weekly schedule to the whole tenant", async () => {
        await login();
        const read = hold("GET /api/v1/tenants/demo/agents/alpha/schedule");
        document.querySelector('[data-id="alpha"]').click();
        await until(() => read.called, "pending display schedule");
        $("current-target").click();
        $("target-broadcast").click();
        read.release(null);
        assert(read.signal.aborted, "old display schedule survived broadcast selection");
        await until(() => !$("save-schedule").disabled, "broadcast schedule ready");
        $("save-schedule").click();
        assert(confirmation.includes("2 displays now and defaults for 3 groups"), "scope confirmation used a different snapshot");
        await until(() => requests.includes("PUT /api/v1/tenants/demo/agents/broadcast/schedule"), "broadcast schedule");
      });
      await test("search and status filters never change the command scope", async () => {
        await login();
        document.querySelector('[data-view="power"]').click();
        $("current-target").click();
        await select("beta");
        $("current-target").click();
        $("search").value = "LOBBY";
        $("search").dispatchEvent(new Event("input"));
        assert($("agents").children.length === 1 && $("agents").firstElementChild.dataset.id === "alpha",
          "search by friendly name failed");
        $("filter").value = "offline";
        $("filter").dispatchEvent(new Event("change"));
        assert($("agents").querySelector(".empty"), "no-match message missing");
        $("close-target").click();
        assert($("current-target").textContent.includes("beta"), "filter retargeted selection");
        const volume = document.querySelector('[data-action="display/volup"]');
        volume.click();
        await until(() => requests.includes("POST /api/v1/tenants/demo/agents/beta/display/volup"), "selected volume command");
        $("current-target").click();
        $("target-broadcast").click();
        assert(!$("inventory").getClientRects().length && $("current-target").textContent.includes("Production"),
          "broadcast scope not explicit");
        await until(() => !$("save-schedule").disabled, "broadcast schedule available");
        assert([...document.querySelectorAll("[data-operation]")].every(el => el.disabled),
          "unreviewed broadcast host operation enabled");
        volume.click();
        await until(() => requests.includes("POST /api/v1/tenants/demo/agents/broadcast/display/volup"), "broadcast volume command");
        $("current-target").click();
        $("target-single").click();
        $("close-target").click();
        assert($("current-target").textContent.includes("beta"), "lost previous selection");
      });
      await test("a changed account invalidates the old workspace even with overlapping display IDs", async () => {
        await login();
        assert($("account-name").textContent === "admin", "account name missing");
        await select("alpha");
        $("search").value = "alpha";
        $("filter").value = "online";
        $("urls").value = "https://draft.example/";
        $("target-broadcast").click();
        document.querySelector('[data-view="playlists"]').click();
        $("current-target").click();
        const changed = hold("GET /api/v1/session");
        $("refresh").click();
        await until(() => changed.called, "account refresh");
        changed.release({ service_account_id: "other", roles: ["administrator"] });
        await until(() => $("dashboard").classList.contains("hidden"), "changed account sign-out");
        assert(!$("account-name").textContent && !$("urls").value && !$("search").value &&
          $("filter").value === "all" && !$("dashboard").textContent.includes("alpha"),
          "old account details retained");
        assert($("target-broadcast").getAttribute("aria-pressed") === "false", "broadcast mode retained");
        assert(!$("target-dialog").open && !$("current-target").getClientRects().length,
          "account switch left the target selector open");
      });
      await test("logout invalidates a pending session refresh", async () => {
        await login();
        const pending = hold("GET /api/v1/session");
        $("refresh").click();
        await until(() => pending.called, "session refresh");
        $("logout").click();
        pending.release({ roles: ["administrator"] });
        await pause(100);
        assert(
          $("dashboard").classList.contains("hidden"),
          "old session reopened dashboard",
        );
        assert(
          $("profile-roles").textContent === "",
          "old roles restored after logout",
        );
      });
      await test("expired authorization clears the session", async () => {
        await login();
        await select("alpha");
        unauthorized = true;
        $("refresh").click();
        await until(
          () => $("dashboard").classList.contains("hidden"),
          "authorization expiry",
        );
        assert(!$("password").value, "expired password retained in login form");
        assert(
          $("selected-title").textContent === "Select a display",
          "expired account retained selection",
        );
        unauthorized = false;
      });
    } catch (error) {
      failures.push(`harness: ${error.message}`);
    }
    window.webkit.messageHandlers.test_result.postMessage(
      JSON.stringify({ completed: true, passed, failures }),
    );
  });
})();
