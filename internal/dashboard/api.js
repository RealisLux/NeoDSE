// File purpose: Sends authenticated API requests scoped to a session, tenant, or selected target.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

// createAPI builds an authenticated client whose requests follow those lifetimes.
export function createAPI(fetcher = fetch, onUnauthorized = () => {}) {
  let csrf = "";
  let session = new AbortController();
  let tenant = new AbortController();
  let target = new AbortController();

  // resetTarget cancels work associated with the previously selected display.
  function resetTarget() {
    target.abort();
    target = new AbortController();
  }

  function resetTenant() {
    tenant.abort();
    tenant = new AbortController();
    resetTarget();
  }

  function setSession(nonce) {
    csrf = nonce;
    session.abort();
    session = new AbortController();
    resetTenant();
  }

  // Only reads bound to the selected display or group use this shorter lifetime.
  const selected = (path, options) => request(path, options, target.signal);

  // Submitted operations and event polling belong to the current tenant.
  async function request(path, options = {}, owner = tenant.signal) {
    const signal = options.signal ? AbortSignal.any([owner, options.signal]) : owner;
    signal.throwIfAborted();
    const response = await fetcher(path, {
      ...options,
      mode: "same-origin",
      signal,
      headers: {
        "X-NeoDSE-CSRF": csrf,
        ...(options.body ? { "Content-Type": "application/json" } : {}),
        ...options.headers,
      },
    });
    if (signal.aborted) {
      await response.body?.cancel();
      signal.throwIfAborted();
    }
    if (!response.ok) {
      if (response.status === 401) {
        onUnauthorized();
        signal.throwIfAborted();
      }
      let message = `Request failed (${response.status})`;

      // Prefer a structured API error, retaining the HTTP status as fallback.
      try {
        message = (await response.json()).message || message;
      } catch (_) {}
      signal.throwIfAborted();
      throw Object.assign(new Error(message), { status: response.status });
    }

    // consume reads a response body only while its request remains current.
    const consume = async (method) => {
      const value = await response[method]();
      signal.throwIfAborted();
      return value;
    };
    return {
      check: () => signal.throwIfAborted(),
      body: response.body,
      status: response.status,
      headers: response.headers,
      json: () => consume("json"),
      blob: () => consume("blob"),
    };
  }

  // Wait until the next poll or until the activity entry is discarded.
  function delay(milliseconds, signal) {
    return new Promise((resolve, reject) => {
      signal.throwIfAborted();
      const timer = setTimeout(() => {
        signal.removeEventListener("abort", aborted);
        resolve();
      }, milliseconds);

      // aborted rejects the delay immediately when either owning scope ends.
      function aborted() {
        clearTimeout(timer);
        reject(signal.reason);
      }
      signal.addEventListener("abort", aborted, { once: true });
    });
  }

  async function browserSession(method, data) {
    // Logout must finish even as the local session is discarded.
    const signal = method === "DELETE" ? undefined : session.signal;
    const response = await fetcher("/api/v1/auth/session", {
      signal,
      method, mode: "same-origin",
      headers: {
        "X-NeoDSE-Browser": "1",
        "X-NeoDSE-CSRF": csrf,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(data),
    });
    signal?.throwIfAborted();
    if (response.status === 204 || (method === "DELETE" && response.status === 401)) return;
    const result = await response.json();
    signal?.throwIfAborted();
    if (!response.ok) throw Object.assign(new Error(result.message || "Sign-in failed"), { status: response.status });
    return result;
  }

  return {
    request, selected, setSession, resetTenant, resetTarget, delay, browserSession,
    get selection() { return target.signal; },
    get tenant() { return tenant.signal; },
  };
}

// isCancelled identifies expected AbortController cancellation failures.
export const isCancelled = (error) => error?.name === "AbortError";
