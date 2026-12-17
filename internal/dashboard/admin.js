// File purpose: Manages global identities, tenants and tenant-specific permissions.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

import { displayConfiguration } from "./settings.js";
import { isCancelled } from "./api.js";

const roleNames = ["viewer", "content_manager", "alert_operator", "cec_manager", "system_operator"];

function element(tag, text = "", className = "") {
  const node = document.createElement(tag);
  node.className = className;
  node.textContent = text;
  return node;
}

function button(title, action) {
  const node = element("button", title, "button");
  node.type = "button";
  node.addEventListener("click", action);
  return node;
}

function input(form, title, value, checkbox = false) {
  const label = element("label", title, checkbox ? "admin-check" : "form-label");
  const field = element("input");
  if (checkbox) {
    field.type = "checkbox";
    field.checked = Boolean(value);
    label.prepend(field);
  } else {
    field.className = "field";
    field.value = value || "";
    label.append(field);
  }
  form.append(label);
  return field;
}

// Keep issued tokens out of persistent views, notifications and browser storage.
function revealSecret(root, token, done) {
  const dialog = element("dialog", "", "admin-secret");
  const field = element("input", "", "field");
  field.readOnly = true;
  field.value = token;
  field.setAttribute("aria-label", "New bearer token");
  dialog.append(element("h2", "Save this token now"),
    element("p", "This is the only time the token will be shown."), field,
    button("Done", () => dialog.close()));
  dialog.addEventListener("close", () => {
    field.value = "";
    dialog.remove();
    done();
  }, { once: true });
  root.append(dialog);
  dialog.showModal();
  field.select();
}

export async function showAdministration(root, view, tenant, accountID, api, signal, reload, notify, refreshFleet) {
  const accounts = "/api/v1/service-accounts";
  const tenants = "/api/v1/tenants";
  const members = tenant && `${tenants}/${tenant.id}/members`;
  const read = async (path) => (await api(path, { signal })).json();
  const panel = element("div", "", "panel stack-body admin-panel");
  root.append(panel);
  const report = (error) => {
    if (!isCancelled(error) && !signal.aborted) notify(error.message, true);
  };

  async function save(path, method, data, refresh = true) {
    if (panel.inert) return;
    panel.inert = true;
    try {
      const response = await api(path, { method, signal, body: JSON.stringify(data) });
      const result = response.status === 204 ? {} : await response.json();
      signal.throwIfAborted();
      if (result.token) {
        revealSecret(root, result.token, () => {
          if (!signal.aborted) reload();
        });
      } else {
        notify("Changes saved");
        if (refresh) await reload();
      }
    } catch (error) {
      report(error);
    } finally {
      panel.inert = false;
    }
  }

  function enrollment() {
    if (!tenant) {
      panel.append(element("p", "Choose a tenant in the navigation menu to enroll a display."));
      return;
    }
    const base = `${tenants}/${tenant.id}`;
    const post = async (step, body) => (await api(`${base}/pairings/${step}`, {
      method: "POST", signal, body: JSON.stringify(body),
    })).json();
    const form = element("form", "", "admin-editor");
    form.autocomplete = "off";
    const codeField = input(form, "Code shown on the display");
    codeField.required = true;
    codeField.placeholder = "K7MP-4XRT";
    codeField.maxLength = 9;
    codeField.spellcheck = false;
    form.append(element("button", "Review display", "button"));
    panel.replaceChildren(element("h2", `Enroll in ${tenant.name}`), form);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (panel.inert) return;
      panel.inert = true;
      const code = codeField.value.trim();
      try {
        const pending = await post("preview", { code });
        const displays = await read(`${base}/agents`);
        signal.throwIfAborted();
        const review = element("form", "", "admin-editor");
        review.append(element("strong", `${pending.hostname} · ${pending.version}`),
          element("p", `Check the hostname and agent version on the display. Code expires at ${new Date(pending.expires_at * 1000).toLocaleTimeString()}.`));
        const label = element("label", "Destination", "form-label");
        const target = element("select", "", "field");
        target.append(new Option("New display", ""));
        for (const item of displays) {
          const description = [item.friendly_name, item.hostname, item.agent_id].filter(Boolean).join(" · ");
          target.append(new Option(`Replace ${description}`, item.agent_id));
        }
        label.append(target);
        review.append(label);
        const name = input(review, "Friendly name (optional)", pending.friendly_name);
        name.maxLength = 32;
        target.addEventListener("change", () => {
          name.value = displays.find((item) => item.agent_id === target.value)?.friendly_name || pending.friendly_name || "";
        });
        review.append(element("button", "Approve enrollment", "button"), button("Use another code", enrollment));
        form.replaceWith(review);
        review.addEventListener("submit", async (submit) => {
          submit.preventDefault();
          if (panel.inert) return;
          if (target.value && !confirm(`Replace display ${target.value} in ${tenant.name}? The old device will lose access. Its display ID, content and schedules will be kept.`)) return;
          panel.inert = true;
          try {
            const result = await post("approve", {
              code, request_id: pending.request_id, friendly_name: name.value.trim(), replace_agent_id: target.value,
            });
            signal.throwIfAborted();
            panel.replaceChildren(element("h2", `Enrolled in ${tenant.name}`),
              element("p", `${result.friendly_name || pending.hostname} · ID ${result.agent_id}`),
              button("Enroll another display", enrollment));
            await refreshFleet();
          } catch (error) {
            report(error);
          } finally {
            panel.inert = false;
          }
        });
      } catch (error) {
        report(error);
      } finally {
        panel.inert = false;
      }
    });
  }

  function permissions(account, roles) {
    const row = element("form", "", "admin-row");
    row.setAttribute("aria-label", account.name);
    row.append(element("strong", account.name));
    const fields = roleNames.map((role) => input(row, role.replaceAll("_", " "), roles.includes(role), true));
    const apply = element("button", "Save", "button primary");
    row.append(apply);
    row.addEventListener("submit", (event) => {
      event.preventDefault();
      const granted = roleNames.filter((_, i) => fields[i].checked);
      const path = `${members}/${account.id}`;
      if (granted.length) save(path, "PUT", { roles: granted }, false);
      else if (confirm(`Revoke ${account.name}’s access to ${tenant.name}?`))
        save(path, "DELETE", undefined, false);
    });
    panel.append(row);
  }

  const editingAccounts = view === "accounts";
  const base = editingAccounts ? accounts : tenants;
  const kind = editingAccounts ? "account" : "tenant";

  function editor(record = {}) {
    const form = element("form", "", "admin-editor");
    const path = record.id ? `${base}/${record.id}` : base;
    form.append(element("h2", `${record.id ? "Edit" : "Create"} ${kind}`));
    const name = input(form, "Name", record.name);
    name.required = true;
    name.maxLength = 128;
    const description = input(form, "Description", record.description);
    description.maxLength = 1024;
    let administrator, disabled, expires;
    if (editingAccounts) {
      expires = input(form, "Expiry (optional, RFC 3339)", record.expires_at);
      expires.placeholder = "2030-01-01T00:00:00Z";
      administrator = input(form, "Global administrator", record.is_administrator, true);
      disabled = input(form, "Disabled", record.disabled, true);
      expires.disabled = disabled.disabled = administrator.disabled = record.id === accountID;
    }
    const actions = element("div", "", "form-row");
    actions.append(element("button", "Save", "button primary"), button("Cancel", reload));
    form.append(actions);
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      const data = { name: name.value, description: description.value };
      if (editingAccounts) {
        if (administrator.checked && !record.is_administrator &&
            !confirm("Grant global administration across all tenants? This clears existing tenant assignments.")) return;
        data.is_administrator = administrator.checked;
        data.disabled = disabled.checked;
        data.expires_at = expires.value.trim() || null;
      }
      save(path, record.id ? "PUT" : "POST", data);
    });
    panel.replaceChildren(form);
    name.focus();
  }

  function recordRow(record) {
    const path = `${base}/${record.id}`;
    const row = element("div", "", "admin-row");
    const info = element("div");
    const status = editingAccounts
      ? (record.is_administrator ? "Global administrator" : "Account") + (record.disabled ? " · Disabled" : "")
      : `${record.agent_count} displays`;
    info.append(element("strong", record.name), element("p", status), element("code", record.id));
    if (record.description) info.append(element("p", record.description));
    row.append(info, button("Edit", () => editor(record)));
    if (editingAccounts) {
      row.append(button("Rotate token", () => {
        if (confirm(`Invalidate the current token for ${record.name}?`)) save(`${path}/rotate-token`, "POST");
      }));
    }
    if (!editingAccounts || accountID !== record.id) {
      row.append(button("Delete", () => {
        if (confirm(`Delete ${kind} ${record.name} and its assignments?`)) save(path, "DELETE");
      }));
    }
    panel.append(row);
  }

  try {
    if (view === "settings" || view === "sounds") {
      if (!tenant) {
        panel.append(element("p", "Choose a tenant in the navigation menu to manage display settings."));
        return;
      }
      await displayConfiguration({ panel, view, tenant, api, read, signal, report, notify, refreshFleet, element, button, input });
      return;
    }
    if (view === "enrollment") return enrollment();
    if (view === "permissions") {
      if (!tenant) {
        panel.append(element("p", "Choose a tenant in the navigation menu to assign permissions."));
        return;
      }
      panel.append(element("h2", tenant.name),
        element("p", "Every role includes viewing. Clear all roles to revoke access. Global administrators already have full access."));
      const [users, grants] = await Promise.all([read(accounts), read(members)]);
      signal.throwIfAborted();
      const assignments = new Map(grants.map((entry) => [entry.account_id, entry.roles]));
      const operators = users.filter((user) => !user.is_administrator);
      if (!operators.length) panel.append(element("p", "Create an operator account to assign tenant roles."));
      for (const user of operators) permissions(user, assignments.get(user.id) || []);
    } else {
      const records = await read(base);
      signal.throwIfAborted();
      panel.append(button(`Create ${kind}`, () => editor()));
      records.forEach(recordRow);
    }
  } catch (error) {
    report(error);
  }
}
