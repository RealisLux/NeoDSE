// File purpose: Manages global identities, tenants and tenant-specific permissions.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

import { displayLabel, displayLabels } from "./display.js";
import { createCompliancePanel, showCompliance } from "./playlists.js";
import { displayConfiguration } from "./settings.js";
import { isCancelled } from "./api.js";

export const operatorRoles = ["viewer", "content_manager", "alert_operator", "cec_manager", "system_operator", "schedule_manager", "support"];
const roleNames = ["tenant_admin", ...operatorRoles];

function element(tag, text = "", className = "") {
  const node = document.createElement(tag);
  node.className = className;
  node.textContent = text;
  return node;
}

function identifier(label, value) {
  const details = element("details");
  details.append(element("summary", label), element("code", value));
  return details;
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

// datetime-local uses the browser's wall clock. Use the offset on the expiry date.
function localMinute(date) {
  return new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}

// Keep issued tokens out of persistent views, notifications and browser storage.
function revealSecret(root, token, setup, done) {
  const dialog = element("dialog", "", "admin-secret");
  const field = element("input", "", "field");
  field.readOnly = true;
  field.value = token;
  field.setAttribute("aria-label", setup ? "Temporary password" : "New bearer token");
  dialog.append(element("h2", setup ? "Temporary password" : "Save this token now"),
    element("p", setup ? "Share this temporary password securely. Sign in within 30 minutes to choose a permanent password." : "This is the only time the token will be shown."), field,
    button("Copy", async () => {
      try { await navigator.clipboard.writeText(field.value); }
      catch { field.focus(); field.select(); }
    }), button("Done", () => dialog.close()));
  dialog.addEventListener("close", () => {
    field.value = "";
    dialog.remove();
    done();
  }, { once: true });
  root.append(dialog);
  dialog.showModal();
  field.select();
}

export async function showAdministration(root, view, tenant, accountID, controllerAdmin, api, signal, reload, notify, refreshFleet) {
  const localEnabled = Boolean(document.querySelector('#provider option[value="local"]'));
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
      if (result.token || result.temporary_password) {
        revealSecret(root, result.token || result.temporary_password, Boolean(result.temporary_password), () => {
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
        const [displays, groups] = await Promise.all([read(base + "/inventory"), read(base + "/groups")]);
        signal.throwIfAborted();
        const review = element("form", "", "admin-editor");
        review.append(element("strong", `${pending.hostname} · ${pending.version}`),
          element("p", `Check the hostname and agent version on the display. Code expires at ${new Date(pending.expires_at * 1000).toLocaleTimeString()}.`));
        const label = element("label", "Destination", "form-label");
        const target = element("select", "", "field");
        target.append(new Option("New display", ""));
        const labels = displayLabels(displays);
        for (const [id, label] of labels) target.append(new Option("Replace " + label, id));
        label.append(target);
        review.append(label);
        const groupLabel = element("label", "Display group", "form-label");
        const group = element("select", "", "field");
        group.add(new Option("Ungrouped", ""));
        for (const g of groups) group.add(new Option(g.name, g.id));
        groupLabel.append(group);
        review.append(groupLabel);
        const name = input(review, "Friendly name (optional)", pending.friendly_name);
        name.maxLength = 32;
        target.addEventListener("change", () => {
          group.disabled = Boolean(target.value);
          groupLabel.classList.toggle("hidden", group.disabled);
          name.value = displays.find((item) => item.agent_id === target.value)?.friendly_name || pending.friendly_name || "";
        });
        review.append(element("button", "Approve enrollment", "button"), button("Use another code", enrollment));
        form.replaceWith(review);
        review.addEventListener("submit", async (submit) => {
          submit.preventDefault();
          if (panel.inert) return;
          if (target.value && !confirm(`Replace display ${labels.get(target.value)} in ${tenant.name}? The old device will lose access. Its display ID, content and schedules will be kept.`)) return;
          panel.inert = true;
          try {
            const result = await post("approve", {
              ...(!target.value && group.value ? { group_id: group.value,
                group_revision: groups.find((g) => g.id === group.value).revision } : {}),
              code, request_id: pending.request_id, friendly_name: name.value.trim(), replace_agent_id: target.value,
            });
            signal.throwIfAborted();
            panel.replaceChildren(element("h2", `Enrolled in ${tenant.name}`),
              element("p", displayLabel({ ...result, hostname: pending.hostname })),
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

  const tenantAdmin = tenant?.capabilities.includes("tenant_admin");

  function roleFields(form, names, roles, self) {
    const fields = names.map((role) => {
      const field = input(form, role.replaceAll("_", " "), roles.includes(role), true);
      field.disabled = role === "tenant_admin" ? !controllerAdmin : !(self ? controllerAdmin : tenantAdmin);
      return field;
    });
    return {
      read: () => names.filter((_, i) => fields[i].checked),
      disabled: fields.every((field) => field.disabled),
    };
  }

  function permissions(account, roles) {
    const self = account.id === accountID;
    const row = element("form", "", "admin-row permissions-row");
    row.setAttribute("aria-label", account.name);
    const label = element("div");
    label.append(element("strong", account.name + (self ? " (you)" : "")));
    row.append(label);
    const fields = roleFields(row, roleNames, roles, self);
    const apply = element("button", "Save", "button primary");
    apply.disabled = fields.disabled;
    row.append(apply);
    row.addEventListener("submit", (event) => {
      event.preventDefault();
      if (apply.disabled) return;
      const granted = fields.read();
      const path = members + "/" + account.id;
      if (granted.length) save(path, "PUT", { roles: granted });
      else if (confirm("Revoke " + account.name + "’s access to " + tenant.name + "?"))
        save(path, "DELETE");
    });
    panel.append(row);
  }

  function addMember(grants) {
    const form = element("form", "", "admin-editor");
    const dialog = element("dialog", "", "admin-secret");
    form.append(element("h2", "Add member"), element("p", "Ask the controller administrator for the ID of a local user or API service account. Directory access follows group mappings."));
    const id = input(form, "Account ID", "");
    id.required = true;
    id.pattern = "[0-9a-f]{32}";
    const fields = roleFields(form, operatorRoles, [], false);
    form.append(element("button", "Add member", "button primary"));
    form.onsubmit = (event) => {
      event.preventDefault();
      const selected = fields.read();
      if (!selected.length) return notify("Select at least one functional role.", true);
      if (grants.has(id.value) || id.value === accountID) return notify("This account is already listed.", true);
      save(members + "/" + id.value, "PUT", { roles: selected });
    };
    form.append(button("Cancel", () => dialog.close()));
    dialog.append(form);
    panel.append(button("Add member", () => dialog.showModal()), dialog);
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
    let administrator, disabled, expires, local;
    const originalExpiry = record.expires_at ? localMinute(new Date(record.expires_at)) : "";
    if (editingAccounts) {
      if (!record.id) {
        local = element("select", "", "field");
        if (localEnabled) local.add(new Option("Local user", "local"));
        local.add(new Option("API service account", "api"));
        const label = element("label", "Account type", "form-label");
        label.append(local);
        form.append(label);
      }
      const noExpiry = input(form, "No expiry", !originalExpiry, true);
      expires = input(form, "Account expiry (local time)", originalExpiry);
      expires.type = "datetime-local";
      expires.required = true;
      noExpiry.disabled = record.id === accountID;
      const updateExpiry = () => {
        expires.disabled = noExpiry.disabled || noExpiry.checked;
        if (noExpiry.checked) expires.value = "";
        else if (!expires.value) expires.value = originalExpiry;
      };
      noExpiry.onchange = updateExpiry;
      if (local) {
        local.onchange = () => {
          noExpiry.checked = local.value === "local";
          expires.value = noExpiry.checked ? "" : localMinute(new Date(Date.now() + 90 * 86400000));
          updateExpiry();
        };
        local.onchange();
      } else updateExpiry();
      administrator = input(form, "Controller admin", record.global_roles?.includes("controller_admin"), true);
      disabled = input(form, "Disabled", record.disabled, true);
      disabled.disabled = administrator.disabled = record.id === accountID;
    }
    const actions = element("div", "", "form-row");
    actions.append(element("button", "Save", "button primary"), button("Cancel", reload));
    form.append(actions);
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      const data = { name: name.value, description: description.value };
      if (editingAccounts) {
        if (administrator.checked && !record.global_roles?.includes("controller_admin") &&
            !confirm("Grant controller administration? Existing tenant roles will be preserved.")) return;
        data.global_roles = administrator.checked ? ["controller_admin"] : [];
        if (local) data.local = local.value === "local";
        data.disabled = disabled.checked;
        data.expires_at = null;
        if (!(record.local || data.local) && !expires.value) data.no_expiry = true;
        if (expires.value) {
          // Preserve the exact instant, including seconds, on unrelated edits.
          const unchanged = expires.value === originalExpiry;
          const expiry = new Date(unchanged ? record.expires_at : expires.value);
          if (!Number.isFinite(expiry.getTime()) || localMinute(expiry) !== expires.value)
            return notify("Choose a valid local date and time.", true);
          if (expiry.getTime() <= Date.now())
            return notify("Choose a future expiry or clear the field.", true);
          data.expires_at = unchanged ? record.expires_at : expiry.toISOString();
        }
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
      ? (record.local ? "Local user" : "API service account") + (record.global_roles?.includes("controller_admin") ? " · Controller admin" : "") + (record.disabled ? " · Disabled" : "")
      : `${record.agent_count} displays`;
    info.append(element("strong", record.name), element("p", status), identifier(editingAccounts ? "Account ID" : "Tenant ID", record.id));
    if (editingAccounts && !record.local)
      info.append(element("p", record.expires_at ? "Token expires " + new Date(record.expires_at).toLocaleString() : "Token has no expiry"));
    if (record.description) info.append(element("p", record.description));
    row.append(info, button("Edit", () => editor(record)));
    if (editingAccounts) {
      if (record.local && localEnabled) row.append(button("Reset password", () => {
        if (confirm(`End all sessions for ${record.name} and issue a temporary password?`)) save(`${path}/reset-password`, "POST");
      }));
      else if (!record.local) row.append(button("Rotate token", () => {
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
    if (view === "groups") {
      const base = tenants + "/" + tenant.id;
      const [groups, displays] = await Promise.all([read(base + "/groups"), read(base + "/inventory")]);
      signal.throwIfAborted();
      const labels = displayLabels(displays);
      const owners = new Map(groups.flatMap((g) => g.members.map((id) => [id, g])));
      const path = (g) => base + "/groups" + (g.id ? "/" + g.id + "?revision=" + g.revision : "");
      function editGroup(g = {members: []}) {
        const form = element("form", "", "admin-editor");
        form.append(element("h2", g.id ? "Edit display group" : "Create display group"));
        const name = input(form, "Group name", g.name);
        name.required = true;
        name.maxLength = 128;
        form.append(element("p", "New members receive the saved playlist and weekly schedule. Removed members keep their current settings."));
        const fields = displays.map((d) => {
          const owner = owners.get(d.agent_id);
          const label = [labels.get(d.agent_id), owner?.name].filter(Boolean).join(" · ");
          return [d.agent_id, input(form, label, g.members.includes(d.agent_id), true)];
        });
        form.append(element("button", "Save group", "button primary"), button("Cancel", reload));
        form.onsubmit = (event) => {
          event.preventDefault();
          const members = fields.filter(([, field]) => field.checked).map(([id]) => id);
          const from = Object.fromEntries(members.filter((id) => owners.has(id) && !g.members.includes(id))
            .map((id) => [id, owners.get(id).id]));
          if (Object.keys(from).length && !confirm("Move " + Object.keys(from).length + " displays from their current groups?")) return;
          save(path(g), g.id ? "PUT" : "POST", { name: name.value.trim(), members, from });
        };
        panel.replaceChildren(form);
        name.focus();
      }
      panel.append(button("Create group", () => editGroup()));
      for (const g of groups) {
        const row = element("div", "", "admin-row");
        const info = element("div");
        info.append(element("strong", g.name), element("p", g.members.length + " displays"));
        // Tenant administrators may inspect compliance without permission to edit content.
        const compliance = createCompliancePanel();
        const check = button("Check playlist", async () => {
          check.disabled = true;
          try {
            const state = await read(base + "/groups/" + g.id + "/state?revision=" + g.revision);
            signal.throwIfAborted();
            showCompliance(compliance, state.playlist_compliance, id => labels.get(id) || id);
            compliance.open = true;
          } catch (error) {
            showCompliance(compliance);
            report(error);
          } finally {
            check.disabled = false;
          }
        });
        row.append(info, check, button("Edit members", () => editGroup(g)), button("Delete", () => {
          if (confirm("Delete " + g.name + "? Displays keep their current settings.")) save(path(g), "DELETE");
        }));
        panel.append(row, compliance);
      }
      return;
    }
    if (view === "permissions") {
      if (!tenant) {
        panel.append(element("p", "Choose a tenant in the navigation menu to assign permissions."));
        return;
      }
      panel.append(element("h2", tenant.name),
        element("p", controllerAdmin
          ? "Assign tenant admins and your own roles. Managing other accounts’ functional roles requires tenant admin access."
          : "Assign functional roles to other accounts. A controller admin manages tenant admin access."));
      if (document.querySelector('#provider option[value="ldap"]'))
        panel.append(element("p", "Directory access comes from group mappings in server.yaml. This list shows local and API accounts."));
      const [users, grants] = await Promise.all([controllerAdmin ? read(accounts) : null, read(members)]);
      signal.throwIfAborted();
      const assignments = new Map(grants.map((entry) => [entry.account_id, entry.roles]));
      if (!controllerAdmin) addMember(assignments);
      const people = users || grants.map((entry) => ({ id: entry.account_id, name: entry.name }));
      for (const user of people) permissions(user, assignments.get(user.id) || []);
    } else if (view === "inventory") {
      const displays = await read(tenants + "/" + tenant.id + "/inventory");
      signal.throwIfAborted();
      panel.append(element("h2", tenant.name));
      if (!displays.length) panel.append(element("p", "No displays enrolled."));
      const labels = displayLabels(displays);
      for (const display of displays) {
        const row = element("div", "", "admin-row");
        const info = element("div");
        const label = labels.get(display.agent_id);
        info.append(element("strong", label), element("p", display.version),
          identifier("Display ID", display.agent_id));
        row.append(info, button("Remove display", () => {
          if (confirm("Remove " + label + " from " + tenant.name + "? This revokes its key and deletes its content, settings and schedules."))
            save(tenants + "/" + tenant.id + "/agents/" + encodeURIComponent(display.agent_id), "DELETE");
        }));
        panel.append(row);
      }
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
