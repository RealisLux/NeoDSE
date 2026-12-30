#!/usr/bin/env python3
# File purpose: Rebuilds the API route map from the server's registered methods and capabilities.
# Copyright (c) 2026 RealisLux
# SPDX-License-Identifier: MIT
# Project: https://github.com/RealisLux/NeoDSE

"""Render neodse-api-routes.svg; fail if the route registry outgrows the map."""

from html import escape
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent.parent
PREFIX = "/api/v1"
COLORS = {
    "Targets": "#1d4ed8", "Support": "#92400e", "Scope": "#365314", "GroupState": "#365314",
    "Groups": "#4338ca", "Identity": "#036982", "View": "#2563eb", "Content": "#15803d", "Alert": "#7c3aed",
    "CEC": "#c2410c", "System": "#be123c", "Controller": "#475569",
    "Tenant": "#0f766e", "Members": "#854d0e", "Schedules": "#a21caf",
}

# Show the access requirement on every row so readers need not match colors.
ACCESS = {
    "Identity": "authenticated account", "Targets": "any functional role",
    "Groups": "tenant admin or functional role", "Scope": "content or schedule manager",
    "GroupState": "tenant admin, content manager or schedule manager",
    "Members": "controller or tenant admin", "Controller": "controller_admin",
    "Tenant": "tenant_admin", "View": "viewer", "Support": "support",
    "Content": "content_manager", "Schedules": "schedule_manager",
    "Alert": "alert_operator", "CEC": "cec_manager", "System": "system_operator",
}


ICONS = {
    'monitor': '<rect x="0" y="0" width="37" height="25" rx="2" fill="none" stroke="currentColor" stroke-width="4" /><path d="M18 25V33M10 34H27" fill="none" stroke="currentColor" stroke-width="4" stroke-linejoin="round" stroke-linecap="round" />',
    'content': '<path d="M4 0H26L38 12V38H4Z" fill="currentColor" stroke="currentColor" stroke-width="2" stroke-linejoin="round" stroke-linecap="round" /><path d="M26 0V12H38" fill="none" stroke="#ffffff" stroke-width="2" stroke-linejoin="round" stroke-linecap="round" /><path d="M14 15L27 23L14 31Z" fill="#ffffff" stroke="#ffffff" stroke-width="1" stroke-linejoin="round" stroke-linecap="round" />',
    'calendar': '<rect x="1" y="3" width="36" height="31" rx="3" fill="none" stroke="currentColor" stroke-width="3" /><path d="M1 12H37M10 0V7M28 0V7" fill="none" stroke="currentColor" stroke-width="3" stroke-linejoin="round" stroke-linecap="round" /><rect x="8" y="17" width="4" height="4" rx="0" fill="currentColor" stroke="none" stroke-width="2" /><rect x="17" y="17" width="4" height="4" rx="0" fill="currentColor" stroke="none" stroke-width="2" /><rect x="26" y="17" width="4" height="4" rx="0" fill="currentColor" stroke="none" stroke-width="2" /><rect x="8" y="26" width="4" height="4" rx="0" fill="currentColor" stroke="none" stroke-width="2" /><rect x="17" y="26" width="4" height="4" rx="0" fill="currentColor" stroke="none" stroke-width="2" /><rect x="26" y="26" width="4" height="4" rx="0" fill="currentColor" stroke="none" stroke-width="2" />',
    'gear': '<polygon points="37.00,20.00 41.83,22.61 41.32,25.18 40.48,27.65 39.32,30.00 33.90,29.13 32.61,30.61 34.18,35.87 32.00,37.32 29.65,38.48 27.18,39.32 23.96,34.87 22.00,35.00 19.39,39.83 16.82,39.32 14.35,38.48 12.00,37.32 12.87,31.90 11.39,30.61 6.13,32.18 4.68,30.00 3.52,27.65 2.68,25.18 7.13,21.96 7.00,20.00 2.17,17.39 2.68,14.82 3.52,12.35 4.68,10.00 10.10,10.87 11.39,9.39 9.82,4.13 12.00,2.68 14.35,1.52 16.82,0.68 20.04,5.13 22.00,5.00 24.61,0.17 27.18,0.68 29.65,1.52 32.00,2.68 31.13,8.10 32.61,9.39 37.87,7.82 39.32,10.00 40.48,12.35 41.32,14.82 36.87,18.04" fill="currentColor" /><circle cx="22" cy="20" r="7" fill="white" />',
    'broadcast': '<circle cx="20" cy="20" r="5" fill="currentColor" /><path d="M11 8Q0 20 11 32M29 8Q40 20 29 32M5 2Q-12 20 5 38M35 2Q52 20 35 38" fill="none" stroke="currentColor" stroke-width="3" stroke-linejoin="round" stroke-linecap="round" />',
    'accounts': '<circle cx="20" cy="8" r="7" fill="currentColor" /><rect x="13" y="18" width="14" height="17" rx="4" fill="currentColor" stroke="none" stroke-width="2" /><circle cx="3" cy="14" r="5" fill="currentColor" /><rect x="-2" y="22" width="10" height="17" rx="4" fill="currentColor" stroke="none" stroke-width="2" /><circle cx="37" cy="14" r="5" fill="currentColor" /><rect x="32" y="22" width="10" height="17" rx="4" fill="currentColor" stroke="none" stroke-width="2" />',
    'document': '<rect x="3" y="0" width="31" height="39" rx="3" fill="none" stroke="currentColor" stroke-width="3" /><path d="M11 10H26M11 18H26M11 26H26" fill="none" stroke="currentColor" stroke-width="3" stroke-linejoin="round" stroke-linecap="round" />',
    'shield': '<path d="M20 0L38 7V21Q34 34 20 40Q6 34 2 21V7Z" fill="none" stroke="currentColor" stroke-width="4" stroke-linejoin="round" stroke-linecap="round" /><path d="M11 19L18 26L29 13" fill="none" stroke="currentColor" stroke-width="4" stroke-linejoin="round" stroke-linecap="round" />',
    'dispatch': '<path d="M0 19L40 0L29 39L19 27L12 34L13 24Z" fill="currentColor" stroke="currentColor" stroke-width="2" stroke-linejoin="round" stroke-linecap="round" /><path d="M13 24L34 6" fill="none" stroke="#ffffff" stroke-width="2" stroke-linejoin="round" stroke-linecap="round" />',
    'results': '<rect x="0" y="24" width="8" height="14" rx="2" fill="currentColor" stroke="none" stroke-width="2" /><rect x="13" y="13" width="8" height="25" rx="2" fill="currentColor" stroke="none" stroke-width="2" /><rect x="26" y="1" width="8" height="37" rx="2" fill="currentColor" stroke="none" stroke-width="2" />',
    'alert': '<path d="M5 29h30l-4-6V14a11 11 0 0 0-22 0v9Zm10 6a5 5 0 0 0 10 0M20 0v3" fill="none" stroke="currentColor" stroke-width="3" stroke-linejoin="round" stroke-linecap="round"/>',
}


def registered_routes():
    """Read each method and its authorization capability from the Go registry."""
    source = (ROOT / "internal/server/routes.go").read_text()
    routes = {}
    explicit, shared = source.split("actions := map[string]apiMethods{")
    actions, scopes = shared.split("for _, prefix := range []string{")
    prefixes = re.findall(r'"(/[^"]+)"', scopes.split("} {", 1)[0])
    for block, roots in [(explicit, [""]), (actions, prefixes)]:
        for path, entries in re.findall(r'"(/[^"]+)":\s*\{((?:[^{}]|\{[^{}]*\})+)\}', block):
            for method, cap in re.findall(r'"([A-Z]+)":\s*\{cap(\w+),', entries):
                for root in roots:
                    key = method, root + path
                    if key in routes:
                        raise ValueError(f"Duplicate route: {key}")
                    routes[key] = cap
    if not routes:
        raise ValueError("No API registrations found")
    return routes


def text(x, y, value, size=17, color="#0f172a", weight=400, mono=False, anchor="start"):
    """Build an escaped label with consistent typography."""
    family = "DejaVu Sans Mono, monospace" if mono else "DejaVu Sans, Arial, sans-serif"
    return (f'<text x="{x}" y="{y}" font-family="{family}" font-size="{size}" '
            f'fill="{color}" font-weight="{weight}" text-anchor="{anchor}">'
            f'{escape(value)}</text>')


def rect(x, y, width, height, fill, stroke="none", radius=14):
    """Build a rounded card or method pill."""
    return (f'<rect x="{x}" y="{y}" width="{width}" height="{height}" '
            f'rx="{radius}" fill="{fill}" stroke="{stroke}" stroke-width="2"/>')


def icon(name, x, y, color, scale=0.7):
    """Place one of the route map's original icons at a consistent size."""
    return (f'<use href="#icon-{name}" transform="translate({x} {y}) scale({scale})" '
            f'color="{color}" aria-hidden="true"/>')


def render():
    """Render the control routes, browser session methods and public liveness check."""
    routes = registered_routes()
    seen = set()
    out = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="2400" height="2820" '
        'viewBox="0 0 2400 2820" role="img" aria-labelledby="api-title api-desc">',
        '<title id="api-title">NeoDSE API routes and request flow</title>',
        '<desc id="api-desc">All control API methods grouped by capability, including '
        'screen borders, serial peripherals and supported broadcasts. The request flow '
        'shows API and dashboard authentication, tenant role and ownership checks and asynchronous results. '
        'Public process liveness is separate from authenticated readiness.</desc>',
        '<defs>' + ''.join(f'<g id="icon-{name}">{markup}</g>'
                          for name, markup in ICONS.items()) + '</defs>',
        rect(0, 0, 2400, 2820, "#ffffff", radius=0),
        text(24, 65, "NeoDSE API routes and request flow", 52, weight=700),
        text(26, 103, "Find a method and its required access in the side columns. The center follows a display command from request to result.", 21, "#475569"),
    ]

    def card(x, y, title, subtitle, capability, rows):
        color = COLORS[capability]
        height = 66 + 46 * len(rows)
        heading_icon = {
            "SESSION AND MONITORING": "monitor", "CONTENT CONTROL": "content",
            "SCHEDULING": "calendar", "ADMINISTRATION": "accounts",
            "DEVICE AND HOST CONTROL": "gear", "ALERTS AND PERIPHERALS": "alert",
            "DISPLAY GROUPS": "monitor", "BROADCAST": "broadcast", "TENANTS": "accounts", "ENROLLMENT": "monitor", "DISPLAY SETTINGS": "gear",
        }[title]
        out.extend((rect(x, y, 880, height, "#f8fafc", color),
                    icon(heading_icon, x + 20, y + 11, color),
                    text(x + 62, y + 32, title, 24, color, 700),
                    text(x + 20, y + 54, subtitle, 15, "#475569")))
        for index, (method, path, description) in enumerate(rows):
            key = method, path
            if key in seen or key not in routes:
                raise ValueError(f"Duplicate or unregistered route: {key}")
            seen.add(key)
            row_y = y + 66 + 46 * index
            role_color = COLORS[routes[key]]
            out.extend((
                f'<g data-method="{method}" data-path="{escape(PREFIX + path, quote=True)}">',
                rect(x + 12, row_y, 856, 44, "#f1f5f9" if index % 2 == 0 else "#ffffff", radius=7),
                rect(x + 20, row_y + 4, 88, 31, role_color, radius=7),
                text(x + 64, row_y + 26, method, 16, "#ffffff", 700, anchor="middle"),
                text(x + 124, row_y + 17, path, 16, weight=600, mono=True),
                text(x + 124, row_y + 36, description, 14, "#475569"),
                # Align the longer group-state role list with the shorter description.
                text(x + 854, row_y + (36 if routes[key] == "GroupState" else 27),
                     ACCESS[routes[key]], 15, role_color, 600, anchor="end"),
                '</g>',
            ))
        return y + height + 18

    tenant = "/tenants/{tenantId}"
    agent = tenant + "/agents/{agentId}"
    broadcast = tenant + "/agents/broadcast"
    account = "/service-accounts"
    y = card(24, 130, "SESSION AND MONITORING", "Sign in to discover tenants · Each operational route requires one tenant ID", "View", [
        ("GET", "/session", "Global account ID and explicit global and tenant roles"),
        ("GET", tenant + "/agents", "List displays in the selected tenant"),
        ("GET", agent, "Last reported agent status and authentication state"),
        ("GET", agent + "/state", "Saved playlist and revision"),
        ("GET", agent + "/display/status", "Last reported HDMI-CEC display status"),
        ("GET", agent + "/display/stream", "Read-only live preview, one viewer per display"),
        ("GET", tenant + "/system/status", "Controller database readiness"),
        ("GET", tenant + "/events/{eventId}", "Durable delivery outcomes and receipts for one tenant"),
    ])
    y = card(24, y, "CONTENT CONTROL", "content_manager · Individual displays", "Content", [
        ("PUT", agent + "/playlist", "Replace pages, durations, web permissions and clock overlay"),
        ("DELETE", agent + "/playlist", "Clear the saved playlist and restore the waiting screen"),
        ("POST", agent + "/playlist/sync", "Update saved playlist timing"),
        ("POST", agent + "/playlist/reload", "Reload active pages without changing playback timing"),
        ("POST", agent + "/proxy/revoke", "Revoke proxy access · 202 or 204 without an event"),
    ])
    y = card(24, y, "SCHEDULING", "schedule_manager · Read and edit weekly power schedules", "Schedules", [
        ("GET", agent + "/schedule", "Read the optional weekly screen-power schedule"),
        ("PUT", agent + "/schedule", "Create or replace the weekly schedule"),
        ("DELETE", agent + "/schedule", "Delete the weekly schedule"),
    ])
    left = card(24, y, "TENANTS", "controller_admin manages tenants · Both admin roles can inspect assignments", "Controller", [
        ("GET", "/tenants", "List accessible tenants and caller roles"),
        ("POST", "/tenants", "Create an empty tenant"),
        ("GET", tenant, "Read one accessible tenant"),
        ("PUT", tenant, "Update the tenant name and description"),
        ("DELETE", tenant, "Delete an empty tenant"),
        ("GET", tenant + "/members", "List tenant role assignments"),
        ("PUT", tenant + "/members/{accountId}", "Replace tenant roles for a global account"),
        ("DELETE", tenant + "/members/{accountId}", "Remove tenant access"),
    ])
    y = card(1496, 130, "DEVICE AND HOST CONTROL", "Diagnostics, screen controls and Linux host actions", "System", [
        ("GET", agent + "/diagnostics", "Read recent and live service logs"),
        ("POST", agent + "/{operation}", "restart (renderer), reboot or shutdown (Linux host)"),
        ("POST", agent + "/display/{operation}", "on / off / active / mute / volup / voldown via HDMI-CEC"),
        ("POST", agent + "/display/volume", "Set the absolute HDMI-CEC audio volume"),
    ])
    y = card(1496, y, "ALERTS AND PERIPHERALS", "Send each command separately to an online, authenticated display", "Alert", [
        ("POST", agent + "/banner", "Show a message with a severity and duration"),
        ("POST", agent + "/border", "Show a timed border and optional center symbol"),
        ("POST", agent + "/sound/{profile}", "Play the info, warning or critical sound"),
        ("POST", agent + "/serial", "Structured beacon, buzzer, relay, device-info or status action"),
    ])

    def operations(scope):
        return [
            ("GET", scope + "/state", "Inspect common settings and differences" if scope == broadcast
             else "Settings and playlist compliance"),
            ("PUT", scope + "/schedule", "Publish weekly power times"),
            ("DELETE", scope + "/schedule", "Remove weekly power times"),
            ("PUT", scope + "/playlist", "Replace playlists across selected displays"),
            ("DELETE", scope + "/playlist", "Clear playlists across selected displays"),
            ("POST", scope + "/playlist/sync", "Synchronize saved playlist timing"),
            ("POST", scope + "/playlist/reload", "Reload active playlist pages"),
            ("POST", scope + "/display/{operation}", "on / off / active / mute / volup / voldown via HDMI-CEC"),
            ("POST", scope + "/display/volume", "Set the absolute HDMI-CEC audio volume"),
            ("POST", scope + "/banner", "Send a message banner"),
            ("POST", scope + "/border", "Show a timed border and optional center symbol"),
            ("POST", scope + "/sound/{profile}", "Play info / warning / critical notification audio"),
            ("POST", scope + "/serial", "Send a structured peripheral action"),
        ] + ([] if scope == broadcast else [("POST", scope + "/{operation}", "restart / reboot / shutdown for reviewed members")])

    group = tenant + "/groups/{groupId}"
    card(24, left, "DISPLAY GROUPS", "If the group list shows revision 5, append ?revision=5 to requests that include {groupId}.", "Groups", [
        ("GET", tenant + "/groups", "List groups, members and revisions"),
        ("POST", tenant + "/groups", "Create a group"),
        ("PUT", group, "Update name and membership"),
        ("DELETE", group, "Remove a group and retain each display’s current settings"),
    ] + operations(group))
    y = card(1496, y, "BROADCAST", "Same role as the matching single-agent action · One tenant per broadcast", "Alert", operations(broadcast))
    y = card(1496, y, "ADMINISTRATION", "controller_admin manages global accounts", "Controller", [
        ("GET", account, "List service accounts"),
        ("POST", account, "Create an account and issue a temporary password or bearer token"),
        ("GET", account + "/{accountId}", "Read one service account"),
        ("PUT", account + "/{accountId}", "Replace account metadata and controller roles"),
        ("DELETE", account + "/{accountId}", "Delete the account and revoke its token"),
        ("POST", account + "/{accountId}/reset-password", "Invalidate sessions and issue a temporary password"),
        ("POST", account + "/{accountId}/rotate-token", "Replace the account's bearer token"),
    ])
    y = card(1496, y, "ENROLLMENT", "tenant_admin · Select the destination tenant", "Tenant", [
        ("GET", tenant + "/inventory", "List display identities and versions"),
        ("DELETE", agent, "Remove an enrolled display and its settings, content and schedules"),
        ("POST", tenant + "/pairings/preview", "Review the display presenting a short-lived code"),
        ("POST", tenant + "/pairings/approve", "Enroll a display or replace one in this tenant"),
    ])
    card(1496, y, "DISPLAY SETTINGS", "tenant_admin · Defaults, overrides and sounds within one tenant", "Tenant", [
        ("GET", tenant + "/display-settings", "Read tenant defaults and inherited values"),
        ("PUT", tenant + "/display-settings", "Replace tenant defaults"),
        ("GET", agent + "/settings", "Inspect effective settings and application status"),
        ("PUT", agent + "/settings", "Replace overrides or reset to tenant defaults"),
        ("GET", tenant + "/sounds", "List custom alert sounds"),
        ("POST", tenant + "/sounds", "Upload a PCM WAV clip"),
        ("GET", tenant + "/sounds/{soundId}", "Preview a clip"),
        ("DELETE", tenant + "/sounds/{soundId}", "Delete an unassigned clip"),
    ])
    if seen != routes.keys():
        raise ValueError(f"Routes missing from diagram: {routes.keys() - seen}")

    out.extend((rect(932, 130, 536, 100, "#eff6ff"),
                text(1200, 174, PREFIX, 38, weight=700, mono=True, anchor="middle"),
                text(1200, 209, "Prefix for all routes except /healthz", 18, anchor="middle")))
    steps = [
        ("HTTPS request", "Bearer token or session cookie + CSRF"),
        ("Authenticate", "Resolve the current identity and grants."),
        ("Authorize the operation", "Check the required permissions."),
        ("Check tenant ownership", "Verify single-agent targets exist.", "Select targets within this tenant."),
        ("Validate and record", "Save the command and its targets."),
        ("Check the response", "202 with an event_id means accepted.", "Delivery can still fail."),
        ("Deliver to displays", "Alerts require an online display.", "Saved playlists can wait for reconnect."),
        ("Retrieve outcomes", "GET /tenants/{tenantId}/events/{eventId}", "Check delivery state and agent receipts."),
    ]
    step_icons = ("monitor", "document", "shield", "accounts", "gear",
                  "document", "dispatch", "results")
    for index, lines in enumerate(steps):
        top = 254 + index * 112
        out.extend((rect(932, top, 536, 96, "#eff6ff" if index % 2 == 0 else "#f5f3ff"),
                    f'<circle cx="968" cy="{top+45}" r="23" fill="#0f172a"/>',
                    text(968, top + 53, str(index + 1), 24, "#ffffff", 700, anchor="middle"),
                    icon(step_icons[index], 1001, top + 33, "#0f172a", 0.65),
                    text(1040, top + 29, lines[0], 20, weight=700)))
        for line_index, line in enumerate(lines[1:]):
            out.append(text(1040, top + 54 + line_index * 23, line, 17))
        if index < len(steps) - 1:
            out.append(f'<path d="M1199 {top+99}v9m-6-5 6 6 6-6" '
                       'fill="none" stroke="#2563eb" stroke-width="3"/>')

    out.extend((rect(932, 1174, 536, 122, "#f1f5f9"),
                text(952, 1206, "PUBLIC PROCESS LIVENESS", 21, "#475569", 700),
                '<g data-method="GET" data-path="/healthz">',
                text(952, 1240, "GET /healthz", 22, weight=600, mono=True), '</g>',
                text(952, 1275, "Readiness uses /tenants/{tenantId}/system/status.", 17),
                rect(932, 1314, 536, 146, "#f8fafc", "#cbd5e1"),
                text(952, 1348, "SCOPE AND ROLES", 21, "#475569", 700),
                text(952, 1380, "Each row shows the access required.", 17),
                text(952, 1410, "Controller admins can select any tenant.", 17),
                text(952, 1440, "All event targets belong to one tenant.", 17),
                rect(932, 1478, 536, 248, "#eff6ff"),
                icon("document", 952, 1489, "#2563eb"),
                text(994, 1512, "DELIVERY AND RESULTS", 23, "#2563eb", 700),
                text(952, 1546, "Offline displays receive the latest playlist on reconnect.", 16),
                text(952, 1582, "Alerts and device actions require an online display.", 16),
                text(952, 1618, "A broadcast reports each target’s outcome.", 16),
                text(952, 1654, "When a command returns an event_id, poll for results.", 16),
                text(952, 1690, "Check uncertain deliveries before retrying.", 16),
                rect(932, 1744, 536, 196, "#f8fafc", "#cbd5e1"),
                text(952, 1778, "MEMBERSHIP CHANGES", 21, "#475569", 700),
                text(952, 1810, "Controller admins assign tenant administrators.", 17),
                text(952, 1844, "Directory roles come from mapped groups.", 17),
                text(952, 1878, "Tenant admins assign functional roles to others.", 17),
                text(952, 1912, "Display operations require explicit functional roles.", 17)))
    out.extend((rect(932, 1950, 536, 150, "#f8fafc", "#475569"),
                text(952, 1982, "DASHBOARD SIGN-IN", 21, "#475569", 700)))
    browser = [("GET", "Methods and session"),
               ("POST", "Sign in or verify a code"),
               ("DELETE", "Sign out")]
    for i, (method, label) in enumerate(browser):
        y = 2014 + i * 32
        out.extend((f'<g data-method="{method}" data-path="{PREFIX}/auth/session">',
                    text(952, y, method + " /auth/session", 17, mono=True),
                    text(1190, y, label, 17), '</g>'))
    out.extend((rect(932, 2118, 536, 144, "#eef2ff", COLORS["Groups"]),
                icon("monitor", 952, 2137, COLORS["Groups"]),
                text(994, 2160, "DISPLAY GROUPS", 22, COLORS["Groups"], 700),
                text(952, 2192, "Each display can belong to one group.", 17),
                text(952, 2220, "If the group changes, the API rejects the old revision", 17),
                text(952, 2244, "with HTTP 409. Review the members before retrying.", 17),
                rect(932, 2278, 536, 242, "#f8fafc", "#cbd5e1"),
                icon("broadcast", 952, 2292, "#475569"),
                text(994, 2316, "PUBLISHING TARGETS", 21, "#475569", 700),
                text(952, 2347, "Publishing a playlist or weekly power schedule replaces", 17),
                text(952, 2370, "only that item for the selected target.", 17),
                text(952, 2402, "Single display", 16, weight=600),
                text(1096, 2402, "Only the selected display.", 17),
                text(952, 2432, "Group", 16, weight=600),
                text(1096, 2432, "Current and future group members.", 17),
                text(952, 2462, "Broadcast", 16, weight=600),
                text(1096, 2462, "All displays and groups in the tenant,", 17),
                text(1096, 2484, "including empty groups.", 17),
                text(952, 2507, "New ungrouped displays start blank.", 16, "#475569")))
    out.append(rect(24, 2544, 2352, 236, "#eff6ff"))
    out.extend((text(60, 2596, "FUNCTIONAL ROLES", 23, "#1d4ed8", 700),
                text(60, 2638, "Any of these roles grants access to fleet status and delivery results in its tenant.", 20),
                text(60, 2688, "viewer · support · content_manager · schedule_manager", 21, mono=True),
                text(60, 2734, "alert_operator · cec_manager · system_operator", 21, mono=True),
                text(1240, 2596, "ADMINISTRATIVE ROLES", 23, "#1d4ed8", 700),
                text(1240, 2638, "controller_admin manages accounts, tenants and tenant administrators.", 20),
                text(1240, 2688, "tenant_admin manages enrollment, groups, settings, sounds and functional roles.", 20),
                text(1240, 2734, "Administrators need a functional role to operate displays.", 20)))
    out.append('</svg>')
    (ROOT / "neodse-api-routes.svg").write_text("\n".join(out) + "\n")
    print(f"Rendered neodse-api-routes.svg: {len(seen)} control methods, "
          f"{len(browser)} browser methods and public /healthz.")


if __name__ == "__main__":
    render()
