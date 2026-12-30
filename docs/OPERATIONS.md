# Operations

[All documentation](README.md)

New installation? [Start with one display](DEPLOYMENT.md). For an existing
fleet, choose a task below. The [configuration reference](CONFIGURATION.md)
lists file ownership, fields and restart requirements.

| Task | Instructions |
| --- | --- |
| Manage access | [Sign in and manage your profile](#dashboard) · [Grant roles](#accounts-and-roles) · [Use the API](#api-access) |
| Run displays | [Settings and sounds](#display-settings-and-sounds) · [Playlists](#content-and-schedules) · [Group targeting](#groups-and-publication) · [Power schedules](#power-schedules) |
| Send and confirm alerts | [Examples](#automated-alerts-and-peripherals) · [Delivery status](#monitoring) |
| Investigate a problem | [Diagnostics](#display-diagnostics) · [Local logs](#local-service-logs) · [Display session](#display-session-checks) |
| Maintain the installation | [Restrict host power](#restrict-host-power-actions) · [Unlock](#unlocking-the-controller) · [Renew certificates](#certificate-renewal) · [Upgrade](#upgrade-neodse) · [Back up and restore](#backup-and-recovery) |

## Dashboard

Open `https://127.0.0.1:9000/` on the controller, through an SSH tunnel or with
[direct LAN access](CONFIGURATION.md#lan-api-access). Choose a sign-in method.

- **Local account** uses a username and password. At bootstrap, sign in as
  `initial-admin` (or your chosen name) with the printed code in the password
  field. For other users, select **Accounts → Create account → Local user**.
  Give the user their name and temporary password through a secure channel.
  Both first-time credentials expire after 30 minutes. Choose a new password
  of at least 15 characters before continuing. **Reset password** revokes
  sessions and issues another temporary password.
- **Directory (LDAP / AD)** uses the configured directory credentials.
  [Group mappings](CONFIGURATION.md#dashboard-authentication) determine access.
  Directory users have no editable local membership rows.

For automation, create one **API service account** per integration. Store its
bearer token securely and plan for [expiry and rotation](#accounts-and-roles).

To change a local password, save any drafts and open **My profile → Change
password**. Enter your current password, then type and confirm a different
password of at least 15 characters. **Save and sign out** ends all sessions
for your account. Sign in again with your new password and your existing
authenticator if enrolled. For LDAP/AD accounts, change your password
through your directory service.

To enable [two-step verification](CONFIGURATION.md#two-step-verification-totp),
sign in and open **My profile** under your account name in the sidebar.
Enter your current password and choose **Set up authenticator**. If the
controller requires two-step verification, setup opens automatically during
your first sign-in. Scan the QR code with a TOTP app or
enter the manual key. Enter the six-digit code, then save the recovery code
somewhere secure and separate from the device. Never share the QR code or key.
If you leave after setting a local password, return using **Local account**.

On later sign-ins, enter a fresh code. Each code works once. If you lose the
device, sign in with your password and enter the recovery code in place of
the six digits. Confirm the new authenticator to invalidate the previous
authenticator and recovery code. Save the new recovery code. To switch devices
while you still have the old one, open **My profile**, enter your password,
choose **Replace authenticator** and verify a fresh code from the old device.
Where policy permits, **Turn off** requires your password and a fresh code
from your current authenticator. A password reset preserves
the enrollment. If both the device and recovery code are lost, contact the
controller administrator to provision a replacement identity.

Choose a tenant in the sidebar. A single accessible tenant is selected
automatically. Reloading resumes a valid session. Browser tabs on the same
origin share the cookie. **Log out** revokes that session, and signing in
again replaces it. A service token remains valid until rotated, disabled,
expired or deleted. Avoid sharing browser profiles between operators.

If display inventory fails to load after sign-in, use **Refresh** to retry or
**Log out** to end the session. If logout cannot be confirmed, close the
browser and clear its site data before another operator uses it.

Switching tenants closes the live view and clears the target, broadcast mode,
drafts, filters and local activity log. Previously accepted commands continue
in their original tenant. An account without assignments can sign in and
needs a functional role in the selected tenant to operate displays.

Open **My profile** to check controller and tenant roles. On smaller screens, open
the sidebar with the button in the upper left. Use the target selector in
the header from any view. Search by ID, friendly name or hostname, or filter
by connection status. Filters only change the list.

- **Single display** selects one display, including offline displays.
- **Group** selects one tenant group. A display can belong to one group at a time.
- **Broadcast** targets the entire tenant. Restart, reboot and shutdown require
  a single display or a group with reviewed membership.
- Switching views preserves drafts. Save edits before switching targets.
- Command notifications appear in the bottom-right corner and update as results
  arrive. Each shows the original target, even after you switch views or displays.
  Dismissing a notification keeps the command in the log. Select a notification
  or the **Activity log** icon in the header to review the last 100 commands in
  this tenant session. Expand a command for delivery details, or filter by
  operation and result. **Clear view** stops local tracking and clears the log.
- With the `viewer` role, select an online display in **Display fleet** and
  choose **Start live preview**. Click the image to expand it and use Close or
  Escape to return. Choose **Stop live preview** or leave the fleet view to
  release the stream.
- Use **Log out** before changing accounts. This clears the selection, drafts,
  filters and activity log.

Live viewing is read-only, with one viewer per display. See
[architecture](ARCHITECTURE.md#live-display) for capture and authentication details.

## API access

Use the [route map](ARCHITECTURE.md#api-routes) or download the specification
from `https://127.0.0.1:9000/openapi.yaml`. For remote access, [configure a
management LAN](CONFIGURATION.md#lan-api-access) or forward the API over SSH.

```bash
ssh -L 9000:127.0.0.1:9000 administrator@server.example
```

The examples use Bash and default controller paths. Trust the deployment
certificate through your approved process, then define this helper on the
controller. It keeps the token out of shell history and process arguments:

```bash
curl --fail --cacert /etc/neodse/server.crt https://127.0.0.1:9000/healthz
read -rsp 'NeoDSE bearer token: ' NEODSE_TOKEN; printf '\n'
neodse_api() {
  printf 'Authorization: Bearer %s\n' "$NEODSE_TOKEN" |
    curl --fail --cacert /etc/neodse/server.crt --header @- "$@"
}
neodse_api https://127.0.0.1:9000/api/v1/session
read -rp 'Tenant ID from the session response: ' TENANT_ID
neodse_api "https://127.0.0.1:9000/api/v1/tenants/${TENANT_ID}/agents"
read -rp 'Display ID from agent_id: ' AGENT_ID
```

Do not export the token or enable shell tracing. When finished, run
`unset NEODSE_TOKEN; unset -f neodse_api`.

### Accounts and roles

`GET /api/v1/session` returns `global_roles` and the `roles` and `capabilities`
for each visible tenant. Combine roles to match each account’s work.

| Administrative role | Scope | Permissions |
| --- | --- | --- |
| `controller_admin` | Controller | Manage accounts, credentials, tenants and tenant admin grants. Assign or revoke any of your own tenant roles. |
| `tenant_admin` | Selected tenant | Manage display inventory, enrollment, groups, settings and sounds. Assign other accounts’ functional roles. |

Administrative roles alone grant no operational access. Each functional role
can read display and group lists, status and delivery outcomes in its tenant.

| Functional role | Additional permissions within the selected tenant |
| --- | --- |
| `viewer` | Start a read-only live preview |
| `support` | Read display diagnostics |
| `content_manager` | Read and publish playlists, reload, synchronize and revoke web access |
| `alert_operator` | Banners, screen borders, sound and serial actions |
| `cec_manager` | Display power and audio |
| `system_operator` | Restart the renderer, reboot or shut down the host |
| `schedule_manager` | Read, replace and delete power schedules |

**Single account.** Use **Controller administration → Tenants** to create a
tenant. Select it, open **Permissions** and edit your own row. Grant yourself
**Tenant admin** for enrollment and configuration, then select your functional
roles. Save to apply the changes. New tenants start without grants.

**Delegation.** A controller admin creates global identities under **Accounts**
and assigns tenant admins in **Permissions**. A tenant admin can add an existing
account by ID and manage its functional roles without access to the global
directory. Only controller admins may change their own tenant roles.
A controller admin needs `tenant_admin` to edit another account’s functional
roles. Clearing the last role removes the membership.

**API tokens.** New token accounts expire after 90 days by default. Check
the date in **Accounts**. Rotating the token keeps that date. To change it,
edit the account and set a future expiry or explicitly choose **No expiry**.
For API updates, PUT requires either `expires_at` (for example
`2030-01-01T00:00:00Z`) or `"no_expiry":true` for a token account. Changing
`global_roles` preserves explicit tenant assignments.

**Inventory.** Open **Display inventory** or use
`GET /api/v1/tenants/{tenantId}/inventory` to inspect IDs, names, hostnames
and versions. **Remove display** revokes the key and removes associated
settings, content and schedules. Use replacement during enrollment to keep them.

To [enroll a display](DEPLOYMENT.md#provision-displays), select the tenant
and open **Enroll display**. API clients can POST `{"code":"K7MP-4XRT"}` to
`/api/v1/tenants/{tenantId}/pairings/preview`, check the hostname and version,
then POST the same `code` with the returned `request_id` and an optional
`friendly_name` to `/api/v1/tenants/{tenantId}/pairings/approve`. Both routes
require `tenant_admin`. Save the returned `agent_id` for display actions.
For new displays, optionally include `group_id` with its current `group_revision`.
For a replacement, supply `replace_agent_id` alone with the pairing details.
The display retains its existing group and settings.
A tenant can be deleted once its displays are removed.

For the following API examples, use a service account with the required administrative roles. Create the tenant once,
or use the ID of an existing tenant returned by `GET /api/v1/session`.

```bash
neodse_api --request POST -H 'Content-Type: application/json' \
  --data '{"name":"North campus"}' https://127.0.0.1:9000/api/v1/tenants
read -rp 'Tenant ID: ' TENANT_ID
read -rp 'Your service_account_id from /api/v1/session: ' MY_ID
neodse_api --request PUT -H 'Content-Type: application/json' \
  --data '{"roles":["tenant_admin","content_manager"]}' \
  "https://127.0.0.1:9000/api/v1/tenants/$TENANT_ID/members/$MY_ID"
```

For an alert integration, create an account with no global roles.
For a local user include `"local":true` and deliver the returned `temporary_password` securely.

```bash
neodse_api --request POST -H 'Content-Type: application/json' \
  --data '{"name":"Monitoring alerts"}' https://127.0.0.1:9000/api/v1/service-accounts
```

Store the returned token securely. Copy `service_account.id` from the
response to assign roles with the administrative service account.

```bash
read -rp 'Account ID: ' ACCOUNT_ID
neodse_api --request PUT -H 'Content-Type: application/json' \
  --data '{"roles":["alert_operator"]}' \
  "https://127.0.0.1:9000/api/v1/tenants/${TENANT_ID}/members/${ACCOUNT_ID}"
```

PUT replaces the complete tenant role list. Preserve any roles you cannot
change. DELETE revokes the membership only if you can remove every role. Use the operator token for automation.

An administrator cannot disable, expire, demote or delete its own account;
another administrator makes those changes.

<details>
<summary>Recover administrator access</summary>

Run this on the controller host. `recover-admin` requires the current database
schema. Complete any [pending upgrade](#upgrade-neodse) first.

```bash
sudo neodse-server recover-admin --name recovery-admin
```

For encrypted storage, enter the database passphrase when prompted. Recovery
creates or restores a local administrator, revoking that account’s credentials
and authenticator. If local sign-in is disabled, re-enable it and restart the
controller. Use the printed code in the password field within 30 minutes.
Restore the regular administrators, then delete the recovery account.

</details>

## Display settings and sounds

Tenant administrators can [manage runtime settings](CONFIGURATION.md#controller-managed-settings)
and upload custom audio for the selected tenant. To automate, read the tenant's
`/api/v1/tenants/{tenantId}/display-settings` or the display's
`/api/v1/tenants/{tenantId}/agents/{agentId}/settings`. PUT the returned
`version` with a complete sparse `overrides` object. Preserve any fields you
still want to override. An omitted field inherits from the parent. For example,
a display can override the clock, border width and [output settings](CONFIGURATION.md#weston-drm-and-vnc-outputs)
with the following body. The 90° rotation will briefly interrupt playback and live view
if the display currently uses another orientation.

```json
{"version":"<version from GET>","overrides":{"clock":false,"border_width":12,"weston_scale":1.5,"weston_transform":"rotate-90"}}
```

A conflict (409) requires reading the current settings before editing again.
The `revision` identifies the effective values. Check it against `status.applied`
on the display resource. A missing status means the display has no current session.
The sound library is available under `/api/v1/tenants/{tenantId}/sounds`.
Upload JSON containing `name` and a base64-encoded `wav`. Use the returned
`id` as the value of a sound override.

## Content and schedules

First [authorize destination networks](DEPLOYMENT.md#authorize-content-networks),
then select a target in the header and open **Playlists** with the
`content_manager` role. Add up to six HTTP(S) pages. Drag a handle or use
the arrow buttons to change the order. Each page keeps its duration when
moved. Leave seconds blank to use **Default seconds**. Review the loop time
and any supporting web origins before publishing. This replaces the content
and web permissions for the selected target. Offline displays receive their
latest saved playlist on reconnect.

The controller records the start time when you first publish a playlist, even
for a single page. **Saved start time** shows it in your browser’s time zone.
Editing or republishing keeps that time, including a scheduled start in the
future. Changing page order or durations can change which page is visible
because displays calculate the current position from the saved start time.
To change the start time, enter a date and time in the controller’s time zone
and select **Synchronize playback**. Synchronization uses the saved playlist.
Publish any edits you want to keep before synchronizing or restoring the
waiting screen.

### Show the clock every hour

1. Select a display, group or broadcast target and open **Playlists → Scheduled overlays**.
2. Enable **Full-screen clock**. The editor starts with **Every hour**, a minute offset of **0** and a duration of **15** seconds. Choose whether to show seconds and the date.
3. Review the pages and supporting origins, then publish the playlist.

To show the time only on the hour, a tenant administrator can turn off
**Corner clock** under **Display settings → Appearance**. The corner clock
automatically hides while the full-screen clock is visible.

The clock covers the playlist without taking a page slot or changing the loop
duration. Rotation continues underneath and alerts stay visible. The clock
never covers waiting or disconnection screens. A display joining partway
through a clock window shows only the remaining seconds.

Choose intervals of 15, 30, 60, 120, 180 or 360 minutes and a duration of 1
through 300 seconds. Intervals start at the display's local midnight plus
the offset (0 through 59 minutes). For example, every two hours with offset 5
shows the clock at 00:05, 02:05 and so on. Skipped local times are missed
and repeated local times repeat the clock.

Include `overlays.clock` in each playlist PUT to keep the clock enabled.
For example, this single-page playlist shows the time every hour.

```json
{
  "urls": ["https://signage.example/a"],
  "overlays": {
    "clock": {
      "interval_minutes": 60,
      "offset_minutes": 0,
      "duration_seconds": 15,
      "show_seconds": true,
      "show_date": false
    }
  }
}
```

The API requires the interval and duration when a clock is present. Omitted
offsets default to zero and omitted display options default to false.
Synchronization and reload preserve the clock. Publishing without a clock or
restoring the waiting screen removes it. After upgrading from display-level
scheduling, publish the clock on the desired playlists to enable it again.

### Groups and publication

Tenant admins can create groups, including empty ones, under **Display groups**.
Select members when editing the group or select a group during enrollment.
Moving a display requires confirmation. Removing a member or deleting the
group leaves each display’s last settings in place.

Playlists and weekly power schedules are saved independently. Publish a
schedule under **Screen control** using the same header selector.

| Target | What changes |
| --- | --- |
| Single display | Only that display changes. It keeps its membership. |
| Group | The selected item replaces the current members’ settings and becomes the default for future members. |
| Broadcast | All enrolled displays and all existing groups, even empty ones, receive the selected item. Future ungrouped displays start blank. |

A display joining a group inherits only the items the group has saved, including
explicit removals. A single-display edit survives unrelated membership changes.
Review the displays, group defaults and allowed web origins before publishing.
If another operator changes the selection or settings, reload and review the
new values before saving. Alerts and restarts affect only current targets.

### Publish through the API

Send a direct playlist to one display with this request.

```bash
neodse_api --request PUT -H 'Content-Type: application/json' \
  --data '{"urls":["https://signage.example/a","https://signage.example/b"],"interval":30,"proxy_allow":["https://assets.example"]}' \
  "https://127.0.0.1:9000/api/v1/tenants/${TENANT_ID}/agents/${AGENT_ID}/playlist"
```

Page origins are authorized automatically. Add API, redirect, font, script and
CDN origins with `proxy_allow`; grants cover whole origins, not individual paths.
Pages must work without sign-in because NeoDSE does not retain website sessions.

With several pages, `interval` sets the required default of 5 to 86400 seconds.
Optional `durations` must contain one integer per URL in order. Use zero to
inherit the default or 5 to 86400 seconds for an override. A single page stays
displayed continuously and takes neither timing field.

`start_at` is the Unix time in seconds when playback starts. The waiting screen
remains until then. To preserve the start when replacing a playlist, include
`content.start_at` from GET `/state` as `start_at` in the PUT body. Omitting it
or sending `0` saves the controller’s current time and starts playback immediately.
To change only the start time, POST `{"start_at":"2030-03-17T17:47"}` to
`/playlist/sync` for the target, using the controller’s local time.

Displays rotate by wall-clock time, so playlists with the same timing stay in step. During a
sustained connection loss the display shows a disconnection screen and keeps
the playlist views loaded. Offline displays receive saved changes when they
reconnect. See [UI settings](CONFIGURATION.md#ui-appearance-settings) for the
disconnect grace period.

Use `GET /api/v1/tenants/{tenantId}/groups` to list groups and their revisions.
Create one with POST and a body like `{"name":"Lobby","members":[]}`. To edit,
PUT the name and full member list to `/groups/{groupId}?revision=N` under the
tenant. For transfers include `"from":{"agentId":"previousGroupId"}` with the
actual IDs. Review membership again after a 409 response.

For group requests, replace `agents/{agentId}` with `groups/{groupId}` and
append `?revision=N` to the full path. For tenant-wide publication use
`agents/broadcast`. Read `/state` to check `displays`, `defaults`, `mixed_content`
and `mixed_schedule`. Each manager sees only the settings their roles grant.
Publishing a playlist to an empty group returns 204 without a delivery event.

To avoid overwriting another editor’s work, send the optional
`X-NeoDSE-Version` header on playlist or schedule changes. A mismatch returns
409. Read the target again before retrying. Omitting the header allows an
unconditional edit within the selected membership.

| Target | Playlist version | Schedule version |
| --- | --- | --- |
| Single display | Join `generation` and `revision` from GET `/state` with a hyphen | Use `version` from GET `/schedule` or the literal `none` if absent |
| Group or broadcast | `content_version` from GET `/state` | `schedule_version` from GET `/state` |

<details>
<summary>Reload pages, restore the waiting screen or revoke web access</summary>

Use **Reload web content** to refresh every page in the active playlist, including
hidden pages, without using cached data. This preserves the loaded views,
rotation timing and current position. The equivalent API request is:

```bash
neodse_api --request POST \
  "https://127.0.0.1:9000/api/v1/tenants/${TENANT_ID}/agents/${AGENT_ID}/playlist/reload"
```

To restore the waiting screen:

```bash
neodse_api --request DELETE \
  "https://127.0.0.1:9000/api/v1/tenants/${TENANT_ID}/agents/${AGENT_ID}/playlist"
```

To revoke web-content access while retaining the saved playlist:

```bash
neodse_api --request POST \
  "https://127.0.0.1:9000/api/v1/tenants/${TENANT_ID}/agents/${AGENT_ID}/proxy/revoke"
```

Revocation blocks new authorizations as soon as it is saved and closes existing
streams and tunnels within 60 seconds. It survives synchronization, reload and
reconnection. Publishing a playlist authorizes its destinations again.

</details>

### Power schedules

Power schedules and playlist synchronization times use the controller's local
timezone. The controller checks for power changes due in the last two
minutes, including across midnight. Each occurrence gets one delivery attempt.
The display must be online at that time. Check the screen after a controller
restart, even if the restart took less than two minutes. At daylight-saving changes, a
power change at a skipped local time does not run, and a synchronization time
that does not exist is rejected; a repeated local time is used once. Schedule
critical power changes outside those hours.

With `schedule_manager`, GET the display’s `/schedule` to read one weekly schedule
or `null`. DELETE clears it. PUT replaces it and requires both `enabled` and
`reminder_enabled`, even when false. The schedule can also show the last power
action’s `last_power_event`, `last_power_status` and `last_power_reason`. Use the
event ID to [check delivery](#monitoring) while the event is retained.

```bash
neodse_api --request PUT -H 'Content-Type: application/json' \
  --data '{"days":["monday","tuesday","wednesday","thursday","friday"],"power_on":"08:00","power_off":"18:00","enabled":true,"reminder_enabled":true}' \
  "https://127.0.0.1:9000/api/v1/tenants/${TENANT_ID}/agents/${AGENT_ID}/schedule"
```

This switches a compatible screen through HDMI-CEC and shows warning banners
before power-off. Keep the Linux host and agent running; the schedule does not
control host power. See the [API reference](README.md#api-reference) for
synchronization, broadcasts and other operations.

## Automated alerts and peripherals

Connect monitoring tools with an administrator-supplied script or webhook adapter
that calls the API. Store its token and controller certificate through your
secret-management process. The examples below use the [`neodse_api` helper](#api-access)
and a tenant membership with the appropriate role.

### Display a banner and play a notification

Assign `alert_operator` for both the banner and the sound:

```bash
neodse_api --request POST -H 'Content-Type: application/json' \
  --data '{"message":"Database latency above threshold","severity":"critical","duration_seconds":60}' \
  "https://127.0.0.1:9000/api/v1/tenants/${TENANT_ID}/agents/${AGENT_ID}/banner"
neodse_api --request POST \
  "https://127.0.0.1:9000/api/v1/tenants/${TENANT_ID}/agents/${AGENT_ID}/sound/critical"
```

Banners hold up to 256 Unicode characters on one line, truncated with an
ellipsis when too wide, and last 1–300 seconds at `info`, `warning` or
`critical` severity. A new custom banner replaces the previous one and appears
below the display name and clock. The waiting screen hides banners unless
**Overlays on waiting screen** is enabled.

If the waiting screen hides a banner or border when it arrives, the activity log
shows **Hidden** for that display. The timer still runs. If playback starts or
you enable **Overlays on waiting screen** in **Display settings → Appearance**
before the timer expires, the alert appears for the remaining time.

The bottom-right N shows connection health during playlist playback. Its
visibility and size, and waiting-screen status messages, are controlled by the
[UI appearance settings](CONFIGURATION.md#ui-appearance-settings). Sounds use the
same three severity names, with clips assigned in the
[display settings](CONFIGURATION.md#sound-and-peripherals).

### Highlight a screen that needs attention

A border request also displays a translucent symbol in the center of the
screen by default. Its shape identifies the severity even when colors are
hard to distinguish.

| Severity | Center symbol |
| --- | --- |
| `info` | Blue circle with an information mark |
| `warning` | Amber triangle with an exclamation mark |
| `critical` | Red octagon with an exclamation mark |

The symbol appears and disappears with the border, including every flash
when **Flash border** is enabled. A banner has its own severity and duration.
Sending a banner alone leaves the center clear, and a banner remains steady
while a border flashes. To show only the border, disable **Center symbol with border** in **Display settings → Alerts**.

Use `alert_operator` to show a border with the same `info` (blue), `warning`
(orange) or `critical` (red) palette as banners:

```bash
neodse_api --request POST -H 'Content-Type: application/json' \
  --data '{"severity":"critical","duration_seconds":60}' \
  "https://127.0.0.1:9000/api/v1/tenants/${TENANT_ID}/agents/${AGENT_ID}/border"
```

Under **Notifications**, send a border for 1–300 seconds. The default is five seconds. A new request
replaces its color and restarts its timer. It surrounds the full viewport without
resizing the page or intercepting input, stays visible across playlist changes,
and follows the banner's waiting-screen setting: it is hidden unless
**Overlays on waiting screen** is enabled. Its timer continues while hidden.
A UI restart clears it. Adjust the width in **Display settings → Alerts**. Enable **Flash border** to alternate 500 ms visible and 500 ms hidden.
The default is a steady border. Each new request starts visible. When a
flashing request expires, any visible flash finishes its 500 ms interval before
the border disappears.

Use `POST /api/v1/tenants/{tenantId}/agents/broadcast/border` with the same payload to target
all displays in the selected tenant. These are transient commands requiring online
agents; check the returned event for delivery results.

### Control screen power and a serial warning light

Assign `cec_manager`, enable HDMI-CEC in **Display settings → Hardware** and on the
screen, and verify the configured `/dev/cecN` adapter. With the Linux host running,
turn the screen on:

```bash
neodse_api --request POST \
  "https://127.0.0.1:9000/api/v1/tenants/${TENANT_ID}/agents/${AGENT_ID}/display/on"
```

Serial actions require `alert_operator`, enabled serial configuration and a
device implementing NeoDSE's [AT command protocol](ARCHITECTURE.md#serial-peripheral-protocol).
The configured `serial.response_timeout_ms` bounds the command write and response
together. A stalled device reports a failed command; agent shutdown interrupts
pending serial I/O. For a supported beacon:

```bash
neodse_api --request POST -H 'Content-Type: application/json' \
  --data '{"command":"beacon","state":"blink","period_ms":500}' \
  "https://127.0.0.1:9000/api/v1/tenants/${TENANT_ID}/agents/${AGENT_ID}/serial"
```

The integration controls request ordering, routing and repeat notifications.
Check each returned `event_id` in [monitoring](#monitoring) before retrying.

## Monitoring

An agent is ready when its state is recent and `is_authenticated` is true.
Controller readiness requires `/api/v1/tenants/{tenantId}/system/status` to report `status: ready` and
`database: true`. Check each display’s authenticated heartbeat to verify connectivity.

For a display command, HTTP `202` with an `event_id` confirms that the
controller recorded the operation. Execution may still fail. Browser sign-in
can return `202` with a verification challenge and proxy revocation can return
`202` with an empty body. Neither creates a delivery event.

Saving content for a group without current displays can return `204` with no
delivery event. Closing or timing out the API request does not undo a committed
operation, and broadcasts continue for their committed target set. Check
outcomes and physical state before retrying a lost response.

Look up the exact returned ID, or an agent's `last_event_id` (including scheduled
occurrences):

```bash
neodse_api "https://127.0.0.1:9000/api/v1/tenants/${TENANT_ID}/events/<event-id>"
```

Read `deliveries` for the current result on **each** display and `receipts` for
the sequence of reports. **Mixed** lists results by display. **Tracking
unavailable** means polling stopped. Look up the event before sending it again.

| Result | What to do |
| --- | --- |
| `queued` or `received` | Wait for the next report. A saved playlist may be waiting for the display to reconnect. |
| `uncertain` | The operation may have run. Check the device before sending another command. |
| `accepted` | **Applied** means the renderer accepted the playlist. Verify the page loaded. **Hidden** means the waiting screen hid a banner or border when it arrived. For **Accepted · verify host**, check the host completed the reboot or shutdown. |
| `completed` | The agent reported success. Check the equipment when the physical result matters. |
| `rejected`, `expired`, `failed` or `unsupported` | Read the reason, check device connectivity and local policy, and correct the cause before retrying. |

A display that reconnects receives only its latest content. When it applies that
content, earlier unresolved publications for it become `expired` with reason
`superseded by revision N`, and a publication of the same content becomes
`accepted` with reason `applied through event <id>`. A command that reaches a
display after its expiry is reported as `expired` and is not executed.

Content and schedules survive disconnections. The controller stores power times
and sends the corresponding HDMI-CEC action when each transition is due.
If the display is offline then, it misses that action and keeps its schedule for
future transitions. Banners, CEC, sound, serial and host
actions need an authenticated online agent and are never replayed after an outage.
A single offline target returns `409 agent_offline`. Group and Broadcast commands
record a rejection for each offline target.

### Display diagnostics

With the `support` role in the selected tenant, choose
one online display, open **Display diagnostics** and select **View logs**.
Only one person can stream a display at a time. The session ends after five
minutes. Select **View logs** again to reconnect.

The view starts with up to 500 recent messages across the agent, GTK UI and
Weston, then follows new messages. Use **Service**, **Severity** and **Search**
to filter the latest 500 entries in the browser. Severity uses journal priority
and message text, so some application messages may be misclassified.
Uncheck **Follow latest** to read earlier lines while messages arrive.
**Stop** leaves the current entries visible. **Clear view** removes them from
the browser. Leaving the view or switching displays clears it and stops the stream.

The [history window](CONFIGURATION.md#logging-and-applying-changes) defaults to
60 minutes and starts no earlier than the first verified settings for this
enrollment. Without a saved enrollment time, only messages generated after the
request are eligible. The controller relays entries on demand and keeps no log
archive. The reader masks recognizable credentials, pairing codes and URLs.
Treat the remaining text as sensitive, especially when sharing debug output.

To follow the same stream using the API, set `AGENT_ID` to the display's ID.

```bash
neodse_api --no-buffer \
  "https://127.0.0.1:9000/api/v1/tenants/$TENANT_ID/agents/$AGENT_ID/diagnostics"
```

Each nonempty line is JSON with `time_us` (Unix microseconds), `service`,
`level` and `message`. Blank lines keep the stream open. Press Ctrl+C to stop.
If the journal is unavailable, check `systemctl status neodse-diagnostics.socket`
on the client and verify that its package includes `neodse-diagnostics@.service`.

### Local service logs

Inspect the service journals on the controller.

```bash
sudo systemctl status neodse-server neodse-proxy
sudo journalctl -b -u neodse-server -u neodse-proxy
```

At the default `info` level, the proxy rate-limits `Proxy content unavailable`
warnings and omits URLs. Check the `outcome` field to narrow down the cause.

| Outcome | What to check |
| --- | --- |
| `authorization_denied` | Check the display's playlist origins and `proxy_allow` for required supporting origins. |
| `network_denied` | Check whether the destination resolves to an eligible IPv4 address in [`proxy.authorized_networks`](CONFIGURATION.md#proxy). |
| `upstream_failed` | Check connectivity from the proxy host to the destination service and port. |

With [local egress](CONFIGURATION.md#local-egress-advanced), look for these
outcomes in the agent journal. Check `local_egress.authorized_networks` in
`agent.yaml` and test DNS and connectivity from the display.

On the display, check the agent, compositor and renderer.

```bash
sudo systemctl status neodse-agent neodse-weston neodse-ui
sudo journalctl -b -u neodse-agent -u neodse-weston -u neodse-ui
```

If a WebKit child process crashes, the renderer logs `Playlist web process terminated`
and retries the affected page after about ten seconds while GTK stays running.
If the first document never committed, the renderer requests the original playlist
URL again. Otherwise it reloads the current document.

For repeated crashes with `Resource temporarily unavailable`, check the display's
task limit. The packaged UI service allows 512 tasks shared by GTK, WebKit and
all playlist views. Software rendering can use many threads per view. On cgroup
v2, compare these counters before and after a crash in the same service run.

```bash
systemctl show neodse-ui.service -p TasksCurrent -p TasksMax
cg=$(systemctl show neodse-ui.service -p ControlGroup --value)
cat "/sys/fs/cgroup$cg/pids.events" "/sys/fs/cgroup$cg/memory.events"
```

An increase in `max` in `pids.events` indicates that the task limit blocked new
tasks. Check `oom_kill` in `memory.events` separately for out-of-memory kills.

### Display session checks

Weston opens a graphical PAM session for `neodse-ui`, which provides its
`/run/user/<uid>` runtime directory, user manager, D-Bus socket and `wayland-0`.
The renderer’s launcher exports the runtime directory and bus address, updates
the session activation environment, and starts the renderer. See
[state and delivery](ARCHITECTURE.md#state-and-delivery) for the runtime
directories.

If Weston runs with a display connected but the renderer does not start, check
the user manager, sockets and directory ownership:

```bash
ui_uid=$(id -u neodse-ui)
sudo systemctl status "user@${ui_uid}.service" "user-runtime-dir@${ui_uid}.service" --no-pager
sudo test -S "/run/user/${ui_uid}/bus"
sudo -u neodse-ui test -S "/run/user/${ui_uid}/wayland-0"
sudo stat -c '%U:%G %a %n' "/run/user/${ui_uid}" /run/neodse-ui /run/neodse
sudo journalctl -b -u "user@${ui_uid}.service" -u neodse-weston -u neodse-ui
sudo systemctl cat neodse-weston.service neodse-ui.service
```

`/run/user/<uid>` and `/run/neodse-ui` must belong to `neodse-ui` with mode
`700`; `/run/neodse` must be `neodse-ui:neodse-ipc` with mode `750`, so the agent
can reach the renderer's sockets without changing them. Do not point
`XDG_RUNTIME_DIR` at `/run/neodse`. A runtime directory can exist without a
running user manager: newer systemd versions may start a light session for
system accounts, so the packaged Weston unit sets the session type and class
explicitly. Compare local overrides with the packaged units.

## Restrict host power actions

The packaged agent enables all three system actions by default. A
`system_operator` can send them to a single display or a group at its
reviewed membership revision. To disable an action locally,
create the corresponding empty root-owned file. Changes take effect on the next
request, without a service restart. Remove only the files for actions you want
to re-enable.

| Action | Local opt-out | Expected outcome |
| --- | --- | --- |
| `restart` | `/etc/neodse/disable-restart` | Restart the GTK renderer and restore content |
| `reboot` | `/etc/neodse/disable-reboot` | Request a Linux host reboot |
| `shutdown` | `/etc/neodse/disable-shutdown` | Request Linux host power-off |

To allow renderer recovery while blocking both host power actions, run

```bash
sudo touch /etc/neodse/disable-reboot /etc/neodse/disable-shutdown
```

A locally disabled action returns a `failed` receipt. HDMI-CEC screen power
and weekly screen schedules are independent of host power.

For `restart`, the renderer acknowledges the request over its Unix socket and
exits. Systemd waits 15 seconds before relaunching it. The agent stays connected
and waits up to 30 seconds after acknowledgement for a replacement socket before
reporting the outcome. The controller then reapplies content. A missing or frozen
UI may require an administrator to run `sudo systemctl restart neodse-ui.service`
on the display.

For `reboot` and `shutdown`, the final receipt is `accepted`. The agent exits
before systemd runs the power hook. Verify the host state separately. If the
request fails, systemd restarts the agent. Inspect `journalctl -u neodse-agent`
on the display for the exit status and any hook errors.

## Unlocking the controller

A controller using the default plaintext database opens its database on startup.
Its maintenance commands skip the passphrase prompt, including when reading from a pipe.

With `--encrypt-database`, the controller database, its WAL and its rollback
journal are encrypted with AES-256-XTS. The key exists unencrypted only in the controller's memory. After
every start, including a reboot, a crash or `systemctl restart`, the controller
waits locked and logs `Controller database is locked`.
Unlock it as root on the controller:

```bash
sudo neodse-server unlock
```

The command asks for the database passphrase without echo and passes it to the
waiting controller over a socket that only root can use. After a wrong
passphrase the controller stays locked, so you can try again. With the correct
passphrase it opens the database and applies any [pending migrations](#upgrade-neodse)
before serving requests. If startup fails, the journal records the error and
systemd restarts the controller in the locked state. The socket appears shortly
after the service starts. If `unlock` says the controller is not waiting,
retry after a second. Scripts should do the same.

While locked, the API, dashboard and proxy authorization are unavailable and
displays cannot authenticate. They keep their current content, but web pages
cannot load resources through the proxy. Schedules do not run: a power change due
more than two minutes before the unlock is skipped, not caught up, and missed
reminders are not shown. Monitor the controller so that a locked state is noticed
quickly: a locked controller refuses connections on its API port, including
`/healthz`, and `sudo test -S /run/neodse-server/unlock.sock` succeeds only while
it waits for the passphrase.

The root command `recover-admin` also asks for the passphrase. It works even
when the service is stopped. When standard input is not a terminal, every command reads the
passphrase from its first line, for example piped from a secret manager. Never
pass it as a command argument.

Root maintenance commands run outside the server service's swap limit. Keep
controller swap disabled or encrypted, including after reboot, so their
passphrases and database keys cannot be written to unencrypted swap.

To change the passphrase, run:

```bash
sudo neodse-server change-passphrase
```

It asks for the current passphrase, then twice for the new one. Without a
terminal, it reads the current passphrase from the first line of standard input
and the new one from the second. Only the keyslot changes; the database key and
a running controller are unaffected. A keyslot backup still opens with the
passphrase that was current when it was taken, so protect or retire older
backups accordingly.

If the passphrase is lost, the database cannot be recovered. Stop the controller
services and any manually launched database writers. Move the
old database, its keyslot and any matching `-wal`, `-shm` and `-journal` files
aside together, preserving their ownership and permissions. For the default
paths, these are `/var/lib/neodse/controller.db` and its sidecars. Follow
[bootstrap](DEPLOYMENT.md#bootstrap) on a fresh controller with the correct
`--agent-url` and `--encrypt-database` options, unlock
the new controller, and re-enroll every display. Bootstrap generates new secrets,
an administrator setup code and both listener certificates. Redistribute trust to API
clients and browsers and verify the new agent listener fingerprint during enrollment.

## Certificate renewal

Bootstrap creates independent API and agent listener certificates valid for three years. The controller logs each expiry at startup and warns daily during the last 30 days. An expired API certificate disrupts proxy authorization. An expired agent listener certificate disrupts enrollment and agent connections.

| Generated certificate | Renewal command | Who needs the new public certificate |
| --- | --- | --- |
| Management API (`server.crt`) | `sudo neodse-server renew-certificate --listener api` | API clients and browsers that trust the leaf directly. The local proxy reads its configured trust file on restart. |
| Agent WSS (`agent-listener.crt`) | `sudo neodse-server renew-certificate --listener agent` | Displays that pinned the old leaf. Run `sudo neodse-agent trust-server` on each and verify the new fingerprint through a trusted channel. |

During a maintenance window, stop `neodse-server`, run the command for the selected listener, then start the service. For API renewal, also stop and start `neodse-proxy`. An encrypted database requires `sudo neodse-server unlock` after starting the controller. Both listeners briefly go offline during a controller restart.

API renewal defaults to the existing IPv4 addresses and loopback. Use `--address` to change the management IP. Agent renewal takes its hostname or IP from `server.agent_url`. Read its fingerprint on the controller with:

```bash
openssl x509 -in /etc/neodse/agent-listener.crt -noout -fingerprint -sha256
```

For a CA-issued certificate, obtain the renewed chain and matching key from your PKI, install them at the selected listener's configured paths and restart as above. Clients trusting that CA reconnect automatically when the chain and hostname still validate.

## Upgrade NeoDSE

The refactored database format (`NDSE`, SQLite `user_version=2`) keeps its
file markers across migrations. Unmarked 1.0.x databases and older `NDSG` databases require a
[fresh installation](DEPLOYMENT.md). Never edit the markers manually.

Before upgrading to 1.1.0, review [authorized networks](CONFIGURATION.md#proxy)
in `proxy.yaml` and any local egress configuration. A CIDR with host bits set
prevents the affected service from starting. Confirm the intended network with
its administrator before changing the entry.

Check [service groups](DEPLOYMENT.md#service-groups) on each host. Record any
display-level full-screen clock schedules before stopping the controller.
Migration `0002` removes these legacy overrides. After the upgrade, [publish
the schedules as playlist overlays](#show-the-clock-every-hour).

1. [Back up](#back-up) through step 4. Leave services and other database
   writers stopped. Keep the original packages for rollback.
2. Install the [verified packages](DEPLOYMENT.md#packages) for the new build
   on the controller and displays. Skip bootstrap. Never let different builds
   write to the same database.
3. Run `sudo systemctl start neodse-server neodse-proxy` on the controller.
   [Unlock](#unlocking-the-controller) if encrypted. At startup or unlock,
   the controller applies all pending migrations in one transaction before
   serving requests. There is no separate migration command.
4. Check [readiness](#monitoring). On each previously active display, run
   `sudo systemctl start neodse-agent` and `sudo systemctl try-restart neodse-weston`.
   Verify the screens and schedules.

If a migration fails, the transaction rolls back. Check the [controller logs](#local-service-logs)
before retrying. To roll back a release, stop all writers and [restore the full
pre-upgrade backup](#restore-after-failure) with the matching original binaries.
Never open an upgraded database with an older build.

## Backup and recovery

Use the **same build** that wrote the backup. Keep verified packages, the
database and the matching configuration together. A clean installation uses
[bootstrap](DEPLOYMENT.md#bootstrap). Recovery uses the saved files.

### Back up

1. Record the build, package checksums, host details, service account IDs,
   firewall and trust settings, systemd overrides, local action restrictions
   and disabled services. Plan for an interruption to content and schedules.
2. Stop the agents with `sudo systemctl stop neodse-agent` on the displays.
   On the controller, stop services and any manual database writers.

   ```bash
   sudo systemctl stop neodse-proxy neodse-server
   systemctl is-active neodse-proxy neodse-server
   ```

   Both units should be inactive. The status command returns a nonzero exit
   code when they are stopped.
3. On the controller, save `/var/lib/neodse` and `/etc/neodse`, including any
   SQLite sidecars and the keyslot for an encrypted database. Include custom
   paths, external certificates and keys. Keep the matching passphrase
   separately. On each display, save its enrollment configuration and device
   identity separately so keys stay associated with the right device.
4. Encrypt and restrict access to the backup. Preserve numeric ownership,
   modes, ACLs and extended attributes. Test restoration on an isolated host.
5. To resume, start `neodse-server` and `neodse-proxy`, [unlock if encrypted](#unlocking-the-controller)
   and check [readiness](#monitoring). Start the previously running agents
   with `sudo systemctl start neodse-agent`. Check the screen and any power
   changes that fell in the maintenance window.

### Restore after failure

1. Isolate the replacement controller. Keep the failed installation intact
   for diagnosis. Install the matching package on a clean host and leave the
   services stopped. **Skip bootstrap.**
2. Restore the database, matching keyslot if present, sidecars and configuration
   as one set. Never mix in files from another database. Restore the recorded
   systemd, firewall, trust and SELinux settings.
3. Check [ownership and modes](CONFIGURATION.md). Numeric IDs can change
   between hosts. Match files to the intended service accounts, including
   `neodse-server:neodse-server` for the database, keyslot and sidecars.
4. Start the controller services, unlock if encrypted and check [readiness](#monitoring).
   A backup can restore revoked permissions and credentials. Review accounts,
   tenant membership, display keys, proxy policy and schedules before exposing
   the listeners. Rotate credentials if custody is uncertain.
5. Reconnect one display and verify its identity, playlist and physical state.
   Reconnect the rest only after those checks pass. Confirm the outcome of
   outstanding actions before sending any again.
