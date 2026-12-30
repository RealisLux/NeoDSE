# NeoDSE control API

The dashboard and automation clients use the same HTTPS API. Start with a
service account that can read the fleet. The examples below use Bash and
curl on the controller with the default listener and certificate.

## API access

In **Controller administration → Accounts**, create an **API service account**
for your integration. Copy the token when it appears. In the tenant's
**Permissions**, assign the roles the integration needs.

Use a shell with tracing disabled. Paste the token at the prompt. The
helper passes it to curl on standard input so it stays out of the command
line and shell history.

```bash
curl --fail --cacert /etc/neodse/server.crt https://127.0.0.1:9000/healthz
read -rsp 'NeoDSE bearer token: ' NEODSE_TOKEN; printf '\n'
neodse_api() {
  printf 'Authorization: Bearer %s\n' "$NEODSE_TOKEN" |
    curl --fail-with-body --cacert /etc/neodse/server.crt --header @- "$@"
}
neodse_api https://127.0.0.1:9000/api/v1/session
```

Check the session response for the account ID (`service_account_id`) and
`tenants`. Each tenant lists the roles and capabilities granted to this
account. Enter the ID of the tenant you want to work with. The next request
lists its displays. Choose one by its `agent_id`.

```bash
read -rp 'Tenant ID from the session response: ' TENANT_ID
neodse_api "https://127.0.0.1:9000/api/v1/tenants/${TENANT_ID}/agents"
read -rp 'Display ID from agent_id: ' AGENT_ID
```

Do not export the token or enable shell tracing. When finished, run
`unset NEODSE_TOKEN; unset -f neodse_api`.

### Choose permissions

| Operation | Tenant role |
| --- | --- |
| List displays, check readiness or look up an event | Any functional role below |
| Manage playlists and web permissions | `content_manager` |
| Set power schedules | `schedule_manager` |
| Send alerts or serial commands | `alert_operator` |
| Control screen power and volume | `cec_manager` |
| Restart the renderer or control host power | `system_operator` |
| Open a live preview | `viewer` |
| Stream diagnostics | `support` |

Enrollment and display settings require `tenant_admin`. That role alone
doesn't grant access to the operational endpoints above. A `403` means the
account lacks a required permission. Check both tenant and resource IDs on
a `404`. The controller also returns it for an inaccessible tenant.

## Check readiness

`/healthz` confirms that the process responds. Check that the authenticated
status returns `"status":"ready"` and `"database":true`. On the display
resource, look for a recent heartbeat and `"is_authenticated":true`.

```bash
neodse_api "https://127.0.0.1:9000/api/v1/tenants/${TENANT_ID}/system/status"
neodse_api "https://127.0.0.1:9000/api/v1/tenants/${TENANT_ID}/agents/${AGENT_ID}"
```

## Check delivery

For a display command, HTTP `202` with an `event_id` confirms that the
controller recorded the operation. Execution may still fail. Browser sign-in
can return `202` with a verification challenge and proxy revocation can return
`202` with an empty body. Neither creates a delivery event.

Saving content for a group without current displays can return `204` with no
delivery event. Closing or timing out the API request does not undo a committed
operation, and broadcasts continue for their committed target set. Check
outcomes and physical state before retrying a lost response.

Use the returned `event_id` or the display's `last_event_id`, including
for scheduled actions.

```bash
read -rp 'Event ID: ' EVENT_ID
neodse_api "https://127.0.0.1:9000/api/v1/tenants/${TENANT_ID}/events/${EVENT_ID}"
```

Read `deliveries` for the latest result on each display and `receipts` for the
sequence of reports.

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

Banners, borders, HDMI-CEC, sound, serial and host actions need an authenticated
online agent and are never replayed after an outage.
A single offline target returns `409 agent_offline`. Group and Broadcast commands
record a rejection for each offline target.

## Publish a playlist

The controller proxy must allow the IP addresses of the page and its assets.
Replace the page and asset URLs in this example. The request replaces the
selected display's saved playlist and web permissions.

```bash
neodse_api --request PUT -H 'Content-Type: application/json' \
  --data '{"urls":["https://signage.example/a","https://signage.example/b"],"interval":30,"proxy_allow":["https://assets.example"]}' \
  "https://127.0.0.1:9000/api/v1/tenants/${TENANT_ID}/agents/${AGENT_ID}/playlist"
```

Page origins are authorized automatically. Add API, redirect, font, script and
CDN origins with `proxy_allow`. A grant covers the entire origin.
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

### Schedule a full-screen clock

Include `overlays.clock` in each playlist PUT to keep the clock enabled.
For example, this single-page playlist shows the time every hour.

```json
{
  "urls": ["https://signage.example/a"],
  "overlays": {
    "clock": {
      "interval_minutes": 60,
      "offset_minutes": 0,
      "duration_seconds": 15
    }
  }
}
```

Choose an interval of 5, 10, 15, 30 or 60 minutes and a duration of 1–60
seconds. Both are required. The optional minute offset ranges from 0 to 59
and defaults to zero. The clock always shows local time with seconds and the
date on a translucent panel.

Synchronization and reload preserve the clock. Publishing without a clock or
restoring the waiting screen removes it.

### Target a group or broadcast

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

For a group, `GET /groups/{groupId}/state?revision=N` includes
`playlist_compliance` for content managers and tenant admins. The object
maps each display ID to `compliant`, `modified` or `no_default`. An empty
group returns `{}`. A tenant admin needs the content manager role to read
the playlist itself or change it.

The comparison uses the saved group default and each member's saved
configuration, including offline members. A saved removal counts as a
default. If the group has never published content, every member has
`no_default` even when members have identical playlists. See
[Groups and publication](OPERATIONS.md#groups-and-publication).

### Protect concurrent edits

To avoid overwriting another editor’s work, send the optional
`X-NeoDSE-Version` header on playlist or schedule changes. A mismatch returns
409. Read the target again before retrying. Omitting the header allows an
unconditional edit within the selected membership.

| Target | Playlist version | Schedule version |
| --- | --- | --- |
| Single display | Join `generation` and `revision` from GET `/state` with a hyphen | Use `version` from GET `/schedule` or the literal `none` if absent |
| Group or broadcast | `content_version` from GET `/state` | `schedule_version` from GET `/state` |

### Reload or remove content

Reload every page without cached data while preserving rotation timing and position.

```bash
neodse_api --request POST \
  "https://127.0.0.1:9000/api/v1/tenants/${TENANT_ID}/agents/${AGENT_ID}/playlist/reload"
```

Delete the playlist to restore the waiting screen.

```bash
neodse_api --request DELETE \
  "https://127.0.0.1:9000/api/v1/tenants/${TENANT_ID}/agents/${AGENT_ID}/playlist"
```

Revoke web access while keeping the saved playlist.

```bash
neodse_api --request POST \
  "https://127.0.0.1:9000/api/v1/tenants/${TENANT_ID}/agents/${AGENT_ID}/proxy/revoke"
```

Revocation blocks new authorizations as soon as it is saved and closes existing
streams and tunnels within 60 seconds. It survives synchronization, reload and
reconnection. Publishing a playlist authorizes its destinations again.

## Power schedules

Enable HDMI-CEC on the screen and in the display settings. Leave the Linux host running.
The example turns the screen on at 08:00 and off at 18:00 on weekdays in
the controller's time zone. It enables power-off reminders.

With `schedule_manager`, GET the display’s `/schedule` to read one weekly schedule
or `null`. DELETE clears it. PUT replaces it and requires both `enabled` and
`reminder_enabled`, even when false. The schedule can also show the last power
action’s `last_power_event`, `last_power_status` and `last_power_reason`. Use the
event ID to check delivery while the event is retained.

```bash
neodse_api --request PUT -H 'Content-Type: application/json' \
  --data '{"days":["monday","tuesday","wednesday","thursday","friday"],"power_on":"08:00","power_off":"18:00","enabled":true,"reminder_enabled":true}' \
  "https://127.0.0.1:9000/api/v1/tenants/${TENANT_ID}/agents/${AGENT_ID}/schedule"
```

## Automated alerts and peripherals

Have your webhook adapter call the endpoints below using an `alert_operator`
token. Each request creates a separate event. Store the returned IDs so
you can check the result of each action before retrying.

### Display a banner and play a notification

Send a banner and play the critical sound on one display.

```bash
neodse_api --request POST -H 'Content-Type: application/json' \
  --data '{"message":"Database latency above threshold","severity":"critical","duration_seconds":60}' \
  "https://127.0.0.1:9000/api/v1/tenants/${TENANT_ID}/agents/${AGENT_ID}/banner"
neodse_api --request POST \
  "https://127.0.0.1:9000/api/v1/tenants/${TENANT_ID}/agents/${AGENT_ID}/sound/critical"
```

A banner lasts 1–300 seconds. Send up to 256 characters on one line.
Choose `info`, `warning` or `critical` for both banners and sounds.
The waiting screen hides banners and borders by default. The display
needs a working audio output for sounds.

### Highlight a screen that needs attention

Use `alert_operator` to show a border with the same `info` (blue), `warning`
(orange) or `critical` (red) palette as banners.

```bash
neodse_api --request POST -H 'Content-Type: application/json' \
  --data '{"severity":"critical","duration_seconds":60}' \
  "https://127.0.0.1:9000/api/v1/tenants/${TENANT_ID}/agents/${AGENT_ID}/border"
```

Use `POST /api/v1/tenants/{tenantId}/agents/broadcast/border` with the same payload to target
all displays in the selected tenant. These are transient commands requiring online
agents. Check the returned event for delivery results.

### Control screen power and a serial warning light

Assign `cec_manager`, enable HDMI-CEC in **Display settings → Hardware** and on the
screen, and verify the configured `/dev/cecN` adapter. With the Linux host running,
turn the screen on with the following request.

```bash
neodse_api --request POST \
  "https://127.0.0.1:9000/api/v1/tenants/${TENANT_ID}/agents/${AGENT_ID}/display/on"
```

For audio, replace `on` with `volup`, `voldown` or `mute` and send no body.
Each request sends one remote key press and release. The device determines the
step size. Mute toggles the current state. The former `POST …/display/volume`
route for numeric levels has been removed for individual displays, groups and
broadcasts.

A completed audio receipt confirms transmission. Its `details` field identifies
the target as `audio_target=0` (TV) or `audio_target=5` (receiver). The agent
does not measure the resulting volume. Check the device before retrying an
uncertain command, especially a mute toggle.

Serial actions require `alert_operator`, enabled serial configuration and a
device implementing NeoDSE's [AT command protocol](ARCHITECTURE.md#serial-peripheral-protocol).
The configured `response_timeout_ms` bounds the command write and response
together. A stalled device reports a failed command. Agent shutdown interrupts
pending serial I/O. This request makes a supported beacon blink.

```bash
neodse_api --request POST -H 'Content-Type: application/json' \
  --data '{"command":"beacon","state":"blink","period_ms":500}' \
  "https://127.0.0.1:9000/api/v1/tenants/${TENANT_ID}/agents/${AGENT_ID}/serial"
```

## Display diagnostics

Use `support` in the selected tenant. One operator can stream a display's
logs at a time, for up to five minutes. Treat the output as sensitive.

```bash
neodse_api --no-buffer \
  "https://127.0.0.1:9000/api/v1/tenants/$TENANT_ID/agents/$AGENT_ID/diagnostics"
```

Each nonempty line is JSON with `time_us` (Unix microseconds), `service`,
`level` and `message`. Blank lines keep the stream open. Press Ctrl+C to stop.
If the journal is unavailable, check `systemctl status neodse-diagnostics.socket`
on the client and verify that its package includes `neodse-diagnostics@.service`.

## Accounts and roles

Use a separate administrative token for these examples.
A `controller_admin` can create tenants and accounts and assign its own
tenant roles. Assigning another account's functional roles also requires
`tenant_admin`.

### Create a tenant and assign access

If the tenant exists, skip the first request and enter its ID from
`GET /api/v1/session`. **PUT replaces the entire membership.** Keep any
roles you need or lack permission to change.

```bash
neodse_api --request POST -H 'Content-Type: application/json' \
  --data '{"name":"North campus"}' https://127.0.0.1:9000/api/v1/tenants
read -rp 'Tenant ID: ' TENANT_ID
read -rp 'Your service_account_id from /api/v1/session: ' MY_ID
neodse_api --request PUT -H 'Content-Type: application/json' \
  --data '{"roles":["tenant_admin","content_manager"]}' \
  "https://127.0.0.1:9000/api/v1/tenants/$TENANT_ID/members/$MY_ID"
```

### Create an alert integration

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

DELETE revokes a membership only if you can remove every role. Switch to the
operator token for automation. For token accounts, PUT requires either
`expires_at` (for example `2030-01-01T00:00:00Z`) or `"no_expiry":true`.
Changing `global_roles` preserves explicit tenant assignments.

## Enrollment

Run `neodse-agent enroll` on the display to obtain a pairing code. Use a
`tenant_admin` token for the next two calls. Before replacing a device,
check its ID in `GET /api/v1/tenants/{tenantId}/inventory`.

1. POST the pairing code, for example `{"code":"K7MP-4XRT"}`, to
   `/api/v1/tenants/{tenantId}/pairings/preview`. Verify the intended screen,
   hostname and version.
2. POST the same `code`, the returned `request_id` and an optional `friendly_name`
   to `/api/v1/tenants/{tenantId}/pairings/approve`. Save the returned `agent_id`.

For new displays, optionally include `group_id` with its current `group_revision`.
For a replacement, supply `replace_agent_id` alone with the pairing details.
The display retains its existing group and settings.

## Display settings and sounds

Tenant administrators can manage runtime settings
and upload custom audio for the selected tenant. To automate, read the tenant's
`/api/v1/tenants/{tenantId}/display-settings` or the display's
`/api/v1/tenants/{tenantId}/agents/{agentId}/settings`. PUT the returned
`version` with a complete sparse `overrides` object. Preserve any fields you
still want to override. An omitted field inherits from the parent. For example,
a display can override the clock, border width and output settings
with the following body. Changing rotation briefly interrupts playback and live preview.

```json
{
  "version": "<version from GET>",
  "overrides": {
    "clock": false,
    "border_width": 12,
    "weston_scale": 1.5,
    "weston_transform": "rotate-90"
  }
}
```

A conflict (409) requires reading the current settings before editing again.
The `revision` identifies the effective values. Check it against `status.applied`
on the display resource. A missing status means the display has no current session.
The sound library is available under `/api/v1/tenants/{tenantId}/sounds`.
Upload JSON containing `name` and a base64-encoded `wav`. Use the returned
`id` as the value of a sound override.

## API reference

The [OpenAPI specification](../internal/swagger/openapi.yaml) defines the
request bodies, responses and errors. You can download the version served
by your controller at `https://127.0.0.1:9000/openapi.yaml`.

![Control API routes grouped by operation, with the required roles and the sequence from authentication to delivery results.](../neodse-api-routes.svg)

[All guides](../README.md#documentation)
