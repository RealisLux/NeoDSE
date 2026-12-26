# NeoDSE configuration

[All documentation](README.md)

Start with the files generated during [deployment](DEPLOYMENT.md). This reference
matches the current source version; update all components together when configuration
changes. YAML loaders reject unknown fields, multiple documents, symlinks, non-regular
files, unexpected ownership and excessive permissions.

[Agent](#agent) · [Local egress](#local-egress-advanced) · [Display settings](#controller-managed-settings) ·
[Dashboard authentication](#dashboard-authentication) · [Server and transport](#server-and-transport) · [LAN API access](#lan-api-access) ·
[Proxy](#proxy) · [Content compatibility](#content-compatibility) ·
[Logging](#logging-and-applying-changes)

| File | Owner/mode |
| --- | --- |
| `/etc/neodse/server.yaml` | `root:neodse-server` `0640` |
| `/etc/neodse/proxy.yaml` | `root:neodse-proxy` `0640` |
| `/etc/neodse/server.crt`, `/etc/neodse/agent-listener.crt` | `root:root` `0644` |
| `/etc/neodse/server.key`, `/etc/neodse/agent-listener.key` | `root:neodse-server` `0640` |
| `/var/lib/neodse/controller.db`, its `.keyslot` (when encrypted) and SQLite sidecars | `neodse-server:neodse-server` `0600` |
| `/etc/neodse/agent.yaml` | `root:neodse-agent` `0640` |
| `/etc/neodse/agent.crt` | `root:root` `0644` |
| `/etc/neodse/agent.key` | `root:neodse-agent` `0640` |
| `/var/lib/neodse-agent/` and its `sounds/` directory | `neodse-agent:neodse-agent` `0700` |
| `/var/lib/neodse-agent/settings.json` and cached `sounds/*.wav` files | `neodse-agent:neodse-agent` `0600` |

Bootstrap and enrollment use the packaged paths above. The agent and renderer
both check for `/etc/neodse/agent.yaml` at startup.

Edit each file on its service's host, preserve ownership and modes, then restart
the service and check its journal. Keep secrets out of issue reports and examples.

The shared controller-to-proxy key is 64 hexadecimal characters. Bootstrap writes it to both service configuration files.

## Agent

After installing the client, create `/etc/neodse/agent.yaml` with the
controller's agent listener URL. This is the entire file when the controller
certificate is trusted by the operating system.

```yaml
transport:
  url: wss://signage.example.net:8443
```

For a private CA or the controller's default self-signed certificate, obtain
the trusted public certificate separately and include its path in the same file.

```yaml
transport:
  url: wss://signage.example.net:8443
agent:
  ca_file: /etc/neodse/controller-ca.crt
```

Use only one trust source. The interactive CLI can instead write an
`agent.pinned_certificate` after fingerprint verification. The agent never
automatically trusts an unknown certificate.

The packaged service generates `agent.key` and `agent.crt` alongside
`agent.yaml` on first startup. Keep each display’s key private and unique.
The service renews its managed certificate during the last 30 days of validity,
using the same key and display ID. An agent restart can briefly interrupt the connection.

For external management, set `agent.tls_cert` and `agent.tls_key` to separate
absolute paths outside the managed pair. Install both files before startup.
The agent warns about approaching expiry. Renew these certificates yourself
and restart the agent. A new key requires [replacement enrollment](DEPLOYMENT.md#rotate-or-remove-a-display).

The packaged IPC endpoint is `/run/neodse/ui.sock`. Tests and custom packaging
can set `agent.ui_socket` to match the renderer's `NEODSE_UI_SOCKET`.

[Enroll the display](DEPLOYMENT.md#provision-displays) in its tenant.
Configure logging, hardware and sound in the dashboard. The agent rejects
these settings in `agent.yaml`.

### Local egress (advanced)

By default, browser content goes through the controller's proxy. If the proxy
is unavailable, the display retries through that proxy. It never switches to a
direct connection automatically.

Use local egress when a page or its resources are reachable only from the
display network. This changes the route for **all browser content on that
display**. Only a local administrator can enable it. Add this top-level
section alongside `transport` in `/etc/neodse/agent.yaml`, replacing the example
networks with the smallest ranges needed by the page and its resources.

```yaml
local_egress:
  enabled: true
  authorized_networks:
    - 10.20.30.40/32
    - 192.168.50.0/24
```

Restart with `sudo systemctl restart neodse-agent`. Check the agent journal for
`Local egress enabled for browser content`. To restore the controller proxy,
remove the section or set `enabled: false` and restart the agent again.

- The agent resolves DNS and opens HTTP connections and HTTPS tunnels from
  the display. WebKit remains confined to the loopback relay. Allow the agent
  to reach DNS and the required destinations in the [site firewall](FIREWALL.md).
- The local list replaces `proxy.authorized_networks` for this display.
  Enabling requires at least one IPv4 CIDR with no host bits set. Use `/32`
  for a single address. The same [forbidden addresses](#proxy) apply.
- The controller still authorizes playlist and `proxy_allow` origins. Use a
  matching controller build. A missing session, denied origin or unavailable
  authorization service blocks the request. Local egress provides no offline
  access and has no fallback to the controller proxy.
- The dashboard, API and cached settings cannot change this option. Enrollment,
  control, sound downloads and live viewing keep their existing routes.

### Controller-managed settings

Select a tenant where you hold `tenant_admin` and open **Tenant administration → Display settings**.
Choose **Tenant defaults** or an individual display. A checked **Use tenant**
or **Use built-in** box inherits that field. Clear it to override the value.
Reset restores inheritance after you save. The friendly name belongs to
the individual display and can be cleared independently.

The controller applies settings to connected displays. Offline displays receive
the latest values when they reconnect. **Check status** shows the current
session's report, including detected adapter names and any missing components.
Allow a heartbeat interval (about ten seconds) for a status update.

| Setting | Default | Accepted values |
| --- | --- | --- |
| `log_level` | `info` | `info`, `verbose` or `debug` |
| `diagnostics_retention_minutes` | `60` | Remote journal history in minutes, from 1 to 1440. Set 0 to disable remote history and live logs. |
| `cec_enabled`, `cec_adapter` | `false`, `cec0` | Linux CEC adapter name, e.g. `cec1` |
| `serial_enabled`, `serial_port` | `false`, `ttyUSB0` | `ttyUSB`, `ttyACM`, `ttyS` or `ttyAMA` followed by one to three digits |
| `baudrate` | 9600 | 1 through 115200, raw 8N1 |
| `response_timeout_ms` | 5000 | 100 through 60000 ms for the command and reply |
| `sound_info`, `sound_warning`, `sound_critical` | Corresponding packaged sound | `info`, `warning`, `critical` or an uploaded sound ID in this tenant |

### Offline startup

The packaged agent automatically saves the last authenticated configuration
in `/var/lib/neodse-agent/`. Manage it through the dashboard or API. Local
edits invalidate the integrity check. There is no extra installation step.

On restart, the agent restores the friendly name, logging level, hardware
settings, GTK appearance, output scale and rotation, and assigned alert sounds
before contacting the controller. GTK shows the connection screen while the
controller is unavailable. Playlists, web pages, commands, transient alerts,
pairing codes and session credentials are never restored from this cache.

After enrollment, each client needs one connection to the controller to
populate its offline settings and sound cache. The cache also authenticates
the enrollment timestamp used to limit diagnostic history.

A first installation or invalid cache uses the built-in defaults. Changing
the device key, controller URL, pinned certificate or configured CA bundle
also invalidates the cache. After reconnection, the controller supplies the
current settings. Unchanged settings leave the cache and compositor alone.
If the disk is unavailable for writes, the running agent can still apply
updates in memory. Check **Display settings → Check status** and the agent
journal for cache errors.

`sudo neodse-agent remove-config` deletes the cached settings and sounds
along with local enrollment. A display cannot learn of a remote removal
while offline. It clears the old settings when the controller confirms
the display is unpaired or assigned a different ID.

### Sound and peripherals

On each display, grant `neodse-agent` access only to the hardware it uses.
Check the owning groups on the device nodes. Group membership can grant access
to other devices in that group. Run only the applicable commands below, then
restart the agent once to apply the memberships.

| Device | Typical group | Command on the display |
| --- | --- | --- |
| ALSA audio (`/dev/snd/`) | `audio` | `sudo usermod -aG audio neodse-agent` |
| HDMI-CEC (`/dev/cec0`) | `video` | `sudo usermod -aG video neodse-agent` |
| Serial (`/dev/ttyUSB0`) | `dialout` | `sudo usermod -aG dialout neodse-agent` |

```bash
id neodse-agent
sudo systemctl restart neodse-agent
```

Upload up to 64 custom sounds per tenant under **Tenant administration → Sound library**.
Use mono or stereo 16-bit PCM WAV files at 44.1 kHz, at most ten seconds and 1768096
bytes including metadata. Preview a sound in the browser. Assign it under
**Display settings → Alerts**. Remove all assignments before deleting a sound.

The agent checks the size, SHA-256 digest and WAV format on download and
again on startup. It removes cached files when their assignments disappear.
While a clip is missing or damaged it plays the corresponding packaged
sound and retries downloading on subsequent heartbeats. Playback uses the
fixed `/usr/bin/aplay` player and ALSA's default output. Configure speakers,
device access and mixer levels on the host.

Enable HDMI-CEC on the physical display before enabling the adapter under
**Display settings → Hardware**. Power
commands target TV address `0`; audio commands prefer an Audio System at address
`5`, falling back to the TV. Screen power commands do not boot or shut down the
Linux host.

Serial peripherals must implement the [NeoDSE AT
protocol](ARCHITECTURE.md#serial-peripheral-protocol). Match the port and baud
rate in **Display settings → Hardware**.

The agent opens the port for each command and keeps DTR asserted when closing
it. A board that restarts on a DTR change, such as many Arduino-compatible
controllers, therefore restarts only on the first command after it is connected
or the host boots. That command can time out while the board starts; send it
again.

Remote WebKit views always use the agent's content relay. For web destinations, see
[proxy](#proxy) and [content compatibility](#content-compatibility).

### Weston DRM and VNC outputs

Weston runs its stock DRM and VNC backends. At startup,
`/usr/lib/neodse/neodse-weston-config` selects the first connected DRM connector
and writes `/run/neodse/weston.ini`. VNC mirrors that output at its active
modeline through `mirror-of`; the mirror cannot be resized. `force-on=true`
keeps it available when a screen drops HDMI hotplug during standby. Connected
displays normally need no manual video mode; Weston selects its renderer normally.

`/run/neodse` is owned by `neodse-ui:neodse-ipc` with mode `0750`: the agent can
connect to the renderer's `0660` socket but cannot replace it or the compositor
configuration.

Weston and the UI do not start while no screen is connected; the agent stays
available. Connecting a screen later starts Weston through the packaged udev rule
`/usr/lib/udev/rules.d/71-neodse-display-hotplug.rules`, unless
`neodse-weston.service` is disabled. To start it manually and read its log:

```bash
sudo systemctl start neodse-weston.service
sudo journalctl -b -u neodse-weston.service
```

Use **Tenant administration → Display settings → Output** for the selected tenant
or display. On a cold boot Weston uses the [cached output settings](#offline-startup).
Without a valid cache it starts at 1× with no rotation.

| Setting | Default | Accepted values |
| --- | --- | --- |
| `weston_scale` | `1` | `1` through `3` in steps of `0.1`. |
| `weston_transform` | `normal` | `normal`, `rotate-90`, `rotate-180` or `rotate-270` clockwise |

[Weston](https://manpages.debian.org/trixie/weston/weston.ini.5.en.html#scale=factor)
uses an integer scale. NeoDSE rounds down to a minimum of 1 and applies the
remaining multiplier to GTK sizes and WebKit zoom. For example, 2.5× uses
Weston at 2× and the renderer at 1.25×. The physical video mode stays the same.
Fractional adjustments within one Weston scale apply live.

A rotation or integer scale change restarts Weston and GTK, briefly interrupting
playback and live view. The agent staggers restarts by 1–10 seconds and
reconnects after the service restart delay (15 seconds). The host stays up.
Weston regenerates `/run/neodse/weston.ini` on startup. If it fails to start
with the requested mode, the next start uses 1× and no rotation. Open **Check
status** to see a mismatch. Save a different rotation or integer scale before
retrying a failed mode.

VNC listens only on `127.0.0.1:5900`. The live-view stream is one-way; neither
the operator nor controller needs direct VNC access. See
[live display](ARCHITECTURE.md#live-display) for authentication, JPEG framing and
loopback encryption. The package configures Weston's PAM service to use
`/usr/lib/neodse/neodse-vnc-auth` through `pam_exec.so` and restores the distribution
PAM file on removal.

<details>
<summary>Manage the local VNC certificate on a display</summary>

Installation creates a device-local TLS identity in `/var/lib/neodse-vnc`.
Both files are root-owned: `server.key` uses mode `0600`, `server.crt` mode `0644`.
The directory must be root-owned and not group/world writable. Systemd passes
the key to Weston with `LoadCredential`. The agent trusts only this certificate
for `127.0.0.1`; invalid or missing trust blocks capture. Keep the host clock correct.

The certificate lasts ten years. Manage its lifecycle as follows:

- **Renew:** package installation reuses the key and renews the certificate when
  fewer than 30 days remain. For manual renewal, run
  `sudo /usr/lib/neodse/neodse-vnc-tls`, then restart Weston. There is no renewal daemon.
- **Rotate after compromise:** stop Weston, remove both identity files as root,
  run the helper, then start Weston. The helper rejects unsafe permissions,
  mismatched keys and an existing certificate with a missing key.
- **Back up or remove:** encrypt private-key backups and never share identities
  between displays. Package removal keeps the identity; delete its directory
  when decommissioning the host.

</details>

The UI waits for Weston's `systemd-notify.so` / `Type=notify` readiness signal
and checks compositor activity, so a stale Wayland socket is insufficient.
After moving the cable to another output, restart Weston to change the mirror
source. Weston runs with `NoNewPrivileges` and core dumps disabled.

GTK and WebKit can use the GPU: the renderer service may open DRM devices,
through the `video` and `render` groups of `neodse-ui`, but no other hardware.
If the graphics driver misrenders, run `sudo systemctl edit neodse-ui.service`,
add `PrivateDevices=true` under `[Service]` and restart the service: the
renderer then draws on the CPU.

### Display memory limits

The display services use percentages of installed physical RAM so their budgets
grow with the host. The UI budget covers GTK and all WebKit subprocesses,
including the six playlist views; Weston has a separate compositor/DRM/VNC budget.

| Service | `MemoryHigh` (throttling) | `MemoryMax` (hard limit) |
| --- | --- | --- |
| `neodse-ui.service` | 60% | 70% |
| `neodse-weston.service` | 10% | 15% |

On a 4 GiB display these hard limits are about 2.8 GiB and 0.6 GiB; on an 8 GiB
display they are about 5.6 GiB and 1.2 GiB. The combined caps budget 15% for the
OS and agent. This is a starting allocation, not a reservation or a measured
capacity guarantee; parent slice limits can further reduce the effective limits.

Exceeding `MemoryHigh` forces reclaim and throttles processes. A threshold below
the working set can cause progressive slowdown and apparent freezes without an
OOM kill or service restart. Raising only `MemoryMax` leaves that throttling in
place. See [systemd resource control](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html).

<details>
<summary>Measure memory pressure and adjust the service limits</summary>

Check both services during a representative full-playlist run, including live
view, at the deployed resolution:

```sh
systemctl show neodse-ui.service neodse-weston.service \
  -p MemoryCurrent -p MemoryPeak -p EffectiveMemoryHigh -p EffectiveMemoryMax \
  -p ControlGroup
```

On cgroup v2, inspect `memory.events` and `memory.pressure` under each reported
`ControlGroup` path in `/sys/fs/cgroup`. Increasing `high` counts indicate
throttling; `oom`/`oom_kill` counts indicate allocation failures or killed
processes. Tune both thresholds with `sudo systemctl edit SERVICE` using a
`[Service]` section, keeping headroom above measured peak usage and sufficient
RAM for the rest of the host. After changing units, apply them with:

```sh
sudo systemctl daemon-reload
sudo systemctl restart neodse-weston.service neodse-ui.service
```

</details>

### UI appearance settings

Edit appearance and alerts in **Display settings**. Save to update running
widgets and WebKit zoom. The individual appearance scales and zoom range from 0.5 through 3
and multiply the [output scale](#weston-drm-and-vnc-outputs).
The following names also apply to the management API.

| Setting | Default | Effect |
| --- | --- | --- |
| `disconnect_grace_seconds` | 5 | Delay before showing the disconnection screen, from 0 through 3600 seconds |
| `artwork_scale` | 1 | Illustration size, fitted to the display |
| `logo_scale`, `name_scale`, `clock_scale` | 1 | Independent corner overlay sizes |
| `banner_scale` | 1 | Banner and icon size |
| `zoom` | 1 | WebKit page zoom |
| `border_width` | 6 | Border width in logical pixels, from 1 through 64 |
| `border_flash` | false | Alternate visibility every 500 ms |
| `alert_symbol` | true | Center symbol synchronized with the border |
| `animation` | true | Animate the waiting dots when GTK animations are enabled |
| `logo` | true | Status N in the lower corner |
| `show_name`, `clock` | true | Friendly name and local time in the corners |
| `fullscreen_clock` | false | Show a scheduled clock over the playlist |
| `fullscreen_clock_interval` | 60 | Minutes between appearances. Choose 15, 30, 60, 120, 180 or 360 |
| `fullscreen_clock_offset` | 0 | Shift the schedule forward by 0 through 59 minutes |
| `fullscreen_clock_duration` | 15 | Show the clock for 1 through 300 seconds |
| `fullscreen_clock_seconds` | true | Include seconds in the 24-hour time |
| `fullscreen_clock_date` | false | Show the local date (YYYY-MM-DD) below the time |
| `device_info` | false | Friendly name (or hostname if unnamed) and LAN address on the waiting screen |
| `status_message` | false | Detailed status diagnostics on the waiting screen |
| `status_overlays` | false | Allow banners, border, center symbol, name and corner clock on status screens |

For an [hourly full-screen clock](OPERATIONS.md#show-the-clock-every-hour), enable
`fullscreen_clock`. The display calculates intervals from local midnight plus
the offset. For example, an interval of 120 and an offset of 5 show the clock
at 00:05, 02:05 and every two hours after that. Skipped local times are missed
and repeated local times repeat the clock. Joining a playlist during a clock
window shows only the remaining time.

Native GTK status screens cover display startup, connecting to the controller,
waiting for a playlist assignment or scheduled start, and loss of controller
or content-proxy connectivity. The heading and illustration identify the current
state, and the corner N matches the illustration's status color. Device
information and detailed agent messages are optional.
These options also apply after a GTK restart.

When the agent loses its controller connection or the relay encounters an
unavailable content proxy, the corner N turns red. An active playlist stays
visible during the grace period. A continuous outage then switches the display
to the disconnection screen while the WebKit views stay loaded. Playback returns
to the playlist position for the current time after connectivity recovers.
If no playlist is playing, the disconnection screen appears as soon as the
failure is reported.

An individual page load or proxy error turns the corner N amber when the
controller and proxy connections are healthy. A page's warning clears when
that page recovers or is replaced.

## Dashboard authentication

The dashboard supports local passwords and optional LDAP. Enter the bootstrap
code in the local password field and choose a new password. Reserve bearer
tokens for direct API access by separate service accounts. Create
tenants and copy their IDs from `GET /api/v1/session` before configuring group
grants. See [local account setup](OPERATIONS.md#dashboard).

Edit `authentication` alongside `server` in `/etc/neodse/server.yaml`.
Merge the settings below into that section, preserving the generated
`totp_key`. See [two-step verification](#two-step-verification-totp).
This example grants one team access to two tenants and another team content
management in the first tenant. Replace the example IDs and DNs.

```yaml
authentication:
  totp_key: "<keep the key generated by bootstrap>"
  require_totp: false
  idle_minutes: 30
  max_minutes: 480
  disable_local: false
  ldap:
    enabled: true
    type: openldap
    url: ldaps://directory.example.org:636
    ca_file: /etc/neodse/ldap-ca.pem
    bind_dn: cn=neodse-reader,ou=services,dc=example,dc=org
    bind_password_file: /etc/neodse/ldap.secret
    user_base_dn: ou=people,dc=example,dc=org
    member_attribute: member
    groups:
      - dn: cn=monitors,ou=groups,dc=example,dc=org
        tenants:
          "0123456789abcdef0123456789abcdef": [viewer]
          "11111111111111111111111111111111": [alert_operator]
      - dn: cn=editors,ou=groups,dc=example,dc=org
        tenants:
          "0123456789abcdef0123456789abcdef": [content_manager]
```

Use the exact group DN. Each matching group adds its [tenant roles](OPERATIONS.md#accounts-and-roles)
to the user's effective permissions. An unmapped group grants nothing. A user
without a matching group cannot sign in. For controller administration, set
`controller_admin: true` alongside the group's `dn`. This grants global control,
including credential management. Use a separately managed group for this
privilege. Only give it `tenants` if it also needs explicit tenant roles.
Protect the directory ACLs governing group membership, group names and user IDs.

| Directory | Settings and required attributes |
| --- | --- |
| OpenLDAP | Use `type: openldap`. Users enter their `uid`. The reader needs `entryUUID` and access to `pwdAccountLockedTime` if used. Use `member` for groupOfNames, `uniqueMember` for groupOfUniqueNames or `memberUid` for POSIX groups. |
| Active Directory | Use `type: ad`, `member_attribute: member` and full DNs for the reader and groups. Users enter `sAMAccountName` without a domain prefix. The reader needs `objectGUID`, `accountExpires` and access to filter on `userAccountControl`. Disabled and expired users are excluded. |

The reader must find exactly one user in the configured subtree and be able to
search the membership attribute at each mapped group DN. Configure 1–64 groups
in one directory. By default, only direct membership counts. Active Directory
also supports [nested membership per mapping](#active-directory-nested-groups-agdlp).
AD primary groups and referral chasing are unsupported. The controller checks group
membership at login and again on first use after one minute. It uses the reader
for refreshes and compares the immutable user identifier. A failed lookup,
replaced identity or loss of all mapped groups ends access. Password changes
alone may leave an existing session active until expiry. Directory identities
are separate from local accounts even when names match.

Use a read-only bind account. Store its password as one line and the issuing
CA certificates as PEM. Use absolute paths and `root:neodse-server` ownership
with mode `0640` for both files. Omit `ca_file` to use system trust where
permitted. On Enterprise Linux with the packaged SELinux policy supply the
CA file under `/etc/neodse`. Permit outbound DNS and TCP 636 for LDAPS
or TCP 389 for `ldap://` with mandatory StartTLS. Both verify the server
certificate and hostname. The five-second timeout covers the entire lookup.

Restart the controller after editing authentication settings or replacing
secrets. Verify tenant access with a mapped account and check that an unmapped
user is denied. Confirm a working administrator login before disabling any
method. `disable_local` hides local sign-in. Keep at least one dashboard
method enabled. If directory access fails, a host administrator can set
`disable_local: false`, restart the service and use
[administrator recovery](OPERATIONS.md#accounts-and-roles).

Sessions expire after 30 idle minutes or eight hours by default. Configure
both limits in whole minutes from 1 to 1440, with the idle limit no greater
than the absolute limit. Dashboard polling and live streams do not extend idle
time. Controller restarts end all dashboard sessions.

### Two-step verification (TOTP)

Bootstrap generates the required `authentication.totp_key`. Leave it in
`server.yaml` even when enrollment is optional. The controller rejects
configurations that omit the key.

By default, `authentication.require_totp` is false. Local and LDAP/AD users
can enroll voluntarily. Once enrolled, an account needs its second factor
on every sign-in, including after a password reset.

To require TOTP, first [enroll an administrator](OPERATIONS.md#dashboard)
and verify that they can sign in. Set `authentication.require_totp: true`
and restart. Unenrolled users must confirm a new authenticator at their
next password sign-in. The first enrollment relies on the primary credential,
so protect invitations and plan the rollout with users.
Direct bearer API calls remain available with the token's full permissions.
Use separate, least-privileged service accounts and protect their tokens.

Back up the key securely and separately from the controller database.
It encrypts authenticator seeds even for plaintext SQLite deployments.
Losing or replacing the key locks out enrolled users, including those with
recovery codes. Keep the controller and phones synchronized to network time.

### Active Directory nested groups (AGDLP)

For **Accounts → Global groups → Domain Local groups → Permissions**, map
the domain local group to NeoDSE roles. For example, add Alice to
`GG_Operations`, then add `GG_Operations` to `DL_NeoDSE_Editors`. Under
`authentication.ldap`, keep the connection and bind settings from the example
above and use the following AD settings and mappings.

```yaml
type: ad
member_attribute: member
groups:
  - dn: CN=DL_NeoDSE_Editors,OU=Groups,DC=example,DC=org
    nested: true
    tenants:
      "0123456789abcdef0123456789abcdef": [content_manager]
  - dn: CN=NeoDSE_Admins,OU=Groups,DC=example,DC=org
    controller_admin: true
```

Alice receives `content_manager` in the specified tenant. The global group
needs no mapping. The second mapping requires direct membership, so nesting
`GG_Operations` inside `NeoDSE_Admins` would grant no controller privileges.

With `nested: true`, AD evaluates direct and indirect membership using
[LDAP_MATCHING_RULE_IN_CHAIN](https://learn.microsoft.com/en-us/windows/win32/adsi/search-filter-syntax)
on the mapped group's `member` links. The queried domain controller must be
able to resolve the full chain. Protect membership changes on **every** group
in that chain. Removing a link removes the inherited grant at the next
membership refresh once AD reflects the change, unless another path still
grants it. OpenLDAP mappings reject `nested: true`.

## Server and transport

| Field | Value or behavior |
| --- | --- |
| `server.api_listen` | Loopback or private IPv4 management listener, normally `127.0.0.1:9000`. |
| `server.disable_pairing` | Defaults to `false`. Set to `true` to disable new pairing codes and approvals while allowing enrolled keys to reconnect. |
| `server.agent_listen` | WSS address and port. The default `0.0.0.0:8443` accepts IPv4 only. Use `"[::]:8443"` for IPv6 only or bind a specific local IP. |
| `server.agent_url` | WSS origin advertised to installers. Include this hostname or IP in the agent listener certificate SAN. |
| `server.content_proxy` | Fixed loopback upstream for authenticated content streams, default `127.0.0.1:3128`. Match `proxy.listen`. |
| `server.content_limits.max_connections` | Concurrent WSS content streams for the fleet, 1–65536. Omitted or `0` selects 2048. |
| `server.content_limits.max_agent_connections` | Concurrent WSS content streams per authenticated display, 1–1024 and at most the fleet limit. Omitted or `0` selects 32. |
| `server.tls_cert`, `server.tls_key` | Absolute paths to the management HTTPS certificate chain and key. Bootstrap writes `server.crt` and `server.key`. |
| `server.agent_tls_cert`, `server.agent_tls_key` | Required absolute paths to the agent-facing WSS certificate chain and key. Bootstrap writes `agent-listener.crt` and `agent-listener.key`. Use a distinct private key even when both certificates have the same issuer. |
| `server.database` | SQLite path, default `/var/lib/neodse/controller.db`. |
| `server.plaintext_database` | Defaults to true. Bootstrap with `--encrypt-database` to create an encrypted database and keyslot. Changing the setting does not convert an existing database. |
| `server.proxy_internal_psk` | Required shared secret matching `proxy.internal_psk`. It authenticates requests between the proxy and controller, including on loopback. |
| `server.event_retention_days` | Event retention from 1 to 3650 days, default 30. |
| `server.log_level` | `info`, `verbose` or `debug`. |

The agent listener admits at most 4,096 open TCP connections from one non-loopback
source address before TLS. Displays behind the same NAT share this budget across
enrollment, control and content streams. Across all sources, the socket budget
is the fleet content limit plus 4,096 control connections and 128 additional
sockets for handshakes and reconnects.

With a shared issuing CA, give the API and agent endpoint distinct DNS names and scope each certificate to its own names. TLS hostname verification does not distinguish ports. Displays using a private CA can select its trust bundle with `--ca-file` during enrollment.

### LAN API access

The API, dashboard and OpenAPI file share `server.api_listen` in
`/etc/neodse/server.yaml`. Use a stable private IPv4 address already assigned to
the controller. Replace these example values throughout: `192.168.50.10:9000`
for the controller, `192.168.50.0/24` for management clients and `eth0` for the
LAN interface.

1. **Set the LAN listener.** Change only `api_listen` in the existing `server:`
   mapping; keep the other keys and paths:

   ```yaml
   server:
     api_listen: 192.168.50.10:9000
   ```

   Use a literal private IPv4 address and an explicit port. Wildcard addresses
   such as `0.0.0.0`, public IPs, DNS names and IPv6 are rejected. Preserve
   `root:neodse-server` ownership and `0640` mode.

2. **Prepare TLS.** The certificate must include the LAN IP in its Subject
   Alternative Names. Back up the certificate/key pair securely, then replace
   the bootstrap certificate with one covering the LAN IP and loopback. Start
   the services only after renewal succeeds:

   ```bash
   sudo systemctl stop neodse-proxy neodse-server &&
     sudo neodse-server renew-certificate --address 192.168.50.10 &&
     sudo systemctl start neodse-server neodse-proxy
   ```

   If installation fails, the command attempts to restore the previous files.
   Keep both services stopped until the pair is verified. If automatic restoration
   fails too, restore both files from the same backup before restarting.

   Distribute and trust the new public certificate before connecting. With an
   organizational CA, install the matching pair at `server.tls_cert` and
   `server.tls_key`, then restart both services. Include the LAN IP, `127.0.0.1`
   for the proxy and any user-facing DNS names; `proxy.tls_ca` or system trust
   must validate it. API renewal preserves the agent listener certificate and its display pins.

   With encryption enabled, the controller starts locked after either procedure. Run
   `sudo neodse-server unlock` before verifying access; see
   [unlocking the controller](OPERATIONS.md#unlocking-the-controller).

3. **Allow access through the firewall.** An administrator must apply and verify
   the [source-restricted LAN rules](FIREWALL.md#lan-api-access). That guide covers
   zone selection, persistence and review using firewalld; adapt the rules to the
   host's active firewall manager.

4. **Verify both listeners.** On the controller:

   ```bash
   sudo systemctl status neodse-server neodse-proxy --no-pager
   sudo ss -ltnp 'sport = :9000'
   curl --fail --cacert /etc/neodse/server.crt https://127.0.0.1:9000/healthz
   ```

   From a LAN workstation with a securely obtained public certificate:

   ```bash
   curl --fail --cacert ./neodse-server.crt https://192.168.50.10:9000/healthz
   ```

   Open `https://192.168.50.10:9000/` for the dashboard or
   `https://192.168.50.10:9000/openapi.yaml` for the API specification.
   `/healthz` confirms liveness. Use authenticated
   `/api/v1/tenants/{tenantId}/system/status` to confirm readiness.

The server retains its loopback listener on the same port. Leave
`proxy.backend_url: https://127.0.0.1:9000` unchanged when changing only the address.
If you change the port, update the proxy's loopback port, firewall rules and API URLs.

To remove LAN access, restore `server.api_listen: 127.0.0.1:9000`, restart the server,
run `sudo neodse-server unlock` if the database is encrypted, and follow
[Remove LAN API access](FIREWALL.md#remove-lan-api-access) to remove the
associated firewall rule.

## Proxy

| Field | Value or behavior |
| --- | --- |
| `proxy.listen` | Loopback IPv4 address and TCP port, default `127.0.0.1:3128`. |
| `proxy.backend_url` | Required HTTPS controller URL. Bootstrap sets `https://127.0.0.1:9000`. Omitting the port selects 443. |
| `proxy.internal_psk` | Required 64-character hexadecimal key matching `server.proxy_internal_psk`. |
| `proxy.tls_ca` | Optional absolute normalized CA certificate path, added to system trust. Keep the generated value for the bootstrap certificate. |
| `proxy.authorized_networks` | Destination IPv4 CIDRs; an empty or omitted list denies every destination. Bootstrap leaves it empty. |
| `proxy.max_connections` | Concurrent proxied requests and tunnels for the whole fleet, 1–65536. Omitted or `0` selects 2048. |
| `proxy.max_agent_connections` | Concurrent proxied requests and tunnels per display, 1–1024 and at most `max_connections`. Omitted or `0` selects 32. Each display's local relay also accepts at most 64 connections, so higher values have no further effect. |
| `proxy.log_level` | `info` (default), `verbose` or `debug`. |

Omit `proxy.tls_ca` only when the controller certificate is already trusted by the
system.

A tunnel holds its slot for as long as the page keeps it open, for example a
WebSocket or a streaming connection. The defaults cover six pages with several
supporting origins each on 64 displays. When a limit is reached, the proxy
refuses the connection and logs `Proxy fleet connection capacity reached` or
`Proxy display connection capacity reached` at most every 30 seconds. The controller
also reserves a WSS stream for each open browser connection and returns HTTP 429
when its stream budget is full. To raise fleet or per-display capacity, adjust the
corresponding limit in both `proxy.yaml` and `server.yaml`, then restart
`neodse-proxy` and `neodse-server`. While the controller is locked or
unreachable, the proxy refuses requests and logs
`Proxy authorization unavailable` at most every 30 seconds, with a count of
suppressed repeats.

The loopback proxy accepts up to `max_connections` + min(`max_connections`, 128)
open TCP sockets, or 2,176 by default. Idle connections and incomplete requests
consume a socket. The per-display request limit applies after the controller
authenticates the credentials.

`authorized_networks` accepts private or public IPv4 CIDRs and applies to both
resolved DNS names and numeric URLs. To permit all otherwise eligible IPv4
addresses, use `0.0.0.0/0`. Loopback, link-local, multicast and unspecified
destinations remain forbidden even when covered by an authorized network. Network
permission does not replace origin authorization: playlist URLs and `proxy_allow`
still determine which HTTP(S) origins an agent may request.

```yaml
proxy:
  authorized_networks:
    - 10.20.0.0/16
    - 192.168.50.0/24
```

### Content compatibility

Playlist URLs must use HTTP(S); `proxy_allow` lists supporting origins. Pages
must work without sign-in; NeoDSE does not automate authentication or restore
website sessions. Authorize supporting origins (APIs, redirects, fonts, scripts)
and their IPv4 destination networks separately.

The renderer dismisses JavaScript dialogs, leaves pages despite before-unload
prompts, and rejects login, file-selection and print dialogs. Content that needs
these interactions is unsupported.

Secure WebSocket (`wss://`) content uses HTTPS CONNECT. Authorize a separate
WebSocket endpoint as `https://host:port` in `proxy_allow`, never as a `wss://`
playlist or allowlist URL. Plain `ws://` content upgrades are unsupported; this
does not affect NeoDSE's agent/controller WSS connection.

Test each application on a display before rollout. It must reconnect after dropped
connections: the relay and proxy close a connection that has carried no data in
either direction for five minutes. Plain HTTP responses, including streams and
downloads, last at most five minutes and HTTPS tunnels at most four hours.
Authorization is checked every 30 seconds, with leases of at most 60 seconds.
Credentials belong to the authenticated agent transport session and do not
expire periodically. A disconnect, new session, revocation, or denied or
unavailable authorization closes the connection at the next check.

## Logging and applying changes

Logging goes to journald:

- `info`: lifecycle and actionable failures.
- `verbose`: one redacted completion summary per request or tunnel.
- `debug`: connection-stage details; the controller currently uses the same
  operation summaries as `verbose`.

At the default `info` level, the controller logs `API audit` records for changes,
denials and the start of live preview and diagnostics streams. Match the action,
actor, tenant and request ID to the event ID when present. The controller limits
repeated unauthenticated failure logs by source address.

Set **Diagnostics history** in **Display settings** to limit how far back
[Display diagnostics](OPERATIONS.md#display-diagnostics) can read. Changing the
window closes any current stream. The setting does not change local journald
storage or delete entries. Increasing it can expose older entries still in the
local journal for the same enrollment. **Agent logging** separately controls
which messages the agent writes.

For HDMI-CEC diagnostics, set **Agent logging** to `verbose` in **Display settings** to log command
results, adapter details, audio-target selection and fallback, and observed
power-state changes. Command summaries use `result=sent` when the CEC exchange
succeeds; the display's reported power state is logged separately. Failed
commands also retain the normal INFO-level `Command failed` entry.

At `debug`, the agent additionally logs the transmitted and returned CEC frame
bytes, reply opcode, kernel TX/RX status masks, retry/error counters and exchange
duration, along with unchanged power probes. These traces cover exchanges
initiated by NeoDSE. Repeated successful probes with an unchanged state remain
silent at `verbose`.

Use `sudo journalctl -u neodse-agent --since '-5 minutes' --no-pager` to
inspect client logs. Restart the agent after editing its local bootstrap
file. Dashboard changes take effect while the agent is running.

## Enterprise Linux

The controller can bind TCP ports labeled `http_port_t`. Enterprise Linux 9
and 10 already assign this type to the agent WSS port (8443) and the
management HTTPS port (9000). The local content proxy uses `squid_port_t`
on TCP 3128. The defaults require no local port mappings.

For a custom controller listener, choose an unused, unprivileged port from
`sudo semanage port -l | grep '^http_port_t '`. Keep the agent and management
ports distinct. If a port belongs to another service, preserve its label and
choose a different port. Update the advertised agent URL or the proxy backend
as appropriate, along with the [firewall rules](FIREWALL.md).

The SELinux policy labels the packaged paths. Files copied into `/etc/neodse`,
such as a certificate from your CA, inherit the right label; after moving files
there with `mv`, run `sudo restorecon -RF /etc/neodse`. Files elsewhere need the
matching type:

| Custom file | SELinux type |
| --- | --- |
| Service configuration and both listener certificate/key pairs | `neodse_etc_t` |
| `server.database` directory | `neodse_server_var_lib_t` |
| `proxy.tls_ca` | `neodse_etc_t` or the system `cert_t` |

Persist each mapping with `semanage fcontext`, then apply it with `restorecon`:

```bash
sudo semanage fcontext -a -t neodse_etc_t '/srv/neodse-tls(/.*)?'
sudo restorecon -RFv /srv/neodse-tls
```
