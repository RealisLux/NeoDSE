# NeoDSE configuration

[All documentation](README.md)

Start with the files generated during [deployment](DEPLOYMENT.md). This reference
matches the current source version; update all components together when configuration
changes. YAML loaders reject unknown fields, multiple documents, symlinks, non-regular
files, unexpected ownership and excessive permissions.

[Agent](#agent) · [Display configuration](#display-configuration-file) ·
[Server and transport](#server-and-transport) · [LAN API access](#lan-api-access) ·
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
| `/etc/neodse/display.env` | `root:root` `0600` |
| `/etc/neodse/agent.crt` | `root:root` `0644` |
| `/etc/neodse/agent.key` | `root:neodse-agent` `0640` |

For a custom path, pass `--config` and override the packaged systemd unit's explicit
default path. Give the service the required filesystem permissions and access.

Edit each file on its service's host, preserve ownership and modes, then restart
the service and check its journal. Keep secrets out of issue reports and examples.

The shared controller-to-proxy key is 64 hexadecimal characters. Bootstrap writes it to both service configuration files.

## Agent

Enrollment generates the agent configuration and device identity. The agent retrieves its immutable ID from the controller at startup. Omit `agent.id` from YAML. Field names below include their YAML mapping prefix.

| Field | Value or behavior |
| --- | --- |
| `agent.friendly_name` | Optional friendly name suggested during pairing, up to 32 characters. The administrator chooses the final label during approval. Shown on the waiting screen and over playlist content unless hidden by the UI settings. |
| `agent.tls_cert` | Absolute path to the PEM device certificate. Enrollment creates `/etc/neodse/agent.crt` with the packaged configuration. |
| `agent.tls_key` | Absolute path to the matching PEM private key, normally `/etc/neodse/agent.key`. |
| `agent.ca_file`, `agent.pinned_certificate` | Optional CA path or explicitly accepted certificate for this endpoint. |
| `agent.ui_socket` | Defaults to `/run/neodse/ui.sock`. Absolute normalized path shorter than 108 bytes. The packaged renderer requires a filename directly below `/run/neodse`; set `NEODSE_UI_SOCKET` in `/etc/neodse/display.env` to the same path for a custom filename. |
| `agent.log_level` | `info` (default), `verbose` or `debug`. |
| `transport.url` | Advertised WSS origin with an explicit TCP port. |
| `sound.info`, `sound.warning`, `sound.critical` | Absolute normalized paths to local audio files. An empty value disables that profile. |
| `serial.enabled` | Enables the serial adapter; disabled in bootstrap configuration. |
| `serial.port` | Absolute device path when enabled. Bootstrap uses `/dev/ttyUSB0` as an example. |
| `serial.baudrate` | 1–115200 when enabled; match the peripheral. Bootstrap uses 9600. Serial framing is raw 8N1 without flow control. |
| `serial.response_timeout_ms` | Required when enabled, from 100 to 60000 ms. Bounds the command write and response together; bootstrap supplies 5000 ms. Agent shutdown cancels pending I/O. |
| `cec.enabled` | Enables the Linux HDMI-CEC adapter. Bootstrap writes `false`; an omitted field means `true`. |
| `cec.device` | An explicit `/dev/cecN` path, even when CEC is disabled; defaults to `/dev/cec0`. |

### Sound and peripherals

Bootstrap uses the package's original notification sounds at
`/usr/share/neodse/{info,warning,critical}.wav`. Playback runs `/usr/bin/aplay`
through ALSA's default output, with a 30-second timeout. Custom files must be
readable by `neodse-agent`; configure the host's audio output for the speakers.

HDMI-CEC needs a compatible host adapter, screen and cable. Bootstrap leaves CEC
disabled: set `cec.enabled: true` and restart `neodse-agent` once the screen is
connected. Enable CEC on the screen and select the correct adapter. Power
commands target TV address `0`; audio commands prefer an Audio System at address
`5`, falling back to the TV. Screen power commands do not boot or shut down the
Linux host.

Serial peripherals must implement the [NeoDSE AT
protocol](ARCHITECTURE.md#serial-peripheral-protocol); a USB or serial connection
alone is insufficient. Match the baud rate and give `neodse-agent` device access.
The package adds the account to existing `audio`, `video` and `dialout` groups.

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

Set output scale and rotation in the shared
[`/etc/neodse/display.env`](#display-configuration-file), then restart
`neodse-weston.service`:

```ini
NEODSE_WESTON_SCALE=2
NEODSE_WESTON_TRANSFORM=normal
```

`NEODSE_WESTON_SCALE` must be a positive 32-bit integer (default `1`). Scale `2`
gives a 4K screen a 1080p logical size while retaining its physical video mode.
`NEODSE_WESTON_TRANSFORM` accepts `normal` (default), `rotate-90`, `rotate-180` or
`rotate-270`, using clockwise angles. Invalid settings prevent Weston startup
and leave the previous generated configuration intact.

Missing settings use scale `1` and no rotation. Weston regenerates
`/run/neodse/weston.ini` on every start. Restarting it also restarts the UI and
briefly interrupts the display.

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

### Display configuration file

Weston and the UI read `/etc/neodse/display.env` through systemd's
`EnvironmentFile`. The client package supplies defaults. Edit it as root on the display:

```sh
sudoedit /etc/neodse/display.env
```

This example increases the banner and status illustration sizes on a 4K display
and shows device information on status screens.

```ini
NEODSE_BANNER_SCALE=2.0
NEODSE_UI_STATUS_ARTWORK_SCALE=3.0
NEODSE_UI_DEVICE_INFO=show
```

Restart the UI to apply display settings. This briefly interrupts the display.

```sh
sudo systemctl restart neodse-ui.service
sudo systemctl status neodse-ui.service --no-pager
```

Output scale and rotation changes require `sudo systemctl restart neodse-weston.service`;
appearance changes need only the UI restart above. No `systemctl daemon-reload`
is needed. Remove an assignment and restart its service to restore the default.
Read startup messages with `journalctl -u neodse-ui.service -u neodse-weston.service`.

### UI appearance settings

Scaling values must be finite numbers from `0.5` to `3.0`; invalid values keep the
`1.0` default. Visibility settings accept `show` or `hide`; invalid values use
the defaults below.

| Environment variable | Default | Effect |
| --- | --- | --- |
| `NEODSE_UI_DISCONNECT_GRACE_SECONDS` | `5` | Whole seconds of continuous controller or content-proxy outage before switching from playback to the disconnection screen. Use `0` to switch immediately. Accepted range is `0`–`3600`. |
| `NEODSE_UI_STATUS_ARTWORK_SCALE` | `1.0` | Status-screen illustration scale, limited to fit the display |
| `NEODSE_STATUS_LOGO_SCALE` | `1.0` | Bottom-right status N scale; approximately 48 × 32 pixels at `1.0` |
| `NEODSE_FRIENDLY_NAME_SCALE` | `1.0` | Top-left display-name scale |
| `NEODSE_CLOCK_SCALE` | `1.0` | Top-right clock scale |
| `NEODSE_BANNER_SCALE` | `1.0` | Notification-banner scale |
| `NEODSE_BORDER_WIDTH` | `6` | Screen-border width in GTK logical pixels, integer `1`–`64`; invalid values use the default. Colors follow the banner palette: info blue, warning orange, critical red |
| `NEODSE_BORDER_FLASH` | `off` | Set to `on` to flash the screen border: 500 ms visible, 500 ms hidden. Each new request starts visible; expiry and waiting-screen visibility follow the banner rules. Invalid values use `off` |
| `NEODSE_UI_ZOOM` | `1.0` | WebKit content scale |
| `NEODSE_UI_STATUS_ANIMATION` | `show` | Animate the activity dots on status screens. With `hide` or GTK animations disabled, the dots stay still |
| `NEODSE_UI_STATUS_LOGO` | `show` | Static colored N indicating connection health on status screens and during playlist playback |
| `NEODSE_UI_ALERT_SYMBOL` | `show` | Show a translucent symbol in the center with the screen border. It follows the border’s severity and flash timing. Banners work independently |
| `NEODSE_UI_FRIENDLY_NAME` | `show` | Display-name overlay when a friendly name is assigned |
| `NEODSE_UI_CLOCK` | `show` | Current device-local time in 24-hour `HH:MM:SS` format |
| `NEODSE_UI_DEVICE_INFO` | `hide` | Agent name and LAN address on status screens |
| `NEODSE_UI_STATUS_MESSAGE` | `hide` | Show additional agent diagnostics below the status-screen illustration and heading |
| `NEODSE_UI_STATUS_OVERLAYS` | `hide` | Allow banners, screen borders, the center alert symbol, display name and clock on status screens, subject to their individual visibility settings |

Existing display configurations can still use these aliases. The current key
takes precedence when both are set.

| Earlier key | Current key |
| --- | --- |
| `NEODSE_WAITING_LOGO_SCALE` | `NEODSE_UI_STATUS_ARTWORK_SCALE` |
| `NEODSE_UI_LOGO_ANIMATION` | `NEODSE_UI_STATUS_ANIMATION` |
| `NEODSE_UI_WAITING_OVERLAYS` | `NEODSE_UI_STATUS_OVERLAYS` |

Native GTK status screens cover display startup, connecting to the controller,
waiting for a playlist assignment or scheduled start, and loss of controller
or content-proxy connectivity. The heading and illustration identify the current
state, and the corner N matches the illustration's status color. Device
identifiers and detailed agent messages are optional.
Set these in the [display configuration file](#display-configuration-file).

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

## Server and transport

| Field | Value or behavior |
| --- | --- |
| `server.listen` | Private management listener, normally `127.0.0.1:9000`. |
| `server.disable_pairing` | Defaults to `false`. Set to `true` to disable new pairing codes and approvals while allowing enrolled keys to reconnect. |
| `server.agent_listen` | IP and TCP port for direct device WebSockets, normally `0.0.0.0:8443`. |
| `server.agent_url` | WSS origin advertised to installers. Include this hostname or IP in the agent listener certificate SAN. |
| `server.content_proxy` | Fixed loopback upstream for authenticated content streams, default `127.0.0.1:3128`. Match `proxy.listen`. |
| `server.content_limits.max_connections` | Concurrent WSS content streams for the fleet, 1–65536. Omitted or `0` selects 2048. |
| `server.content_limits.max_agent_connections` | Concurrent WSS content streams per authenticated display, 1–1024 and at most the fleet limit. Omitted or `0` selects 32. |
| `server.tls_cert`, `server.tls_key` | Absolute paths to the management HTTPS certificate chain and key. Bootstrap writes `server.crt` and `server.key`. |
| `server.agent_tls_cert`, `server.agent_tls_key` | Required absolute paths to the agent-facing WSS certificate chain and key. Bootstrap writes `agent-listener.crt` and `agent-listener.key`. Use a distinct private key even when both certificates have the same issuer. |
| `server.database` | SQLite path, default `/var/lib/neodse/controller.db`. |
| `server.plaintext_database` | Defaults to true. Bootstrap with `--encrypt-database` to create an encrypted database and keyslot. Changing the setting does not convert an existing database. |
| `server.proxy_internal_psk` | Local service credential matching `proxy.internal_psk`. |
| `server.event_retention_days` | Event retention from 1 to 3650 days, default 30. |
| `server.log_level` | `info`, `verbose` or `debug`. |

The agent listener admits at most 4,096 open TCP connections from one non-loopback
source address before TLS. Displays behind the same NAT share this budget across
enrollment, control and content streams. Across all sources, the socket budget
is the fleet content limit plus 4,096 control connections and 128 additional
sockets for handshakes and reconnects.

With a shared issuing CA, give the API and agent endpoint distinct DNS names and scope each certificate to its own names. TLS hostname verification does not distinguish ports. Displays using a private CA can select its trust bundle with `--ca-file` during enrollment.

### LAN API access

The API, dashboard and Swagger UI share `server.listen` in
`/etc/neodse/server.yaml`. Use a stable private IPv4 address already assigned to
the controller. Replace these example values throughout: `192.168.50.10:9000`
for the controller, `192.168.50.0/24` for management clients and `eth0` for the
LAN interface.

1. **Set the LAN listener.** Change only `listen` in the existing `server:`
   mapping; keep the other keys and paths:

   ```yaml
   server:
     listen: 192.168.50.10:9000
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
   `https://192.168.50.10:9000/docs/` for Swagger. Authenticate with a scoped
   service-account token. `/healthz` confirms liveness; use authenticated
   `/api/v1/tenants/{tenantId}/system/status` to confirm readiness.

The server retains its loopback listener on the same port. Leave
`proxy.backend_url: https://127.0.0.1:9000` unchanged when changing only the address.
If you change the port, update the proxy's loopback port, firewall rules and API URLs.

To remove LAN access, restore `server.listen: 127.0.0.1:9000`, restart the server,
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

The controller's `API audit` records for mutations and denied requests are
emitted only at `verbose` or `debug`, including authentication failures. Set
`server.log_level: verbose` or start `neodse-server` with `--verbose` to enable
them. Requests without a valid token remain rate limited per source address.

For HDMI-CEC diagnostics, set `agent.log_level` to `verbose` to log command
results, adapter details, audio-target selection and fallback, and observed
power-state changes. Command summaries use `result=sent` when the CEC exchange
succeeds; the display's reported power state is logged separately. Failed
commands also retain the normal INFO-level `Command failed` entry.

At `debug`, the agent additionally logs the transmitted and returned CEC frame
bytes, reply opcode, kernel TX/RX status masks, retry/error counters and exchange
duration, along with unchanged power probes. These traces cover exchanges
initiated by NeoDSE. Repeated successful probes with an unchanged state remain
silent at `verbose`.

For example, after changing agent configuration:

```bash
sudo systemctl restart neodse-agent
sudo journalctl -u neodse-agent --since '-5 minutes' --no-pager
```

Restarting the agent interrupts its connection and transient operations. UI appearance
changes instead require a `neodse-ui` restart.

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
