# Show your first page

[All documentation](README.md) · [Troubleshooting](#troubleshooting)

Use one **controller** to manage content and one **display** connected to a
screen. The example uses two clean Debian 13 amd64 hosts, a local administrator
and a page that opens without signing in. You can manage both hosts over SSH.
No API token, LDAP server or HDMI-CEC hardware is needed.

**Use the same build on both hosts.** For an existing controller, follow
[Upgrade NeoDSE](OPERATIONS.md#upgrade-neodse) or [restore a backup](OPERATIONS.md#restore-after-failure).
Unmarked 1.0.x databases and pre-refactor `NDSG` databases cannot be upgraded. Keep their data and
credentials separate and follow the fresh installation steps below.

| Step | Where | What you should see |
| --- | --- | --- |
| [1. Install](#install) | Both hosts | Client waiting for enrollment |
| [2. Bootstrap](#bootstrap) | Controller | One-time administrator code and a responding health check |
| [3. Permit the page](#authorize-content-networks) | Controller | Active content proxy |
| [4. Sign in](#sign-in) | Workstation | A tenant with enrollment and publishing permissions |
| [5. Pair](#provision-displays) | Display and workstation | One online display |
| [6. Publish](#publish-a-page) | Workstation | Your page on the physical screen |

## Before you start

- Choose a supported host with systemd for each role. Apply OS updates, check
  [hardware requirements](#hardware-and-hosting) and [synchronize both clocks](#time-synchronization).
  Keep controller swap disabled or encrypted, including during maintenance.
  Have administrator access on both hosts and install `curl` and `openssl`
  on the controller for the checks below.
- Replace `signage.example.net` throughout with a controller name the display can resolve.
  Permit IPv4 TCP 8443 from the display network. Apply [firewall rules](FIREWALL.md#controller-traffic)
  before starting the controller. Keep management on loopback.
- Pick a simple HTTPS page that the controller can reach, for example
  `https://pages.example.net/lobby`. Find the IPv4 addresses of the page and any
  services it loads. The example uses one content server at `10.20.0.15`.
- Use dedicated hosts. Review the [security model](../SECURITY.md#security-model)
  and [host hardening responsibilities](../SECURITY.md#host-hardening-out-of-scope).
  Keep security updates enabled, including WebKitGTK on the display.

### Service groups

On both fresh installs and upgrades, the packages check any existing NeoDSE
groups before adding service accounts. Each group needs a unique system GID.
`neodse-server`, `neodse-proxy` and `neodse-agent` are reserved for the
account of the same name. Only `neodse-ui` (primary) and `neodse-agent`
(supplementary) may belong to `neodse-ipc`. Hardware groups remain shared.

If installation stops, check `getent group GROUP` and the primary GIDs in
`getent passwd`. Have the host administrator resolve unrelated memberships
or duplicate GIDs and verify that account lookups work before retrying.
The installer leaves conflicting memberships unchanged.

## Packages

Use a [native build](DEVELOPMENT.md#build-packages) from this checkout or
download a matching tagged [release](https://github.com/RealisLux/NeoDSE/releases).
Local packages and checksums are in `dist/`.

| Operating system | Package filename pattern |
| --- | --- |
| Debian 13 | `NeoDSE-{client,server}_<version>_debian13_{amd64,arm64}.deb` |
| Ubuntu 26.04 | `NeoDSE-{client,server}_<version>_ubuntu26.04_{amd64,arm64}.deb` |
| Enterprise Linux 9 or 10 | `NeoDSE-server_<version>_el{9,10}_amd64.rpm` |

<details>
<summary>Download and verify a public release with the GitHub CLI</summary>

Run this Bash example on a workstation. Substitute the published version,
distribution and architecture. Use a new directory and a trusted source for
the manifest. Stop if any check fails.

```bash
(
  set -eu
  version=1.1.0
  directory="neodse-$version"
  mkdir "$directory"
  cd "$directory"
  for role in server client; do
    package="NeoDSE-${role}_${version}_debian13_amd64.deb"
    gh release download "v$version" --repo RealisLux/NeoDSE \
      --pattern "$package" --pattern "$package.sha256"
    test -s "$package" && test -s "$package.sha256" || exit 1
    gh attestation verify "$package" --repo RealisLux/NeoDSE
    dpkg-deb --field "$package" Package Version Architecture
  done
  gh release download "v$version" --repo RealisLux/NeoDSE --pattern SHA256SUMS
  sha256sum --check SHA256SUMS --ignore-missing
)
```

The manifest covers all release packages and their checksum files. Check that
both packages and both sidecars appear with `OK`. Only public releases have
GitHub provenance attestations. For RPM metadata use
`rpm -qp --queryformat '%{NAME} %{VERSION}-%{RELEASE} %{ARCH}\n' PACKAGE.rpm`.

</details>

## Install

Transfer the verified server package to the controller and the client package
to the display. Run each command in the directory containing that host’s
package. Substitute the exact filename you verified.

**On the controller** install the server. Its services wait for bootstrap.

```bash
sudo apt update
sudo apt install ./NeoDSE-server_1.1.0_debian13_amd64.deb
```

<details>
<summary>Enterprise Linux controller</summary>

Use the matching RPM and check the installed SELinux policy.

```bash
sudo dnf install ./NeoDSE-server_1.1.0_el9_amd64.rpm
rpm -q neodse-server
sudo semodule -l | grep '^neodse'
getenforce
```

</details>

**On the display** install the client with the screen connected.

```bash
sudo apt update
sudo apt install ./NeoDSE-client_1.1.0_debian13_amd64.deb
```

The waiting screen should say **Enrollment required**. On a headless host,
Weston and GTK wait for a connected display. The enabled Weston service starts
on hotplug. See [display session checks](OPERATIONS.md#display-session-checks)
if the screen stays blank. Review [local host power controls](OPERATIONS.md#restrict-host-power-actions)
before giving anyone system operator access.

## Bootstrap

### Controller

Choose a storage mode **before** running bootstrap. The default uses plaintext
SQLite and starts unattended. The default display connection uses IPv4. For
IPv6-only WSS, add `--agent-listen '[::]:8443'` and use IPv6 for the display
firewall rule and controller DNS record. Run bootstrap once on the controller.

```bash
sudo neodse-server bootstrap --agent-url wss://signage.example.net:8443
```

For encrypted SQLite, append `--encrypt-database` to that command. Store the
passphrase separately and run `sudo neodse-server unlock` now and after each
restart. Read [what stays offline while locked](OPERATIONS.md#unlocking-the-controller).

Save the printed **administrator code** privately. It expires in 30 minutes.
Bootstrap starts the services and creates separate TLS certificates for the
dashboard and the display connection. Check the API and record the **display
listener** fingerprint for step 5.

```bash
curl --fail --cacert /etc/neodse/server.crt https://127.0.0.1:9000/healthz
openssl x509 -in /etc/neodse/agent-listener.crt -outform DER | sha256sum
```

### Controller firewall

The default `0.0.0.0:8443` listens on all IPv4 interfaces. A specific
`--agent-listen IP:PORT` restricts WSS to one local address.
[Verify listener addresses and firewall access](FIREWALL.md#verify-firewall-access).
The IPv4 management API defaults to `127.0.0.1:9000`. Leave the proxy on loopback.

## Authorize content networks

These steps cover the default route through the controller. For a display
that must fetch pages directly, configure [local egress](CONFIGURATION.md#local-egress-advanced)
on that display after enrollment. Both routes require playlist origin grants.

The proxy initially denies every destination. On the controller, run
`sudoedit /etc/neodse/proxy.yaml`. Under the existing `proxy:` key, **replace**
`authorized_networks: []` with the following lines. Use your content server’s
actual IPv4 address. Match the indentation of the other keys under `proxy:`
and keep all other generated fields.

```yaml
    authorized_networks:
        - 10.20.0.15/32
```

Preserve ownership `root:neodse-proxy` and mode `0640`. Apply the file and
check that the service reports `active`.

```bash
sudo systemctl restart neodse-proxy
sudo systemctl is-active neodse-proxy
```

Two checks must pass. The proxy requires an approved IPv4 destination.
The playlist authorizes web origins by scheme, host and port. Include extra
origins for assets or redirects when you [publish](#publish-a-page).
See the [proxy reference](CONFIGURATION.md#proxy) for multiple addresses.

## Sign in

From a workstation, keep this SSH tunnel open. Replace the SSH user and host.
On the controller itself, skip the tunnel.

```bash
ssh -N -L 127.0.0.1:9000:127.0.0.1:9000 administrator@signage.example.net
```

Obtain the public management certificate `/etc/neodse/server.crt` over a
trusted channel and establish browser trust through your organization’s
approved process. Resolve certificate warnings before entering credentials.

1. Open `https://127.0.0.1:9000/`. If asked, choose **Local account**. Enter
   `initial-admin` and use the administrator code as the password. Choose a
   permanent password of at least 15 characters.
2. Open **Controller administration → Tenants** and create a tenant, for
   example **North campus**. A tenant groups displays and the accounts allowed to use them.
3. Select **North campus** in the sidebar and open **Permissions**. In your own row
   check **Tenant admin** for enrollment and **Content manager** for publishing.
   Select **Save**. Controller administration alone grants neither permission.

For everyday use, [give each operator their own account](OPERATIONS.md#accounts-and-roles).
For direct management access, see [LAN configuration](CONFIGURATION.md#lan-api-access).

## Provision displays

### Interactive setup

Run this on the display. The command creates the device identity, writes
`/etc/neodse/agent.yaml`, enables the agent at boot and starts it.

```bash
sudo neodse-agent enroll --server wss://signage.example.net:8443 --friendly-name "Lobby"
```

For a self-signed certificate, compare the entire fingerprint with the one
you obtained on the controller. Type `yes` only if they match. For a private
CA, supply `--ca-file /path/to/ca.pem`. System trust also works.

The **pairing code** appears on the display and in the terminal. It is valid
for five minutes. On a headless display, repeat the same command to see a
current code. Keep the display’s private key unique and on that host.

### Approve the display

1. In the dashboard, check that you are in **North campus**. Open **Tenant
   administration → Enroll display**. Enter the pairing code and choose
   **Review display**.
2. Confirm the code came from the intended physical screen or a trusted
   installer. Check the reported hostname and version. Choose **New display**
   and **Approve enrollment**.
3. Wait for the agent to connect. It checks every few seconds at first,
   then about once a minute. It keeps the assigned display ID while enrolled.

<details>
<summary>Configure a client from a file</summary>

### Configure the display after installation

Use this file-based method only if you skipped interactive setup.

On a new display, create `/etc/neodse/agent.yaml` using the
[agent configuration example](CONFIGURATION.md#agent). Use the controller's
agent listener address. For the default self-signed controller, copy the
public `agent-listener.crt` over a trusted channel and reference it with
`agent.ca_file`.

```bash
sudo chown root:neodse-agent /etc/neodse/agent.yaml
sudo chmod 0640 /etc/neodse/agent.yaml
sudo systemctl enable --now neodse-agent.service
```

The service creates a unique device identity and GTK displays a pairing
code. [Approve it in the dashboard](#approve-the-display). Restart the service
if you edit the file while it is running.

For externally issued device certificates, see [agent identity paths](CONFIGURATION.md#agent).

</details>

### Verify enrollment

Choose **Display fleet** and select the display. Verify that it is online.
With the [API helper](OPERATIONS.md#api-access), you can also check
`GET /api/v1/tenants/{tenantId}/agents/{agentId}` for recent state and
`is_authenticated: true`.

If the display stays offline, run these commands on the display.

```bash
sudo systemctl status neodse-agent neodse-weston neodse-ui
sudo journalctl -u neodse-agent --since '-10 minutes'
```

## Publish a page

1. In the dashboard header, choose **Single display** and select **Lobby**.
   Open **Playlists**.
2. Enter your page URL. For a page on `https://pages.example.net/lobby` that
   loads assets from `https://assets.example.net`, enter the second origin
   under **Supporting web origins**. Approve its network on the controller too.
3. Check the display name on **Publish** and review the allowed origins before confirming. Check **Activity log**
   and look at the physical screen. An applied playlist can still contain
   a page that fails to load.

When enrollment is complete, you can add `disable_pairing: true` under the
existing `server:` key in `/etc/neodse/server.yaml` and restart `neodse-server`. Unlock it if encrypted.
Enrolled displays reconnect. Continue with [groups and schedules](OPERATIONS.md#groups-and-publication)
or [display settings](CONFIGURATION.md#controller-managed-settings). For sound,
HDMI-CEC or serial devices, [grant the agent local device access](CONFIGURATION.md#sound-and-peripherals).

## Troubleshooting

Start with the symptom below and the affected host's journal.

| Symptom | First checks |
| --- | --- |
| API and dashboard are unreachable after a controller restart | `Controller database is locked` in the `neodse-server` journal. [Unlock](OPERATIONS.md#unlocking-the-controller) it with `sudo neodse-server unlock`. |
| Display cannot connect | Check endpoint DNS and TCP reachability, clock synchronization, certificate hostname and expiry, the stored trust anchor and the controller journal. |
| Dashboard opens, but web content does not load | Look for [`Proxy content unavailable` outcomes](OPERATIONS.md#local-service-logs), capacity warnings or `Proxy authorization unavailable` in the proxy journal. Check that the controller and website certificates are valid and the page opens without signing in. |
| Weston or the UI is inactive | Connected DRM display, Weston journal and `/run/user/<neodse-ui UID>/wayland-0`. Connecting a display starts Weston unless `neodse-weston.service` is disabled. |
| Banner or sound is missing | Event result, agent connection, waiting-screen overlay setting, sound assignment, **Check status** in Display settings and ALSA output. |
| CEC or a serial action fails | Enabled hardware configuration, adapter/device access, CEC support or the peripheral's AT protocol, and the event result. |
| Live view is unavailable | Verify the `viewer` role, select **Start live preview**, and check the agent and Weston. Only one viewer per display is supported. |

See [result tracking](OPERATIONS.md#monitoring) and
[content compatibility](CONFIGURATION.md#content-compatibility) for details.
Inspect the service journals on the controller.

```bash
sudo journalctl -b -u neodse-server -u neodse-proxy
```

On the display, inspect the journals, unit definitions and Wayland socket.

```bash
sudo journalctl -b -u neodse-agent -u neodse-weston -u neodse-ui
systemctl cat neodse-weston.service neodse-ui.service
ui_uid=$(id -u neodse-ui)
sudo -u neodse-ui test -S "/run/user/${ui_uid}/wayland-0"
```

After changing display units, run `sudo systemctl daemon-reload`, restart
`neodse-weston.service`, then `neodse-ui.service`. See
[display configuration](CONFIGURATION.md#controller-managed-settings) for appearance settings.

## Rotate or remove a display

Start enrollment on the new display. Review the code in the original tenant,
choose **Replace** for the existing display and confirm its ID.
Approval revokes the old key and preserves the ID, content and schedules.
To rotate the key on the same host, run `sudo neodse-agent remove-config`
locally before enrolling again.

To decommission a display, sign in as a tenant administrator and choose
**Display inventory → Remove display** in the original tenant. Check the ID
before confirming. Run `sudo neodse-agent remove-config` on the display.
The local command also clears the [settings and audio cache](CONFIGURATION.md#offline-startup)
and restarts an active Weston session to reset the display.
Removal clears desired state, web policy, schedules and delivery targets.
To move a display, decommission it and enroll it in the destination tenant.
It will receive a new ID.

## Hardware and hosting

Display clients can use x86-64 PCs/mini PCs or ARM64 boards such as Raspberry Pi 5,
provided they meet the requirements below. Client packages target Debian 13 or
Ubuntu 26.04 on `amd64` or `arm64`; these targets do not certify individual board
or GPU models.

Controllers can run headless on a physical server, VM or cloud host with systemd. Packages cover the same targets, plus Enterprise Linux 9/10 on `amd64`.
See the [package matrix](#packages).

Use a dedicated display host with a connected DRM/KMS output and graphics
drivers that work with the distribution's Weston DRM/VNC backends and
GTK4/WebKitGTK renderer. Check the chosen board, graphics driver and screen
before deployment. See
[display configuration](CONFIGURATION.md#weston-drm-and-vnc-outputs).

Size small deployments around the figures below; they are starting points, not
capacity guarantees. Larger fleets, live views, longer event retention and heavy
proxy use need more resources. Use SSD-backed storage for the controller.

| Host | Minimum starting point | Recommended starting point |
| --- | --- | --- |
| Display | 2 CPU, 4 GB RAM, 16 GB reliable storage | 4 CPU, 8 GB RAM, 32 GB SSD/high-endurance storage |
| Controller | 2 CPU/vCPU, 2 GB RAM, 16 GB SSD | 4 CPU/vCPU, 4 GB RAM, 32 GB SSD |

Optional features need corresponding hardware:

- **Sound:** speakers and an ALSA output accessible to `neodse-agent`.
- **Screen power and audio control:** a Linux HDMI-CEC adapter (`/dev/cecN`),
  compatible screen and cable, with CEC enabled on the screen.
- **Serial actions:** a device implementing the [NeoDSE AT protocol](ARCHITECTURE.md#serial-peripheral-protocol),
  connected to the configured serial port.

Prefer wired Ethernet. Displays initiate connections to the advertised WSS hostname and port. Allow outbound TCP to that endpoint, including from behind NAT.

Protect controllers and displays alike: isolate them from unrelated systems and
permit only the required traffic, as described in
[network isolation](FIREWALL.md#network-isolation).

### Time synchronization

Synchronize the clock of the controller and every display, for example with
`systemd-timesyncd` or chrony, before enrollment. The authenticated handshake
fails when the display and controller clocks differ by more than two minutes, so
a display with a wrong clock cannot connect. Commands expire five minutes after
they are issued, and synchronized playlists use wall-clock time. On isolated
networks, provide an internal NTP server that every host can reach. A board
without a battery-backed real-time clock starts with a stale clock after power
loss and connects only once NTP has corrected it.
