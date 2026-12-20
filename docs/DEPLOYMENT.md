# Deployment

[All documentation](README.md)

Install the server package on the controller and a client package on each display.
For an existing installation, follow [upgrades and restoration](OPERATIONS.md#upgrades).

Follow these phases in order:

1. [Install](#install) the verified packages on the controller and displays.
2. [Bootstrap](#bootstrap) the controller and save its first administrator setup code.
3. [Authorize content networks](#authorize-content-networks).
4. [Enroll the displays](#provision-displays) with a short pairing code.
5. [Verify enrollment](#verify-enrollment) before using the dashboard or API.

## Hardware and hosting

Display clients can use x86-64 PCs/mini PCs or ARM64 boards such as Raspberry Pi 5,
provided they meet the requirements below. Client packages target Debian 13 or
Ubuntu 26.04 on `amd64` or `arm64`; these targets do not certify individual board
or GPU models.

Controllers can run headless on a physical server, VM or cloud host with systemd. Packages cover the same targets, plus Enterprise Linux 9/10 on `amd64`.
See the [package matrix](#packages) below.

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

## Packages

Download the matching package, its `.sha256` file and `SHA256SUMS` from a tagged
[GitHub Release](https://github.com/RealisLux/NeoDSE/releases), or
[build natively](DEVELOPMENT.md#build-packages). The manifest covers packages and
their checksum files.

| Target | Package stem |
| --- | --- |
| Debian 13 client/server | `NeoDSE-{client,server}_<version>_debian13_{amd64,arm64}` |
| Ubuntu 26.04 client/server | `NeoDSE-{client,server}_<version>_ubuntu26.04_{amd64,arm64}` |
| EL9/EL10 server | `NeoDSE-server_<version>_el{9,10}_amd64` |

Example download; replace the version and package target:

```bash
gh release download v1.0.0 --repo RealisLux/NeoDSE \
  --pattern 'NeoDSE-server_1.0.0_ubuntu26.04_amd64.deb*' \
  --pattern SHA256SUMS --dir artifacts/server
cd artifacts/server
package=NeoDSE-server_1.0.0_ubuntu26.04_amd64.deb
for suffix in '' .sha256; do
  test -s "$package$suffix" || { echo "Missing $package$suffix" >&2; exit 1; }
done
sha256sum --check SHA256SUMS --ignore-missing
dpkg-deb --field NeoDSE-server_1.0.0_ubuntu26.04_amd64.deb Package Version Architecture
gh attestation verify NeoDSE-server_1.0.0_ubuntu26.04_amd64.deb --repo RealisLux/NeoDSE
```

Use a new download directory. The presence check prevents `--ignore-missing`
from hiding missing files when verifying one target from the full manifest.

Obtain checksums through a trusted release channel. Public GitHub releases also
provide build provenance attestations; private releases and local builds do not.
For RPM metadata, use `rpm -qp --queryformat
'%{NAME} %{VERSION}-%{RELEASE} %{ARCH}\n' PACKAGE.rpm`.

Local builds write packages and checksums to `dist/`. CI retains SBOMs and
vulnerability reports as artifacts.

## Install

Initial installation is supported only on clean controller and display hosts: a
freshly installed supported operating system, booted with systemd, with no
unrelated workloads and no earlier NeoDSE configuration or data. Packages install
the service manager, service dependencies and CA certificates, but do not
switch an existing host's init system.

Match the package to the distribution, major version and architecture. Before
installing, enable the distribution's security and updates repositories, apply
current updates and the required host and network security settings. Keep those
updates enabled: clients use the distribution's WebKitGTK runtime, which
installing NeoDSE alone may not update. After updates, restart the display
services (or reboot if required) and repeat the display/proxy checks.

Additional host hardening of both controller servers and display clients is
outside NeoDSE's scope and remains the deployment administrator's responsibility.
Examples include disabling unused USB ports or devices, restricting local TTY
consoles, hardening SSH access, disabling unnecessary host services and configuring
host storage encryption (disks or volumes). Apply and validate these measures
according to the site's security policy and hosting environment; NeoDSE packages
do not enforce them. Host storage encryption complements NeoDSE's built-in
database encryption. The host and network requirements documented in this guide
still apply.
See [host hardening](../SECURITY.md#host-hardening-out-of-scope).

On the controller, disable swap or ensure it is encrypted before bootstrap and
maintenance commands. Those commands handle database secrets outside the server
service's swap limit. Keep that host setting in place after reboot.

Choose the instructions for your distribution and substitute the verified package filenames.

<details>
<summary>Debian 13 or Ubuntu 26.04 controller and displays</summary>

On the controller, install the server package.

```bash
sudo apt update
sudo apt install ./NeoDSE-server_1.0.0_debian13_amd64.deb
```

On each display, install the client package.

```bash
sudo apt update
sudo apt install ./NeoDSE-client_1.0.0_debian13_amd64.deb
```

</details>

<details>
<summary>Enterprise Linux 9 or 10 controller (amd64)</summary>

Install the matching server RPM, then check the package and SELinux policy.

```bash
sudo dnf install ./NeoDSE-server_1.0.0_el9_amd64.rpm
rpm -q neodse-server
sudo semodule -l | grep '^neodse'
getenforce
```

</details>

Installation creates service accounts and systemd units; RPMs also install the
SELinux policy, which erasing the RPM removes again. Server services stay
stopped until bootstrap. The agent starts only if `/etc/neodse/agent.yaml`
exists and connects after enrollment.

On a fresh installation, GTK shows **Enrollment required** on a connected display.
On a headless host, Weston and GTK stay stopped while the configured agent remains available. After
connecting a display, the packaged udev rule starts `neodse-weston.service` if it
is enabled; the renderer follows when Weston is ready. See
[DRM and VNC configuration](CONFIGURATION.md#weston-drm-and-vnc-outputs).

## Bootstrap

### Controller

Use a clean host and a hostname reachable by every display. The agent listener defaults to TCP 8443 on IPv4. Set `--agent-listen` to choose a specific address or an IPv6 listener. The management API defaults to `127.0.0.1:9000`.

```bash
sudo neodse-server bootstrap --agent-url wss://signage.example.net:8443
```

Keep the one-time administrator code private. It expires after 30 minutes. Bootstrap generates two self-signed certificates with independent keys. The management certificate covers the loopback IP for the local proxy. The agent listener certificate covers the hostname or IP in `--agent-url`. Either listener can use a certificate from your own CA. SQLite starts unattended by default. To encrypt SQLite, supply `--encrypt-database` at bootstrap, choose a passphrase and run `sudo neodse-server unlock` after each start.

**Moving from a previous release** requires a fresh controller database.
Back up the existing deployment first. The controller rejects databases
created before the display group schema. Bootstrap a clean installation,
recreate tenants and accounts, assign roles and re-enroll displays.
Deploy the controller, agent and GTK renderer together.

### Controller firewall

Allow display access to the agent listener. Restrict management access to its own network. See [firewall configuration](FIREWALL.md).

## Authorize content networks

The proxy initially denies all web-content destinations because
`proxy.authorized_networks` is empty. Before publishing a playlist, add the IPv4
networks for its pages and supporting services to `/etc/neodse/proxy.yaml` on the
controller. Keep the generated listener, backend, credentials and certificate fields.

For example, add this field inside the existing `proxy:` mapping:

```yaml
  authorized_networks:
    - 10.20.0.0/16
    - 192.168.50.0/24
```

Replace these example networks with your deployment's destination networks.
Preserve the file's `root:neodse-proxy` ownership and `0640` mode, then apply it:

```bash
sudo systemctl restart neodse-proxy
sudo systemctl status neodse-proxy --no-pager
```

Content needs both network and origin authorization: this list permits addresses;
playlist URLs and `proxy_allow` permit origins. DNS names must resolve to eligible
IPv4 addresses in an allowed network. See [proxy configuration](CONFIGURATION.md#proxy)
and [content access](ARCHITECTURE.md#content-access) for the full rules.

## Provision displays

At `https://127.0.0.1:9000/`, sign in as `initial-admin` (or your chosen administrator name) with the bootstrap code in the password field. Set a permanent password. For routine access, create [local users](OPERATIONS.md#dashboard) or configure [directory groups](CONFIGURATION.md#dashboard-authentication).
Bootstrap creates a `controller_admin` account with no tenant roles. Under
**Controller administration → Tenants**, create a tenant for each independent
group of displays. Select a tenant in the sidebar and open **Permissions**.

For a single-account installation, find your own row, select **Tenant admin**
and the functional roles you need, then save. Select **Content manager** to
publish playlists. Repeat only for tenants you manage. To delegate, create
a global account under **Accounts** and grant it **Tenant admin** in the
chosen tenant. See [accounts and roles](OPERATIONS.md#accounts-and-roles).

### Configure the display after installation

On a new display, create `/etc/neodse/agent.yaml` using the
[agent configuration example](CONFIGURATION.md#agent). Use the controller's
agent listener address. For the default self-signed controller, copy the
public `agent-listener.crt` over a trusted channel and reference it with
`agent.ca_file`, or use the interactive workflow below.

```bash
sudo chown root:neodse-agent /etc/neodse/agent.yaml
sudo chmod 0640 /etc/neodse/agent.yaml
sudo systemctl start neodse-agent.service
```

The service creates a unique device identity and GTK displays a pairing
code. The agent checks for approval automatically. Restart the service if
you edit the file while it is running.

### Interactive setup

The CLI can configure the same file, verify a self-signed certificate and
print a pairing code on a headless host. The friendly name is optional.
Multiple displays can share the same name and hostname.

```bash
sudo neodse-agent enroll --server wss://signage.example.net:8443 --friendly-name "Lobby"
```

Use system trust or add `--ca-file /path/to/ca.pem` for a private CA.
For a self-signed certificate, compare the fingerprint shown at the prompt
with the controller’s agent listener certificate before typing `yes`. Obtain
the fingerprint over a trusted channel by running this on the controller.

```bash
openssl x509 -in /etc/neodse/agent-listener.crt -outform DER | sha256sum
```

The command creates `/etc/neodse/agent.crt` and `/etc/neodse/agent.key`,
prints a code such as `K7MP-4XRT` and starts the agent. For an externally
issued identity, install the P-256 client leaf certificate and matching
private key at those paths before running the command.

### Approve the display

1. In the dashboard, select the destination tenant as a tenant administrator.
2. Open **Tenant administration → Enroll display**. Enter the code from the GTK
   waiting screen or terminal and select **Review display**.
3. Verify the tenant, hostname and agent version against the physical display.
   Choose **New display**, edit the friendly name if needed and select
   **Approve enrollment**. The agent connects automatically.

The controller generates an immutable display ID when it approves a new
display. The code is single-use and expires in five minutes. GTK hides the
expired code and stays on the enrollment screen while requesting a fresh one.
Approval takes effect on the next [automatic check](ARCHITECTURE.md#enrollment),
usually within five seconds at first and about a minute after a long wait.
On a headless display, rerun the same enrollment command
to see the current code. A restart or lost reply is safe while the display
retains its private key.

For local administration, the controller’s root CLI accepts the same code at
a hidden prompt. Use the tenant ID from **Controller administration → Tenants**.

```bash
read -rp 'Tenant ID: ' TENANT_ID
sudo neodse-server approve-agent --tenant "$TENANT_ID" --friendly-name "Lobby"
```

Set `server.disable_pairing: true` in the controller configuration and restart
the service to close enrollment. Existing displays can still reconnect.

After approval, choose **Tenant administration → Display settings** to configure
the tenant defaults or override individual displays. See the
[client configuration guide](CONFIGURATION.md#agent).

## Verify enrollment

On the controller, check the services and API listener.

```bash
sudo systemctl status neodse-server neodse-proxy
curl --fail --cacert /etc/neodse/server.crt https://127.0.0.1:9000/healthz
```

On the display, check the display services and agent journal.

```bash
sudo systemctl status neodse-agent neodse-weston neodse-ui
sudo journalctl -u neodse-agent --since '-10 minutes'
```

With the [authenticated API helper](OPERATIONS.md#api-access), request
`/api/v1/tenants/{tenantId}/agents/{agentId}`. Confirm recent state and `is_authenticated: true`.

Once the display is authenticated, [create a scoped operator account](OPERATIONS.md#accounts-and-roles)
and [publish the first playlist](OPERATIONS.md#content-and-schedules).

## Troubleshooting

Start with the symptom below and the affected host's journal.

| Symptom | First checks |
| --- | --- |
| API and dashboard are unreachable after a controller restart | `Controller database is locked` in the `neodse-server` journal. [Unlock](OPERATIONS.md#unlocking-the-controller) it with `sudo neodse-server unlock`. |
| Display cannot connect | Check endpoint DNS and TCP reachability, clock synchronization, certificate hostname and expiry, the stored trust anchor and the controller journal. |
| Dashboard opens, but web content does not load | Nonempty `proxy.authorized_networks`, playlist and supporting origins, eligible IPv4 resolution, trusted website certificates, pages accessible without signing in, controller certificate expiry, and capacity or `Proxy authorization unavailable` warnings in the proxy journal. |
| Weston or the UI is inactive | Connected DRM display, Weston journal and `/run/user/<neodse-ui UID>/wayland-0`. Connecting a display starts Weston unless `neodse-weston.service` is disabled. |
| Banner or sound is missing | Event result, agent connection, waiting-screen overlay setting, sound assignment, **Check status** in Display settings and ALSA output. |
| CEC or a serial action fails | Enabled hardware configuration, adapter/device access, CEC support or the peripheral's AT protocol, and the event result. |
| Live view is unavailable | Agent and Weston state, tenant membership and another active viewer. Only one viewer per display is supported. |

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
choose **Replace** for the existing display and confirm its ID. The CLI
equivalent is `sudo neodse-server approve-agent --tenant "$TENANT_ID" --replace "$AGENT_ID"`.
Approval revokes the old key and preserves the ID, content and schedules.
To rotate the key on the same host, run `sudo neodse-agent remove-config`
locally before enrolling again.

To decommission a display, run `sudo neodse-server remove-agent --tenant "$TENANT_ID" "$AGENT_ID"`
on the controller and `sudo neodse-agent remove-config` on the display.
The local command also clears the [settings and audio cache](CONFIGURATION.md#offline-startup)
and restarts an active Weston session to reset the display.
Removal clears desired state, web policy, schedules and delivery targets.
To move a display, decommission it and enroll it in the destination tenant.
It will receive a new ID.
