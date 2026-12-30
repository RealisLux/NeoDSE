# Deployment and maintenance

For a new installation on two Debian hosts, use the [quick start](QUICKSTART.md).
This guide covers hardware selection, other package targets and the work
that happens after the first screen is running.

[Add a display](#provision-displays) · [Back up and restore](#backup-and-recovery) · [Upgrade](#upgrade-neodse) · [Troubleshoot](#troubleshooting)

## Hardware and hosting

Use dedicated hosts with systemd and current security updates. The controller
can run on a server or VM without a monitor. Disable or encrypt swap on that
host, including during maintenance.

Each display computer needs a connected DRM/KMS output. Test the board,
graphics driver and screen together with the distribution's Weston DRM and
VNC backends and GTK4/WebKitGTK. A mini PC or Raspberry Pi 5 is a reasonable
starting point. Keep WebKitGTK up to date.

Size the controller for the number of displays, live previews, event history
and web traffic. These figures are estimates for a small installation.

| Host | Minimum starting point | Recommended starting point |
| --- | --- | --- |
| Display | 2 CPU, 4 GB RAM, 16 GB reliable storage | 4 CPU, 8 GB RAM, 32 GB SSD/high-endurance storage |
| Controller | 2 CPU/vCPU, 2 GB RAM, 16 GB SSD | 4 CPU/vCPU, 4 GB RAM, 32 GB SSD |

Sound requires speakers and an ALSA output. Screen power and volume commands
require a Linux HDMI-CEC adapter, compatible cable and screen. Grant the
agent access only to the devices it uses.

### Network access

Before starting the controller, allow displays to reach its advertised
hostname on TCP 8443. Keep the content proxy and management API on loopback.
For direct access to the dashboard from a private LAN, restrict the source
addresses and check the [firewall rules](FIREWALL.md).

### Time synchronization

Use chrony or `systemd-timesyncd` on every host. A difference of more than
two minutes prevents authentication. Commands expire after five minutes,
and playlists use the clock to calculate which page to show. Provide
internal NTP on isolated networks. Boards without a battery-backed clock
may need to wait for NTP after losing power.

## Packages

Install the same build on the controller and all displays. Choose the package
for each host's distribution and architecture. In the filenames below, replace
`VERSION` with the package version and `ARCH` with the architecture.

| Host OS | Architecture | Package filename |
| --- | --- | --- |
| Debian 13 | `amd64`, `arm64` | `NeoDSE-ROLE_VERSION_debian13_ARCH.deb` |
| Ubuntu 26.04 | `amd64`, `arm64` | `NeoDSE-ROLE_VERSION_ubuntu26.04_ARCH.deb` |
| Enterprise Linux 9 | `amd64` | `NeoDSE-server_VERSION_el9_amd64.rpm` |
| Enterprise Linux 10 | `amd64` | `NeoDSE-server_VERSION_el10_amd64.rpm` |

Use `server` for the controller and `client` for each display in place of
`ROLE`. Enterprise Linux packages support only the controller.

### Verify a download

Choose a [release](https://github.com/RealisLux/NeoDSE/releases) and use
the documentation from that tag. Download each package and its `.sha256`
file to an empty directory. Get `SHA256SUMS` from the trusted release.
Run the following in that directory.

```bash
sha256sum --check SHA256SUMS --ignore-missing
```

Check for an `OK` line for **each package and each checksum file**. The
command skips absent files. Stop if any expected line is missing or a check
fails. For public builds, also verify each package's provenance using the
GitHub CLI. The example below handles both Debian packages.

<details>
<summary>Download and verify a public release with the GitHub CLI</summary>

Run on a workstation. Enter the release tag including its leading `v`.

```bash
(
  set -eu
  read -rp 'Release tag: ' tag
  version=${tag#v}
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

</details>

### Local packages

Build on the target distribution and architecture. The native packaging
script writes packages and checksums to `dist/`. Check the hashes before
copying packages to other hosts.

## Install

Prepare `curl` and `openssl` on the controller for the checks below. On
Debian and Ubuntu run `sudo apt update` on both hosts first.

Transfer the verified package for each host into an empty directory on that
host. Run the matching command there. Check that the pattern matches only
the file you verified.

| Host | Command |
| --- | --- |
| Debian or Ubuntu controller | `sudo apt install ./NeoDSE-server_*.deb` |
| Enterprise Linux controller | `sudo dnf install ./NeoDSE-server_*.rpm` |
| Debian or Ubuntu display | `sudo apt install ./NeoDSE-client_*.deb` |

On Enterprise Linux, verify the installed package and SELinux policy with
`rpm -q neodse-server`, `sudo semodule -l | grep '^neodse'` and `getenforce`.

The controller waits for bootstrap. The display starts Weston when a screen
is connected and shows **Enrollment required**. For a display joining an
existing controller, skip to enrollment.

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

## Bootstrap

Run bootstrap once on a fresh controller. Replace `signage.example.net`
with your controller name. Choose your options **before** running the command.

| Setting | Default | Option |
| --- | --- | --- |
| Storage | Plaintext SQLite, unattended startup | Append `--encrypt-database`. Store the passphrase separately. |
| Display connections | All IPv4 interfaces on TCP 8443 | Add `--agent-listen IP:PORT` for one address or `--agent-listen '[::]:8443'` for IPv6 only. Match the firewall rule and DNS record. |

```bash
sudo neodse-server bootstrap --agent-url wss://signage.example.net:8443
```

For encrypted SQLite run `sudo neodse-server unlock` now and after each
restart. Until you unlock it, the dashboard and display connections are unavailable.

Save the printed **administrator code** privately. It expires in 30 minutes.
Bootstrap starts the services and creates separate TLS certificates for the
dashboard and the display connection. Check the API and record the **display
listener** fingerprint for enrollment.

```bash
curl --fail --cacert /etc/neodse/server.crt https://127.0.0.1:9000/healthz
openssl x509 -in /etc/neodse/agent-listener.crt -outform DER | sha256sum
```

Confirm that `ss -ltn` shows the expected agent listener. With the default
settings, the dashboard listens on `127.0.0.1:9000` and the content proxy
on `127.0.0.1:3128`.

## Authorize content networks

A playlist gives a display permission to use specific websites. The
controller administrator decides which IP addresses the proxy can contact.
Both checks must pass, even for redirects, fonts and scripts.

Suppose `https://pages.example.net/lobby` loads a script from
`https://assets.example.net/app.js`. On the controller, look up both names.

```bash
getent ahostsv4 pages.example.net
getent ahostsv4 assets.example.net
```

If the addresses are `10.20.0.15` and `10.20.0.16`, run
`sudoedit /etc/neodse/proxy.yaml` and update the existing list under
`proxy:`. Keep the other settings, including any addresses that other
screens still need. An empty list blocks every destination.

```yaml
    authorized_networks:
        - 10.20.0.15/32
        - 10.20.0.16/32
```

Keep the file owned by `root:neodse-proxy` with mode `0640`. Restart the
proxy and check that it reports `active`.

```bash
sudo systemctl restart neodse-proxy
sudo systemctl is-active neodse-proxy
```

In **Playlists**, enter the full page URL. Under **Supporting web origins**,
enter `https://assets.example.net` without the script path. Publish the
playlist. The page's own origin is included automatically.

A display configured for local egress uses the network list in its own
`agent.yaml`. It still needs the same origins in its playlist.

## Provision displays

Install the matching client package. In the dashboard, select a tenant
where you have **Tenant admin** access. Check that pairing is enabled on
the controller. Use either interactive setup or a configuration file, then
approve the device.

### Interactive setup

Replace the hostname and display name. Run this on the display. The command
creates the device identity, writes `/etc/neodse/agent.yaml`, enables the
agent at boot and starts it.

```bash
sudo neodse-agent enroll --server wss://signage.example.net:8443 --friendly-name "Lobby"
```

For a self-signed certificate, compare the entire fingerprint with the one
you obtained on the controller. Type `yes` only if they match. For a private
CA, supply `--ca-file /path/to/ca.pem`. System trust also works.

The **pairing code** appears on the display and in the terminal. It is valid
for five minutes. On a headless display, repeat the same command to see a
current code. Keep the display’s private key unique and on that host.

### Configure from a file

On a new display, create `/etc/neodse/agent.yaml` using the
[agent configuration example](CONFIGURATION.md#agent). Use the controller's
agent listener address. For the default self-signed controller, copy the
public `agent-listener.crt` over a trusted channel and reference it with
`agent.ca_file`. If you manage device certificates yourself, set
`agent.tls_cert` and `agent.tls_key` before starting the service.

```bash
sudo chown root:neodse-agent /etc/neodse/agent.yaml
sudo chmod 0640 /etc/neodse/agent.yaml
sudo systemctl enable --now neodse-agent.service
```

By default, the service creates a unique device identity. A pairing code
appears on the screen. Restart the service if you edit the file while it
is running.

### Approve the display

1. In the dashboard, check that you are in the intended tenant. Open **Tenant
   administration → Enroll display**. Enter the pairing code and choose
   **Review display**.
2. Confirm the code came from the intended physical screen or a trusted
   installer. Check the reported hostname and version. Choose **New display**
   and **Approve enrollment**.
3. Wait for the agent to connect. It checks every few seconds at first,
   then about once a minute. It keeps the assigned display ID while enrolled.

### Verify enrollment

Choose **Display fleet** and select the display. Verify that it is online.
Select it as the target in **Playlists** and publish a test page. Check
that it loads on the screen.

When enrollment is complete, set `disable_pairing: true` under `server:` in
`/etc/neodse/server.yaml` to block new pairings. Restart `neodse-server` and
run `sudo neodse-server unlock` if encrypted. Enrolled
displays reconnect. To add displays again, set the field to `false` and
restart the service.

## Rotate or remove a display

Start enrollment on the new display. Review the code in the original tenant,
choose **Replace** for the existing display and confirm its ID.
Approval revokes the old key and preserves the ID, content and schedules.
To rotate the key on the same host, run `sudo neodse-agent remove-config`
locally before enrolling again.

To decommission a display, sign in as a tenant administrator and choose
**Display inventory → Remove display** in the original tenant. Check the ID
before confirming. Run `sudo neodse-agent remove-config` on the display.
The local command also clears the settings and audio cache
and restarts an active Weston session to reset the display.
Removal clears desired state, web policy, schedules and delivery targets.
To move a display, decommission it and enroll it in the destination tenant.
It will receive a new ID.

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

The default plaintext database opens automatically. If you chose
`--encrypt-database`, the controller starts locked after **every** restart,
including after a crash or reboot. When the journal reports
`Controller database is locked`, run this on the controller.

```bash
sudo neodse-server unlock
```

Enter the database passphrase at the prompt. The command sends it to the
waiting service over a root-only socket. The controller opens the database
and applies pending database changes before serving requests.

| Symptom | What to do |
| --- | --- |
| Controller is not waiting | Retry after a second. The socket appears shortly after startup. |
| Incorrect passphrase | Try again. The controller stays locked. |
| Service restarts after unlock | Inspect the controller journal. Fix the startup error, then unlock again. |

### While the controller is locked

- The API port refuses connections, including `/healthz`. Check for the
  unlock socket with `sudo test -S /run/neodse-server/unlock.sock`.
- The dashboard and proxy authorization are unavailable. Displays cannot
  authenticate or load resources through the proxy.
- Schedules pause. Power changes due more than two minutes before unlock
  are skipped. Check the screens after unlocking. Missed reminders are lost.

### Change the database passphrase

Keep controller swap disabled or encrypted. Maintenance commands handle
secrets outside the service's swap limit. Never supply a passphrase as a
command argument.

```bash
sudo neodse-server change-passphrase
```

Enter the current passphrase, then the new one twice. This changes the
keyslot. The database key and running controller stay unchanged. Protect or
retire keyslot backups because each still opens with the passphrase in use
when it was taken.

For automation, commands that prompt for a passphrase read it from the
first line of non-terminal standard input, for example from a secret manager.
`change-passphrase` reads the new passphrase from the second line.
`recover-admin` also needs the passphrase, even with the service stopped.

### Lost passphrase

Without a working passphrase or a usable backup, you need a fresh installation.

1. Stop the controller services and any manually started database writers.
2. Set aside `/var/lib/neodse/controller.db`, its keyslot and any matching
   `-wal`, `-shm` and `-journal` files together. Preserve ownership and permissions.
3. On a fresh controller, run bootstrap with the correct `--agent-url` and
   `--encrypt-database` options, then unlock it. Bootstrap generates new
   secrets, an administrator setup code and both listener certificates.
4. Update trust on API clients and browsers. Recreate the tenants and enroll
   each display again, checking the new agent listener fingerprint.

## Certificate renewal

Bootstrap creates separate API and display listener certificates valid for
three years. The controller logs expiration dates at startup and warns daily
during the last 30 days. An expired API certificate disrupts proxy authorization.
An expired display listener certificate disrupts enrollment and connections.

Choose the certificate to renew. Schedule a maintenance window because both
listeners go offline during a restart.

| Generated certificate | Renewal command | Who needs the new public certificate |
| --- | --- | --- |
| Management API (`server.crt`) | `sudo neodse-server renew-certificate --listener api` | API clients and browsers that trust the leaf directly. The local proxy reads its configured trust file on restart. |
| Agent WSS (`agent-listener.crt`) | `sudo neodse-server renew-certificate --listener agent` | Displays that pinned the old leaf. Run `sudo neodse-agent trust-server` on each and verify the new fingerprint through a trusted channel. |

1. Stop `neodse-server` on the controller. For API renewal, also stop
   `neodse-proxy`.
2. Run the matching renewal command above. API renewal keeps existing IPv4
   addresses and loopback by default. Use `--address` to change the management
   IP. Agent renewal uses the hostname or IP from `server.agent_url`.
3. Restart the services you stopped. For encrypted storage, run
   `sudo neodse-server unlock`.
4. Update trust on the clients listed above. For agent renewal, compare the
   fingerprint shown by `trust-server` with this value from the controller.

```bash
openssl x509 -in /etc/neodse/agent-listener.crt -outform DER | sha256sum
```

For a CA-issued certificate, install the renewed chain and matching key
from your PKI at the configured paths in step 2. Clients that trust the
issuing CA reconnect automatically when the chain and hostname still validate.

## Backup and recovery

Keep the verified packages, database and configuration together. Restore them
using the same build that wrote the backup. To check readiness after a restart,
make an authenticated request to `GET /api/v1/tenants/{tenantId}/system/status`.
Look for `"status":"ready"` and `"database":true`.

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
5. To resume, start `neodse-server` and `neodse-proxy`, unlock if encrypted
   and check readiness. Start the previously running agents
   with `sudo systemctl start neodse-agent`. Check the screen and any power
   changes that fell in the maintenance window.

### Restore after failure

1. Isolate the replacement controller. Keep the failed installation intact
   for diagnosis. Install the matching package on a clean host and leave the
   services stopped. **Skip bootstrap.**
2. Restore the database, matching keyslot if present, sidecars and configuration
   as one set. Never mix in files from another database. Restore the recorded
   systemd, firewall, trust and SELinux settings.
3. Check ownership and modes. Numeric IDs can change
   between hosts. Match files to the intended service accounts, including
   `neodse-server:neodse-server` for the database, keyslot and sidecars.
4. Start the controller services, unlock if encrypted and check readiness.
   A backup can restore revoked permissions and credentials. Review accounts,
   tenant membership, display keys, proxy policy and schedules before exposing
   the listeners. Rotate credentials if custody is uncertain.
5. Reconnect one display and verify its identity, playlist and physical state.
   Reconnect the rest only after those checks pass. Confirm the outcome of
   outstanding actions before sending any again.

## Upgrade NeoDSE

**For 1.1.0, bootstrap a fresh controller database.** Earlier releases and
development builds have no upgrade path to this initial schema. Preserve
the original installation for rollback, follow the [quick start](QUICKSTART.md)
and pair displays again.

The steps below apply to subsequent compatible releases.
Before upgrading, check service groups and authorized networks on each host.
An invalid network entry such as `10.0.0.1/24` prevents startup. Use
`10.0.0.1/32` for a single host or `10.0.0.0/24` for the whole subnet.
Record playlist and clock settings so you can verify them after the upgrade.

In-place upgrades require a controller database with the `NDSE` application
ID and SQLite `user_version=2`. If the controller rejects the format, leave
the database and its markers intact. Use a fresh installation on separate
hosts or restore a matching backup.

1. Follow steps 1–4 of **Back up** above. Leave services and other database
   writers stopped. Keep the original packages for rollback.
2. Install the verified packages for the new build on the controller and
   displays. **Skip bootstrap.** Never let different builds write to the
   same database.
3. Run `sudo systemctl start neodse-server neodse-proxy` on the controller.
   Run `sudo neodse-server unlock` if encrypted. At startup or unlock,
   the controller applies all pending migrations in one transaction before
   serving requests. There is no separate migration command.
4. Check readiness. On each previously active display, run
   `sudo systemctl start neodse-agent` and `sudo systemctl try-restart neodse-weston`.
   Verify the screens and schedules, including clock overlays.
   Republish any missing overlays on the affected playlists.

If a migration fails, the transaction rolls back. Check the controller logs
before retrying. To roll back a release, stop all writers and restore the full
pre-upgrade backup with the matching original binaries.
Never open an upgraded database with an older build.

## Recover administrator access

Run this on the controller host. `recover-admin` requires the current database
schema. Complete any pending upgrade first.

```bash
sudo neodse-server recover-admin --name recovery-admin
```

For encrypted storage, enter the database passphrase when prompted. Recovery
creates or restores a local administrator, revoking that account’s credentials
and authenticator. If local sign-in is disabled, re-enable it and restart the
controller. Use the printed code in the password field within 30 minutes.
Restore the regular administrators, then delete the recovery account.

## Troubleshooting

| Symptom | First thing to check |
| --- | --- |
| Package account validation failed | Check existing service groups for duplicate GIDs or unexpected members. |
| Dashboard unavailable after restart | Check the SSH tunnel. If the server journal says `Controller database is locked`, run `sudo neodse-server unlock` on the controller. |
| Administrator code expired | Follow **Recover administrator access** above. |
| Enrollment or publishing controls missing | Select the right tenant. Pairing needs **Tenant admin** and publishing needs **Content manager**. |
| No pairing code or display offline | Check `server.disable_pairing` for new devices. Verify DNS, port 8443, clocks, certificate name, expiry and trust. |
| Screen blank before enrollment | Connect the screen. Check Weston and the Wayland socket on the display. |
| Display online but page incomplete | Test the page without signing in. Check the proxy journal for denied addresses and missing origins. |
| Alert missing or device unresponsive | Expand the command in **Activity log**. Check waiting-screen overlays and **Display settings → Check status**. |
| Live preview unavailable | Check the `viewer` role and that the agent and Weston are running. Only one person can preview a display at a time. |

### Local service logs

**Controller**

```bash
sudo systemctl status neodse-server neodse-proxy
sudo journalctl -b -u neodse-server -u neodse-proxy
```

**Display**

```bash
sudo systemctl status neodse-agent neodse-weston neodse-ui
sudo journalctl -b -u neodse-agent -u neodse-weston -u neodse-ui
```

### Proxy failures

At the default `info` level, the proxy rate-limits `Proxy content unavailable`
warnings and omits URLs. Check the `outcome` field to narrow down the cause.

| Outcome | What to check |
| --- | --- |
| `authorization_denied` | Check the display's playlist origins and `proxy_allow` for required supporting origins. |
| `network_denied` | Check whether the destination resolves to an eligible IPv4 address in `proxy.authorized_networks`. |
| `upstream_failed` | Check connectivity from the proxy host to the destination service and port. |

With local egress, look for these outcomes in the agent journal. Check
`local_egress.authorized_networks` in `agent.yaml` and test DNS and
connectivity from the display.

For `Proxy authorization unavailable`, check controller availability and
the API certificate. For capacity warnings, check the proxy limits.

### Renderer crashes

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
the session activation environment, and starts the renderer.

If Weston runs with a display connected but the renderer does not start, check
the user manager, sockets and directory ownership.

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

After editing unit files, run `sudo systemctl daemon-reload`, restart
`neodse-weston.service`, then restart `neodse-ui.service`.

[All guides](../README.md#documentation)
