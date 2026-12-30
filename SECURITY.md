# NeoDSE security

## Reporting and support

Report vulnerabilities through [GitHub private vulnerability reporting](https://github.com/RealisLux/NeoDSE/security/advisories/new).
Include the release or commit, your setup, the conditions needed to reproduce
the issue, the steps you took and the impact. Security fixes cover the latest
production release only.

## Security model

The controller holds accounts, credentials, playlists, schedules and proxy
rules. Each display keeps its own device key, enrollment configuration and
local VNC certificate. Browser state is temporary and lives under
`/run/neodse-ui`. Administrators manage the underlying Linux hosts.

### Who can access a display

A controller administrator (`controller_admin`) manages global identities,
credentials, tenants and tenant administrator assignments. Protect this
account carefully. It can grant itself roles in any tenant.

A tenant administrator (`tenant_admin`) manages enrollment, groups, display
settings, sounds and other accounts' functional roles in one tenant. Both
types of administrator need explicit roles to issue commands, view a screen
or read logs.

- Grant `viewer` for a read-only live preview and `support` for diagnostics.
  Neither role authorizes host commands.
- The controller checks the session or token, tenant access and display
  ownership before streaming, after capture starts and every five seconds.
  Revocation or a failed check ends the stream. A frame write can delay a
  check by up to 15 seconds. Authorization lookups time out after six seconds.

### Sign-in and automation

The dashboard uses revocable, in-memory sessions with secure HttpOnly cookies,
CSRF headers, idle timeouts and an absolute time limit. The controller hashes
local passwords with salted Argon2id. Two-step verification (TOTP) can be
optional or required for both local and directory accounts.

LDAP uses verified TLS. The controller checks direct group membership by
default, supports nested Active Directory groups when enabled and rechecks
membership every minute.

Give each integration a separate service account with only the roles it
needs. API clients use scoped bearer tokens over HTTPS. The controller
stores token hashes and sets a 90-day expiry by default. A token is a
single factor even when dashboard users must use TOTP. At the `info` log
level, changes, stream openings and access denials produce redacted audit
records.

### Connections and local services

Each display opens a secure WebSocket to the controller. The agent listener
handles enrollment, commands, sound downloads, website permissions and proxy
streams on one address family. Enrolled devices use a P-256 client key and
TLS 1.3. The controller checks channel-bound keys, session IDs, sequence
numbers and expiry.

The management API uses loopback or a private IPv4 address. The content proxy
listens on IPv4 loopback. Connection limits apply to the actual source address
before HTTP or TLS processing and include upgraded connections until they
close. The API and local proxy authorization have separate connection limits.
Per-display proxy quotas apply after authentication.

| Component | Protection |
| --- | --- |
| Web content | WebKit uses a loopback relay. The proxy checks each destination, resolves IPv4 and rejects prohibited addresses. |
| Local commands | Restricted Unix sockets, peer credentials, fixed executables and a privileged systemd stop hook for reserved agent exits. |
| Live capture | Weston uses VeNCrypt TLS with certificate verification and one-use PAM authentication. Root controls trust and only Weston receives the private key. |
| Services | Separate Unix accounts, systemd confinement and SELinux policy on Enterprise Linux. |

During a connection loss, a display keeps loaded pages in memory. After the
grace period it shows the disconnection screen. After a restart it waits
for the controller to authenticate it and send its playlist.

### Storage

SQLite stores device key fingerprints, token digests, playlists and operational
data. The default database is unencrypted. Optional AES-256-XTS encryption
covers SQLite, its write-ahead log and journal. A passphrase-derived Argon2id
key protects the database key with AES-256-GCM. An encrypted controller
requires a local root unlock each time it starts.

### Software updates

Apply distribution security updates, including WebKitGTK. Package software
bills of materials (SBOMs) exclude host libraries. Releases include packages
and checksums. Public releases also provide build provenance attestations.

The release process checks SPDX SBOMs and build-time vulnerability reports
before publication. GitHub Actions retains them for 90 days. Access follows
repository permissions.

## Host hardening

Disable or encrypt swap on the controller and protect configuration files.
NeoDSE's Go services, maintenance commands and the VNC authentication helper
disable core dumps before loading secrets. Root maintenance commands handle
secrets outside the controller service's swap limit.

Site administrators are responsible for physical access, disk encryption,
SSH and console restrictions, unused USB devices and unnecessary services.
Apply and verify these measures separately on each host. The packages
configure NeoDSE services only.

## Secrets and rotation

Keep passwords, setup and pairing codes, session cookies, tokens, pre-shared
keys, signatures and nonces out of source code, command arguments, logs and
support records. Configuration loading rejects symlinks, unexpected owners,
excessive permissions and unknown fields.

### Accounts

- **Local passwords.** A reset ends existing sessions. Give the user the
  temporary password securely. It expires in 30 minutes. The user must choose
  a new password at sign-in and still needs any enrolled second factor.
- **Directory groups.** Review who can change group membership, including each
  group in a [nested AD group chain](docs/CONFIGURATION.md#active-directory-nested-groups-agdlp).
  Allow up to a minute after a directory change, plus the next stream check.
  Restarting the controller invalidates all dashboard sessions immediately.
- **API tokens.** Rotate service-account tokens through the API. Rotation keeps
  the account expiry. Dashboard logout revokes only the browser session.
- **Administrator recovery.** Run `sudo neodse-server recover-admin` on the
  controller. Recovery revokes that account's credentials and authenticator.
  Re-enable local sign-in if necessary.

### Displays

- Check the physical screen yourself or use a trusted installer. Pairing codes
  expire in five minutes. Devices supply their own hostnames, versions and
  suggested labels.
- Restrict access to the agent listener. Set `server.disable_pairing` after
  provisioning. The controller allows 256 pending requests and limits requests
  and administrator attempts per source address and across the controller.
- To replace a compromised key, open **Enroll display** in the original
  tenant. Verify the display and choose its existing ID before approval.
- Rotate the local VNC certificate using the [display configuration procedure](docs/CONFIGURATION.md#weston-drm-and-vnc-outputs).
  Protect the private key in backups.

### Controller

- Rotate internal pre-shared keys during a maintenance window. Restart both
  services that share each key.
- Bootstrap creates separate keys and three-year certificates for the API
  and agent listeners. Renew the selected pair with
  `neodse-server renew-certificate --listener api` or `--listener agent` and
  redistribute trust. Prefer an organizational certificate authority in production.
- Change the database passphrase with `neodse-server change-passphrase`.
  The database key stays the same. A saved keyslot still works with the
  passphrase in use when you backed it up.

## Operations

**Backups.** Stop database writers, encrypt saved state and configuration,
and [test restoration](docs/DEPLOYMENT.md#backup-and-recovery) on an isolated
host. Restoring a backup can reinstate revoked credentials. Rotate them if
you cannot account for every copy.

**Suspected compromise.** Isolate the affected host, disable affected accounts
and preserve the database and journals read-only. Verify the release checksum,
rotate exposed credentials and rebuild hosts whose integrity is uncertain.

**Retiring a display.** Revoke its enrollment in **Display inventory**, then
run `sudo neodse-agent remove-config` on the display.

## Residual risks

### Controller and network

The public agent listener runs in the controller process with access to the
open database. A compromised controller, root account or release process can
give an attacker control of the fleet.

Encrypted connections remain vulnerable to traffic analysis and compromise
at either endpoint. Socket limits cannot prevent packet floods or saturation
of the upstream link. Use upstream protection or account for that availability
risk when exposing the listener.

### Web content and devices

An HTTPS CONNECT grant covers a host and port. The proxy does not inspect
TLS SNI or the encrypted HTTP Host header. It cannot distinguish virtual
hosts sharing that endpoint. Use dedicated trusted servers where separation
matters. Never approve an unrestricted relay.

Local egress is off by default. When enabled, the controller still checks the
website permissions, but the display can reach services on its own network.
The controller proxy's network restrictions and traffic logs no longer apply.
Restrict the display's IPv4 list and firewall, especially near private services.

Consider the security of the browser, graphics driver, DNS, displayed content
and attached HDMI-CEC, serial and audio devices. Review logs, backups, firewall
rules and proxy permissions regularly.

### Data at rest

- A copied database and keyslot depend on the strength of the passphrase.
  The running controller holds the database key in memory. Root access or
  access to process memory exposes the data. Keep the service's swap and
  core dump restrictions in place.
- XTS encryption conceals contents without detecting tampering. Comparing
  copies reveals which 512-byte sectors changed.
- Database encryption leaves configuration secrets and controller and
  device TLS keys under `/etc` unencrypted. Protect them with disk encryption.
