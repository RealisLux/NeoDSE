# NeoDSE security

## Reporting and support

Report vulnerabilities through [GitHub private vulnerability
reporting](https://github.com/RealisLux/NeoDSE/security/advisories/new). Include the
release or commit, setup and assumptions, reproduction steps and impact. Security
fixes cover the latest production release only.

## Security model

NeoDSE runs on Linux hosts managed by an administrator and connected through direct agent-initiated WSS. The controller holds credentials, accounts, desired state, schedules
and proxy policy. Displays retain enrollment configuration and a local VNC TLS
identity. Browser state is temporary, under `/run/neodse-ui`.

| Boundary | Controls |
| --- | --- |
| Dashboard | Revocable in-memory sessions, secure HttpOnly cookies, CSRF headers and idle and absolute timeouts. Local passwords use salted Argon2id. [TOTP](docs/CONFIGURATION.md#two-step-verification-totp) supports optional or required enrollment for local and directory users. Direct API bearer credentials remain single-factor. Optional LDAP uses verified TLS, direct membership by default, opt-in nested AD groups and one-minute rechecks. |
| Operator API | HTTPS, scoped bearer tokens with hashed storage and a default 90-day lifetime. Redacted audit records for changes, stream openings and denials at `info`. |
| Controller administration | `controller_admin` manages global identities, credentials, tenants and tenant admin grants. It can assign itself explicit tenant roles. Protect controller administrator credentials and use separate service accounts for automation. Root can restore access with `neodse-server recover-admin`. |
| Tenant administration | `tenant_admin` manages display enrollment, groups, settings, sounds and other accounts’ functional roles in one tenant. Neither administrative role grants live screen access or operator commands. |
| Database at rest | Default SQLite stores public-key fingerprints, token digests, playlists and operational data. Optional AES-256-XTS encryption covers SQLite, WAL and journal. A passphrase-derived Argon2id key protects the database key with AES-256-GCM. Encrypted controllers require a local root unlock. |
| Agent messages | Enrolled P-256 client key, TLS 1.3 channel-bound keys, session IDs, sequence and expiry checks. |
| Network | An agent-only TLS listener accepts enrollment, control, sound downloads, origin checks and session-bound proxy streams on one address family. The management API uses private or loopback IPv4. The content proxy binds to IPv4 loopback. |
| Connection admission | TCP socket limits apply before HTTP/TLS parsing, use the actual source address, and count upgraded connections until close. Management API traffic has a separate budget from local proxy authorization; per-display proxy quotas apply only after authentication |
| Web content | WebKit uses a loopback relay; the proxy checks each destination, resolves IPv4 and rejects prohibited address classes |
| Local control | Restricted Unix sockets, peer credentials, fixed executables and a privileged systemd stop hook for reserved agent exits |
| Local live capture | Certificate-verified VeNCrypt TLS before one-use PAM authentication; root-controlled trust and private key delivered only to Weston |
| Services | Separate Unix identities, systemd confinement and Enterprise Linux SELinux policy |

Grant `viewer` for live images and `support` for diagnostic logs. Neither grant
authorizes host commands. Each stream checks session or token validity, tenant access and display ownership before streaming,
after capture starts and every five seconds. Revocation or a failed authorization
lookup ends the stream. A frame write can delay a periodic check by up to its
15-second deadline; authorization lookups time out after six seconds.

A disconnected display
can continue its in-memory content; after restart it waits for authenticated
reconciliation.

Clients use the distribution's WebKitGTK runtime. Apply distribution security
updates; package SBOMs do not cover host libraries. Releases include packages and
checksums; public releases also provide build provenance attestations. SPDX SBOMs
and build-time vulnerability reports are checked before publication and kept as
GitHub Actions artifacts for 90 days; access follows repository permissions.

Generic analysis uses maintained GitHub Actions; NeoDSE does not maintain the
analyzers' dependency graphs. Dependabot follows NeoDSE dependencies and the
Actions. Runtime source/binary scans, package SBOM coverage and high/critical
package findings remain publication gates. See the
[tooling policy](docs/DEVELOPMENT.md#dependencies) for configuration and updates.

## Host hardening (out of scope)

Additional operating-system and physical-access hardening of controller servers
and display clients is outside NeoDSE's scope. Measures such as disabling unused
USB ports or devices, restricting local TTY consoles, hardening SSH access,
disabling unnecessary host services and configuring host storage encryption
(disks or volumes) are the deployment administrator's responsibility, according
to the site's security policy and hosting environment.
NeoDSE packages do not configure or enforce these measures; apply and validate
them separately. Host storage encryption complements NeoDSE's built-in database
encryption. The documented host prerequisites and NeoDSE service-level controls,
including controller swap and configuration-secret protection, still apply.

## Secrets and rotation

Configuration loading rejects symlinks, unexpected ownership, overly broad
permissions and unknown fields. Keep passwords, setup codes, session cookies, tokens, PSKs, signatures, nonces and
pairing codes out of source code, command arguments, logs and support records.
NeoDSE's Go services, maintenance commands and VNC authentication helper disable
process core dumps before loading secrets. Host swap protection remains
necessary for maintenance commands, as described under
[residual risks](#residual-risks).

- Rotate service-account tokens through the API. Rotation keeps the [account expiry](docs/OPERATIONS.md#accounts-and-roles). Dashboard logout revokes only the browser session.
- Protect LDAP group administration as a source of controller privileges. When enabling [nested AD groups](docs/CONFIGURATION.md#active-directory-nested-groups-agdlp), review who can modify each group in the chain. Once the directory reflects a membership change, it may take a minute to reach an active session, plus the next stream check. Restart the controller to invalidate all dashboard sessions immediately.
- Local password resets revoke sessions and require a new password at the next sign-in. Share temporary passwords securely. They expire after 30 minutes. Existing two-step verification still applies.
- Replace a compromised key through **Enroll display** in the original tenant. Verify the display and choose the existing ID before approving the new key.
- Pairing codes expire in five minutes. Check the device in person or via a trusted installer. Hostnames, versions and suggested labels are self-reported. Limit access to the device listener and set `server.disable_pairing` when provisioning is complete. The controller caps pending requests at 256 and limits both requests and administrator attempts by source address and across the controller.
- Rotate internal service PSKs during a maintenance window and restart both peers.
- Rotate the local VNC TLS identity using the [display configuration procedure](docs/CONFIGURATION.md#weston-drm-and-vnc-outputs); protect its private key in backups.
- The API and agent WSS bootstrap certificates have separate keys and are valid for three years. Renew the selected pair with `neodse-server renew-certificate --listener api` or `--listener agent` as described in [certificate renewal](docs/OPERATIONS.md#certificate-renewal), then redistribute trust. Prefer an organizational CA in production.
- If administrator access is lost, run `neodse-server recover-admin` on the controller. It restores a local administrator with a one-time setup code and revokes that account’s previous credentials and authenticator. Re-enable local sign-in if needed.
- Change the database passphrase with `neodse-server change-passphrase`, as described in [unlocking the controller](docs/OPERATIONS.md#unlocking-the-controller). The database key stays the same, so an older keyslot backup still opens with its old passphrase.

## Operations

For [backups and restoration](docs/OPERATIONS.md#backup-and-recovery), stop database writers,
encrypt saved state and configuration, and test restoration on an isolated host.
Restored credentials regain their authority; rotate them if custody is uncertain.

If you suspect a compromise, isolate the peer, disable affected accounts, preserve
the database and journals read-only, verify the release checksum and rotate
credentials at the affected boundaries. Rebuild hosts whose integrity is uncertain.

To [decommission a display](docs/DEPLOYMENT.md#rotate-or-remove-a-display), revoke
its enrollment in **Display inventory**, then run `sudo neodse-agent remove-config` locally.

## Residual risks

- The public agent listener runs in the controller process with access to the open fleet database.
- A compromised controller, root account or release path can control the fleet.
- Endpoint compromise and traffic analysis remain possible on encrypted links.
- The public WSS listener remains exposed to packet-rate and bandwidth flooding. Application socket limits do not protect an upstream link from saturation; use suitable upstream protection or explicitly accept that availability risk.
- Browser, graphics-driver and displayed-content vulnerabilities remain possible.
- [Local egress](docs/CONFIGURATION.md#local-egress-advanced) is disabled by default. Enabling it lets authorized origins reach networks visible from that display. Restrict the local IPv4 list and firewall carefully, especially when the display can reach private services. The controller still checks origin grants, but its proxy network restrictions and traffic logs no longer cover this display.
- HTTPS CONNECT allows an approved host and port. The proxy does not inspect TLS SNI or the encrypted HTTP Host header, so it cannot separate virtual hosts sharing that endpoint. Use dedicated trusted upstreams when you need this separation, and never approve an endpoint that provides an unrestricted relay.
- A copied database and keyslot are only as strong as the passphrase. The running controller holds the database key in memory, so root or memory access on that host exposes the data. Its unit disables swap and core dumps for that reason; do not override them. Root maintenance commands handle the same secrets outside the service's swap limit, so keep controller swap disabled or encrypted. NeoDSE does not encrypt the configuration secrets, controller and device TLS keys under `/etc`; protect them with disk encryption.
- XTS encryption hides contents but does not detect tampering, and copies taken at different times reveal which 512-byte sectors changed. Restoring an older database and keyslot can bring back revoked authority.
- CEC, serial, audio, DNS and upstream content extend the trust boundary.

Review logs, backups, firewall rules and proxy grants regularly. Further guidance:
[operations](docs/OPERATIONS.md), [security review for code changes](docs/DEVELOPMENT.md#security-review)
and [release checks](docs/RELEASE.md).
