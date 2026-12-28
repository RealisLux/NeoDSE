# Architecture

[All documentation](README.md)

The controller runs the API server and content proxy. Each display
runs an agent and a GTK/WebKit renderer under Weston. The controller stores the
desired state; agents apply it and execute commands. The
[README](../README.md#how-it-works) gives a component overview.

## Tenant isolation

One controller hosts flat tenants. Each display belongs to one tenant and
keeps a controller-wide unique ID. Enrollment binds its device key to the
tenant chosen by the controller operator. The authenticated WSS session
inherits ownership from that credential. A client cannot select a tenant.

Interactive sessions and API tokens identify the caller. The controller resolves tenant roles
on each request and checks display ownership inside that tenant.
The global `controller_admin` role grants access to controller objects and
tenant administrator assignments. Only controller admins may assign themselves
tenant roles. A `tenant_admin` manages enrollment, settings, sounds and the
functional roles of other accounts. Membership writes compare the current and
requested roles within one transaction, including when removing a membership.
A role outside the caller’s authority must remain unchanged.

Administration and operation are independent. Functional roles share display
selection, status and outcomes. The controller checks separate permissions
for playlists, schedules, live preview and diagnostics. The dashboard uses
the same [capabilities](OPERATIONS.md#accounts-and-roles) to show controls.
Live preview and diagnostics recheck access during streaming.
Promotion and demotion preserve all explicit tenant grants. An inaccessible tenant or a resource in a different tenant
returns HTTP 404. Missing capabilities within an accessible tenant return 403.

The database binds commands, schedules and their targets to the same tenant
using composite foreign keys. A broadcast snapshots the selected tenant’s
display IDs. Scheduled commands inherit the tenant of the saved schedule.
Network policy, storage, listeners and process resources remain shared.

## Connections and live-view flow

Solid arrows show who opens a connection or sends a request; replies can travel
in the other direction. Dashed arrows trace live-view images over those connections.
The diagram shows the default ports. The management API binds to loopback unless
configured for a [restricted management LAN](CONFIGURATION.md#lan-api-access).
Management uses IPv4. The agent listener binds one family according to
`server.agent_listen`. Its default `0.0.0.0:8443` accepts IPv4 only.

```mermaid
flowchart LR
  Operator["Operator browser or API client"]
  Content["Approved web content"]

  subgraph ControllerHost["Controller host"]
    Server["Controller (neodse-server)<br/>Management API · TCP 9000<br/>Agent listener · TCP 8443"]

    Proxy["Content proxy<br/>127.0.0.1:3128"]
  end

  subgraph DisplayHost["Linux display host"]
    Agent["NeoDSE Agent"]
    UI["GTK / WebKit renderer"]
    Relay["Agent loopback content relay<br/>Dynamic port"]
    Weston["Weston compositor / VNC server<br/>127.0.0.1:5900"]
  end

  Operator -->|HTTPS requests| Server
  Agent -->|Opens control WebSocket over mutual TLS 1.3| Server
  Agent -->|Unix IPC requests| UI
  UI -->|Wayland connection| Weston
  UI -->|HTTP proxy connection| Relay
  Relay -->|Default content WebSocket| Server
  Relay -.->|Local egress authorization over HTTPS| Server
  Relay -.->|Local egress HTTP or CONNECT| Content
  Server -->|Loopback HTTP proxy stream| Proxy
  Proxy -->|HTTPS authorization requests| Server
  Proxy -->|HTTP requests or HTTPS CONNECT| Content
  Agent -->|Read-only loopback VNC over TLS| Weston

  Weston -.->|Captured framebuffer| Agent
  Agent -.->|Authenticated JPEG frames| Server
  Server -.->|Framed JPEG response stream| Operator
```

The agent opens one control WebSocket directly to the controller. Commands travel toward displays. Status, receipts and live images return on the same connection. The controller's agent listener exposes device routes under `/v2`. Management endpoints use their own HTTP mux and listener.

Each listener has its own server certificate, private key, routes and TCP connection limits. The management API accepts a dashboard session with a CSRF header or an API bearer token. The agent listener requests a client certificate during the TLS handshake and uses the public key to identify pending displays and authorize enrolled devices.

Both listeners run in `neodse-server`. Enrollment, revocation and command delivery use the same controller state, and the control session derives key material from the agent's TLS connection. A separate TLS-terminating gateway would need an authenticated interface for device identity, session ownership and revocation. A TCP load balancer can pass TLS through to the controller.

A separate service becomes worthwhile if an agent-facing DMZ must have no access to the API private key, or if connection handling needs independent scaling or restarts. In the current process, both keys are accessible to the same service account.

The agent sends content and UI commands through the renderer's Unix socket.
By default, WebKit reaches web content through the agent's loopback relay and the controller's
proxy. The proxy asks the controller for authorization before opening an upstream
connection, through `/internal/v1/proxy/authorize` on the API listener, which
requires the token derived from `proxy.internal_psk`. Responses follow the same
path, including secure WebSocket traffic inside HTTPS CONNECT tunnels.

With [local egress](CONFIGURATION.md#local-egress-advanced), the agent runs
the same HTTP and CONNECT handlers on its loopback relay. Only origin checks
travel to the controller. The agent resolves and dials permitted IPv4 addresses
using its local network list. The forwarding client has no device credentials.

For live viewing, the operator opens an HTTPS stream. The agent reads Weston's
loopback VNC output, encodes it as JPEG frames and sends them directly to the controller. It sends VNC protocol requests, but no keyboard or mouse
input.

## State and delivery

SQLite stores public-key fingerprints, local password hashes, digests for temporary passwords, pairing codes and API tokens, desired content, schedules, receipts and proxy policy. Database encryption is opt-in at bootstrap. Encrypted databases require a local root unlock after startup. Device private keys stay on displays.

Bootstrap installs [0001_initial.sql](../internal/store/migrations/0001_initial.sql),
the complete refactored schema, followed by any later migrations. The file
markers `NDSE` and `user_version=2` identify this database format.
`schema_migrations` tracks the separate sequence of applied changes, starting
at 1. A refactored database created before tracking began already has the
initial tables, so the controller records version 1 without recreating them.

At startup, after unlock if encrypted, the [migration runner](../internal/store/migrations.go)
checks the history and applies pending SQL files in one transaction before
delivery recovery and API startup. A failed migration rolls back the whole
batch. An incompatible format, a gap in the history or a newer schema stops
startup. Maintenance commands cannot run migrations. See the
[upgrade procedure](OPERATIONS.md#upgrade-neodse).

The agent reads local connection and trust settings at startup. A single validated
settings snapshot supplies display and hardware preferences, including during
offline startup. Each authenticated session owns its sequence counters and
outbound requests. Disconnecting cancels those requests and closes capture
and diagnostics. The agent retains the applied playlist revision and renderer
socket identity across reconnects so it can reconcile playback.

Agents manage sessions, hardware and the UI relay. The renderer keeps temporary
GTK/WebKit state under private `/run/neodse-ui`. Weston and the renderer share
the PAM-managed `/run/user/<uid>` runtime directory and user bus; `/run/neodse`
holds the IPC sockets and generated Weston configuration. Only `neodse-ui`
can change entries in that directory; the agent's IPC group has traversal and
socket access.

For [output settings](CONFIGURATION.md#weston-drm-and-vnc-outputs) the agent
stages only the integer scale and rotation in `/run/neodse-output/request`.
This volatile file survives automatic agent restarts. Weston validates both
fields before generating its configuration. After Weston signals readiness,
the UI service marks the pending mode active. An unconfirmed mode triggers a
fallback on the next start. Remembering the attempted mode prevents repeated
agent restarts when a display cannot apply a setting.

The controller commits desired content before sending it and reconciles it after
reconnect. Revision, playlist and proxy grants are read in one transaction with
the reconciliation event that identifies that snapshot. If a queued publication
has been superseded before dispatch, the latest state gets a new reconciliation
event; the original publication keeps its requested revision and outcome.
Agents tie applied revisions to the renderer socket: a missing or replaced socket
triggers reconciliation on the next heartbeat. A failed application is retried
after its failure receipt drains.

When reconciliation finds the playlist already applied, the agent reloads its
pages after a random delay of up to 15 seconds, so a controller restart does not
reload every display at once. Newer content cancels a pending reload and waits
for any reload already in progress before replacing the playlist. Applying a
revision resolves earlier unresolved publications for that display: older
revisions become `expired` and the same revision becomes `accepted`.

Playback synchronization and edits to the scheduled clock can reuse loaded
pages when the same renderer applied the preceding revision of that generation.
The agent sends the timing and overlays together. Otherwise it restores the
full playlist. Newer commits clear obsolete playback hints.

A display belongs to at most one tenant group. Membership changes advance
the group revision checked on each operation. Group publication commits
per-display snapshots, origin grants and delivery targets together with the
group default. Weekly schedules have a separate default. A missing default
leaves the joining display’s item unchanged, while a saved removal clears it.
Broadcast writes every current display and existing group in one transaction.
Single-display edits leave group defaults intact. Leaving a group retains
the last applied configuration.

The dashboard submits the version it read with each playlist or schedule
edit. The controller compares it inside the write transaction, including
the affected displays and defaults for a group or broadcast. A stale edit
returns HTTP 409. [Automation clients](OPERATIONS.md#content-and-schedules)
can omit `X-NeoDSE-Version` for an unconditional replacement. Group operations
still require the current membership revision.

Every second, the renderer checks playback against wall-clock time. It takes
elapsed seconds modulo the sum of page durations and selects the first page
whose cumulative end time exceeds that offset. A clock
correction selects the current playlist position, or restores the waiting screen
if the start time is now in the future, without unloading documents. Keep
controller and display clocks [synchronized](DEPLOYMENT.md#time-synchronization).

HTTP commands reserve [queue capacity](../internal/server/queue.go) before
committing. A full queue returns HTTP 503. Up to eight workers send in parallel,
with one active send per display. The HTTP response confirms the commit.

Banners, CEC, audio, serial and host actions are transient. The controller
records the target, operation, expiry and outcome. The payload stays in memory.
It claims a `queued` delivery as `uncertain` before sending on the original
session. Startup rejects unclaimed transient deliveries in one update.
Reconnection never retries ambiguous attempts. See
[operations](OPERATIONS.md#monitoring) for delivery outcomes.

Receipt history retains the first diagnostic for each lifecycle status, at most
six receipts per event target. Repeated authenticated receipts advance the
session sequence without repeating status updates or restart reconciliation.

The agent runs with `NoNewPrivileges=true` and an empty capability bounding set.
A renderer restart uses peer-authenticated IPC and the UI unit's `Restart=always`.
Host power requests end the agent process after a signed acceptance. Only systemd
runs the root-owned `neodse-power-action` stop hook with elevated privileges.
The hook checks the service result and main process exit type before mapping
status 80 to reboot, 81 to power-off and 82 to `try-restart neodse-weston.service`.
The agent uses 82 after staging a changed output mode. An inactive compositor
stays inactive. Other exits and signals do nothing.
A compromised agent can still request either enabled host action by exiting
with that status. The hook independently checks [local power restrictions](OPERATIONS.md#restrict-host-power-actions).

## Serial peripheral protocol

Serial actions use the commands below, terminated by CRLF. A compatible peripheral
returns optional data lines followed by `OK`, or `ERROR[:reason]`. Each agent runs
one exchange at a time, within the configured response timeout.

| API action | Wire command |
| --- | --- |
| Beacon on / off | `AT+BEACON=ON` / `AT+BEACON=OFF` |
| Beacon blink | `AT+BEACON=BLINK,<period_ms>` |
| Buzzer on / off | `AT+BUZZER=ON` / `AT+BUZZER=OFF` |
| Relay on / off | `AT+RELAY=<relay_id>,ON` / `AT+RELAY=<relay_id>,OFF` |
| Device information | `AT+INFO?` |
| Device status | `AT+STATUS?` |

Blink periods are 100–60000 ms and relay IDs are 1–32. Devices with a different
command protocol require an adapter; NeoDSE does not send raw operator-defined
serial commands. See [configuration](CONFIGURATION.md#sound-and-peripherals).

## Enrollment

On service startup, `prepare-identity` runs locally as root under the provisioning
lock. It creates the managed P-256 key and client certificate if needed.
Within 30 days of expiry, a service restart renews the managed certificate
with the same device key. Operators renew externally supplied certificates.
The agent runs as `neodse-agent` and opens a short-lived `/v2/enroll` WebSocket.
The controller verifies key possession during TLS and returns the approved
identity or an eight-character code bound to the public key when pairing is open.
The control connection, relay and hardware workers start only after approval.

The first request is immediate. While waiting for approval, checks start at
five-second intervals and slow to 15 seconds after one minute, 30 seconds
after five minutes and 60 seconds after half an hour. A new code preserves
that schedule. Disabled enrollment is checked every five minutes. Failed
requests back off exponentially from two seconds to a maximum of two minutes.
Random jitter spreads requests across the fleet. A valid code's expiry
shortens the next delay when necessary. GTK hides the code at expiry and
remains in enrollment while a replacement is requested. The agent restores
the current screen after a renderer restart without making an extra network request.

Polling never extends the five-minute deadline. The controller derives codes from
random request IDs with a process-local HMAC key and persists only their digests.
A controller restart can therefore refresh a pending code on the next poll.

A tenant administrator previews the code in one tenant and approves the reviewed
request ID. The controller consumes the request, assigns a random 128-bit display
ID and saves the key fingerprint and initial state in one transaction. Explicit
replacement rotates the key of a display in that tenant. Subsequent polls with the
approved key return the assigned ID and friendly name. See [enrollment](DEPLOYMENT.md#provision-displays).

## Display settings

The controller resolves built-in values, tenant defaults and sparse display
overrides in one transaction. The editing version detects competing writes.
The effective revision covers the resolved configuration, name and sound
manifest. Key rotation preserves overrides through the logical display ID.

The signed welcome contains the initial snapshot. Subsequent signed settings
frames share session sequencing with commands and carry an independent revision.
A change to the corner clock or sound selection leaves playlist revisions and receipts
untouched. The agent validates updates, switches runtime settings in memory
and sends typed appearance values to GTK. A signed heartbeat reports the latest
revision, device availability and any pending renderer or audio work.

The packaged agent writes the effective snapshot and display ID atomically
to its private `StateDirectory`. An HMAC binds the ID and snapshot revision
to the device key, controller origin and trust settings. The revision covers
all settings and sound digests. The agent validates the schema, permissions,
integrity and assigned WAV files again on startup. It skips writes for an
unchanged revision and removes obsolete audio files.

The agent signals local readiness to systemd after preparing the volatile
Weston request, before contacting the controller. Weston waits for this
signal when the services start together. Only the integer scale and rotation
cross the service boundary. The agent reapplies cached appearance to GTK
even if its socket appears during enrollment retries. Cached identity is
for display only. Proxy, command and hardware workers still require a fresh
enrollment response. A rejected control connection prompts an enrollment
check before the agent discards an old assignment.

The [offline cache](CONFIGURATION.md#offline-startup) excludes session
credentials, pairing codes, content, commands and transient alerts.

## Protocol v2

| Agent route | Admission and lifetime |
| --- | --- |
| `/v2/enroll` | Present a client certificate and report hostname, version and optional friendly name. Receive an expiring code, a disabled response or the assigned identity. |
| `/v2/sounds/{id}/{soundId}` | HTTPS download using the enrolled key and current session header. Only currently assigned clips in the authenticated tenant are available. |
| `/v2/control/{id}` | Exchange JSON in WebSocket text messages. Match the TLS peer's public key against the enrolled identity before claiming a display slot. Hello and welcome establish a fresh session ID. |
| `/v2/content/{id}` | Present the enrolled key and current control session ID. Each binary WebSocket bridges one browser connection to the configured loopback proxy. |
| `POST /v2/content/{id}/authorize` | HTTPS origin check for local egress. The enrolled TLS identity, display ID and current session proxy token must match. The response reports authentication and permission for one origin. |

TLS 1.3 exporter material from the control connection seeds the existing purpose-specific HKDF keys. The control protocol checks timestamps, session IDs, ordered sequences and command expiry. Its proxy credential exists only in memory. The controller checks durable identity before accepting authenticated operations. Removing or replacing a key ends its authority. Content streams close with their owning control session.

Connection admission begins below TLS. Enrollment and content streams have independent quotas. Control reads have time, frame-size and concurrent decoding limits. Addresses shared by devices behind NAT never grant identity.

## Display diagnostics

A tenant-scoped HTTP request opens a single stream on the display's authenticated
control WebSocket. The controller rechecks the token, tenant role and session
every five seconds. Start, stop and data frames share the session sequence
and use a dedicated signing key and random stream ID. The agent sends at most
20 messages every 250 ms. A full controller queue cancels the stream so a slow
viewer cannot stall command delivery.

On the client, `neodse-diagnostics.socket` accepts only local connections from
the agent account or root. Each connection starts a short-lived reader with
`systemd-journal` group access. The agent itself stays outside that group.
The reader runs [journalctl](https://manpages.debian.org/trixie/systemd/journalctl.1.en.html)
with fixed `_SYSTEMD_UNIT` matches for the agent, UI and Weston. It accepts no
commands from the socket. It checks each unit again, removes recognizable
secrets and caps messages at 768 bytes. The agent enforces the history window
and the enrollment timestamp authenticated by the settings cache. The controller
repeats redaction before sending newline-delimited JSON to the browser.

## Live display

When a viewer requests a preview, the browser opens a session-authenticated
`GET /api/v1/tenants/{tenantId}/agents/{agentId}/display/stream`. Each frame is a four-byte unsigned
big-endian length followed by up to 2 MiB of JPEG data; HTTP chunks need not align
with frames. Request bodies are rejected, cancellation releases capture, and each
agent allows one dashboard viewer. A viewer that reads slowly receives the newest
frame; older undelivered frames are dropped instead of closing the stream.

The agent uses one ordered writer for control messages and live frames.
It retains one replaceable preview frame and prioritizes pending control
messages. A three-second write deadline bounds a frame already in progress.

Before forwarding an authenticated frame, the controller checks its JPEG header.
The decoded area must stay within 16,777,216 pixels, matching the agent's
framebuffer limit. Limiting compressed bytes alone would not bound browser image
allocation.

Only the agent connects to stock Weston's loopback VNC output; it implements no
input messages. It requires VeNCrypt 0.2 X509Plain with TLS 1.2 or newer and checks
the server's root-controlled, device-local certificate before sending a random,
stream-bound PAM credential. Anonymous TLS and legacy authentication are rejected.

The distribution's `pam_exec.so` passes the credential to the helper on stdin.
The helper checks the PAM service, user and phase, then validates the credential
once over `/run/neodse-vnc-auth/auth.sock`; both sides check Unix peer identities.
Credentials expire after 30 seconds. No Unix account password or custom PAM
module is used.

Display frames use a separate session key in the ordered sequence space. Enrolled public keys are revalidated before accepting or sending frames. The controller checks the current session or token, expiry and tenant membership before streaming and
every five seconds. Revocation or unavailable authority closes the relay; see
[security](../SECURITY.md) for deadlines. Startup failures return JSON; failures
after HTTP 200 end the stream. Reverse proxies must disable buffering.

RFB handshakes, initial frames and started messages have a 10-second I/O deadline.
An unchanged desktop may wait indefinitely for an incremental update; disconnect
still cancels it. TLS protects credentials and framebuffer traffic on the loopback
hop; authenticated NeoDSE messages protect frames off-host. Package installation
provisions a persistent, device-local TLS identity. Systemd delivers its root-only
private key to Weston through `LoadCredential`; the agent reads only the public
certificate and does not use system CA trust. Physical DRM/VNC configuration is in
[CONFIGURATION.md](CONFIGURATION.md#weston-drm-and-vnc-outputs).

## Content access

Playlist URLs authorize origins; `proxy_allow` adds supporting origins. The UI
receives rendering fields only. Policy stays in SQLite and proxy credentials
stay in memory.

Credentials come from the authenticated transport handshake and reach the UI at
startup or reconnection. They last for that transport session without periodic
token rotation. Disconnecting, replacing the session, or rotating/removing the
agent credential invalidates them.

WebKit uses the agent's loopback relay. The proxy canonicalizes destinations,
checks policy, resolves IPv4, rejects forbidden addresses and connects to the
validated IP. Redirects need a new check. Authorization leases last at most
60 seconds and renew after successful policy checks every 30 seconds. HTTPS
CONNECT also carries secure WebSocket content; see
[content compatibility](CONFIGURATION.md#content-compatibility). The [controller proxy](CONFIGURATION.md#proxy)
limits requests and tunnels per display and across the fleet. Local egress
keeps the display's 64-socket limit and bypasses controller stream quotas.

Revoking a display's proxy policy leaves its saved playlist intact. Synchronizing
playback, reloading pages or reconnecting does not restore access; explicitly
publishing content creates the corresponding grants again.

## Authentication providers

`internal/auth` defines a provider interface and registers configured methods in
`Providers`. A provider advertises a unique ID, label and form. Its `Login`
returns a function that resolves the current identity, checks credential
validity and supplies effective grants. Calls may run concurrently. Keep
passwords and raw tokens out of this function's captured state. Use a distinct
identity namespace for external subjects. A nil grant map means SQLite owns
tenant membership. An external provider must supply a non-nil map, including
when its only grant is controller administration.

To add a password method, implement `auth.Provider`, register it in `Providers`
and add any configuration to `config.Authentication`. The dashboard discovers
methods through `GET /api/v1/auth/session`. Temporary local credentials start
a password change challenge before TOTP and session creation. Service tokens
authenticate direct API calls. Redirects would need a separate interaction flow. The controller
owns cookies, timeouts, CSRF checks, rate limits, tenant authorization and
streaming rechecks. A failed login never falls through to another method.

`POST /api/v1/auth/session` may return HTTP 202 after primary authentication.
The client submits the opaque challenge to the same endpoint. When
`password_change_required` is true it sends `new_password` with the challenge.
Otherwise it sends the authenticator or recovery `code`.
An authenticated local user can instead submit `current_password` and
`new_password` with the session cookie and CSRF nonce. The controller checks
the current password and replaces the credential only if its version still
matches. This revokes all sessions and pending logins for that account
and leaves the authenticator enrollment intact.

Challenges expire after five minutes. The controller rechecks provider
authority and limits attempts by source and account. Accepted 30-second
TOTP counters advance atomically in SQLite with one interval of clock drift
allowed. The AES-GCM ciphertext binds the seed and recovery code digest to
the provider's stable account ID. Enrollment changes invalidate sessions on
their next authority check. Directory group mappings still determine access.

Completed sign-in returns a CSRF nonce with
a Secure, HttpOnly, SameSite=Strict cookie. Sessions live in controller memory
and are indexed by the cookie digest. Send `X-NeoDSE-Browser: 1` on discovery,
login and logout. All session-authenticated operations require the matching
`X-NeoDSE-CSRF` value. `DELETE /api/v1/auth/session` revokes the current
session. An explicit Authorization header always selects the bearer path.
[Directory settings](CONFIGURATION.md#dashboard-authentication) describe the
group lookup and revalidation window.

## API routes

The dashboard and automation clients use the same authenticated HTTPS API.
The route map shows capabilities, authorization and asynchronous results;
[OpenAPI](../internal/swagger/openapi.yaml) defines the endpoint contracts.

![API routes, authorization and asynchronous results.](../neodse-api-routes.svg)

## Source layout

The tables cover every tracked top-level directory, root file, Go command and
internal package. Tests sit beside the code; renderer tests are in `ui/tests/`.
For individual files, including nested assets, run
`git ls-files`. Generated `build/` and `dist/` outputs are ignored.

| Directory | Responsibility |
| --- | --- |
| `.github/` | CI, release and CodeQL workflows and Dependabot |
| `assets/` | Display logos, animation frames and notification sounds |
| `cmd/` | Go program entry points, listed below |
| `config/` | Runtime directory definitions for systemd-tmpfiles |
| `docs/` | Deployment, firewall, operations, configuration, architecture, development, release and security-exception guides |
| `internal/` | Go implementation, tests, embedded dashboard and API documentation, listed below |
| `packaging/` | Client/server nFPM package manifests |
| `pam/` | Weston remote-access PAM service configuration |
| `scripts/` | Build/release validators, package lifecycle hooks, display runtime helpers and demo rendering |
| `selinux/` | Enterprise Linux server policy and file contexts |
| `systemd/` | Server, proxy, agent, renderer and Weston service units |
| `udev/` | Display hotplug rule that starts the compositor when a monitor is connected after boot |
| `ui/` | C renderer, browser policy, Unix IPC, overlays and native tests |

| Go code | Responsibility |
| --- | --- |
| `cmd/neodse-server`, `cmd/neodse-proxy`, `cmd/neodse-agent` | Service entry points |
| `cmd/neodse-vnc-auth` | One-use VNC/PAM credential validation helper |
| `internal/server`, `internal/proxy`, `internal/agent` | Controller, content proxy and display services |
| `internal/config`, `internal/identity`, `internal/instruction` | Configuration, agent identity and command validation |
| `internal/protocol`, `internal/keyderivation`, `internal/replay` | Authenticated sessions, key separation and replay protection |
| `internal/store` | SQLite storage, database encryption, schema migrations, transactions and retention |
| `internal/storekey` | Database key generation and passphrase-sealed keyslots |
| `internal/provisioning` | Atomic configuration and enrollment |
| `internal/destination`, `internal/proxyauth` | Destination policy and the proxy's controller credential |
| `internal/netlimit` | Shared total and per-source TCP connection admission before protocol parsing |
| `internal/relay` | Bidirectional TCP forwarding and idle deadlines for the agent and proxy |
| `internal/regularfile`, `internal/strictjson` | Checked file reads and single-value JSON decoding at service boundaries |
| `internal/dashboard`, `internal/swagger` | Embedded web dashboard, JavaScript/browser tests, and the offline OpenAPI contract |
| `internal/cec` | Linux HDMI-CEC control |
| `internal/peercred` | Kernel-authenticated Unix socket peers of the unlock and VNC credential sockets |
| `internal/webasset`, `internal/cli`, `internal/logging` | Embedded web assets, service startup and version reporting, and logging |
| `internal/wire` | Shared routing, authorization, display and VNC credential contracts and protocol limits |
| `internal/quality` | Repository, packaging and release contract tests |

| Root files | Responsibility |
| --- | --- |
| `README.md`, `CONTRIBUTING.md`, `SECURITY.md` | Project overview, contribution policy and security model/reporting |
| `LICENSE`, `NOTICE` | MIT terms, attribution and operational notice |
| `Makefile` | Build and verification entry points |
| `go.mod`, `go.sum` | Runtime module versions and checksums |
| `.clang-format`, `.editorconfig`, `.gitattributes`, `.gitignore` | Formatting, text-file conventions and generated-file exclusions |
| `neodse-architecture.svg`, `neodse-api-routes.svg`, `neodse-overview.svg` | Architecture, API and example operational-flow diagrams |
| `neodse-display-management.gif`, `neodse-logo.png`, `neodse-logo-mono.png` | Example demonstration and project logos |

UI callbacks are cancelled before shutdown; hidden waiting screens stop animation
timers. See [development](DEVELOPMENT.md) for change rules and
[security](../SECURITY.md) for trust assumptions.
