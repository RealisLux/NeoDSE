# NeoDSE - Digital Signage Engine

**Self-hosted digital signage, display management and alerts.**

NeoDSE manages dedicated Linux displays from a central dashboard or API.
Show web pages you already maintain, rotate dashboards across screens, and send
banners or sounds from your monitoring tools. It runs on your infrastructure,
including isolated networks with locally hosted content, without external cloud
services.

[Get started](#get-started) · [Documentation](docs/README.md) · [Troubleshooting](docs/DEPLOYMENT.md#troubleshooting) · [Releases](https://github.com/RealisLux/NeoDSE/releases)

![Display-management example: three displays start independently with blue then green connection logos and begin their playlists at one shared time, rotate pages in step, show individual banners and severity-colored screen borders with sound cues and an optional external rotating beacon beside the screens, receive broadcast banners, keep playing while one display's status N turns red during a network loss, and follow a screen-power schedule with a reminder banner.](neodse-display-management.gif)

*This simulated monitoring room uses sample dashboards. An administrator-provided
script or webhook maps monitoring alerts to NeoDSE API requests. Captions indicate
when a sound plays. The optional external beacon needs a compatible serial
controller.* See the [example request flow](neodse-overview.svg).

## Get started

Use one controller and one Linux client per display. Start with clean, dedicated
hosts and allow each client to reach the controller's WebSocket TLS endpoint.
A physical server, VM, Raspberry Pi or cloud host can serve as the controller.
Raspberry Pi 5 is recommended for clients. Check HDMI-CEC support if you need
screen power control, and review the [limitations](#limitations) when choosing
pages to display.

| Host | Server package | Client package |
| --- | --- | --- |
| Debian 13 or Ubuntu 26.04 | `amd64`, `arm64` | `amd64`, `arm64` |
| Enterprise Linux 9 or 10 | `amd64` | — |

Expose the agent WSS listener (default IPv4 TCP 8443) to display networks. Keep the API on
IPv4 loopback or a restricted private IPv4 LAN and the content proxy on loopback. Review [network isolation](docs/FIREWALL.md#network-isolation)
and the [security model](SECURITY.md#security-model) before deployment,
especially for an Internet-facing controller.

**[Install NeoDSE and show your first page](docs/DEPLOYMENT.md)**. Use the
same build on both hosts. For an existing controller, [back up before upgrading](docs/OPERATIONS.md#upgrade-neodse).
The [1.1.0 release notes](docs/1.1.0.md) cover fresh installs for 1.0.x
and the stricter network checks for existing development deployments.

For an enrolled display, go straight to [publishing content](docs/OPERATIONS.md#content-and-schedules)
or [troubleshooting](docs/DEPLOYMENT.md#troubleshooting).

## Documentation

**[Browse the NeoDSE documentation](docs/README.md)** for setup, daily operation,
display and network settings, troubleshooting, maintenance and development.
The [API reference](docs/README.md#api-reference) includes the route map and OpenAPI specification.

<a name="why-choose-neodse"></a>

## Features

- **Existing web content.** Arrange up to six HTTP(S) pages per playlist,
  choose how long each stays visible and synchronize playback. Publish to one display,
  a group or the whole tenant. Saved content returns when a display
  reconnects.
- **Fleet management.** Manage groups and weekly power schedules, request a
  live preview and track command results through the dashboard or API.
- **Displays and alerts.** Schedule screen power, control HDMI-CEC and audio,
  show banners, play sounds and operate supported serial devices.
  [Grant device access](docs/CONFIGURATION.md#sound-and-peripherals) for the hardware you use.
- **Access control.** Sign in with a local password or [OpenLDAP and Active Directory group memberships](docs/CONFIGURATION.md#dashboard-authentication).
  Enable [TOTP verification](docs/CONFIGURATION.md#two-step-verification-totp) for either method. Use scoped API tokens for automation. Grant
  [tenant roles](docs/OPERATIONS.md#accounts-and-roles) separately for live preview,
  diagnostics, content and control. By default, the browser uses the agent's loopback relay and an authenticated proxy
  that checks per-display permissions and permitted content networks.
  [Local egress](docs/CONFIGURATION.md#local-egress-advanced) lets an administrator
  route content through the display's network. [HTTPS tunnel limits](SECURITY.md#residual-risks) apply.

## Limitations

- **Pages must work without login or SSO.** NeoDSE does not manage website
  credentials or restore website sessions after renderer restarts.
- **Live viewing is read-only, with one viewer per display.** On affected Weston
  versions (observed with 14.0.2), scaling or rotation can crop or rotate the
  live image incorrectly even when the physical display is correct.
- **Networking.** Choose IPv4 or IPv6 for the WSS listener. The management API and content proxy require IPv4.
- **Safety-critical use.** NeoDSE has not been qualified as a safety-critical
  alarm or protective-control system. Check [command results](docs/OPERATIONS.md#monitoring)
  and physical behavior, and validate connected equipment before relying on it.

## How it works

A controller stores configuration and coordinates content and commands. Each
Linux display runs an agent and a fullscreen web renderer.

![The NeoDSE Agent opens a TLS 1.3 tunnel to the Controller's Agent listener on TCP 8443. The same service hosts the management API on TCP 9000, which defaults to loopback. The content proxy, display relay and VNC capture use loopback.](neodse-architecture.svg)

| Component | Role |
| --- | --- |
| `neodse-server` | HTTPS management API, agent WebSocket listener, SQLite storage, desired state and scheduling |
| `neodse-proxy` | Authorized HTTP(S) access to approved web destinations |
| `neodse-agent` | Device authentication, content delivery and hardware control |
| `neodse-ui` | Fullscreen GTK/WebKit rendering under Weston |
| Weston and `neodse-vnc-auth` | Local TLS-protected VNC capture and one-use PAM authentication for read-only live viewing |

A tenant administrator pairs each display with a tenant using the single-use code on its screen. Mutual TLS protects subsequent WebSocket connections. Browser state stays under `/run/neodse-ui` and content is restored after
reconnection. See [architecture](docs/ARCHITECTURE.md) for the protocol, storage
and [API route map](docs/ARCHITECTURE.md#api-routes).

## AI

AI tools assist with parts of NeoDSE's development, documentation and illustrations. Maintainers remain responsible for project decisions and accepted changes.

## License

NeoDSE's original code, documentation and assets use the [MIT License](LICENSE)
and are provided **as is**, without warranty. Third-party components keep their
own terms; [NOTICE](NOTICE) lists where to find them.

## Support

Report bugs, request features and submit pull requests as described in
[CONTRIBUTING.md](CONTRIBUTING.md). Responses, resolution times and merging are
not guaranteed. Report vulnerabilities privately through [SECURITY.md](SECURITY.md).
Security fixes cover only the latest production release.
