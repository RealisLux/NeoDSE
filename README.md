# NeoDSE - Digital Signage Engine

**Self-hosted digital signage, display management and alerts.**

NeoDSE manages dedicated Linux displays from a central dashboard or API.
Show web pages you already maintain, rotate dashboards across screens, and send
banners or sounds from your monitoring tools. It runs on your infrastructure,
including isolated networks with locally hosted content, without external cloud
services.

[Get started](#get-started) · [Documentation](docs/README.md) · [Troubleshooting](docs/DEPLOYMENT.md#troubleshooting) · [Releases](https://github.com/RealisLux/NeoDSE/releases)

![Display-management example: three displays start independently with blue then green connection logos and begin their playlists at one shared time, rotate pages in step, show individual banners and severity-colored screen borders with sound cues and an optional external rotating beacon beside the screens, receive broadcast banners, keep playing while one display's status N turns red during a network loss, and follow a screen-power schedule with a reminder banner.](neodse-display-management.gif)

*The animation shows an example of a possible integration in a monitoring/supervision
context. An administrator-provided script or webhook maps monitoring alerts to
NeoDSE API requests. Sound is shown visually; the optional external beacon needs
a compatible serial controller.* See the [example request flow](neodse-overview.svg).

## Get started

Use one controller and one Linux client per display. Start with clean, dedicated
hosts and allow each client to reach the controller's WireGuard UDP endpoint.
A physical server, VM, Raspberry Pi or cloud host can serve as the controller.
Raspberry Pi 5 is recommended for clients. Check HDMI-CEC support if you need
screen power control, and review the [limitations](#limitations) when choosing
pages to display.

| Host | Server package | Client package |
| --- | --- | --- |
| Debian 13 or Ubuntu 26.04 | `amd64`, `arm64` | `amd64`, `arm64` |
| Enterprise Linux 9 or 10 | `amd64` | — |

Only the WireGuard UDP endpoint may face a wider network. Keep the API on
loopback or a restricted management LAN, and keep transport and proxy traffic
inside WireGuard. Review [network isolation](docs/FIREWALL.md#network-isolation)
and the [security model](SECURITY.md#security-model) before deployment,
especially for an Internet-facing controller.

- **First installation.** Follow the [deployment guide](docs/DEPLOYMENT.md) to
  install the packages and enroll a display.
- **First playlist.** [Create a scoped operator account](docs/OPERATIONS.md#accounts-and-roles),
  [sign in to the dashboard](docs/OPERATIONS.md#dashboard) and
  [publish content](docs/OPERATIONS.md#content-and-schedules).
- **Existing installation.** Follow [upgrades and restoration](docs/OPERATIONS.md#upgrades).

## Documentation

**[Browse the NeoDSE documentation](docs/README.md)** for setup, daily operation,
display and network settings, troubleshooting, maintenance and development.
The [API reference](docs/README.md#api-reference) includes the route map and OpenAPI specification.

<a name="why-choose-neodse"></a>

## Features

- **Existing web content.** Rotate up to six HTTP(S) pages per playlist and
  synchronize playback across screens. Saved content returns when a display
  reconnects.
- **Fleet management.** Manage one display or broadcast to a fleet, check live
  output and track command results through the dashboard or API.
- **Displays and alerts.** Schedule screen power, control HDMI-CEC and audio,
  show banners, play sounds and operate supported serial devices.
- **Access control.** Authenticate devices and give operators roles and display
  scopes. The browser uses the agent's loopback relay and an authenticated proxy
  that checks per-display permissions and permitted content networks.
  [HTTPS tunnel limits](SECURITY.md#residual-risks) apply.

## Limitations

- **Pages must work without login or SSO.** NeoDSE does not manage website
  credentials or restore website sessions after renderer restarts.
- **Live viewing is read-only, with one viewer per display.** On affected Weston
  versions (observed with 14.0.2), scaling or rotation can crop or rotate the
  live image incorrectly even when the physical display is correct.
- **IPv4 is required** inside WireGuard and for proxied web content. WireGuard
  can connect hosts over IPv4 or IPv6. See the [endpoint requirements](docs/DEPLOYMENT.md#controller).
- **Safety-critical use.** NeoDSE has not been qualified as a safety-critical
  alarm or protective-control system. Check [command results](docs/OPERATIONS.md#monitoring)
  and physical behavior, and validate connected equipment before relying on it.

## How it works

A controller stores configuration and coordinates content and commands. Each
Linux display runs an agent and a fullscreen web renderer.

![Controller services, WireGuard connectivity and display components, including local VNC capture and the live-view return path.](neodse-architecture.svg)

| Component | Role |
| --- | --- |
| `neodse-server` | HTTPS API, SQLite storage, desired state and scheduling |
| `neodse-transport` | Stateless WebSocket routing between controller and agents |
| `neodse-proxy` | Authorized HTTP(S) access to approved web destinations |
| `neodse-agent` | Device authentication, content delivery and hardware control |
| `neodse-ui` | Fullscreen GTK/WebKit rendering under Weston |
| Weston and `neodse-vnc-auth` | Local TLS-protected VNC capture and one-use PAM authentication for read-only live viewing |

WireGuard protects host traffic; per-agent keys authenticate application
messages. Browser state stays under `/run/neodse-ui` and content is restored after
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
