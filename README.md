# NeoDSE — Digital Signage Engine

NeoDSE is a self-hosted digital signage system for Linux. From one dashboard
you can put a timetable on a lobby screen, rotate live graphs across a wall
of monitors, or send an alert to every screen in a building.

Each screen runs a full-screen browser. Give NeoDSE the URLs of the pages
you already maintain and decide when and where to show them. The pages
stay on your web servers. With locally hosted content, the entire system
can run on an isolated network.

**[Quick start — put your first page on screen](docs/QUICKSTART.md)**

![Three displays start their playlists in sync and receive individual alerts and a room-wide notice. The middle display recovers from a lost connection. All three follow a power schedule.](neodse-display-management.gif)

*One minute in a simulated monitoring room. Watch the middle screen during
the database alert. Its red border flags the incident while the green N in
the corner shows that the display is still connected. Captions indicate sounds.*

## Running a room full of screens

Select a display in the dashboard, enter a URL and publish. A single page
stays on screen. For a rotation, add up to six pages to a playlist, put
them in order and choose how long each one stays visible.

To make several screens change pages together, give their playlists the
same start time and matching page durations. Each computer uses its clock
to work out which page to show. If one restarts halfway through the morning,
it rejoins the rotation at the right point. You can also show a full-screen
clock on the hour while the rotation continues underneath.

Group displays that share a playlist or weekly power schedule. A display
joining the group picks up its saved playlist and schedule. You can still
change one screen independently. For example, put a welcome message at the
entrance for a visiting team and leave the other screens on the timetable.

## When a monitoring alert fires

Suppose your monitoring system reports high database latency. A script or
webhook adapter you provide calls the NeoDSE API. It can put a warning banner
across the database dashboard, draw a red border around that screen and
play a sound in the room. The graphs keep updating behind the banner.

![A script sends a database alert to the monitoring screen through the NeoDSE API. The display loads its dashboard through the content proxy and reports command results to the controller.](neodse-overview.svg)

The banner, border and sound are separate commands. Send just a banner for
planned maintenance, or use a compatible serial controller to switch on a
warning light. The activity log shows the result for each display. An operator
with viewing permission can open a read-only live preview to check a screen
from another room.

## What runs where

The **controller** runs on a Linux server or VM. It hosts the dashboard and
API, stores playlists and schedules in SQLite, and keeps track of which
displays are online.

Each **display** is a dedicated Linux computer connected to a screen.
A small PC or Raspberry Pi 5 can do the job. The NeoDSE agent connects to
the controller, and a full-screen WebKit browser renders the pages locally.
The controller sends the playlist to each display when it connects, including
any changes made while the display was offline.

![NeoDSE architecture. Each display opens an encrypted connection to the controller on TCP 8443. The management API on port 9000 and content proxy on port 3128 use loopback by default.](neodse-architecture.svg)

A new display shows a short pairing code. Approve it in the dashboard to
assign the device to a **tenant**, a set of displays and the people allowed
to manage them. You can give a team permission to publish content without
letting it view live screens or reboot the computers. Operators can sign in
with local accounts, OpenLDAP or Active Directory, with optional two-step
verification. Scripts use separate API tokens.

By default, the display opens an outbound connection to the controller on
TCP 8443. Web requests travel back through the controller's proxy. An
administrator decides which networks the proxy may reach, and the playlist
determines which websites that display may open. A display can also fetch
content from its own network when explicitly configured to do so.

## Before you deploy

| Host | Supported packages |
| --- | --- |
| Controller | Debian 13 or Ubuntu 26.04 on amd64 and arm64. Enterprise Linux 9 or 10 on amd64. |
| Display | Debian 13 or Ubuntu 26.04 on amd64 and arm64. |

- **Test the page in a fresh browser session.** It must work without signing
  in or dismissing a prompt. NeoDSE doesn't store website credentials.
- **Check the network.** Display connections can use IPv4 or IPv6. The
  management API and web content require IPv4. Keep both hosts' clocks in sync.
- **Check the hardware.** Scheduled screen power needs HDMI-CEC support.
  The Linux computer stays on while the screen is off. Sound needs speakers
  and an accessible audio output.
- **Verify critical actions on the equipment.** NeoDSE has not been qualified
  as a safety-critical alarm or protective control system.

## Documentation

| Guide | What you'll find |
| --- | --- |
| [Operating displays](docs/OPERATIONS.md) | Playlists, groups, schedules, alerts, permissions and diagnostics |
| [Deployment and maintenance](docs/DEPLOYMENT.md) | Hardware, packages, network access, enrollment, backups, upgrades and troubleshooting |
| [Configuration](docs/CONFIGURATION.md) | Display settings, hardware access, authentication and service configuration |
| [API](docs/API.md) | A first authenticated request, automation examples, delivery results and the OpenAPI specification |
| [Security](SECURITY.md) | Trust boundaries, credentials, risks and private vulnerability reporting |
| [Architecture](docs/ARCHITECTURE.md) | How connections, storage, playback and live preview work |
| [Development](docs/DEVELOPMENT.md) | Building from source, testing, packaging and releasing |

## Project

See [Contributing](CONTRIBUTING.md) for bug reports, feature requests and pull
requests. Report vulnerabilities privately through the process in the security
guide. Security fixes cover the latest production release only. Response times,
resolution and merging are not guaranteed.

NeoDSE's original code, documentation and assets are distributed **as is**
under the [MIT License](LICENSE). Third-party components retain their own
terms, listed in [NOTICE](NOTICE).

AI tools assist with development, documentation and illustrations. Maintainers
remain responsible for project decisions and accepted changes.
