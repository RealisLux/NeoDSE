# NeoDSE documentation

**[Install NeoDSE and show your first page](DEPLOYMENT.md)** on one controller
and one display. The guide takes you from package verification through the first
playlist. You can complete it entirely from the dashboard and host terminals.

## Operate displays

| I want to… | Start here |
| --- | --- |
| Sign in, change a password or set up an authenticator | [Dashboard](OPERATIONS.md#dashboard) |
| Give someone access to a tenant | [Accounts and roles](OPERATIONS.md#accounts-and-roles) |
| Add a screen or replace a device | [Enrollment](DEPLOYMENT.md#provision-displays) · [Replacement and removal](DEPLOYMENT.md#rotate-or-remove-a-display) |
| Publish a playlist or synchronize a group | [Content and schedules](OPERATIONS.md#content-and-schedules) |
| Turn a screen on or off each week | [Power schedules](OPERATIONS.md#power-schedules) |
| Send a banner, sound, border or serial command | [Alert examples](OPERATIONS.md#automated-alerts-and-peripherals) |
| Check a command or read display logs | [Command results](OPERATIONS.md#monitoring) · [Diagnostics](OPERATIONS.md#display-diagnostics) |

## Troubleshoot

| Symptom | First check |
| --- | --- |
| Dashboard unavailable after a restart | If the journal says `Controller database is locked`, [unlock the controller](OPERATIONS.md#unlocking-the-controller). |
| Display offline | Check the address, certificate trust and clocks on both hosts. [Verify enrollment](DEPLOYMENT.md#verify-enrollment). |
| Display online with a blank page | Check the page without signing in, its supporting origins and the [approved IPv4 networks](DEPLOYMENT.md#authorize-content-networks). |
| Renderer fails to start | Check the screen connection, Weston journal and [Wayland socket](OPERATIONS.md#display-session-checks). |
| Alert accepted but missing | Check the [delivery result](OPERATIONS.md#monitoring) and the equipment before retrying. |

For more symptoms and journal commands, see [troubleshooting](DEPLOYMENT.md#troubleshooting).

## Configure and maintain

- [Configuration files and ownership](CONFIGURATION.md) cover [sign-in](CONFIGURATION.md#dashboard-authentication), [display settings](CONFIGURATION.md#controller-managed-settings), [sound and peripherals](CONFIGURATION.md#sound-and-peripherals) and [proxy settings](CONFIGURATION.md#proxy).
- [Security model](../SECURITY.md#security-model) and [network isolation](FIREWALL.md) explain trust boundaries, firewall rules and residual risks.
- Check the [1.1.0 release notes](1.1.0.md), [upgrade NeoDSE](OPERATIONS.md#upgrade-neodse) or [back up and restore](OPERATIONS.md#backup-and-recovery).
- [Renew certificates](OPERATIONS.md#certificate-renewal) or [rotate secrets](../SECURITY.md#secrets-and-rotation).

## API reference

Start with the [authenticated shell helper](OPERATIONS.md#api-access).
Browse [OpenAPI](../internal/swagger/openapi.yaml) and the [route map](ARCHITECTURE.md#api-routes)
offline, or download the specification at `https://127.0.0.1:9000/openapi.yaml` on a running controller.

## Develop and release

Read the [architecture](ARCHITECTURE.md),
[build and test](DEVELOPMENT.md#prerequisites) locally or [build packages](DEVELOPMENT.md#build-packages). Maintainers can use the
[release checklist](RELEASE.md) and [security exceptions](SECURITY_EXCEPTIONS.md).
See [contributing](../CONTRIBUTING.md) and [private security reporting](../SECURITY.md#reporting-and-support).
