# NeoDSE documentation

[Install your first display](DEPLOYMENT.md) · [Use the dashboard](OPERATIONS.md#dashboard) · [Troubleshoot a display](DEPLOYMENT.md#troubleshooting)

A NeoDSE installation has one controller and one Linux client per display.
Administrators set up hosts, network access and accounts. Operators use the
dashboard or API to manage displays in their assigned tenants.

<details>
<summary><strong>Install the controller and enroll a display</strong></summary>

1. Start with clean, dedicated hosts. Check [hardware and clock requirements](DEPLOYMENT.md#hardware-and-hosting)
   and plan [network isolation](FIREWALL.md#network-isolation).
2. [Download and verify the packages](DEPLOYMENT.md#packages) for your distribution
   and architecture. [Install](DEPLOYMENT.md#install) the server package on the
   controller and a client package on each display.
3. [Bootstrap the controller](DEPLOYMENT.md#controller), save its database
   passphrase and administrator setup code, then unlock it. [Apply the controller firewall rules](FIREWALL.md#controller-traffic)
   and [configure each display](DEPLOYMENT.md#configure-the-display-after-installation).
4. [Authorize the content networks](DEPLOYMENT.md#authorize-content-networks)
   that host your pages and their supporting resources.
5. Create a tenant and [assign roles](OPERATIONS.md#accounts-and-roles).
   Grant `tenant_admin` to the account that will [approve the display code](DEPLOYMENT.md#provision-displays)
   and `content_manager` to the account that will publish content. One account
   can hold both roles. [Verify enrollment](DEPLOYMENT.md#verify-enrollment)
   by checking for a recent, authenticated agent before publishing content.

</details>

<details>
<summary><strong>Publish content, schedule screen power or send an alert</strong></summary>

Open `https://127.0.0.1:9000/` on the controller and choose a [configured sign-in method](CONFIGURATION.md#dashboard-authentication). From another workstation, use an [SSH tunnel](OPERATIONS.md#api-access)
or [restricted LAN access](CONFIGURATION.md#lan-api-access).

| Task | Where to go |
| --- | --- |
| Give an operator access to a tenant | [Accounts and roles](OPERATIONS.md#accounts-and-roles) |
| Show a page or rotate up to six pages together | [Content and schedules](OPERATIONS.md#content-and-schedules) |
| Turn a compatible screen on and off each week | [Power schedules](OPERATIONS.md#power-schedules) |
| Show a banner, highlight a screen or activate a peripheral | [Alert examples](OPERATIONS.md#automated-alerts-and-peripherals) |
| View a display's current output | [Live viewing](OPERATIONS.md#dashboard) |
| Check whether a command ran | [Command results](OPERATIONS.md#monitoring) |

</details>

<details>
<summary><strong>Change display, proxy or network settings</strong></summary>

| Setting | Where to change it |
| --- | --- |
| Compositor scale and orientation | Set tenant defaults or per-display overrides in [Display settings → Output](CONFIGURATION.md#weston-drm-and-vnc-outputs). |
| Banners, overlays and web content zoom | In **Tenant administration → Display settings**, edit the [UI appearance settings](CONFIGURATION.md#ui-appearance-settings). |
| Alert sounds, HDMI-CEC and serial devices | In the dashboard, configure [sound and peripherals](CONFIGURATION.md#sound-and-peripherals) for the tenant or individual display. |
| Which web resources a playlist can load | On the controller. Configure [proxy destination networks](CONFIGURATION.md#proxy) and include [supporting origins](CONFIGURATION.md#content-compatibility) when publishing the playlist. |
| Operator access from a management LAN | On the controller. Set the [API listener and TLS certificate](CONFIGURATION.md#lan-api-access) and apply [source-restricted firewall rules](FIREWALL.md#lan-api-access). |

For file ownership, modes and the full field list, see the [configuration reference](CONFIGURATION.md).

</details>

<details>
<summary><strong>Diagnose an offline display, blank page or missing alert</strong></summary>

| Symptom | First check |
| --- | --- |
| Dashboard unavailable after a restart | Look for `Controller database is locked` in the server journal. [Unlock the controller](OPERATIONS.md#unlocking-the-controller). |
| Display offline | Check endpoint reachability and certificate trust, then confirm the agent has recent state and `is_authenticated: true`. [Enrollment checks](DEPLOYMENT.md#verify-enrollment) |
| Display online but page blank | Check that the page works without sign-in, its origins are permitted and their IPv4 addresses are in an authorized network. [Content compatibility](CONFIGURATION.md#content-compatibility) |
| Renderer fails to start | Check the connected screen, Weston journal and Wayland socket on the display. [Display session checks](OPERATIONS.md#display-session-checks) |
| Alert accepted but missing on screen | Look up the returned `event_id` and check its outcome before retrying. [Monitoring](OPERATIONS.md#monitoring) |

For other symptoms, see [deployment troubleshooting](DEPLOYMENT.md#troubleshooting).

</details>

<details>
<summary><strong>Maintain, upgrade or recover an installation</strong></summary>

- **Upgrade a fleet.** Check release compatibility, back up the controller and
  displays, then validate one display before updating the rest. [Upgrade procedure](OPERATIONS.md#upgrades)
- **Restore after a failed upgrade.** Restore the previous packages with their
  matching database, keyslot and configuration. [Restoration procedure](OPERATIONS.md#restore-after-failure)
- **Maintain credentials.** [Renew the controller listener certificates](OPERATIONS.md#certificate-renewal),
  [rotate secrets](../SECURITY.md#secrets-and-rotation) or
  [replace or remove a display's credentials](DEPLOYMENT.md#rotate-or-remove-a-display).
- **Review deployment security.** Check the [security model](../SECURITY.md#security-model),
  [residual risks](../SECURITY.md#residual-risks) and
  [firewall verification steps](FIREWALL.md#verify-firewall-access).

</details>

<details>
<summary><strong>Understand the architecture, contribute or cut a release</strong></summary>

- Trace how content, commands and live views move between services in the
  [architecture guide](ARCHITECTURE.md). Find the implementation in the [source layout](ARCHITECTURE.md#source-layout).
- For a local build, start with the [development prerequisites](DEVELOPMENT.md#prerequisites),
  then [build and test](DEVELOPMENT.md#build-and-test) or [build packages](DEVELOPMENT.md#build-packages).
- Use the [contribution guide](../CONTRIBUTING.md) for issues and pull requests.
  Report vulnerabilities through [private reporting](../SECURITY.md#reporting-and-support).
- Maintainers can find validation and publishing steps in the [release checklist](RELEASE.md)
  and accepted analyzer suppressions in the [security exceptions register](SECURITY_EXCEPTIONS.md).

</details>

## API reference

Open Swagger UI at `https://127.0.0.1:9000/docs/` on an unlocked controller.
For a shell session, use the [authenticated API helper](OPERATIONS.md#api-access).
To browse endpoints before installation, see the [route map](ARCHITECTURE.md#api-routes)
and [OpenAPI specification](../internal/swagger/openapi.yaml).
