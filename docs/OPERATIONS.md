# Operating displays

To change a screen, choose the tenant in the sidebar and the target in the
header. The target stays selected as you move between **Playlists**,
**Notifications** and **Screen control**. Check it before sending a command,
especially after using **Broadcast**.

## Dashboard

Open the dashboard address your administrator provided. On the controller
or through an SSH tunnel, the default address is `https://127.0.0.1:9000/`.

- For a **Local account**, use the username and temporary password you
  received. The temporary password expires in 30 minutes. Choose a new
  password of at least 15 characters.
- For **Directory (LDAP / AD)**, use your directory credentials. Your group
  memberships determine which tenants and controls you can use.

### Choose a target

If you have access to just one tenant, the dashboard selects it for you.
On small screens, open the sidebar from the upper left. If a control is
missing, check your roles under **My profile**.

Search the header selector by ID, friendly name or hostname. Filtering by
status changes the list and leaves your current target selected.

- **Single display** selects one display, including offline displays.
- **Group** selects one tenant group. A display can belong to one group at a time.
- **Broadcast** targets the entire tenant. Restart, reboot and shutdown require
  a single display or a group with reviewed membership.

Save drafts before switching targets. Switching tenants closes live preview
and clears the target, drafts, filters and local activity log. Accepted
commands continue in the original tenant.

### Live preview

With the `viewer` role, select one online display in **Display fleet**.
Choose **Start live preview** and select the image to expand it. Use **Close**
or Escape to return. Choose **Stop live preview** or leave the fleet view
to release the stream.

Only one person can preview a display at a time. The stream is read-only.
With scaling or rotation, Weston can crop or rotate the preview incorrectly.
Check the physical screen before changing the output settings.

## Content and schedules

### Publish a playlist

You need the **Content manager** role. Before publishing, check that the
controller administrator has approved the networks serving your pages,
including any images, scripts and redirects.

1. Select a display, group or broadcast target and open **Playlists**.
2. Enter a page URL. Use **Add page** for up to six HTTP(S) pages that work
   without signing in. Drag a handle or use the arrow buttons to reorder them.
3. A single page stays on screen. For several pages, set **Default seconds**
   between 5 and 86,400. Leave a page's duration blank to use the default.
   A custom duration moves with the page.
4. Under **Supporting web origins**, add any extra origins for assets,
   redirects or APIs, one per line. For example, enter `https://assets.example.net`
   for images served from that host. Page origins are included automatically.
5. Check the target, loop time and origins, then publish. This replaces the
   target's playlist and web permissions. Check the Activity log
   and the physical screen. Offline displays get the latest saved playlist
   on reconnect.

**Reload web content** refreshes every page, including hidden ones, without
using cached data or changing the rotation. **Restore waiting screen**
removes the playlist. Publish edits before synchronizing or restoring.

### Synchronize playback

For two screens to change pages together, give them the same start time
and matching page durations. The pages themselves can differ.

1. Publish your edits first. Synchronization uses the saved playlist.
2. Select a display or group. Open **Playlists** and enter the start date
   and time in the **controller's time zone**.
3. Select **Synchronize playback**. Repeat for other targets with the same time.

**Saved start time** shows the result in your browser's time zone. Until
a scheduled start, the display shows the waiting screen. Editing a playlist
preserves its start time. Changing the order or durations may change which
page is visible because the display recalculates its place in the loop.

### Show the clock every hour

1. Select a display, group or broadcast target and open **Playlists → Scheduled overlays**.
2. Enable **Full-screen clock**. The editor starts with **Every hour**, a minute offset of **0** and a duration of **15** seconds. The display always shows local time with seconds and the date.
3. Review the pages and supporting origins, then publish the playlist.

To show the time only on the hour, a tenant administrator can turn off
**Corner clock** under **Display settings → Appearance**. The corner clock
automatically hides while the full-screen clock is visible.

A centered translucent panel shows **HH:MM:SS** above **YYYY-MM-DD**.
The rest of the screen stays clear. The playlist keeps rotating on its
original schedule and alerts stay visible. The clock
never covers waiting or disconnection screens. A display joining partway
through a clock window shows only the remaining seconds.

Choose intervals of 5, 10, 15, 30 or 60 minutes and a duration of 1 through
60 seconds. Intervals start at the display's local midnight plus the
offset (0 through 59 minutes). For example, every 15 minutes with offset 5
shows the clock at 5, 20, 35 and 50 minutes past each hour. Skipped local
times are missed and repeated local times repeat the clock.

Reloading or synchronizing keeps the clock. Publishing without a clock or
restoring the waiting screen removes it.

### Groups and publication

Tenant admins can create groups, including empty ones, under **Display groups**.
Select members when editing the group or select a group during enrollment.
Moving a display requires confirmation. Removing a member or deleting the
group leaves each display’s last settings in place.

Playlists and weekly power schedules are saved independently. Publish a
schedule under **Screen control** using the same header selector.

| Target | What changes |
| --- | --- |
| Single display | Only that display changes. It keeps its membership. |
| Group | The selected item replaces the current members’ settings and becomes the default for future members. |
| Broadcast | All enrolled displays and all existing groups, even empty ones, receive the selected item. Future ungrouped displays start blank. |

A display joining a group inherits only the items the group has saved, including
explicit removals. A single-display edit survives unrelated membership changes.
Review the displays, group defaults and allowed web origins before publishing.
If another operator changes the selection or settings, reload and review the
new values before saving. Alerts and restarts affect only current targets.

#### Check playlist compliance

Select a group in **Playlists** and expand **Playlist compliance**. Modified
displays appear first. Tenant admins can also use **Display groups → Check
playlist** to see the comparison without opening the editor.

| Status | Meaning |
| --- | --- |
| **Compliant** | The saved playlist matches the group default. Restoring the same settings clears any previous difference. |
| **Locally modified** | The saved pages, order, timing, start time, supporting origins or clock settings differ. |
| **No group default** | The group has never received a playlist or an explicit removal. |

A saved waiting screen is a valid default. These statuses compare the
controller's saved settings, including offline displays. Unsaved edits and
power schedules have no effect. Check **Activity** for delivery results.

### Power schedules

A weekly schedule turns the screen on and off over HDMI-CEC. Leave the
Linux computer running. A tenant administrator must first enable HDMI-CEC
under **Display settings → Hardware**. You need the **Schedule manager** role.

1. Select the target and open **Screen control → Weekly schedule**.
2. Set **Power on** and **Power off** in the controller's local time and
   select the days. Check **Schedule enabled**.
3. Choose whether to show a power-off reminder banner. Select **Save schedule**.
   To clear the schedule, select **Remove**.

The controller tries each change once and checks the last two minutes
when it starts. A display that's offline at the time can miss the change.
Verify the screen after a restart. At daylight-saving transitions, skipped
times are missed and repeated times run once.

## Notifications and peripherals

With `alert_operator`, choose an online target and open **Notifications**.
Each button sends a separate command. Check delivery before
retrying. For automatic alerts, use the [API examples](API.md#automated-alerts-and-peripherals).

| Action | Steps |
| --- | --- |
| Banner | Enter up to 256 characters on one line. Set severity and duration (1–300 seconds), then choose **Send banner**. |
| Border | Set severity and duration (1–300 seconds, default 5) and choose **Show border**. |
| Sound | Choose **Info sound**, **Warning sound** or **Critical sound**. Check the assigned clip and audio output. |

A new banner replaces the last banner. Text that is too wide ends with an
ellipsis. A new border replaces the last border and restarts its timer.
Banners and borders run independently. A border stays across page changes
and clears on a renderer restart.

If the waiting screen hides a banner or border when it arrives, the activity log
shows **Hidden** for that display. The timer still runs. If playback starts or
you enable **Overlays on waiting screen** in **Display settings → Appearance**
before the timer expires, the alert appears for the remaining time.

### Highlight a screen that needs attention

A border request also displays a translucent symbol in the center of the
screen by default. Its shape identifies the severity even when colors are
hard to distinguish.

| Severity | Center symbol |
| --- | --- |
| `info` | Blue circle with an information mark |
| `warning` | Amber triangle with an exclamation mark |
| `critical` | Red octagon with an exclamation mark |

By default, the border and its center symbol flash together, alternating
visibility every half-second. For a steady border, turn off **Flash border**
under **Display settings → Alerts**. You can also change the width and hide
the center symbol there.
The banner stays steady. The border runs behind the friendly name and corner
clock. When the timer expires, the current flash finishes.

### Control connected devices

For a connected beacon, buzzer or relay, open **Peripherals**. For immediate
screen power or volume changes, use **Screen control** with `cec_manager`.
Enable the corresponding device under **Display settings → Hardware**.

## Monitoring

Open the **Activity log** icon in the header or select a command notification.
Expand a command to see results for each display. The log tracks the last 100
commands in this tenant session, including dismissed notifications. **Clear view**
clears the log and stops local tracking.

**Mixed** means results vary by display. **Tracking unavailable** means polling
stopped. Look up the event by ID through the API before repeating the command.

| Dashboard result | What to do |
| --- | --- |
| **Saved**, **Pending**, **Pending connection** or **Received** | Wait for another report. A saved playlist may be waiting for a display to reconnect. |
| **Uncertain** | The action may have run. Check the device before sending it again. |
| **Applied** | The renderer accepted the playlist. Verify the page loaded. |
| **Hidden** | The waiting screen hid a banner or border. Check the overlay setting. |
| **Accepted · verify host** | Verify that the host finished rebooting or shutting down. |
| **Completed** | The agent reported success. Check the equipment when the physical result matters. |
| **Rejected**, **Expired**, **Failed** or **Unsupported** | Read the reason, check connectivity and local policy, and correct the cause before retrying. |

On reconnect, a display gets the latest saved playlist. Missed banners, sounds,
hardware and host commands are never replayed. An offline screen misses scheduled
power changes and keeps its schedule for subsequent transitions.

### Display diagnostics

With the `support` role in the selected tenant, choose
one online display, open **Display diagnostics** and select **View logs**.
Only one person can stream a display at a time. The session ends after five
minutes. Select **View logs** again to reconnect.

The view starts with up to 500 recent messages across the agent, GTK UI and
Weston, then follows new messages. Use **Service**, **Severity** and **Search**
to filter the latest 500 entries in the browser. Severity uses journal priority
and message text, so some application messages may be misclassified.
Uncheck **Follow latest** to read earlier lines while messages arrive.
**Stop** leaves the current entries visible. **Clear view** removes them from
the browser. Leaving the view or switching displays clears it and stops the stream.

The history window defaults to
60 minutes and starts no earlier than the first verified settings for this
enrollment. Without a saved enrollment time, only messages generated after the
request are eligible. The controller relays entries on demand and keeps no log
archive. The reader masks recognizable credentials, pairing codes and URLs.
Treat the remaining text as sensitive, especially when sharing debug output.

## Display settings and sounds

With **Tenant admin**, open **Tenant administration → Display settings**.
Choose **Tenant defaults** or a specific display. Clear the inheritance
checkbox beside a field to override it. Save, then use **Check status** to
confirm the change.

Upload WAV clips in **Sound library**. Assign each clip to a severity
under **Display settings → Alerts**, then play the matching sound from
**Notifications**. Check the [audio format and device permissions](CONFIGURATION.md#sound-and-peripherals)
if playback fails.

## Accounts and roles

Combine roles to match each account's work. New tenants start without grants.

| Administrative role | Scope | Permissions |
| --- | --- | --- |
| `controller_admin` | Controller | Manage accounts, credentials, tenants and tenant admin grants. Assign or revoke any of your own tenant roles. |
| `tenant_admin` | Selected tenant | Manage inventory, enrollment, groups, settings and sounds. Check group playlist compliance. Assign other accounts’ functional roles. |

Administrative roles alone grant no operational access. Each functional role
can read display and group lists, status and delivery outcomes in its tenant.

| Functional role | Additional permissions within the selected tenant |
| --- | --- |
| `viewer` | Start a read-only live preview |
| `support` | Read display diagnostics |
| `content_manager` | Read and publish playlists, reload, synchronize and revoke web access |
| `alert_operator` | Banners, screen borders, sound and serial actions |
| `cec_manager` | Display power and audio |
| `system_operator` | Restart the renderer, reboot or shut down the host |
| `schedule_manager` | Read, replace and delete power schedules |

**Single account.** Use **Controller administration → Tenants** to create a
tenant. Select it, open **Permissions** and edit your own row. Grant yourself
**Tenant admin** for enrollment and configuration, then select your functional
roles. Save to apply the changes.

**Delegation.** A controller admin creates global identities under **Accounts**
and assigns tenant admins in **Permissions**. A tenant admin can add an existing
account by ID and manage its functional roles without access to the global
directory. Only controller admins may change their own tenant roles.
A controller admin needs `tenant_admin` to edit another account’s functional
roles. Clearing the last role removes the membership.

### Create accounts and manage tokens

Under **Accounts → Create account**, choose **Local user** for a person or
**API service account** for an integration. Give each person their username
and temporary password securely. **Reset password** revokes sessions and
issues another temporary password. Store a new API token immediately. It is
shown only once.

**API tokens.** New token accounts expire after 90 days by default. Check
the date in **Accounts**. Rotating the token keeps that date. To change it,
edit the account and set a future expiry or explicitly choose **No expiry**.

Ask a second administrator to disable, expire, demote or delete your account.

### Display inventory

Use **Display inventory** to check IDs, names, hostnames and software
versions. When you replace a computer, choose **Replace** during enrollment
to keep the playlist and schedule. **Remove display** deletes both and
revokes the device key. A tenant can be deleted once it has no displays.

## Your account

### Passwords and two-step verification

To change a local password, save any drafts and open **My profile → Change
password**. Enter your current password, then type and confirm a different
password of at least 15 characters. **Save and sign out** ends all sessions
for your account. Sign in again with your new password and your existing
authenticator if enrolled. For LDAP/AD accounts, change your password
through your directory service.

To enable two-step verification,
sign in and open **My profile** under your account name in the sidebar.
Enter your current password and choose **Set up authenticator**. If the
controller requires two-step verification, setup opens automatically during
your first sign-in. Scan the QR code with a TOTP app or
enter the manual key. Enter the six-digit code, then save the recovery code
somewhere secure and separate from the device. Never share the QR code or key.
If you leave after setting a local password, return using **Local account**.

Each sign-in requires a fresh six-digit code. A password reset keeps the
authenticator in place.

| Situation | What to do |
| --- | --- |
| You have a new phone and still have the old one | In **My profile**, enter your password, choose **Replace authenticator** and verify a fresh code from the old phone. |
| You lost the device | Enter your recovery code in place of the six digits. Confirm a new authenticator and save its new recovery code. This invalidates the old pair. |
| You lost both the device and the recovery code | Contact the controller administrator for a replacement identity. |
| You want to disable verification | If policy permits, choose **Turn off** and supply your password and a fresh code. |

### End a session

Reloading resumes a valid session. Browser tabs on the same
origin share the cookie. **Log out** revokes that session, and signing in
again replaces it. A service token remains valid until rotated, disabled,
expired or deleted. Avoid sharing browser profiles between operators.

If display inventory fails to load after sign-in, use **Refresh** to retry or
**Log out** to end the session. If logout cannot be confirmed, close the
browser and clear its site data before another operator uses it.

[All guides](../README.md#documentation)
