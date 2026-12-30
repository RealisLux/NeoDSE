# Quick start — put a page on your first display

You'll set up one controller and one display called **Lobby**. By the end
you'll be able to change the page on that screen from your browser.

## Before you start

Use two dedicated Debian 13 `amd64` hosts with systemd and sudo access.
Update both hosts and synchronize their clocks.

- **Controller** — A server or VM with swap disabled or encrypted.
- **Display** — A computer with a screen connected and switched on. It must
  reach the controller over IPv4 on TCP 8443.
- **Workstation** — A browser and SSH access to the controller. You'll use an
  SSH tunnel so the dashboard can stay on the controller's loopback address.

Choose a page that opens without signing in and loads all its images and
scripts from the same host. Replace the examples below throughout the guide.

| Example in this guide | Replace it with |
| --- | --- |
| `signage.example.net` | The controller name that both the display and your workstation can resolve |
| `administrator` | Your SSH username on the controller |
| `https://pages.example.net/lobby` | The page you want to display |
| `10.20.0.15` | The page server's IPv4 address, which you'll look up below |

### Prepare the command-line tools

On the **controller**, install `curl` to check web access and `openssl` to
read the certificate you'll verify when pairing the display.

```bash
sudo apt update
sudo apt install curl openssl
```

Look up the page server's address and check that the controller can load the page.

```bash
getent ahostsv4 pages.example.net
curl --fail --silent --show-error --output /dev/null https://pages.example.net/lobby
```

Keep the IPv4 address for step 3. The `curl` command is silent on success.

### Get the NeoDSE packages

On your workstation, download the Debian 13 `amd64` **server** and **client**
packages and `SHA256SUMS` from the same [NeoDSE release](https://github.com/RealisLux/NeoDSE/releases).
Verify both downloads in the directory containing those three files.

```bash
sha256sum --check SHA256SUMS --ignore-missing
```

Check that **both** `.deb` files appear with `OK`. The command skips missing
files. If you're working from source, [build and verify the packages locally](DEVELOPMENT.md#build-packages).

## 1. Install NeoDSE

Copy the server package to an empty directory on the controller and the
client package to an empty directory on the display computer. Run each
command from that directory on the indicated host.

**Controller**

```bash
sudo apt install ./NeoDSE-server_*_debian13_amd64.deb
```

**Display**

```bash
sudo apt update
sudo apt install ./NeoDSE-client_*_debian13_amd64.deb
```

The screen should say **Enrollment required**. Leave it there while you set
up the controller.

## 2. Start the controller

On the **controller**, run bootstrap once. The default SQLite database is
unencrypted. If you need encryption, add `--encrypt-database` to this command
and run `sudo neodse-server unlock` after bootstrap and each restart.

```bash
sudo neodse-server bootstrap --agent-url wss://signage.example.net:8443
```

Save the **administrator code** privately. You have 30 minutes to sign in.
Check the dashboard and get the display listener's certificate fingerprint.

```bash
curl --fail --cacert /etc/neodse/server.crt https://127.0.0.1:9000/healthz
openssl x509 -in /etc/neodse/agent-listener.crt -outform DER | sha256sum
```

The first command should return `{"status":"ok"}`. Keep the 64-character
fingerprint from the second command for step 5.

## 3. Allow the controller to fetch your page

The content proxy blocks all destinations until you allow them. On the
**controller**, open its configuration.

```bash
sudoedit /etc/neodse/proxy.yaml
```

Under `proxy:`, replace only the line `authorized_networks: []` with the
following. Use the page server's address from the earlier check. The `/32`
allows just that address. Keep the indentation and all other settings.

```yaml
    authorized_networks:
        - 10.20.0.15/32
```

Restart the proxy and check that the second command prints `active`.

```bash
sudo systemctl restart neodse-proxy
sudo systemctl is-active neodse-proxy
```

## 4. Sign in and create a tenant

On your **workstation**, copy the public dashboard certificate over trusted
SSH. The second command opens a tunnel to the dashboard. Leave it running.

```bash
scp administrator@signage.example.net:/etc/neodse/server.crt ./neodse-server.crt
ssh -N -L 127.0.0.1:9000:127.0.0.1:9000 administrator@signage.example.net
```

Trust `neodse-server.crt` in your browser using your site's approved process.
Resolve certificate warnings before entering credentials.

A tenant groups displays and the people who can manage them.

1. Open `https://127.0.0.1:9000/`. Sign in as `initial-admin` using the
   administrator code as the password. Choose a new password of at least
   15 characters.
2. Under **Controller administration**, open **Tenants** and select
   **Create tenant**. Name it **North campus** and save.
3. Select **North campus** in the sidebar. Open **Permissions**. In your
   own row, select **Tenant admin** and **Content manager**, then **Save**.

**Tenant admin** lets you pair a display. **Content manager** lets you
publish a page to it.

## 5. Pair the display

On the **display computer**, use the same controller name as in step 2.

```bash
sudo neodse-agent enroll --server wss://signage.example.net:8443 --friendly-name Lobby
```

Compare the entire fingerprint with the one from step 2. Type `yes` only
if they match. A **pairing code** appears on the screen and in the terminal.
It lasts five minutes.

Back in the **dashboard**, open **Tenant administration → Enroll display**.
Enter the code from the screen and select **Review display**. Check the
hostname and version, leave **New display** selected and choose **Approve
enrollment**. Wait for **Lobby** to appear online in **Display fleet**.

## 6. Publish your page

1. In the dashboard header, choose **Single display** and select **Lobby**.
2. Open **Playlists** and enter your page URL, such as `https://pages.example.net/lobby`.
3. Check that the publish button names **Lobby** in **North campus**.
   Select it, review the websites you're allowing and confirm.

Open **Activity log**. **Applied** means the display accepted the playlist.
Look at the screen to confirm the page itself loaded.

If the page is blank or missing images, check the server address in step 3.
If the page also uses other websites, allow their addresses and list them
under **Supporting web origins** in the playlist.

[Troubleshoot the installation](DEPLOYMENT.md#troubleshooting) · [All guides](../README.md#documentation)
