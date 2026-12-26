# Firewall

[All documentation](README.md)

## Network isolation

Displays need outbound TCP to the controller agent listener plus deployment infrastructure such as DNS and NTP. Restrict this path to the intended device networks where possible. Isolate displays from one another and unrelated services using network ACLs or switch client isolation. Firewall changes are administered by the site.

## Controller traffic

| Default endpoint | Access |
| --- | --- |
| TCP 8443 | Agent enrollment, control and content streams over WSS. Apply equivalent restrictions on IPv4 and IPv6 when enabled. |
| TCP 9000 | Management API on loopback or a source-restricted management LAN. |
| 127.0.0.1 TCP 3128 | Content proxy reached locally by the controller. |

Permit the controller proxy to reach approved content networks and DNS. Restrict display browser egress to the agent loopback relay. Site routing and firewall policy control unrelated host traffic.

For displays with [local egress](CONFIGURATION.md#local-egress-advanced),
also permit `neodse-agent` to reach the site's DNS resolver and approved IPv4
content addresses and ports. Keep `neodse-ui` restricted to loopback in both
modes. Authorization uses the existing controller agent listener.

## LAN API access

Operators can optionally use the API and dashboard over a management
LAN. First [configure the listener and TLS](CONFIGURATION.md#lan-api-access).
This example uses controller `192.168.50.10`, management network `192.168.50.0/24`
and interface `eth0` in the `internal` zone. Substitute your values.

Use `firewall-cmd --get-active-zones` to inspect interface and source bindings.
Use `firewall-cmd --get-default-zone` for traffic without an explicit binding.
Confirm runtime and permanent bindings agree. Private addresses do not
automatically select `internal`; a rule in a zone that does not handle the
traffic has no effect. Do not move interfaces or change the default zone to
follow this example. Any reassignment needs a separate review by the
administrator to preserve SSH and other required services. See the
[predefined zone descriptions](https://firewalld.org/documentation/zone/predefined-zones.html).

Add an IPv4 rich rule restricted to the management source network and the API's
LAN address:

```bash
lan_zone=internal
lan_api_rule='rule family="ipv4" source address="192.168.50.0/24" destination address="192.168.50.10" port port="9000" protocol="tcp" accept'
sudo firewall-cmd --permanent --zone="$lan_zone" --add-rich-rule="$lan_api_rule"
sudo firewall-cmd --check-config
sudo firewall-cmd --reload
sudo firewall-cmd --get-zone-of-interface=eth0
sudo firewall-cmd --zone="$lan_zone" --list-all
sudo firewall-cmd --permanent --zone="$lan_zone" --list-all
```

As above, reconcile runtime and permanent rules before reloading. This rich
rule applies to every interface in its zone when source and destination match.
For strict interface isolation, use a dedicated LAN zone and preserve management
services before moving the interface. Do not substitute `--add-source`: it
assigns the network to a zone for all services. See the
[rich-rule reference](https://firewalld.org/documentation/man-pages/firewalld.richlanguage.html).

Remove broader API allowances, including LAN-zone port openings, services and
rich rules. The rule above cannot override them or a zone target of `ACCEPT`.
Enforce the same restrictions with other firewall managers. Keep the raw content
proxy on loopback.

Run the [LAN verification steps](CONFIGURATION.md#lan-api-access) from an
allowed workstation. Direct LAN access to `9000` must fail from outside the
permitted network. Repeat the permitted-client check after a controller reboot.

## Remove LAN API access

First restore `server.api_listen: 127.0.0.1:9000` and restart `neodse-server`.
If the database is encrypted, run `sudo neodse-server unlock` as described in
[LAN API configuration](CONFIGURATION.md#lan-api-access).
Then remove the firewall rule, using the same zone and exact rule as when you
added it:

```bash
lan_zone=internal
lan_api_rule='rule family="ipv4" source address="192.168.50.0/24" destination address="192.168.50.10" port port="9000" protocol="tcp" accept'
sudo firewall-cmd --permanent --zone="$lan_zone" --remove-rich-rule="$lan_api_rule"
sudo firewall-cmd --check-config
sudo firewall-cmd --reload
sudo firewall-cmd --zone="$lan_zone" --list-all
```

## Verify firewall access

From a display, verify that the advertised agent TCP port is reachable and that the management API and raw proxy ports are inaccessible. Confirm an enrolled display can publish status and load an approved page. On the controller use `ss -ltn` to verify listener addresses and test management from an authorized source after reboot.
