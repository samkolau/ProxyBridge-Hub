# ProxyBridge Hub

**多协议代理桥接与流量中转管理平台**  
*Multi-Protocol Proxy Gateway*

ProxyBridge Hub is a standalone Ubuntu multi-protocol proxy gateway for managing upstreams from VLESS, VMess, Trojan, Shadowsocks, Hysteria 2, TUIC, AnyTLS, HTTP/HTTPS, and SOCKS/SOCKS5 share links or proxy URIs. It also imports native sing-box JSON outbounds, organizes multiple selectable upstream profiles inside each region, and exposes authenticated SOCKS5 / HTTP account endpoints through independent internal and public listeners.

## Dashboard table sorting

All data tables in the Web dashboard support ascending and descending sorting by clicking a column header. Values are sorted as numbers, dates/times, or text as appropriate; action columns are excluded. Sorting changes only the displayed row order and does not modify stored data.

## Security model

- The sing-box upstream listeners always bind to `127.0.0.1`; they are never exposed to the LAN or Internet.
- The account gateway is the only component that accepts SOCKS5 / HTTP proxy clients. Both protocols require per-account username/password authentication. Authentication is checked against PBKDF2 password hashes in the account database.
- Each region has two independent client-facing listener sets: internal listeners bind to the automatically detected host gateway of the active private Docker bridge; public listeners bind to `0.0.0.0`. The internal address is not assumed to be `172.17.0.1`. They use separate port ranges and can be enabled together or independently. The installer's initial mode chooses which set starts enabled; it does not remove or omit the other set.
- The dashboard's region detail page has independent SOCKS5/HTTP controls for internal and public listeners. The home-page access-mode switch remains as a bulk shortcut that switches all regions to one mode; individual regions can subsequently run both modes simultaneously.
- Public mode does not edit UFW or cloud security groups. Only open the exact TCP ports you need in your cloud firewall/security group. Do not expose the sing-box internal ports.
- **Important:** SOCKS5 username/password and HTTP Basic authentication do not encrypt the proxy traffic or credentials. On an untrusted/public network, credentials may be observed. Prefer a private VPN / SSH tunnel / separately secured TLS transport, and use unique strong passwords. The dashboard displays a warning before enabling public mode.
- The Web admin access mode is selected during installation: public HTTP (explicit plaintext-risk confirmation), domain HTTPS reverse proxy, public-IP HTTPS reverse proxy, or loopback-only SSH-tunnel access. The backend port is separate from the public HTTPS listener and is never exposed in reverse-proxy modes.
- HTTPS setup detects reusable certificates, verifies their hostname/IP SAN, expiry and matching private key, and otherwise requests a certificate. Apache uses Certbot HTTP-01 webroot validation; Nginx uses its existing-vhost plugin or webroot validation; Caddy uses its native ACME client. Renewal is automated and only the selected proxy is gracefully reloaded after a Certbot renewal.
- The installer does not enable UFW or change cloud firewall rules.

## Docker bridge address for internal listeners

Internal SOCKS5 / HTTP listeners bind to the host-side gateway IPv4 address of an active Docker bridge network. The application detects the active private bridge with attached containers. If multiple equally active bridges are found, automatic selection stops rather than binding to an arbitrary interface.

To pin a specific gateway (for example `172.18.0.1`), create `/etc/multiregion-proxy/internal-listen-host` as root and put only that private IPv4 address in the file. Remove the file to return to automatic detection. Public listeners remain bound to `0.0.0.0`; listener ranges and enable switches are unchanged.

## Requirements

- Ubuntu 22.04 / 24.04 (systemd)
- Python 3 and `python3-venv`
- Internet access to the official GitHub release endpoints during installation; the installer automatically downloads and validates the latest stable Linux `sing-box` release into `/opt/multiregion-proxy/bin/sing-box` for the server CPU architecture.
- GeoLite2 MMDB is prepared automatically: the installer tries the latest P3TERX release first, then its download branch, and finally the bundled `data/GeoLite2-Country.mmdb` fallback.

Obtain GeoLite2 using your own MaxMind account/license key. Do not put the key in this package or commit it to source control.

## GeoLite2 database source and license

The installer automatically installs the latest stable official sing-box release and verifies that the `multiregion` service account can execute it. It also downloads the latest `GeoLite2-Country.mmdb` from the P3TERX/GeoLite.mmdb latest Release first, then tries its `download` branch. If both remote sources are unavailable, it uses a valid bundled copy at `data/GeoLite2-Country.mmdb`. The downloaded or bundled file is opened with the project's `maxminddb` Python package before installation; invalid or empty files are rejected.

The database is MaxMind GeoLite2 data. See the [MaxMind GeoLite2 EULA](https://www.maxmind.com/en/geolite2/eula) and [Creative Commons Attribution-ShareAlike 4.0](https://creativecommons.org/licenses/by-sa/4.0/) terms. The project does not claim ownership of the database.

## Installation

1. Extract the release archive on the Ubuntu server.
2. Run `sudo bash install.sh`.
3. The installer checks for existing application paths, systemd units, helper files, and sudoers files. It refuses to overwrite them.
4. Choose the initial proxy access mode (`1` internal or `2` public), the internal proxy start port (default `30400`), the external proxy start port (default internal + `601`, or `31001` with the default internal port), and the Web admin backend port (default `50100`). Each listener range reserves 600 TCP ports, and the internal and external ranges must not overlap.
5. Set the Web administrator password when prompted (at least 12 characters).
6. Choose one of the four Web admin access modes described below. The installer configures the selected access method, validates the proxy configuration, installs the systemd unit, and enables/starts only `multiregion-proxy-admin.service`.
7. The installer automatically downloads and validates the latest stable official Linux sing-box release for the server architecture. It also prepares GeoLite2 MMDB automatically: latest P3TERX Release, P3TERX download branch, then the bundled `data/GeoLite2-Country.mmdb` fallback. It validates the MMDB before installation.
8. Open the exact dashboard URL printed at the end of installation. In loopback-only mode, use the printed SSH tunnel command.

The installer is deliberately **first-install only**. If `/opt/multiregion-proxy` or any target application/system file already exists, it exits without overwriting it. It does not change UFW or cloud security-group rules. It may add one dedicated, uniquely named reverse-proxy configuration and gracefully reload only the selected existing Apache/Nginx/Caddy service after validating the configuration. It enables/starts only the new Web admin service; it does not start sing-box or any region gateway. If installation fails, it rolls back its own new proxy files, restores any Caddyfile import line it added, disables only Apache modules/configs it enabled itself, and removes the new admin service. Existing websites and unrelated services are not intentionally modified.

The Web admin backend port must not be opened publicly. In HTTPS reverse-proxy modes, only the selected public HTTPS listener is exposed; Gunicorn remains on loopback. In public HTTP mode Gunicorn binds to all IPv4 interfaces and the selected port must be opened by the operator. The installer never changes host or cloud firewall rules.

## Existing installation: startup and privilege verification

For an existing installation, enable the Web admin unit to start automatically after VPS reboot. This changes only the systemd enablement symlink; it does not restart the running admin process or touch the proxy, Apache, MPD-HLS, O11, Xray, or other services:

```bash
sudo systemctl enable multiregion-proxy-admin.service
sudo systemctl is-enabled multiregion-proxy-admin.service
sudo systemctl is-active multiregion-proxy-admin.service
```

Expected states are `enabled` and `active`. If the admin service is not currently running, start it separately after reviewing the unit with `sudo systemctl start multiregion-proxy-admin.service`.

The Web admin unit runs as the unprivileged `multiregion` account. Because its approved operations use sudo, `NoNewPrivileges=false` is required; this does **not** grant a general root shell. The only sudo commands are the fixed project helpers installed as `root:root` mode `0755`, while the sudoers policy is installed as root-owned mode `0440` and validated with `visudo`. Verify an existing server with:

```bash
sudo stat -c '%U:%G %a %n' /usr/local/sbin/multiregion-set-proxy-access
sudo stat -c '%U:%G %a %n' /usr/local/sbin/multiregion-manage-region-gateway
sudo stat -c '%U:%G %a %n' /etc/sudoers.d/multiregion-proxy-access
sudo visudo -c
sudo -l -U multiregion
```

Both helper files should be `root:root 755`; the sudoers file should be `root:root 440`. If `sudo -l` shows duplicate rules, inspect the actual files under `/etc/sudoers.d` and the include directives in `/etc/sudoers`; do not broaden the allowed commands to resolve duplicates.

## Proxy port allocation

The installer reserves 600 TCP ports for each listener range. Defaults are internal `30400-30999` (start `30400`) and external `31001-31600` (start `31001`); port `31000` is left unused between them. Each region consumes two ports per range: one for SOCKS5 and one for HTTP. A 600-port range has capacity for 300 regions. Custom internal and external ranges must not overlap. The first nine common regions (US, JP, SG, HK, TW, AE, MY, BR, VN) receive their preferred ports; other regions are allocated free ports within the corresponding reserved range. Existing assigned ports are preserved when initializing endpoints. If a range is exhausted, initialization fails clearly instead of spilling into another port range.

## First-run workflow

Follow the numbered guide on the dashboard in order:

1. Open **添加节点** and import VLESS, VMess, Trojan, Shadowsocks, Hysteria 2, HTTP/HTTPS, SOCKS/SOCKS5, TUIC, or AnyTLS share links, or upload native sing-box JSON containing outbounds. The app appends the imported nodes to `data/nodes.txt` and imports them into `nodes.db`.
2. Wait for detection to finish. Detection runs sequentially. The **添加节点** page keeps import and recheck output; its clear button clears only the task log, never the node database. Re-importing an existing failed/pending node does not create a duplicate: its existing database row is queued for detection again. Use **重新检测未成功节点** or **重新检测全部节点** when needed.
3. On the dashboard, use **批量创建地区分类并归类成功节点**. Missing region groups are created automatically, and successful nodes with a recognized region are moved into the matching group. If an exit IP is reachable but GeoLite2 cannot identify its region, the node remains a successful unclassified node and can be manually assigned to a region group; its actual region remains marked unknown.
4. Open a region detail page. The home page continues to show one row per region; multiple upstreams are managed inside that region's **上游线路管理** tabs (上游1、上游2……). Add as many profiles as needed and select a successfully detected node for each. Different profiles may select the same original node.
5. Create proxy accounts and bind each account to one upstream profile. Existing accounts without an explicit profile continue to use the default 上游1. The same account and profile selection work through both internal and public listeners.
6. In the region detail page, set the internal and external port pairs independently, then enable/disable each SOCKS5/HTTP listener separately. Both sets may be enabled at once.
7. Generate the sing-box and gateway configurations, review them, then start the shared sing-box and synchronize region gateways:
   `sudo systemctl enable --now multiregion-singbox.service`
   `sudo /usr/local/sbin/multiregion-manage-region-gateway sync-all`
8. Each region gateway routes an authenticated account to its bound upstream profile. The region detail page shows the independent listener states; the dashboard's global access-mode switch is a bulk shortcut. Public use also requires opening only the necessary external TCP ports in the cloud firewall/UFW.

The Web admin still runs as the unprivileged `multiregion` user. `NoNewPrivileges` is disabled only because sudo's setuid transition cannot work when it is enabled; the sudoers policy grants this account access only to the root-owned, argument-validated project helpers (not a root shell or arbitrary commands). Configuration generation itself does not call `sudo`; service start/synchronization remains a separate SSH step as shown above.

## Services

- `multiregion-proxy-admin.service`: Gunicorn on the installation-selected bind address and port (default `127.0.0.1:50100`; public HTTP mode deliberately uses `0.0.0.0`)
- `multiregion-singbox.service`: one shared sing-box process with private per-region upstream inbounds on `127.0.0.1`
- `multiregion-gateway@CC.service`: one independent authenticated SOCKS5 / HTTP gateway process per region, for example `multiregion-gateway@JP.service`

Each region gateway reads only `config/gateways/CC.json`, listens only on that region's enabled external endpoints, and only clears its own region's live-session rows during startup/shutdown. Changing an endpoint port or enabled state goes through the root-owned controller: it validates enabled-endpoint conflicts and TCP bind availability, updates the database, applies the region config, and verifies the target gateway/listeners. If application fails, it attempts a compensating rollback of the database, region config, and that region's service state; any rollback failure is reported explicitly. Only the affected region's gateway is restarted—neither the shared sing-box process nor another region's gateway is restarted. If the region has no enabled external endpoint, its gateway is stopped and disabled while its private sing-box upstream remains generated.

Changing a selected exit node requires regenerating the shared sing-box config and restarting the shared sing-box service. Existing region gateway processes do not restart when their own endpoint/upstream mapping is unchanged. Changing the global internal/public bind mode updates and restarts the enabled region gateways, but does not restart sing-box.

The installer installs the units and helpers but does not start sing-box. After generating configs, start sing-box and run `multiregion-manage-region-gateway sync-all` as shown above. The old `multiregion-account-gateway.service` is retained only for migration compatibility and must not run alongside the region instances.

## Reinstall and upgrades

The first-install installer `install.sh` does **not** perform in-place upgrades and refuses to overwrite an existing application directory or system file. Do not delete `/opt/multiregion-proxy` to bypass this protection.

For a **targeted update of this repository's region-gateway code**, use `scripts/upgrade_region_gateway.sh`. It fetches files from a pinned commit on this repository's `main` branch, backs up the files before replacing them, validates Python syntax, updates the web admin, node parser, Docker bridge detector, and region-gateway controller, then restarts only `multiregion-proxy-admin.service`. It does not restart shared sing-box, region gateway instances, Apache, MPD-HLS, O11, Xray, or Dante. Rollback also removes newly added files that did not exist before the update.

After confirming that this project is installed and that its `multiregion` user, virtual environment, and sudoers file are present, run:

```bash
curl -fsSLo /tmp/upgrade_region_gateway.sh https://raw.githubusercontent.com/samkolau/ProxyBridge-Hub/main/scripts/upgrade_region_gateway.sh
sudo bash /tmp/upgrade_region_gateway.sh
```

Pre-update files are saved under `/opt/multiregion-proxy/backups/`. This is a targeted update for region-gateway-related code, not a general updater for every project component or unverified legacy installations.

### Migrating from the previous single-gateway service

If `multiregion-account-gateway.service` is currently active, plan a brief proxy interruption. After installing the new files, stop the legacy listener explicitly before generating/synchronizing the new region instances:

```bash
sudo systemctl disable --now multiregion-account-gateway.service
```

Then generate the all-region configs in the Web dashboard, start the shared sing-box service, and run the `sync-all` command above. The controller refuses to synchronize while the legacy listener is active, so it will not silently compete for the same ports. Apache, MPD-HLS, O11, Xray, and Dante are not managed by these gateway units.

## Tests

Run the offline smoke and transaction regression tests with:

```bash
python3 tests/smoke_test.py
python3 -m unittest discover -s tests -p '*_test.py' -v
bash -n install.sh
bash -n scripts/upgrade_region_gateway.sh
```

The smoke and transaction tests use temporary databases, local test sockets, `example.invalid`, and documentation-only IP addresses. They do not contact real proxy nodes or invoke systemd. The installer syntax check does not execute the installer.


## Web dashboard access: four installation modes

The dashboard is separate from the SOCKS5/HTTP proxy endpoints. It is served by Gunicorn; port `5000` is not used. The default backend port is `50100`, and it can be changed during installation.

### Mode 1 — Public HTTP direct

Gunicorn listens on `0.0.0.0:<ADMIN_PORT>`. The installer requires the operator to type `YES` after displaying a warning. HTTP does **not** encrypt the administrator password, session cookie, or dashboard traffic. Use this only temporarily or on a network you fully trust. Open only the selected admin port in the firewall.

### Mode 2 — Domain HTTPS reverse proxy

Before installation, create a DNS `A` record for the subdomain pointing to this VPS public IPv4 address (add an `AAAA` record only if the VPS has working public IPv6). Then enter the domain or subdomain, such as `admin.example.com`, and a contact email. The email is the ACME certificate-account contact address; it is **not** the dashboard login name. Use a valid mailbox that can reach the domain/IP owner or operator. Important: Let's Encrypt ended its certificate-expiration reminder emails on June 4, 2025, so this address does not guarantee expiry or renewal-failure alerts. Renewal is automated on the server; email alerts require a separately configured SMTP sender or external certificate-monitoring service.

The installer detects installed Apache, Nginx, and Caddy services and lets the operator choose the front end. It searches existing Let's Encrypt certificates and certificates referenced by installed proxy configurations, then verifies the requested hostname, expiry, and matching private key. If a reusable certificate is not found, Apache uses Certbot HTTP-01 webroot validation. Nginx uses its existing virtual host with the Certbot Nginx plugin when one already serves the requested domain, otherwise it uses HTTP-01 webroot validation. Caddy uses its native ACME client and manages its own domain-certificate renewal.

For Apache/Nginx, HTTP-01 validation requires inbound TCP port 80 to reach the VPS, even when the public HTTPS listener uses a custom port such as 8443. For Caddy, automatic certificate validation needs an ACME challenge path reachable: normally port 80 for HTTP-01 or port 443 for TLS-ALPN-01. If neither challenge path is available, this installer version does not claim DNS-01 support; certificate setup fails and its own new configuration is rolled back. Apache/Nginx issuance in this version uses HTTP-01 and therefore requires public TCP 80.

### Mode 3 — Public IP HTTPS reverse proxy

Enter a globally routable public IP address and contact email. Private/reserved IP addresses cannot receive publicly trusted certificates. Let's Encrypt IP certificates require the `shortlived` profile and are valid for 160 hours (about 6 days). This mode uses Certbot 5.4+ with HTTP-01 webroot validation and the `--ip-address` option. It requires public TCP port 80 for initial issuance and every renewal. The renewal timer runs automatically and a deploy hook gracefully reloads the selected Apache/Nginx service after renewal.

Caddy is not selected for automatic IP-certificate issuance unless a matching valid certificate is already available; the installer does not assume its ACME client supports Let's Encrypt's IP short-lived profile.

### Mode 4 — Loopback only (SSH tunnel)

Gunicorn listens only on `127.0.0.1:<ADMIN_PORT>`. No public dashboard listener or certificate is created. Use the printed SSH command from your local computer, then open the local URL printed by the installer. This is the private default.

### Reverse proxy and port safety

- Apache/Nginx/Caddy are detected; choose an installed, already-running service. The installer does not install or start an existing Web server and does not overwrite existing site files. It creates a dedicated project-named configuration, validates it, then gracefully reloads only the selected proxy.
- The public HTTPS port is configurable; it does not have to be 443. Browsers need the explicit port in the URL when it is nonstandard.
- The backend Gunicorn port remains private in reverse-proxy modes. Do not open it in UFW, cloud security groups, or routers.
- The installer does not modify UFW or cloud security groups. Open the chosen public HTTPS port and, for HTTP-01 certificate issuance/renewal, TCP 80.
- Existing manually managed certificates retain their original renewal mechanism. The installer enables Certbot renewal for Certbot-managed certificates and uses Caddy's native renewal for automatically managed Caddy certificates. Renewal failures are recorded by the relevant systemd service/timer and application logs; an ACME contact email alone is not an SMTP alerting channel.
- If the installer cannot verify or configure a valid certificate, it stops rather than silently exposing the dashboard over HTTP.

