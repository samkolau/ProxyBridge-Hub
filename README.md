# Multi-country Proxy Manager

Standalone Ubuntu package for managing VLESS / VMess / Hysteria2 / Trojan / Shadowsocks nodes, organizing multiple selectable upstream profiles inside each country, and exposing authenticated SOCKS5 / HTTP account endpoints through independent internal and public listeners.

## Security model

- The sing-box upstream listeners always bind to `127.0.0.1`; they are never exposed to the LAN or Internet.
- The account gateway is the only component that accepts SOCKS5 / HTTP proxy clients. Both protocols require per-account username/password authentication. Authentication is checked against PBKDF2 password hashes in the account database.
- Each country has two independent client-facing listener sets: internal listeners bind to `172.17.0.1`; public listeners bind to `0.0.0.0`. They use separate port ranges and can be enabled together or independently. The installer's initial mode chooses which set starts enabled; it does not remove or omit the other set.
- The dashboard's country detail page has independent SOCKS5/HTTP controls for internal and public listeners. The home-page access-mode switch remains as a bulk shortcut that switches all countries to one mode; individual countries can subsequently run both modes simultaneously.
- Public mode does not edit UFW or cloud security groups. Only open the exact TCP ports you need in your cloud firewall/security group. Do not expose the sing-box internal ports.
- **Important:** SOCKS5 username/password and HTTP Basic authentication do not encrypt the proxy traffic or credentials. On an untrusted/public network, credentials may be observed. Prefer a private VPN / SSH tunnel / separately secured TLS transport, and use unique strong passwords. The dashboard displays a warning before enabling public mode.
- The Web admin service listens only on `127.0.0.1` at the management port selected during installation (default `50100`). The installer checks that port before making system changes. It does not configure, reload, or otherwise modify Apache; use an SSH tunnel to access the dashboard, or configure a reverse proxy separately after reviewing your existing web-server configuration.
- The installer does not enable UFW or change cloud firewall rules.

## Requirements

- Ubuntu 22.04 / 24.04 (systemd)
- Python 3 and `python3-venv`
- Internet access to the official GitHub release endpoints during installation; the installer automatically downloads and validates the latest stable Linux `sing-box` release into `/opt/multicountry-proxy/bin/sing-box` for the server CPU architecture.
- GeoLite2 Country MMDB is prepared automatically: the installer tries the latest P3TERX release first, then its download branch, and finally the bundled `data/GeoLite2-Country.mmdb` fallback.

Obtain GeoLite2 using your own MaxMind account/license key. Do not put the key in this package or commit it to source control.

## GeoLite2 database source and license

The installer automatically installs the latest stable official sing-box release and verifies that the `multicountry` service account can execute it. It also downloads the latest `GeoLite2-Country.mmdb` from the P3TERX/GeoLite.mmdb latest Release first, then tries its `download` branch. If both remote sources are unavailable, it uses a valid bundled copy at `data/GeoLite2-Country.mmdb`. The downloaded or bundled file is opened with the project's `maxminddb` Python package before installation; invalid or empty files are rejected.

The database is MaxMind GeoLite2 data. See the [MaxMind GeoLite2 EULA](https://www.maxmind.com/en/geolite2/eula) and [Creative Commons Attribution-ShareAlike 4.0](https://creativecommons.org/licenses/by-sa/4.0/) terms. The project does not claim ownership of the database.

## Installation

1. Extract the release archive on the Ubuntu server.
2. Run `sudo bash install.sh`.
3. The installer checks for existing application paths, systemd units, helper files, and sudoers files. It refuses to overwrite any of them.
4. Choose the initial access mode (`1` for internal or `2` for public; Enter defaults to internal), the internal proxy start port (default `21001`), the external proxy start port (default internal + `6000`; the difference must be 5000-10000), and the Web admin loopback port (default `50100`). Both proxy ranges are checked for availability and overlap with the admin port.
5. On first installation, set the Web administrator password when prompted (at least 12 characters).
6. The installer automatically downloads and validates the latest stable official Linux sing-box release for the server architecture. It also prepares GeoLite2 Country automatically: latest P3TERX Release, P3TERX download branch, then the bundled `data/GeoLite2-Country.mmdb` fallback. It validates the MMDB before installation.
7. After reviewing the installed unit files, start the Web admin service explicitly:
   `sudo systemctl enable --now multicountry-proxy-admin.service`
8. Access the dashboard through an SSH tunnel. From your local computer, run:
   `ssh -L <admin-port>:127.0.0.1:<admin-port> <VPS-user>@<VPS-address>`
   Replace `<admin-port>` with the port selected during installation, then open `http://127.0.0.1:<admin-port>/` in your browser. The installer prints this root dashboard URL (not `/admin/`). The systemd unit waits for the unauthenticated local `/healthz` readiness check before `systemctl start` reports success. The legacy `/admin/` path is also accepted and redirects to the dashboard.

The installer is deliberately **first-install only**. If `/opt/multicountry-proxy` or any target system file already exists, it exits without overwriting it. It does not configure or reload Apache, does not change firewall rules, and does not enable, start, stop, or restart any service. It runs `systemctl daemon-reload` only to register the newly installed unit definitions. If installation fails, it removes only files and directories created during that run; it does not restore or modify pre-existing files, and it does not signal running services.

The Web admin service is bound to loopback. Do not expose the selected admin port directly to the Internet. If you want to use Apache or another reverse proxy, configure that separately after checking for conflicts with your existing sites and listeners.

## Existing installation: startup and privilege verification

For an existing installation, enable the Web admin unit to start automatically after VPS reboot. This changes only the systemd enablement symlink; it does not restart the running admin process or touch the proxy, Apache, MPD-HLS, O11, Xray, or other services:

```bash
sudo systemctl enable multicountry-proxy-admin.service
sudo systemctl is-enabled multicountry-proxy-admin.service
sudo systemctl is-active multicountry-proxy-admin.service
```

Expected states are `enabled` and `active`. If the admin service is not currently running, start it separately after reviewing the unit with `sudo systemctl start multicountry-proxy-admin.service`.

The Web admin unit runs as the unprivileged `multicountry` account. Because its approved operations use sudo, `NoNewPrivileges=false` is required; this does **not** grant a general root shell. The only sudo commands are the fixed project helpers installed as `root:root` mode `0755`, while the sudoers policy is installed as root-owned mode `0440` and validated with `visudo`. Verify an existing server with:

```bash
sudo stat -c '%U:%G %a %n' /usr/local/sbin/multicountry-set-proxy-access
sudo stat -c '%U:%G %a %n' /usr/local/sbin/multicountry-manage-country-gateway
sudo stat -c '%U:%G %a %n' /etc/sudoers.d/multicountry-proxy-access
sudo visudo -c
sudo -l -U multicountry
```

Both helper files should be `root:root 755`; the sudoers file should be `root:root 440`. If `sudo -l` shows duplicate rules, inspect the actual files under `/etc/sudoers.d` and the include directives in `/etc/sudoers`; do not broaden the allowed commands to resolve duplicates.

## Proxy port allocation

The installer asks for two starting ports: internal (default `21001`) and external (default internal + `6000`). The difference must be 5000-10000. Each range allocates two consecutive ports per country in the existing order: US, JP, SG, HK, TW, AE, MY, BR, VN. SOCKS5 uses the first port and HTTP the next. New countries receive unused ports from the corresponding range. Existing assigned ports are preserved when initializing endpoints.

## First-run workflow

Follow the numbered guide on the dashboard in order:

1. Open **添加节点**, paste VLESS / VMess / Hysteria2 / Trojan / Shadowsocks links, and submit. The app appends links to `data/nodes.txt` and imports them into `nodes.db`.
2. Wait for detection to finish. Detection runs sequentially. The **添加节点** page keeps import and recheck output; its clear button clears only the task log, never the node database. Re-importing an existing failed/pending node does not create a duplicate: its existing database row is queued for detection again. Use **重新检测未成功节点** or **重新检测全部节点** when needed.
3. On the dashboard, use **批量创建国家分类并归类成功节点**. Missing country groups are created automatically, and successful nodes with a recognized country are moved into the matching group. If an exit IP is reachable but GeoLite2 cannot identify its country, the node remains a successful unclassified node and can be manually assigned to a country group; its actual country remains marked unknown.
4. Open a country detail page. The home page continues to show one row per country; multiple upstreams are managed inside that country's **上游线路管理** tabs (上游1、上游2……). Add as many profiles as needed and select a successfully detected node for each. Different profiles may select the same original node.
5. Create proxy accounts and bind each account to one upstream profile. Existing accounts without an explicit profile continue to use the default 上游1. The same account and profile selection work through both internal and public listeners.
6. In the country detail page, set the internal and external port pairs independently, then enable/disable each SOCKS5/HTTP listener separately. Both sets may be enabled at once.
7. Generate the sing-box and gateway configurations, review them, then start the shared sing-box and synchronize country gateways:
   `sudo systemctl enable --now multicountry-singbox.service`
   `sudo /usr/local/sbin/multicountry-manage-country-gateway sync-all`
8. Each country gateway routes an authenticated account to its bound upstream profile. The country detail page shows the independent listener states; the dashboard's global access-mode switch is a bulk shortcut. Public use also requires opening only the necessary external TCP ports in the cloud firewall/UFW.

The Web admin still runs as the unprivileged `multicountry` user. `NoNewPrivileges` is disabled only because sudo's setuid transition cannot work when it is enabled; the sudoers policy grants this account access only to the root-owned, argument-validated project helpers (not a root shell or arbitrary commands). Configuration generation itself does not call `sudo`; service start/synchronization remains a separate SSH step as shown above.

## Services

- `multicountry-proxy-admin.service`: Gunicorn on `127.0.0.1:<installation-selected-admin-port>` (default `50100`)
- `multicountry-singbox.service`: one shared sing-box process with private per-country upstream inbounds on `127.0.0.1`
- `multicountry-gateway@CC.service`: one independent authenticated SOCKS5 / HTTP gateway process per country, for example `multicountry-gateway@JP.service`

Each country gateway reads only `config/gateways/CC.json`, listens only on that country's enabled external endpoints, and only clears its own country's live-session rows during startup/shutdown. Changing an endpoint port or enabled state goes through the root-owned controller: it validates enabled-endpoint conflicts and TCP bind availability, updates the database, applies the country config, and verifies the target gateway/listeners. If application fails, it attempts a compensating rollback of the database, country config, and that country's service state; any rollback failure is reported explicitly. Only the affected country's gateway is restarted—neither the shared sing-box process nor another country's gateway is restarted. If the country has no enabled external endpoint, its gateway is stopped and disabled while its private sing-box upstream remains generated.

Changing a selected exit node requires regenerating the shared sing-box config and restarting the shared sing-box service. Existing country gateway processes do not restart when their own endpoint/upstream mapping is unchanged. Changing the global internal/public bind mode updates and restarts the enabled country gateways, but does not restart sing-box.

The installer installs the units and helpers but does not start sing-box. After generating configs, start sing-box and run `multicountry-manage-country-gateway sync-all` as shown above. The old `multicountry-account-gateway.service` is retained only for migration compatibility and must not run alongside the country instances.

## Reinstall and upgrades

The current installer does not perform in-place upgrades. It intentionally refuses to run when the application directory or any target system file already exists. Do not delete the existing application directory to bypass this check: it contains databases, credentials, node data, and configuration. A separate upgrade procedure must be prepared and tested before updating an existing installation.

### Migrating from the previous single-gateway service

If `multicountry-account-gateway.service` is currently active, plan a brief proxy interruption. After installing the new files, stop the legacy listener explicitly before generating/synchronizing the new country instances:

```bash
sudo systemctl disable --now multicountry-account-gateway.service
```

Then generate the all-country configs in the Web dashboard, start the shared sing-box service, and run the `sync-all` command above. The controller refuses to synchronize while the legacy listener is active, so it will not silently compete for the same ports. Apache, MPD-HLS, O11, Xray, and Dante are not managed by these gateway units.

## Tests

Run the offline smoke and transaction regression tests with:

```bash
python3 tests/smoke_test.py
python3 -m unittest discover -s tests -p '*_test.py' -v
bash -n install.sh
```

The smoke and transaction tests use temporary databases, local test sockets, `example.invalid`, and documentation-only IP addresses. They do not contact real proxy nodes or invoke systemd. The installer syntax check does not execute the installer.


## Web dashboard access: choose the deployment mode that fits your server

The Web dashboard is a separate management interface. It is **not** the SOCKS5 / HTTP proxy endpoint. The dashboard is served by Gunicorn directly; it does not require a Flask development server on port 5000.

### Fixed security and port model

- Gunicorn binds to `127.0.0.1:<ADMIN_PORT>` only. The default installation port is `50100`; an installer-selected port is saved in the installed systemd unit.
- The admin port is an internal backend port. It should not be opened to the public Internet in UFW, a cloud security group, or a router.
- Apache (or another reverse proxy) is optional. When used, it accepts browser traffic on ports 80/443 and forwards it to the loopback Gunicorn listener. This is one application process behind one optional web front end, **not** a second Flask/Gunicorn instance.
- Port `5000` is not part of this deployment and does not need to be opened or started.
- The proxy gateway ports (default starting range `21001+`) are separate from the dashboard port. Do not confuse proxy-client ports with the admin web port.

Choose one of the following access methods.

### Option A — IP address only: SSH tunnel (recommended)

Use this when the VPS has no domain name, when you do not control DNS, or when you want the dashboard private by default. No Apache, public HTTPS certificate, or extra public admin port is required.

1. Install the project and choose the admin port during installation (default `50100`).
2. Make sure the admin service is running:
   `sudo systemctl enable --now multicountry-proxy-admin.service`
3. On your own computer, open an SSH tunnel. Replace the placeholders with the port selected during installation and your VPS login details:

   ```bash
   ssh -N -L 50100:127.0.0.1:50100 <VPS_USER>@<VPS_IP>
   ```

   If you selected another admin port, replace both occurrences of `50100` with that port. Keep this SSH session open while using the dashboard.
4. Open `http://127.0.0.1:50100/` in your local browser. The browser connects to your own computer; SSH carries the connection securely to the VPS loopback listener.
5. Close the SSH session when you finish. The dashboard is then no longer reachable through that tunnel.

If local port 50100 is already occupied on your computer, choose another local-side port. For example, `ssh -N -L 18843:127.0.0.1:50100 <VPS_USER>@<VPS_IP>` and browse to `http://127.0.0.1:18843/`. The remote port remains the actual admin port.

**Do not** browse to `http://<VPS_IP>:50100/` from the Internet or open the admin port in a firewall. The service is intentionally bound to loopback.

### Option B — Domain name + HTTPS with Apache (recommended for convenient browser access)

Use this when you own a domain or subdomain and want to open the dashboard directly as `https://admin.example.com/`. Apache terminates HTTPS on port 443 and reverse-proxies requests to the existing Gunicorn listener on `127.0.0.1:<ADMIN_PORT>`.

#### Before configuring Apache

1. Create a DNS `A` record for the chosen hostname pointing to the VPS public IPv4 address. If using IPv6, ensure the `AAAA` record also points to a working IPv6 service; remove stale records.
2. Wait for DNS propagation and verify that the hostname resolves to this VPS.
3. Confirm that inbound TCP 80 and 443 are allowed by the provider firewall/security group and the host firewall, if one is active. Do not open the admin backend port.
4. Check existing Apache sites and listeners before changing anything:

   ```bash
   sudo ss -lntp | grep -E ':(80|443)\b' || true
   sudo apachectl -S
   sudo ls -l /etc/apache2/sites-enabled/
   sudo grep -RInE 'ServerName|ServerAlias|ProxyPass|<VirtualHost' /etc/apache2/sites-enabled/ /etc/apache2/conf-enabled/ 2>/dev/null
   ```

5. If Apache is already serving other websites, **do not replace or disable their virtual-host files**. Add a new hostname-specific site file. If ports 80/443 are already owned by another web server, do not start a second listener; configure the existing front end instead.

#### Ubuntu / Debian: enable the required Apache modules

If Apache is already installed, enable the proxy, HTTP proxy, headers, and TLS modules:

```bash
sudo a2enmod proxy proxy_http headers ssl
sudo apachectl configtest
```

If Apache is not installed and this VPS is intended to use Apache, install it first:

```bash
sudo apt update
sudo apt install apache2
sudo a2enmod proxy proxy_http headers ssl
```

Do not install Apache just to use the project. SSH tunneling (Option A) works without it.

#### Create a dedicated HTTP virtual host

Replace `admin.example.com` with your hostname and `50100` with the admin port selected at installation. Create a new file; do not overwrite `000-default.conf` or another site's configuration:

```bash
sudo nano /etc/apache2/sites-available/multicountry-proxy-admin.conf
```

Use this configuration:

```apache
<VirtualHost *:80>
    ServerName admin.example.com

    ProxyRequests Off
    ProxyPreserveHost On
    ProxyPass        / http://127.0.0.1:50100/
    ProxyPassReverse / http://127.0.0.1:50100/

    ErrorLog ${APACHE_LOG_DIR}/multicountry-proxy-admin-error.log
    CustomLog ${APACHE_LOG_DIR}/multicountry-proxy-admin-access.log combined
</VirtualHost>
```

Enable only the new site and validate the complete Apache configuration:

```bash
sudo a2ensite multicountry-proxy-admin.conf
sudo apachectl configtest
```

Only if the syntax check reports `Syntax OK`, reload Apache gracefully:

```bash
sudo systemctl reload apache2
```

At this point, the HTTP hostname should route to the dashboard. Do not leave the dashboard exposed over plain HTTP for normal use; continue with certificate setup below.

#### Obtain and enable a Let's Encrypt certificate

Install the Apache Certbot integration if it is not already installed:

```bash
sudo apt install certbot python3-certbot-apache
```

Request and install a certificate for the hostname:

```bash
sudo certbot --apache -d admin.example.com
```

Follow Certbot's prompts and select the HTTPS redirect option when offered. Certbot may create or adjust the SSL virtual-host configuration for this hostname. Review the resulting files; do not replace unrelated sites.

Validate and reload:

```bash
sudo apachectl configtest
sudo systemctl reload apache2
sudo ss -lntp | grep -E ':(80|443)\b' || true
```

Then visit `https://admin.example.com/`. Confirm that the browser shows a valid certificate and that login works.

Check automatic renewal:

```bash
sudo certbot renew --dry-run
sudo systemctl list-timers | grep -i certbot || true
```

The certificate must renew before expiry. Keep ports 80/443 reachable as required by the selected ACME challenge method.

#### Apache reverse-proxy notes

- Apache listens publicly on 80/443; Gunicorn remains on `127.0.0.1:<ADMIN_PORT>`. Do not change Gunicorn to `0.0.0.0`.
- Do not add `Listen 18443` or expose 18443 just because another deployment uses that number. Use the actual admin port shown by `systemctl cat multicountry-proxy-admin.service` and `ss -lntp`.
- Do not create a second Gunicorn process or a second Flask server on port 5000.
- `ProxyRequests Off` is intentional: this is a reverse proxy for one fixed backend, not an open forward proxy. Apache's `ProxyPass` / `ProxyPassReverse` directives provide the reverse-proxy mapping. See the [Apache mod_proxy documentation](https://httpd.apache.org/docs/2.4/mod/mod_proxy.html).
- If the dashboard is behind a URL prefix instead of its own hostname, do not assume that changing `ProxyPass` alone is sufficient. The application must also support that URL prefix. A dedicated hostname mapped at `/` is the recommended configuration.
- If Apache already has a default site or serves other domains, keep those sites intact. Add a separate `ServerName` virtual host and test with `apachectl configtest` before every reload.
- If port 443 is already used by another web server or load balancer, configure that existing TLS endpoint to proxy to `127.0.0.1:<ADMIN_PORT>`; do not make Apache compete for the same port.

### Option C — Domain name, but no Apache

A domain name alone does not provide HTTPS. You can still use the SSH tunnel method (Option A) and use the domain name instead of the IP in the SSH command:

```bash
ssh -N -L 50100:127.0.0.1:50100 <VPS_USER>@admin.example.com
```

Then browse to `http://127.0.0.1:50100/`.

If you want direct browser access without SSH, deploy a maintained HTTPS reverse proxy or load balancer (for example, an existing Caddy, HAProxy, or provider-managed TLS endpoint) and forward only to `127.0.0.1:<ADMIN_PORT>`. Follow that product's TLS, access-control, and upgrade guidance. Do not expose the plain HTTP Gunicorn port.

### Option D — Public access by IP address only

A public IP address does not automatically provide a trusted HTTPS certificate. The recommended method remains SSH tunneling (Option A).

If you operate a private CA or have a publicly trusted certificate valid for the IP address, you may terminate TLS at a properly configured reverse proxy and forward to the loopback admin port. Otherwise, a self-signed certificate will trigger browser trust warnings and requires deliberate client-side trust configuration. Do not solve this by exposing the admin backend over plain HTTP.

### Troubleshooting and verification

Run these checks on the VPS. Substitute the actual admin port:

```bash
sudo systemctl status multicountry-proxy-admin.service --no-pager
sudo ss -lntp | grep -E ':(50100)\b' || true
curl -I http://127.0.0.1:50100/healthz
sudo apachectl -S
sudo apachectl configtest
```

Expected architecture:

```text
Browser
  |
  | HTTPS :443 (domain + Apache mode)
  v
Apache TLS virtual host
  |
  | HTTP over loopback
  v
Gunicorn / Web dashboard
127.0.0.1:<ADMIN_PORT>

SSH tunnel mode:
Local browser -> 127.0.0.1:<LOCAL_PORT>
             -> encrypted SSH tunnel
             -> VPS 127.0.0.1:<ADMIN_PORT>
```

The dashboard login still applies in every mode. HTTPS protects credentials and browser traffic in transit; it does not replace the dashboard's authentication. For an Internet-facing management page, also use a strong unique administrator password, keep the OS and Apache patched, and consider an IP allowlist or VPN restriction where practical.
