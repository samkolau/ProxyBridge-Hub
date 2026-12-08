# Multi-country Proxy Manager

Standalone Ubuntu package for managing VLESS / VMess / Hysteria2 / Trojan / Shadowsocks nodes, manually selecting one active node per country, and exposing authenticated SOCKS5 / HTTP account endpoints through a separate gateway.

## Security model

- The sing-box upstream listeners always bind to `127.0.0.1`; they are never exposed to the LAN or Internet.
- The account gateway is the only component that accepts SOCKS5 / HTTP proxy clients. Both protocols require per-account username/password authentication. Authentication is checked against PBKDF2 password hashes in the account database.
- The initial access mode defaults to **internal only**: gateway listeners bind to the Docker bridge gateway `172.17.0.1`, suitable for containers on the same Docker bridge (for example MPD-HLS). During installation, choose `1` for internal access or `2` for public access; pressing Enter selects internal access.
- The Web dashboard can switch between **仅 VPS/Docker 内部使用** and **允许外部设备连接**. Public mode changes the bind address of enabled country gateways and applies the change to those gateway instances; it does not restart the shared sing-box process. The Web service's sudo permission is limited to a root-owned helper with fixed, validated subcommands for access-mode changes, country synchronization, and transactional endpoint changes; it does not grant a general root shell.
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
4. Choose the initial access mode (`1` for internal or `2` for public; Enter defaults to internal), the proxy port range (default `21001`), and the Web admin loopback port (default `50100`). The admin port must not overlap the 18-port proxy allocation range and must be available on `127.0.0.1`.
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

The installer asks for a starting port (default `21001`). The nine built-in country codes are assigned two consecutive ports each in the existing order: US, JP, SG, HK, TW, AE, MY, BR, VN. SOCKS5 uses the first port and HTTP uses the next. The initial port range is saved in the application config. Other countries can be assigned ports from the Web UI.

## First-run workflow

Follow the numbered guide on the dashboard in order:

1. Open **添加节点**, paste VLESS / VMess / Hysteria2 / Trojan / Shadowsocks links, and submit. The app appends links to `data/nodes.txt` and imports them into `nodes.db`.
2. Wait for detection to finish. Detection runs sequentially. The **添加节点** page keeps import and recheck output; its clear button clears only the task log, never the node database. Re-importing an existing failed/pending node does not create a duplicate: its existing database row is queued for detection again. Use **重新检测未成功节点** or **重新检测全部节点** when needed.
3. On the dashboard, use **批量创建国家分类并归类成功节点**. Missing country groups are created automatically, and successful nodes with a recognized country are moved into the matching group. If an exit IP is reachable but GeoLite2 cannot identify its country, the node remains a successful unclassified node and can be manually assigned to a country group; its actual country remains marked unknown.
4. Open each country detail page, choose one active node for that country, initialize SOCKS5 / HTTP endpoint rows if needed, set ports, and enable only the protocols you intend to use.
5. Return to the dashboard and select **生成全局代理配置**. This only writes the sing-box and gateway configuration files; it does not start or restart services.
6. Start the shared sing-box service from SSH after reviewing the generated config:
   `sudo systemctl enable --now multicountry-singbox.service`
7. Synchronize and start only countries with enabled external endpoints:
   `sudo /usr/local/sbin/multicountry-manage-country-gateway sync-all`
   Countries with no enabled external endpoints keep their private sing-box upstream but have no client-facing gateway listener.
8. The dashboard's **代理访问范围** setting controls whether enabled gateways listen only on the VPS/Docker network or on all interfaces. Entering a public IP/domain only creates a shareable address; it does not open a listener or firewall. Public use additionally requires public mode, enabled endpoints, and the corresponding TCP ports allowed in the cloud firewall/UFW.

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
