# Multi-country Proxy Manager

Standalone Ubuntu package for managing VLESS / VMess / Hysteria2 / Trojan / Shadowsocks nodes, manually selecting one active node per country, and exposing authenticated SOCKS5 / HTTP account endpoints through a separate gateway.

## Security model

- The sing-box upstream listeners always bind to `127.0.0.1`; they are never exposed to the LAN or Internet.
- The account gateway is the only component that accepts SOCKS5 / HTTP proxy clients. Both protocols require per-account username/password authentication. Authentication is checked against PBKDF2 password hashes in the account database.
- The initial access mode defaults to **internal only**: gateway listeners bind to the Docker bridge gateway `172.17.0.1`, suitable for containers on the same Docker bridge (for example MPD-HLS). During installation, choose `1` for internal access or `2` for public access; pressing Enter selects internal access.
- The Web dashboard can switch between **仅 VPS/Docker 内部使用** and **允许外部设备连接**. Public mode changes gateway listeners to `0.0.0.0` and restarts only the account-gateway service. If the restart fails, the previous gateway config is restored and the service restart is retried. The Web service's sudo permission is limited to a root-owned helper with only the two fixed mode arguments; it does not grant general root shell access.
- Public mode does not edit UFW or cloud security groups. Only open the exact TCP ports you need in your cloud firewall/security group. Do not expose the sing-box internal ports.
- **Important:** SOCKS5 username/password and HTTP Basic authentication do not encrypt the proxy traffic or credentials. On an untrusted/public network, credentials may be observed. Prefer a private VPN / SSH tunnel / separately secured TLS transport, and use unique strong passwords. The dashboard displays a warning before enabling public mode.
- The Web admin service listens only on `127.0.0.1:5000`; Apache provides a separate HTTPS management port (default `18443`). The installer does not take over port `443` or change the existing website's DocumentRoot.
- The installer does not enable UFW or change cloud firewall rules.

## Requirements

- Ubuntu 22.04 / 24.04 (systemd)
- Python 3 and `python3-venv`
- Apache 2.4 and OpenSSL. A domain deployment uses an existing, unexpired Let's Encrypt certificate; a no-domain deployment generates a self-signed certificate for the VPS public IPv4 address.
- A Linux `sing-box` executable placed at `/opt/multicountry-proxy/bin/sing-box`
- A MaxMind GeoLite2 Country MMDB file at `/opt/multicountry-proxy/data/GeoLite2-Country.mmdb`

Obtain GeoLite2 using your own MaxMind account/license key. Do not put the key in this package or commit it to source control.

## Installation

1. Extract the release archive on the Ubuntu server.
2. Run `sudo bash install.sh`.
3. The installer asks for the proxy port range, initial access mode (`1` for internal or `2` for public; Enter defaults to internal), and HTTPS management port.
4. The installer asks for an optional management hostname. If supplied, it searches existing Let's Encrypt certificates and checks their SAN coverage for the entered hostname and its exact `www`/non-`www` counterpart. If left blank, enter the VPS public IPv4 address and the installer generates a self-signed HTTPS certificate. Browsers will warn that this certificate is not trusted.
5. On first installation, set the Web administrator password when prompted (at least 12 characters). Existing administrator credentials are preserved on upgrades.
6. Place the official Linux sing-box binary and GeoLite2 MMDB file at the paths above.
7. Open the management URL shown by the installer, sign in, import nodes, detect/classify them, and manually select one active node per country.

The installer creates a timestamped backup under `/var/backups/multicountry-proxy/` before changing the installation. It preserves existing databases, node lists, secrets, settings, and administrator credentials on reruns. If installation or Apache validation fails, it attempts to restore the previous files and services. Keep the backup until the upgrade has been verified. Newly generated self-signed certificate files are also included in rollback backups.

## Proxy port allocation

The installer asks for a starting port (default `21001`). The nine built-in country codes are assigned two consecutive ports each in the existing order: US, JP, SG, HK, TW, AE, MY, BR, VN. SOCKS5 uses the first port and HTTP uses the next. Existing database endpoint ports are not overwritten on upgrades. Other countries can be assigned ports from the Web UI.

## First-run workflow

1. Paste VLESS / VMess / Hysteria2 / Trojan / Shadowsocks links into the Web UI. The app stores them in `data/nodes.txt`, stages each upload under `data/tmp/`, and imports them into the database.
2. New nodes are detected sequentially using sing-box, curl, and GeoLite2.
3. Create or use country groups and manually choose one active node per country.
4. Initialize SOCKS5 / HTTP endpoint rows. Set or adjust ports and enable the protocols you need.
5. Select **Generate all-country proxy configs**. This writes `config/sing-box-country-entrypoints.json` and `config/gateway-endpoints.json`.
6. Start the proxy services only after reviewing the generated config and confirming that the required ports are available. The installer does not automatically enable the proxy services.
7. Use the dashboard's **代理访问范围** section to keep the gateway internal or deliberately enable public access.

## Services

- `proxy-admin.service`: Gunicorn on `127.0.0.1:5000`
- `multicountry-singbox.service`: private upstream inbounds on `127.0.0.1`
- `multicountry-account-gateway.service`: authenticated SOCKS5 / HTTP endpoints

The sing-box and account-gateway unit files are installed but not enabled or started by the installer.

## Upgrade and rollback

Run the new release's `sudo bash install.sh` again. The installer backs up `/opt/multicountry-proxy`, relevant systemd files, the generated Apache site and Apache `ports.conf`, and the access-mode sudoers file. Existing SQLite databases, nodes, accounts, credentials, and selected access mode are preserved. On a failed installation it attempts to restore the backup automatically. Do not delete `/var/backups/multicountry-proxy/` until the release is verified.

## Tests

Run the offline smoke test with:

```bash
python3 tests/smoke_test.py
```

It uses only `example.invalid` and documentation-only IP addresses and does not contact real proxy nodes.
