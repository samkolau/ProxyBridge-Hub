#!/usr/bin/env bash
set -Eeuo pipefail

PREFIX="/opt/multicountry-proxy"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HELPER="/usr/local/sbin/multicountry-set-proxy-access"
GATEWAY_HELPER="/usr/local/sbin/multicountry-manage-country-gateway"
STATE_DIR="/var/lib/multicountry-proxy"
MODE_FILE="$STATE_DIR/access-mode.json"
SUDOERS_FILE="/etc/sudoers.d/multicountry-proxy-access"
APACHE_SITE="/etc/apache2/sites-available/multicountry-proxy-admin.conf"
TLS_DIR="/etc/ssl/multicountry-proxy"
TLS_CERT="$TLS_DIR/admin.crt"
TLS_KEY="$TLS_DIR/admin.key"
BACKUP_ROOT="/var/backups/multicountry-proxy"
STAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP_DIR="$BACKUP_ROOT/install-$STAMP"
PREFIX_EXISTED=0
APACHE_TOUCHED=0
APACHE_SITE_WAS_ENABLED=0

if [[ "$EUID" -ne 0 ]]; then
  echo "请使用 sudo 执行：sudo bash install.sh" >&2
  exit 1
fi

command -v python3 >/dev/null || { echo "缺少 python3" >&2; exit 1; }
python3 -m venv --help >/dev/null 2>&1 || { echo "缺少 python3-venv，请先安装" >&2; exit 1; }

mkdir -p "$BACKUP_DIR"
chmod 0700 "$BACKUP_ROOT" "$BACKUP_DIR"
if [[ -d "$PREFIX" ]]; then
  PREFIX_EXISTED=1
  tar -czf "$BACKUP_DIR/prefix.tar.gz" -C /opt multicountry-proxy
fi
for file in /etc/systemd/system/proxy-admin.service /etc/systemd/system/multicountry-singbox.service /etc/systemd/system/multicountry-account-gateway.service /etc/systemd/system/multicountry-gateway@.service /etc/systemd/system/multicountry-gateway.target "$SUDOERS_FILE" "$APACHE_SITE" "$HELPER" "$MODE_FILE" "$TLS_CERT" "$TLS_KEY" "$GATEWAY_HELPER"; do
  if [[ -f "$file" ]]; then
    mkdir -p "$BACKUP_DIR$(dirname "$file")"
    cp -a "$file" "$BACKUP_DIR$file"
  fi
done
if [[ -f /etc/apache2/ports.conf ]]; then cp -a /etc/apache2/ports.conf "$BACKUP_DIR/apache-ports.conf"; fi
if [[ -d /etc/apache2/mods-enabled ]]; then
  for module in ssl proxy proxy_http headers; do
    [[ -e "/etc/apache2/mods-enabled/$module.load" ]] && echo "$module"
  done > "$BACKUP_DIR/apache-modules-before.txt"
fi
if [[ -L /etc/apache2/sites-enabled/multicountry-proxy-admin.conf ]]; then APACHE_SITE_WAS_ENABLED=1; fi

rollback() {
  local rc=$?
  trap - ERR
  if [[ $rc -ne 0 ]]; then
    echo "安装失败，正在尝试回滚……" >&2
    if [[ $PREFIX_EXISTED -eq 1 && -f "$BACKUP_DIR/prefix.tar.gz" ]]; then
      rm -rf "$PREFIX"
      tar -xzf "$BACKUP_DIR/prefix.tar.gz" -C /opt
    elif [[ -d "$PREFIX" ]]; then
      rm -rf "$PREFIX"
    fi
    for file in /etc/systemd/system/proxy-admin.service /etc/systemd/system/multicountry-singbox.service /etc/systemd/system/multicountry-account-gateway.service /etc/systemd/system/multicountry-gateway@.service /etc/systemd/system/multicountry-gateway.target "$SUDOERS_FILE" "$APACHE_SITE" "$HELPER" "$GATEWAY_HELPER" "$MODE_FILE" "$TLS_CERT" "$TLS_KEY"; do
      saved="$BACKUP_DIR$file"
      if [[ -f "$saved" ]]; then
        mkdir -p "$(dirname "$file")"
        cp -a "$saved" "$file"
      else
        rm -f "$file"
      fi
    done
    if [[ -f "$BACKUP_DIR/apache-ports.conf" ]]; then cp -a "$BACKUP_DIR/apache-ports.conf" /etc/apache2/ports.conf; fi
    if command -v a2dissite >/dev/null 2>&1; then
      a2dissite multicountry-proxy-admin.conf >/dev/null 2>&1 || true
      if [[ "$APACHE_SITE_WAS_ENABLED" -eq 1 ]]; then a2ensite multicountry-proxy-admin.conf >/dev/null 2>&1 || true; fi
      for module in ssl proxy proxy_http headers; do
        if ! grep -qx "$module" "$BACKUP_DIR/apache-modules-before.txt" 2>/dev/null; then a2dismod "$module" >/dev/null 2>&1 || true; fi
      done
    fi
    systemctl daemon-reload || true
    if [[ -f /etc/systemd/system/proxy-admin.service ]]; then systemctl restart proxy-admin.service >/dev/null 2>&1 || true; else systemctl disable --now proxy-admin.service >/dev/null 2>&1 || true; fi
    if command -v apache2ctl >/dev/null 2>&1; then
      apache2ctl configtest >/dev/null 2>&1 && systemctl reload apache2 >/dev/null 2>&1 || true
    fi
    echo "回滚处理结束。备份位置：$BACKUP_DIR" >&2
  fi
  exit "$rc"
}
trap rollback ERR

ask() {
  local prompt="$1" default="$2" value
  read -r -p "$prompt [$default]: " value || true
  printf '%s' "${value:-$default}"
}

# Preserve previously selected settings on repeat runs; otherwise collect first-run values.
if [[ -f "$PREFIX/config/endpoint-port-settings.json" ]]; then
  PROXY_START_PORT="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("start_port",21001))' "$PREFIX/config/endpoint-port-settings.json")"
else
  PROXY_START_PORT="$(ask '代理入口起始端口（每个国家分配连续 2 个端口；默认值：21001，直接按 Enter 使用默认值）' '21001')"
fi
if ! [[ "$PROXY_START_PORT" =~ ^[0-9]+$ ]] || (( PROXY_START_PORT < 1024 || PROXY_START_PORT > 65517 )); then
  echo "代理入口起始端口必须在 1024-65517。" >&2; false
fi

if [[ -f "$MODE_FILE" ]]; then
  INITIAL_MODE="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("mode","internal"))' "$MODE_FILE")"
else
  while true; do
    echo
    echo "初始代理访问模式："
    echo "  1) 仅内部访问：仅允许 VPS 本机及内部网络中的设备连接"
    echo "  2) 公网访问：允许外部设备连接，所有连接均需通过账号密码认证"
    read -r -p "请根据您的实际使用需求，输入对应的数字（1 或 2）[默认：1]：" MODE_CHOICE || MODE_CHOICE=""
    MODE_CHOICE="${MODE_CHOICE:-1}"
    case "$MODE_CHOICE" in
      1) INITIAL_MODE="internal"; break ;;
      2) INITIAL_MODE="public"; break ;;
      *) echo "输入无效，请输入 1 或 2。" >&2 ;;
    esac
  done
fi

if [[ "$INITIAL_MODE" != "internal" && "$INITIAL_MODE" != "public" ]]; then
  echo "已保存的访问模式无效，只能是 internal 或 public。" >&2
  false
fi
if [[ "$INITIAL_MODE" == "public" ]]; then
  echo "警告：SOCKS5/HTTP 用户名密码认证不加密代理流量或认证信息。公网链路可能被监听。" >&2
  PUBLIC_CONFIRM=""
  read -r -p "确认初始启用公网监听？请输入 YES：" PUBLIC_CONFIRM || true
  if [[ "$PUBLIC_CONFIRM" != "YES" ]]; then echo "未确认公网模式，安装已取消。" >&2; false; fi
fi

DEFAULT_WEB_PORT="18443"
if [[ -f "$APACHE_SITE" ]]; then
  DETECTED_WEB_PORT="$(grep -Eo 'VirtualHost \*:[0-9]+' "$APACHE_SITE" | head -1 | cut -d: -f2 || true)"
  [[ -n "$DETECTED_WEB_PORT" ]] && DEFAULT_WEB_PORT="$DETECTED_WEB_PORT"
fi
WEB_PORT="$(ask 'Web 管理后台 HTTPS 端口（用于浏览器访问管理后台；默认值：18443，独立端口，不占用 443；直接按 Enter 使用默认值）' "$DEFAULT_WEB_PORT")"
if ! [[ "$WEB_PORT" =~ ^[0-9]+$ ]] || (( WEB_PORT < 1024 || WEB_PORT > 65535 || WEB_PORT == 443 || WEB_PORT == 5000 )); then echo "Web 端口必须在 1024-65535，且不能使用 443 或后台本机端口 5000。" >&2; false; fi
if (( WEB_PORT >= PROXY_START_PORT && WEB_PORT < PROXY_START_PORT + 18 )); then echo "Web 管理端口不能与代理入口端口范围重叠。" >&2; false; fi
if (( 5000 >= PROXY_START_PORT && 5000 < PROXY_START_PORT + 18 )); then echo "代理入口端口范围不能包含后台本机端口 5000。" >&2; false; fi

# Check the selected proxy range before installing. No firewall rules are changed.
python3 - "$PROXY_START_PORT" "$PREFIX/config/gateway-endpoints.json" <<'PY'
import json, socket, sys
start = int(sys.argv[1])
existing = set()
try:
    cfg = json.load(open(sys.argv[2], encoding="utf-8"))
    existing = {int(x["listen_port"]) for x in cfg.get("endpoints", []) if x.get("listen_port")}
except (OSError, ValueError, TypeError, KeyError):
    pass
for port in range(start, start + 18):
    if port in existing:
        continue  # existing gateway listener; preserve it during an upgrade
    s = socket.socket()
    try:
        s.bind(("0.0.0.0", port))
    except OSError as exc:
        raise SystemExit(f"代理端口 {port} 当前无法绑定：{exc}")
    finally:
        s.close()
PY

if ! id multicountry >/dev/null 2>&1; then
  useradd --system --home-dir "$PREFIX" --create-home --shell /usr/sbin/nologin multicountry
fi
install -d -o root -g multicountry -m 0750 "$PREFIX"
install -d -o root -g multicountry -m 0750 "$STATE_DIR"
install -d -o multicountry -g multicountry -m 0750 "$PREFIX/app" "$PREFIX/data" "$PREFIX/data/tmp" "$PREFIX/config" "$PREFIX/secrets" "$PREFIX/logs" "$PREFIX/bin" "$PREFIX/config/gateways"
cp -a "$ROOT/app/." "$PREFIX/app/"
install -m 0644 "$ROOT/requirements.txt" "$PREFIX/requirements.txt"
if [[ ! -e "$PREFIX/data/nodes.txt" ]]; then install -o multicountry -g multicountry -m 0600 "$ROOT/data/nodes.txt.example" "$PREFIX/data/nodes.txt"; fi

if [[ ! -x "$PREFIX/venv/bin/python" ]]; then python3 -m venv "$PREFIX/venv"; fi
"$PREFIX/venv/bin/pip" install -r "$PREFIX/requirements.txt"

# Store first-run settings without overwriting existing operator choices.
if [[ ! -f "$PREFIX/config/endpoint-port-settings.json" ]]; then
  printf '{"start_port": %s}\n' "$PROXY_START_PORT" > "$PREFIX/config/endpoint-port-settings.json"
fi
if [[ ! -f "$MODE_FILE" ]]; then
  printf '{"mode": "%s"}\n' "$INITIAL_MODE" > "$MODE_FILE"
  chown root:multicountry "$MODE_FILE"
  chmod 0640 "$MODE_FILE"
fi

MULTICOUNTRY_DATA_DIR="$PREFIX/data" MULTICOUNTRY_CONFIG_DIR="$PREFIX/config" MULTICOUNTRY_SECRETS_DIR="$PREFIX/secrets" PYTHONPATH="$PREFIX/app${PYTHONPATH:+:$PYTHONPATH}" \
  "$PREFIX/venv/bin/python" -c 'from pathlib import Path; from initialize_database import initialize_nodes_db, initialize_account_db; d=Path("/opt/multicountry-proxy/data"); initialize_nodes_db(d / "nodes.db"); initialize_account_db(d / "account-gateway.db")'

install -o root -g root -m 0755 "$ROOT/bin/set_proxy_access_mode.py" "$HELPER"
cat > "$SUDOERS_FILE" <<EOF
multicountry ALL=(root) NOPASSWD: $HELPER internal, $HELPER public
multicountry ALL=(root) NOPASSWD: $GATEWAY_HELPER sync-country [A-Z][A-Z], $GATEWAY_HELPER sync-all, $GATEWAY_HELPER refresh-all
EOF
chmod 0440 "$SUDOERS_FILE"
visudo -cf "$SUDOERS_FILE" >/dev/null

install -m 0644 "$ROOT/systemd/proxy-admin.service" /etc/systemd/system/proxy-admin.service
install -m 0644 "$ROOT/systemd/singbox.service" /etc/systemd/system/multicountry-singbox.service
install -m 0644 "$ROOT/systemd/account-gateway.service" /etc/systemd/system/multicountry-account-gateway.service
install -m 0644 "$ROOT/systemd/multicountry-gateway@.service" /etc/systemd/system/multicountry-gateway@.service
install -m 0644 "$ROOT/systemd/multicountry-gateway.target" /etc/systemd/system/multicountry-gateway.target
install -o root -g root -m 0755 "$ROOT/bin/manage_country_gateway.py" "$GATEWAY_HELPER"
chown -R multicountry:multicountry "$PREFIX/app" "$PREFIX/data" "$PREFIX/config" "$PREFIX/secrets" "$PREFIX/logs" "$PREFIX/bin"
chmod 0750 "$PREFIX/secrets"
chown root:root "$HELPER"
chmod 0755 "$HELPER"
systemctl daemon-reload
systemctl enable proxy-admin.service
systemctl restart proxy-admin.service

if [[ ! -f "$PREFIX/secrets/admin-auth.json" ]]; then
  echo
  echo "现在设置 Web 管理员密码（至少 12 位）。"
  runuser -u multicountry -- env MULTICOUNTRY_DATA_DIR="$PREFIX/data" MULTICOUNTRY_CONFIG_DIR="$PREFIX/config" MULTICOUNTRY_SECRETS_DIR="$PREFIX/secrets" \
    "$PREFIX/venv/bin/python" "$PREFIX/app/web_admin_multicountry_v3_credentials.py" --init-admin
fi

# MODE_FILE was created or preserved above. Do not restart any gateway during installation;
# the operator explicitly migrates the legacy listener and synchronizes country instances.

# Configure a dedicated Apache TLS vhost on the selected port.
ADMIN_URL=""
CERT_TYPE=""

if command -v apache2ctl >/dev/null 2>&1 && [[ -f /etc/apache2/ports.conf ]]; then
  echo
  echo "Web 管理后台 HTTPS 配置："
  read -r -p "管理后台访问域名（例如 admin.example.com；没有域名请直接按 Enter）：" DOMAIN || DOMAIN=""
  DOMAIN="${DOMAIN,,}"
  DOMAIN="${DOMAIN%.}"

  CERT_FILE=""
  KEY_FILE=""
  SERVER_NAME=""
  SERVER_ALIAS_DIRECTIVE=""

  if [[ -n "$DOMAIN" ]]; then
    # Domain mode: find a valid Let's Encrypt certificate by SAN,
    # rather than assuming the certificate directory name equals the hostname.
    if ! [[ "$DOMAIN" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]]; then
      echo "域名格式不正确。请输入完整域名，不要包含 https://、端口或路径。" >&2
      false
    fi

    if [[ "$DOMAIN" == www.* ]]; then
      ALT_DOMAIN="${DOMAIN#www.}"
    else
      ALT_DOMAIN="www.$DOMAIN"
    fi

    MATCHED_CERT=""
    DOMAIN_MATCH=0
    ALT_MATCH=0

    for cert in /etc/letsencrypt/live/*/fullchain.pem; do
      [[ -s "$cert" ]] || continue

      key="${cert%fullchain.pem}privkey.pem"
      [[ -s "$key" ]] || continue

      if ! openssl x509 -in "$cert" -noout -checkend 0 >/dev/null 2>&1; then
        continue
      fi

      this_domain=0
      this_alt=0

      openssl x509 -in "$cert" -noout -checkhost "$DOMAIN" >/dev/null 2>&1 && this_domain=1
      openssl x509 -in "$cert" -noout -checkhost "$ALT_DOMAIN" >/dev/null 2>&1 && this_alt=1

      if [[ "$this_domain" -eq 1 || "$this_alt" -eq 1 ]]; then
        MATCHED_CERT="$cert"
        DOMAIN_MATCH="$this_domain"
        ALT_MATCH="$this_alt"

        # Prefer a certificate covering both names.
        if [[ "$this_domain" -eq 1 && "$this_alt" -eq 1 ]]; then
          break
        fi
      fi
    done

    if [[ -z "$MATCHED_CERT" ]]; then
      echo "没有找到覆盖 $DOMAIN 或 $ALT_DOMAIN 的有效 Let's Encrypt 证书。" >&2
      echo "请先申请包含相应域名的证书，或留空使用 VPS 公网 IPv4 自签名证书。" >&2
      false
    fi

    CERT_FILE="$MATCHED_CERT"
    KEY_FILE="${MATCHED_CERT%fullchain.pem}privkey.pem"

    if [[ "$DOMAIN_MATCH" -eq 1 ]]; then
      SERVER_NAME="$DOMAIN"
    else
      SERVER_NAME="$ALT_DOMAIN"
      echo "提示：证书不覆盖输入的 $DOMAIN，但覆盖 $ALT_DOMAIN。"
      echo "将使用证书实际覆盖的域名：$SERVER_NAME"
    fi

    if [[ "$DOMAIN_MATCH" -eq 1 && "$ALT_MATCH" -eq 1 ]]; then
      SERVER_ALIAS_DIRECTIVE="ServerAlias $ALT_DOMAIN"
      echo "证书同时覆盖 $DOMAIN 和 $ALT_DOMAIN，两个地址均可访问。"
    else
      echo "证书只确认覆盖：$SERVER_NAME"
      echo "请使用该域名访问管理后台。"
    fi

    CERT_TYPE="Let's Encrypt"
    ADMIN_URL="https://$SERVER_NAME:$WEB_PORT/admin/"

  else
    # No-domain mode: generate a self-signed certificate with IPv4 SAN.
    if ! command -v openssl >/dev/null 2>&1; then
      echo "缺少 openssl，无法生成自签名证书。" >&2
      false
    fi

    echo
    read -r -p "请输入 VPS 公网 IPv4 地址（用于生成 HTTPS 证书）：" PUBLIC_IP || PUBLIC_IP=""

    if [[ -z "$PUBLIC_IP" ]] || ! python3 - "$PUBLIC_IP" <<'PYIP'
import ipaddress
import sys

try:
    ipaddress.IPv4Address(sys.argv[1])
except ValueError:
    raise SystemExit(1)
PYIP
    then
      echo "公网 IP 格式无效，请输入 VPS 的公网 IPv4 地址。" >&2
      false
    fi

    install -d -o root -g root -m 0700 "$TLS_DIR"

    openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 825 \
      -keyout "$TLS_KEY" \
      -out "$TLS_CERT" \
      -subj "/CN=$PUBLIC_IP" \
      -addext "subjectAltName=IP:$PUBLIC_IP"

    chown root:root "$TLS_CERT" "$TLS_KEY"
    chmod 0644 "$TLS_CERT"
    chmod 0600 "$TLS_KEY"

    CERT_FILE="$TLS_CERT"
    KEY_FILE="$TLS_KEY"
    SERVER_NAME="$PUBLIC_IP"
    CERT_TYPE="自签名证书"
    ADMIN_URL="https://$PUBLIC_IP:$WEB_PORT/admin/"

    echo "已生成公网 IPv4 自签名证书。"
    echo "浏览器会提示证书不受信任，这是自签名证书的正常现象。"
  fi

  # Only reuse the port when it is already owned by this project's enabled vhost.
  EXISTING_PORT="$(grep -Eo 'VirtualHost \*:[0-9]+' "$APACHE_SITE" 2>/dev/null | head -1 | cut -d: -f2 || true)"
  OWN_SITE_ENABLED=0
  if [[ -L /etc/apache2/sites-enabled/multicountry-proxy-admin.conf ]]; then
    OWN_SITE_ENABLED=1
  fi

  PORT_IN_USE=0
  if ss -H -ltn 2>/dev/null | awk '{print $4}' | grep -Eq "(:|\\])$WEB_PORT$"; then
    PORT_IN_USE=1
  fi

  if [[ "$PORT_IN_USE" -eq 1 && ( "$OWN_SITE_ENABLED" -ne 1 || "$EXISTING_PORT" != "$WEB_PORT" ) ]]; then
    echo "Web 端口 $WEB_PORT 已被其他服务占用，请选择未占用端口。" >&2
    false
  fi

  # Remove the previous project Listen directive only when changing its port.
  if [[ "$OWN_SITE_ENABLED" -eq 1 && -n "$EXISTING_PORT" && "$EXISTING_PORT" != "$WEB_PORT" ]]; then
    sed -i -E "/^[[:space:]]*Listen[[:space:]]+$EXISTING_PORT([[:space:]]|$)/d" /etc/apache2/ports.conf
  fi

  if ! grep -Eq "^[[:space:]]*Listen[[:space:]]+$WEB_PORT([[:space:]]|$)" /etc/apache2/ports.conf; then
    printf '\nListen %s\n' "$WEB_PORT" >> /etc/apache2/ports.conf
  fi

  # Rewrite this project's vhost on every install so a changed hostname or
  # certificate cannot leave the old TLS configuration active.
  cat > "$APACHE_SITE" <<EOF
<VirtualHost *:$WEB_PORT>
    ServerName $SERVER_NAME
    $SERVER_ALIAS_DIRECTIVE
    SSLEngine on
    SSLCertificateFile $CERT_FILE
    SSLCertificateKeyFile $KEY_FILE
    SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1
    ProxyPreserveHost On
    ProxyRequests Off
    RequestHeader set X-Forwarded-Proto "https"
    RequestHeader set X-Forwarded-Prefix "/admin"
    RedirectMatch 301 ^/admin$ /admin/
    RedirectMatch 302 ^/$ /admin/
    ProxyPass /admin/ http://127.0.0.1:5000/ timeout=300 retry=0
    ProxyPassReverse /admin/ http://127.0.0.1:5000/
    ErrorLog \${APACHE_LOG_DIR}/multicountry-admin-error.log
    CustomLog \${APACHE_LOG_DIR}/multicountry-admin-access.log combined
</VirtualHost>
EOF

  a2enmod ssl proxy proxy_http headers >/dev/null
  a2ensite multicountry-proxy-admin.conf >/dev/null
  APACHE_TOUCHED=1
  apache2ctl configtest
  systemctl reload apache2
  echo "HTTPS 证书类型：$CERT_TYPE"
  echo "Web 管理后台地址：$ADMIN_URL"
else
  echo "未检测到 Apache，已安装后台服务，但没有自动配置 HTTPS 入口。"
fi

# Tighten ownership after all files are written.
chown -R multicountry:multicountry "$PREFIX/app" "$PREFIX/data" "$PREFIX/config" "$PREFIX/secrets" "$PREFIX/logs" "$PREFIX/bin"
chown root:root "$HELPER"
chmod 0755 "$HELPER"
chmod 0750 "$PREFIX/secrets"

trap - ERR

echo
echo "安装完成。"
if [[ -n "$ADMIN_URL" ]]; then echo "Web 后台：$ADMIN_URL"; else echo "Web 后台：Apache HTTPS 尚未配置"; fi
echo "代理入口起始端口：$PROXY_START_PORT（每个国家分配两个连续端口）"
echo "初始访问模式：$INITIAL_MODE"
echo "后台服务：127.0.0.1:5000"
echo "安装备份：$BACKUP_DIR"
echo "sing-box 与账号网关仅安装服务定义，不会自动启用；生成配置并确认后再启动。"
echo "未修改 UFW、云安全组或现有网站 DocumentRoot。"
