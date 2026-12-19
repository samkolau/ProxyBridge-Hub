#!/usr/bin/env bash
set -Eeuo pipefail

PREFIX="/opt/multiregion-proxy"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HELPER="/usr/local/sbin/multiregion-set-proxy-access"
GATEWAY_HELPER="/usr/local/sbin/multiregion-manage-region-gateway"
STATE_DIR="/var/lib/multiregion-proxy"
GATEWAY_DIR="$STATE_DIR/gateways"
MODE_FILE="$STATE_DIR/access-mode.json"
SUDOERS_FILE="/etc/sudoers.d/multiregion-proxy-access"
UNIT_DIR="/etc/systemd/system"
PORT_RANGE_SIZE=600
ADMIN_UNIT="$UNIT_DIR/multiregion-proxy-admin.service"
SINGBOX_UNIT="$UNIT_DIR/multiregion-singbox.service"
LEGACY_GATEWAY_UNIT="$UNIT_DIR/multiregion-account-gateway.service"
REGION_GATEWAY_UNIT="$UNIT_DIR/multiregion-gateway@.service"
GATEWAY_TARGET_UNIT="$UNIT_DIR/multiregion-gateway.target"

USER_CREATED=0
GROUP_CREATED=0
PREFIX_CREATED=0
STATE_DIR_CREATED=0
GATEWAY_DIR_CREATED=0
SYSTEMD_RELOAD_NEEDED=0
CREATED_FILES=()
SINGBOX_STAGE=""
ADMIN_ACCESS_RESULT=""
ADMIN_ACCESS_CONFIGURED=0
ADMIN_SERVICE_STARTED=0
ADMIN_BIND="127.0.0.1"
ADMIN_HTTPS="0"
ADMIN_TRUST_PROXY="0"
ADMIN_PUBLIC_URL=""

if [[ "$EUID" -ne 0 ]]; then
  echo "请使用 sudo 执行：sudo bash install.sh" >&2
  exit 1
fi

for command_name in python3 systemctl visudo runuser install cp mktemp rm sed curl tar iptables; do
  command -v "$command_name" >/dev/null 2>&1 || {
    echo "缺少必要命令：$command_name" >&2
    exit 1
  }
done
python3 -m venv --help >/dev/null 2>&1 || {
  echo "缺少 python3-venv，请先安装。" >&2
  exit 1
}
VENV_PREFLIGHT_DIR="$(mktemp -d)"
if ! python3 -m venv "$VENV_PREFLIGHT_DIR/check" >/dev/null 2>&1; then
  rm -rf -- "$VENV_PREFLIGHT_DIR"
  echo "当前 Python 环境无法创建虚拟环境，请先安装完整的 python3-venv/ensurepip。" >&2
  exit 1
fi
rm -rf -- "$VENV_PREFLIGHT_DIR"

if [[ ! -d "$ROOT/app" || ! -f "$ROOT/requirements.txt" || ! -f "$ROOT/data/nodes.txt.example" || ! -f "$ROOT/bin/admin_access_setup.py" || ! -f "$ROOT/systemd/proxy-admin.service" ]]; then
  echo "安装包不完整：缺少 app、requirements.txt、data/nodes.txt.example、bin/admin_access_setup.py 或 systemd/proxy-admin.service。" >&2
  exit 1
fi

# First-install only: never overwrite an existing application tree or system file.
if [[ -e "$PREFIX" || -L "$PREFIX" ]]; then
  echo "检测到 $PREFIX 已存在。为避免覆盖数据库、配置或密钥，本安装器不会执行升级或覆盖安装。" >&2
  echo "请先制定并执行单独的升级/备份方案；不要删除该目录后重装。" >&2
  exit 1
fi

for target in \
  "$HELPER" "$GATEWAY_HELPER" "$SUDOERS_FILE" \
  "$ADMIN_UNIT" "$SINGBOX_UNIT" "$LEGACY_GATEWAY_UNIT" \
  "$REGION_GATEWAY_UNIT" "$GATEWAY_TARGET_UNIT"; do
  if [[ -e "$target" || -L "$target" ]]; then
    echo "目标文件已存在，拒绝覆盖：$target" >&2
    exit 1
  fi
done

if [[ -L "$STATE_DIR" ]]; then
  echo "状态目录是符号链接，拒绝使用：$STATE_DIR" >&2
  exit 1
fi
if [[ -e "$STATE_DIR" && ! -d "$STATE_DIR" ]]; then
  echo "状态目录路径已被非目录文件占用：$STATE_DIR" >&2
  exit 1
fi
if [[ -d "$STATE_DIR" ]]; then
  state_owner="$(stat -c '%U:%G' "$STATE_DIR")"
  state_mode="$(stat -c '%a' "$STATE_DIR")"
  if [[ "$state_owner" != "root:multiregion" || "$state_mode" != "750" ]]; then
    echo "现有状态目录权限必须是 root:multiregion 0750（当前：$state_owner $state_mode），拒绝修改。" >&2
    exit 1
  fi
fi
if [[ -L "$GATEWAY_DIR" || ( -e "$GATEWAY_DIR" && ! -d "$GATEWAY_DIR" ) ]]; then
  echo "地区网关配置目录不是普通目录，拒绝使用：$GATEWAY_DIR" >&2
  exit 1
fi
if [[ -d "$GATEWAY_DIR" ]]; then
  gateway_owner="$(stat -c '%U:%G' "$GATEWAY_DIR")"
  gateway_mode="$(stat -c '%a' "$GATEWAY_DIR")"
  if [[ "$gateway_owner" != "root:multiregion" || "$gateway_mode" != "750" ]]; then
    echo "地区网关配置目录权限必须是 root:multiregion 0750（当前：$gateway_owner $gateway_mode），拒绝修改。" >&2
    exit 1
  fi
fi
if [[ -e "$MODE_FILE" || -L "$MODE_FILE" ]]; then
  if [[ -L "$MODE_FILE" || ! -f "$MODE_FILE" ]]; then
    echo "访问模式文件不是普通文件，拒绝使用：$MODE_FILE" >&2
    exit 1
  fi
  mode_owner="$(stat -c '%U:%G' "$MODE_FILE")"
  mode_perm="$(stat -c '%a' "$MODE_FILE")"
  if [[ "$mode_owner" != "root:multiregion" || "$mode_perm" != "640" ]]; then
    echo "访问模式文件权限必须是 root:multiregion 0640（当前：$mode_owner $mode_perm），拒绝使用。" >&2
    exit 1
  fi
  INITIAL_MODE="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8")).get("mode", "internal"))' "$MODE_FILE")"
  if [[ "$INITIAL_MODE" != "internal" && "$INITIAL_MODE" != "public" ]]; then
    echo "现有访问模式无效，只能是 internal 或 public。" >&2
    exit 1
  fi
else
  INITIAL_MODE="internal"
fi

NEED_GROUP_CREATE=0
NEED_USER_CREATE=0
if ! getent group multiregion >/dev/null 2>&1; then
  NEED_GROUP_CREATE=1
fi
if id multiregion >/dev/null 2>&1; then
  if ! id -nG multiregion | tr ' ' '\n' | grep -qx multiregion; then
    echo "现有 multiregion 用户不属于 multiregion 组；为避免修改既有账户，安装已中止。" >&2
    exit 1
  fi
else
  NEED_USER_CREATE=1
fi

ask() {
  local prompt="$1" default="$2" value
  read -r -p "$prompt [$default]: " value || true
  if [[ -z "$value" ]]; then value="$default"; fi
  printf '%s' "$value"
}

if [[ "$INITIAL_MODE" == "internal" && ! -e "$MODE_FILE" ]]; then
  echo
  echo "初始代理访问模式："
  echo "  1) 仅内部访问：仅允许 VPS 本机及内部网络中的设备连接"
  echo "  2) 公网访问：允许外部设备连接，所有连接均需通过账号密码认证"
  read -r -p "请输入 1 或 2 [默认：1]：" MODE_CHOICE || MODE_CHOICE=""
  if [[ -z "$MODE_CHOICE" ]]; then MODE_CHOICE="1"; fi
  case "$MODE_CHOICE" in
    1) INITIAL_MODE="internal" ;;
    2) INITIAL_MODE="public" ;;
    *) echo "输入无效，请重新运行安装器。" >&2; exit 1 ;;
  esac
fi

if [[ "$INITIAL_MODE" == "public" && ! -e "$MODE_FILE" ]]; then
  echo "警告：SOCKS5/HTTP 用户名密码认证不加密代理流量或认证信息。公网链路可能被监听。" >&2
  PUBLIC_CONFIRM=""
  read -r -p "确认初始启用公网监听？请输入 YES：" PUBLIC_CONFIRM || true
  if [[ "${PUBLIC_CONFIRM^^}" != "YES" ]]; then
    echo "未确认公网模式，安装已取消。" >&2
    exit 1
  fi
fi

PROXY_START_PORT="$(ask '内部代理入口起始端口（每个地区分配 SOCKS5/HTTP 两个端口；预留 600 个端口；默认值：30400）' '30400')"
if ! [[ "$PROXY_START_PORT" =~ ^[0-9]+$ ]] || (( ${#PROXY_START_PORT} > 5 )); then
  echo "内部代理入口起始端口必须是 1024-64936 范围内的十进制整数，确保 600 个端口不超过 65535。" >&2
  exit 1
fi
PROXY_START_PORT=$((10#$PROXY_START_PORT))
if (( PROXY_START_PORT < 1024 || PROXY_START_PORT > 64936 )); then
  echo "内部代理入口起始端口必须在 1024-64936。" >&2
  exit 1
fi
DEFAULT_EXTERNAL_PORT=$((PROXY_START_PORT + PORT_RANGE_SIZE + 1))
if (( DEFAULT_EXTERNAL_PORT > 64936 )); then
  DEFAULT_EXTERNAL_PORT=$((PROXY_START_PORT - PORT_RANGE_SIZE - 1))
fi
EXTERNAL_PROXY_START_PORT="$(ask '外部代理入口起始端口（预留 600 个端口；须与内部端口段不重叠；默认值：内部起始端口 + 601）' "$DEFAULT_EXTERNAL_PORT")"
if ! [[ "$EXTERNAL_PROXY_START_PORT" =~ ^[0-9]+$ ]] || (( ${#EXTERNAL_PROXY_START_PORT} > 5 )); then
  echo "外部代理入口起始端口必须是 1024-64936 范围内的十进制整数，确保 600 个端口不超过 65535。" >&2
  exit 1
fi
EXTERNAL_PROXY_START_PORT=$((10#$EXTERNAL_PROXY_START_PORT))
if (( EXTERNAL_PROXY_START_PORT < 1024 || EXTERNAL_PROXY_START_PORT > 64936 )); then
  echo "外部代理入口起始端口必须在 1024-64936。" >&2
  exit 1
fi
if (( PROXY_START_PORT < EXTERNAL_PROXY_START_PORT + PORT_RANGE_SIZE && EXTERNAL_PROXY_START_PORT < PROXY_START_PORT + PORT_RANGE_SIZE )); then
  echo "内外代理端口段各预留 600 个 TCP 端口，两个范围不能重叠。" >&2
  exit 1
fi
ADMIN_PORT="$(ask 'Web 管理后台后端端口（默认值：50100；仅公网 HTTP 模式会监听 0.0.0.0）' '50100')"
if ! [[ "$ADMIN_PORT" =~ ^[0-9]+$ ]] || (( ${#ADMIN_PORT} > 5 )); then
  echo "管理后台端口必须是 1024-65535 范围内的十进制整数。" >&2
  exit 1
fi
ADMIN_PORT=$((10#$ADMIN_PORT))
if (( ADMIN_PORT < 1024 || ADMIN_PORT > 65535 )); then
  echo "管理后台端口必须在 1024-65535。" >&2
  exit 1
fi
if (( ADMIN_PORT >= PROXY_START_PORT && ADMIN_PORT < PROXY_START_PORT + PORT_RANGE_SIZE )) || (( ADMIN_PORT >= EXTERNAL_PROXY_START_PORT && ADMIN_PORT < EXTERNAL_PROXY_START_PORT + PORT_RANGE_SIZE )); then
  echo "管理后台端口不能与内部或外部代理入口端口范围重叠。" >&2
  exit 1
fi

# TCP bind probes are conservative and happen before any installation changes.
# The admin probe uses all IPv4 interfaces so both public-direct and loopback modes are covered.
python3 - "$PROXY_START_PORT" "$EXTERNAL_PROXY_START_PORT" "$ADMIN_PORT" "$PORT_RANGE_SIZE" <<'PY'
import socket
import sys

starts = (int(sys.argv[1]), int(sys.argv[2]))
admin_port = int(sys.argv[3])
range_size = int(sys.argv[4])
for start in starts:
    for port in range(start, start + range_size):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.bind(("0.0.0.0", port))
        except OSError as exc:
            raise SystemExit(f"代理 TCP 端口 {port} 当前无法绑定：{exc}")
        finally:
            sock.close()

sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
try:
    sock.bind(("0.0.0.0", admin_port))
except OSError as exc:
    raise SystemExit(f"管理后台 TCP 端口 {admin_port} 当前无法绑定（按最严格的全接口方式预检）：{exc}")
finally:
    sock.close()
PY

rollback() {
  local rc=$?
  local rollback_failed=0

  # Run rollback exactly once for every unsuccessful exit, including explicit exit.
  # Ignore further signals while cleanup is in progress.
  trap - EXIT
  trap '' INT TERM
  set +e

  if [[ "$rc" -eq 0 ]]; then rc=1; fi

  echo "安装失败，开始回滚本安装器创建的文件……" >&2
  if [[ "$ADMIN_SERVICE_STARTED" -eq 1 ]]; then
    systemctl disable --now multiregion-proxy-admin.service || rollback_failed=1
  fi
  if [[ "$ADMIN_ACCESS_CONFIGURED" -eq 1 && -n "$ADMIN_ACCESS_RESULT" && -s "$ADMIN_ACCESS_RESULT" ]]; then
    python3 "$ROOT/bin/admin_access_setup.py" --rollback-result "$ADMIN_ACCESS_RESULT" || rollback_failed=1
  fi
  if [[ -n "$ADMIN_ACCESS_RESULT" && -f "$ADMIN_ACCESS_RESULT" ]]; then rm -f -- "$ADMIN_ACCESS_RESULT" || rollback_failed=1; fi
  if [[ -n "${SINGBOX_STAGE:-}" && -d "$SINGBOX_STAGE" ]]; then rm -rf -- "$SINGBOX_STAGE" || rollback_failed=1; fi
  if [[ -n "${GEOIP_STAGE:-}" && -d "$GEOIP_STAGE" ]]; then rm -rf -- "$GEOIP_STAGE" || rollback_failed=1; fi
  for file in "${CREATED_FILES[@]}"; do
    rm -f -- "$file" || rollback_failed=1
    if [[ -e "$file" || -L "$file" ]]; then rollback_failed=1; fi
  done
  if [[ "$PREFIX_CREATED" -eq 1 ]]; then
    rm -rf -- "$PREFIX" || rollback_failed=1
    if [[ -e "$PREFIX" || -L "$PREFIX" ]]; then rollback_failed=1; fi
  fi
  if [[ "$GATEWAY_DIR_CREATED" -eq 1 ]]; then
    rmdir "$GATEWAY_DIR" 2>/dev/null || rollback_failed=1
    if [[ -e "$GATEWAY_DIR" || -L "$GATEWAY_DIR" ]]; then rollback_failed=1; fi
  fi
  if [[ "$STATE_DIR_CREATED" -eq 1 ]]; then
    rmdir "$STATE_DIR" 2>/dev/null || rollback_failed=1
    if [[ -e "$STATE_DIR" || -L "$STATE_DIR" ]]; then rollback_failed=1; fi
  fi
  if [[ "$USER_CREATED" -eq 1 ]]; then
    userdel multiregion >/dev/null 2>&1 || rollback_failed=1
    if id multiregion >/dev/null 2>&1; then rollback_failed=1; fi
  fi
  if [[ "$GROUP_CREATED" -eq 1 ]]; then
    groupdel multiregion >/dev/null 2>&1 || rollback_failed=1
    if getent group multiregion >/dev/null 2>&1; then rollback_failed=1; fi
  fi
  if [[ "$SYSTEMD_RELOAD_NEEDED" -eq 1 ]]; then
    systemctl daemon-reload || rollback_failed=1
  fi

  if [[ "$rollback_failed" -eq 0 ]]; then
    echo "回滚核验通过：本次创建的文件、目录和账户已清理；仅回滚本次安装启用的管理后台及反向代理配置。" >&2
  else
    echo "严重警告：回滚核验未通过。请检查上方错误和残留对象；不会停止或重启与本项目无关的服务。" >&2
  fi
  exit "$rc"
}
# ERR does not cover explicit "exit" statements. EXIT does.
# Convert signals to exit statuses so the EXIT handler performs the same rollback.
trap 'exit 130' INT
trap 'exit 143' TERM
trap rollback EXIT

if [[ "$NEED_GROUP_CREATE" -eq 1 ]]; then
  groupadd --system multiregion
  GROUP_CREATED=1
fi
if [[ "$NEED_USER_CREATE" -eq 1 ]]; then
  useradd --system --gid multiregion --home-dir "$PREFIX" --no-create-home --shell /usr/sbin/nologin multiregion
  USER_CREATED=1
fi

if [[ ! -d "$STATE_DIR" ]]; then
  mkdir "$STATE_DIR"
  STATE_DIR_CREATED=1
  chown root:multiregion "$STATE_DIR"
  chmod 0750 "$STATE_DIR"
fi
if [[ ! -d "$GATEWAY_DIR" ]]; then
  mkdir "$GATEWAY_DIR"
  GATEWAY_DIR_CREATED=1
  chown root:multiregion "$GATEWAY_DIR"
  chmod 0750 "$GATEWAY_DIR"
fi

mkdir "$PREFIX"
PREFIX_CREATED=1
chown root:multiregion "$PREFIX"
chmod 0750 "$PREFIX"
install -d -o multiregion -g multiregion -m 0750 \
  "$PREFIX/app" "$PREFIX/data" "$PREFIX/data/tmp" "$PREFIX/config" \
  "$PREFIX/secrets" "$PREFIX/logs"

install -d -o root -g multiregion -m 0750 "$PREFIX/bin"

cp -a "$ROOT/app/." "$PREFIX/app/"
install -m 0644 "$ROOT/requirements.txt" "$PREFIX/requirements.txt"
install -o multiregion -g multiregion -m 0600 "$ROOT/data/nodes.txt.example" "$PREFIX/data/nodes.txt"

python3 -m venv "$PREFIX/venv"
"$PREFIX/venv/bin/pip" install --disable-pip-version-check -r "$PREFIX/requirements.txt"

# Install the latest stable official sing-box Linux release.
SINGBOX_STAGE="$(mktemp -d)"
SINGBOX_ARCH=""
case "$(uname -m)" in
  x86_64|amd64) SINGBOX_ARCH="amd64" ;;
  aarch64|arm64) SINGBOX_ARCH="arm64" ;;
  armv7l|armv7) SINGBOX_ARCH="armv7" ;;
  armv6l|armv6) SINGBOX_ARCH="armv6" ;;
  i386|i486|i586|i686) SINGBOX_ARCH="386" ;;
  riscv64) SINGBOX_ARCH="riscv64" ;;
  *) echo "不支持自动安装 sing-box 的 CPU 架构：$(uname -m)" >&2; exit 1 ;;
esac

echo
echo "正在准备 sing-box（官方最新稳定版）……"
SINGBOX_RELEASE_JSON="$SINGBOX_STAGE/release.json"
if ! curl --fail --location --silent --show-error --connect-timeout 10 --max-time 60 --retry 2 \
  "https://api.github.com/repos/SagerNet/sing-box/releases/latest" -o "$SINGBOX_RELEASE_JSON"; then
  echo "错误：无法获取 sing-box 官方最新稳定版信息。" >&2
  exit 1
fi
SINGBOX_VERSION="$(python3 - "$SINGBOX_RELEASE_JSON" <<'PY'
import json, re, sys
with open(sys.argv[1], encoding="utf-8") as f:
    release = json.load(f)
tag = str(release.get("tag_name", "")).strip()
version = tag[1:] if tag.startswith("v") else tag
if not re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}", version):
    raise SystemExit("sing-box GitHub Release 的版本标签无效。")
print(version)
PY
)"
SINGBOX_ARCHIVE="sing-box-${SINGBOX_VERSION}-linux-${SINGBOX_ARCH}.tar.gz"
SINGBOX_URL="https://github.com/SagerNet/sing-box/releases/download/v${SINGBOX_VERSION}/${SINGBOX_ARCHIVE}"
if ! curl --fail --location --silent --show-error --connect-timeout 10 --max-time 180 --retry 2 \
  "$SINGBOX_URL" -o "$SINGBOX_STAGE/$SINGBOX_ARCHIVE"; then
  echo "错误：下载 sing-box ${SINGBOX_VERSION}（linux-${SINGBOX_ARCH}）失败。" >&2
  exit 1
fi
mkdir "$SINGBOX_STAGE/extracted"
if ! tar -xzf "$SINGBOX_STAGE/$SINGBOX_ARCHIVE" -C "$SINGBOX_STAGE/extracted" --strip-components=1; then
  echo "错误：sing-box 压缩包解压失败。" >&2
  exit 1
fi
if [[ ! -f "$SINGBOX_STAGE/extracted/sing-box" || ! -x "$SINGBOX_STAGE/extracted/sing-box" ]]; then
  echo "错误：官方压缩包中没有可执行的 sing-box 文件。" >&2
  exit 1
fi
if ! "$SINGBOX_STAGE/extracted/sing-box" version >/dev/null 2>&1; then
  echo "错误：下载的 sing-box 无法在当前系统执行。" >&2
  exit 1
fi
install -o root -g multiregion -m 0755 "$SINGBOX_STAGE/extracted/sing-box" "$PREFIX/bin/sing-box"
if ! runuser -u multiregion -- "$PREFIX/bin/sing-box" version >/dev/null 2>&1; then
  echo "错误：multiregion 用户无法执行已安装的 sing-box。" >&2
  exit 1
fi
rm -rf -- "$SINGBOX_STAGE"
SINGBOX_STAGE=""
echo "sing-box 已安装：$PREFIX/bin/sing-box（版本：$SINGBOX_VERSION，架构：linux-$SINGBOX_ARCH）"

# Prefer the latest P3TERX GeoLite2 Region release. If GitHub is unavailable
# or the downloaded MMDB is invalid, use the copy bundled in data/.
GEOIP_TARGET="$PREFIX/data/GeoLite2-Country.mmdb"
GEOIP_BUNDLED="$ROOT/data/GeoLite2-Country.mmdb"
GEOIP_STAGE="$(mktemp -d)"
GEOIP_STAGE_FILE="$GEOIP_STAGE/GeoLite2-Country.mmdb"
GEOIP_SOURCE=""

validate_geoip_mmdb() {
  local candidate="$1"
  [[ -s "$candidate" ]] || return 1
  "$PREFIX/venv/bin/python" - "$candidate" <<'PY'
import sys
import maxminddb
reader = maxminddb.open_database(sys.argv[1])
reader.get("8.8.8.8")
reader.close()
PY
}

echo
echo "正在准备 GeoLite2 Region 数据库……"
if curl --fail --location --silent --show-error --connect-timeout 10 --max-time 120 --retry 2 \
  "https://github.com/P3TERX/GeoLite.mmdb/releases/latest/download/GeoLite2-Country.mmdb" \
  -o "$GEOIP_STAGE_FILE" && validate_geoip_mmdb "$GEOIP_STAGE_FILE"; then
  GEOIP_SOURCE="P3TERX 最新 Release"
else
  rm -f "$GEOIP_STAGE_FILE"
  if curl --fail --location --silent --show-error --connect-timeout 10 --max-time 120 --retry 1 \
    "https://raw.githubusercontent.com/P3TERX/GeoLite.mmdb/download/GeoLite2-Country.mmdb" \
    -o "$GEOIP_STAGE_FILE" && validate_geoip_mmdb "$GEOIP_STAGE_FILE"; then
    GEOIP_SOURCE="P3TERX download 分支"
  fi
fi

if [[ -z "$GEOIP_SOURCE" ]]; then
  if [[ -s "$GEOIP_BUNDLED" ]] && validate_geoip_mmdb "$GEOIP_BUNDLED"; then
    install -m 0640 "$GEOIP_BUNDLED" "$GEOIP_STAGE_FILE"
    GEOIP_SOURCE="项目内置备用数据库"
  else
    rm -rf -- "$GEOIP_STAGE"
    echo "错误：P3TERX 最新数据库不可用，项目内置备用数据库也不存在或无效。" >&2
    echo "请检查安装包是否包含 data/GeoLite2-Country.mmdb。" >&2
    exit 1
  fi
fi

install -o multiregion -g multiregion -m 0640 "$GEOIP_STAGE_FILE" "$GEOIP_TARGET"
rm -rf -- "$GEOIP_STAGE"
echo "GeoIP 数据库已安装：$GEOIP_TARGET（来源：$GEOIP_SOURCE）"

printf '{"internal_start_port": %s, "external_start_port": %s, "initial_mode": "%s"}\n' "$PROXY_START_PORT" "$EXTERNAL_PROXY_START_PORT" "$INITIAL_MODE" > "$PREFIX/config/endpoint-port-settings.json"
chown multiregion:multiregion "$PREFIX/config/endpoint-port-settings.json"
chmod 0640 "$PREFIX/config/endpoint-port-settings.json"

if [[ ! -e "$MODE_FILE" ]]; then
  CREATED_FILES+=("$MODE_FILE")
  printf '{"mode": "%s"}\n' "$INITIAL_MODE" > "$MODE_FILE"
  chown root:multiregion "$MODE_FILE"
  chmod 0640 "$MODE_FILE"
fi

runuser -u multiregion -- env \
  MULTIREGION_DATA_DIR="$PREFIX/data" \
  MULTIREGION_CONFIG_DIR="$PREFIX/config" \
  MULTIREGION_SECRETS_DIR="$PREFIX/secrets" \
  PYTHONPATH="$PREFIX/app" \
  "$PREFIX/venv/bin/python" -c 'import os; from pathlib import Path; from initialize_database import initialize_nodes_db, initialize_account_db; d=Path(os.environ["MULTIREGION_DATA_DIR"]); initialize_nodes_db(d / "nodes.db"); initialize_account_db(d / "account-gateway.db")'

CREATED_FILES+=("$HELPER")
install -o root -g root -m 0755 "$ROOT/bin/set_proxy_access_mode.py" "$HELPER"
CREATED_FILES+=("$GATEWAY_HELPER")
install -o root -g root -m 0755 "$ROOT/bin/manage_region_gateway.py" "$GATEWAY_HELPER"

CREATED_FILES+=("$SUDOERS_FILE")
cat > "$SUDOERS_FILE" <<EOF
multiregion ALL=(root) NOPASSWD: $HELPER internal, $HELPER public
multiregion ALL=(root) NOPASSWD: $GATEWAY_HELPER
EOF
chmod 0440 "$SUDOERS_FILE"
visudo -cf "$SUDOERS_FILE" >/dev/null

SYSTEMD_RELOAD_NEEDED=1
CREATED_FILES+=("$SINGBOX_UNIT")
install -m 0644 "$ROOT/systemd/singbox.service" "$SINGBOX_UNIT"
CREATED_FILES+=("$LEGACY_GATEWAY_UNIT")
install -m 0644 "$ROOT/systemd/account-gateway.service" "$LEGACY_GATEWAY_UNIT"
CREATED_FILES+=("$REGION_GATEWAY_UNIT")
install -m 0644 "$ROOT/systemd/multiregion-gateway@.service" "$REGION_GATEWAY_UNIT"
CREATED_FILES+=("$GATEWAY_TARGET_UNIT")
install -m 0644 "$ROOT/systemd/multiregion-gateway.target" "$GATEWAY_TARGET_UNIT"

chown -R multiregion:multiregion \
  "$PREFIX/app" "$PREFIX/data" "$PREFIX/config" "$PREFIX/secrets" "$PREFIX/logs"
chmod 0750 "$PREFIX/secrets"

if [[ ! -f "$PREFIX/secrets/admin-auth.json" ]]; then
  echo
  echo "现在设置 Web 管理员密码（至少 12 位）。"
  runuser -u multiregion -- env \
    MULTIREGION_DATA_DIR="$PREFIX/data" \
    MULTIREGION_CONFIG_DIR="$PREFIX/config" \
    MULTIREGION_SECRETS_DIR="$PREFIX/secrets" \
    "$PREFIX/venv/bin/python" "$PREFIX/app/web_admin_multiregion_v3_credentials.py" --init-admin
fi

echo
echo "现在配置 Web 管理后台的访问方式、HTTPS 证书和自动续期。"
ADMIN_ACCESS_RESULT="$(mktemp)"
ADMIN_ACCESS_CONFIGURED=1
python3 "$ROOT/bin/admin_access_setup.py" --admin-port "$ADMIN_PORT" --proxy-start-port "$PROXY_START_PORT" --external-proxy-start-port "$EXTERNAL_PROXY_START_PORT" --result-file "$ADMIN_ACCESS_RESULT"
ADMIN_BIND="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["bind"])' "$ADMIN_ACCESS_RESULT")"
ADMIN_HTTPS="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["https"])' "$ADMIN_ACCESS_RESULT")"
ADMIN_TRUST_PROXY="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["trust_proxy"])' "$ADMIN_ACCESS_RESULT")"
ADMIN_PUBLIC_URL="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["public_url"])' "$ADMIN_ACCESS_RESULT")"
ADMIN_RENEWAL_MODE="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["renewal_mode"])' "$ADMIN_ACCESS_RESULT")"

SYSTEMD_RELOAD_NEEDED=1
CREATED_FILES+=("$ADMIN_UNIT")
sed -e "s/__ADMIN_PORT__/$ADMIN_PORT/g" \
  -e "s/__ADMIN_BIND__/$ADMIN_BIND/g" \
  -e "s/__ADMIN_HTTPS__/$ADMIN_HTTPS/g" \
  -e "s/__TRUST_PROXY_HEADERS__/$ADMIN_TRUST_PROXY/g" \
  "$ROOT/systemd/proxy-admin.service" > "$ADMIN_UNIT"
chmod 0644 "$ADMIN_UNIT"

# Register the unit, then start only the Web admin selected by the operator.
SYSTEMD_RELOAD_NEEDED=1
systemctl daemon-reload
ADMIN_SERVICE_STARTED=1
systemctl enable --now multiregion-proxy-admin.service

if [[ "$ADMIN_HTTPS" == "1" ]]; then
  ADMIN_PROXY_PORT="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["proxy_port"])' "$ADMIN_ACCESS_RESULT")"
  ADMIN_HOST="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["host"])' "$ADMIN_ACCESS_RESULT")"
  CONNECT_HOST="$ADMIN_HOST"
  if [[ "$CONNECT_HOST" == *:* ]]; then CONNECT_HOST="[$CONNECT_HOST]"; fi
  ADMIN_HEALTH_URL="${ADMIN_PUBLIC_URL%/}/healthz"
  ADMIN_READY=0
  for attempt in $(seq 1 24); do
    if curl --fail --silent --show-error --max-time 10 \
      --connect-to "$CONNECT_HOST:$ADMIN_PROXY_PORT:127.0.0.1:$ADMIN_PROXY_PORT" \
      "$ADMIN_HEALTH_URL" >/dev/null; then
      ADMIN_READY=1
      break
    fi
    sleep 5
  done
  if [[ "$ADMIN_READY" -ne 1 ]]; then
    echo "HTTPS 反向代理健康检查失败，安装器将回滚本次管理后台配置。" >&2
    exit 1
  fi
else
  if ! curl --fail --silent --show-error --max-time 10 "http://127.0.0.1:$ADMIN_PORT/healthz" >/dev/null; then
    echo "Web 管理后台本机健康检查失败，安装器将回滚。" >&2
    exit 1
  fi
fi

# Installation completed successfully; disable failure cleanup.
SYSTEMD_RELOAD_NEEDED=0
trap - EXIT INT TERM
if [[ -n "$ADMIN_ACCESS_RESULT" && -f "$ADMIN_ACCESS_RESULT" ]]; then rm -f -- "$ADMIN_ACCESS_RESULT"; fi

echo
echo "安装文件已部署。"
echo "应用目录：$PREFIX"
echo "内部代理入口起始端口：$PROXY_START_PORT"
echo "外部代理入口起始端口：$EXTERNAL_PROXY_START_PORT"
echo "内部代理入口范围：$PROXY_START_PORT-$((PROXY_START_PORT + PORT_RANGE_SIZE - 1))"
echo "外部代理入口范围：$EXTERNAL_PROXY_START_PORT-$((EXTERNAL_PROXY_START_PORT + PORT_RANGE_SIZE - 1))"
echo "每组代理入口预留端口数：$PORT_RANGE_SIZE"
echo "首次一键启动地区代理时默认启用：$INITIAL_MODE"
echo "Web 管理后台监听地址：$ADMIN_BIND:$ADMIN_PORT"
echo "管理后台访问地址：$ADMIN_PUBLIC_URL"
if [[ "$ADMIN_HTTPS" == "1" ]]; then
  echo "HTTPS 已配置。"
  case "$ADMIN_RENEWAL_MODE" in
    caddy) echo "证书由 Caddy 自动管理并自动续期。" ;;
    certbot) echo "证书由 Certbot 自动管理；续期定时器已启用，续期成功后会 reload 所选反向代理。" ;;
    external) echo "复用了现有证书；续期仍由原签发/管理工具负责，请确认原续期任务有效。" ;;
  esac
  echo "请确认云厂商安全组及系统防火墙已放行 HTTPS 对外端口。"
  echo "若证书使用 HTTP-01 验证/续期，还必须放行公网 TCP 80；Caddy 也可能使用 TCP 443 的 TLS-ALPN 验证。"
else
  if [[ "$ADMIN_BIND" == "0.0.0.0" ]]; then
    echo "警告：当前为公网 HTTP 明文连接，密码和会话 Cookie 不加密。"
    echo "请仅临时使用，并尽快切换到 HTTPS。"
  else
    echo "后台仅允许本机访问；远程访问请使用 SSH 隧道："
    echo "  ssh -N -L $ADMIN_PORT:127.0.0.1:$ADMIN_PORT <VPS用户>@<VPS地址>"
    echo "然后打开：http://127.0.0.1:$ADMIN_PORT/"
  fi
fi
echo "安装器已启用并启动 Web 管理后台；其他代理服务仍未启动。"
echo
echo "sing-box、旧版账号网关及各地区 gateway 均未启动；生成并检查配置后再单独启动。"
echo "注意：本安装器只支持首次安装；检测到现有应用目录或目标系统文件时会拒绝覆盖。"