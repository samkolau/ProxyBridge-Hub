#!/usr/bin/env bash
set -Eeuo pipefail

REPO="samkolau/ProxyBridge-Hub"
BRANCH="main"
PREFIX="/opt/multiregion-proxy"
ADMIN_SERVICE="multiregion-proxy-admin.service"
HELPER="/usr/local/sbin/multiregion-manage-region-gateway"
SUDOERS="/etc/sudoers.d/multiregion-proxy-access"
APP_USER="multiregion"
APP_GROUP="multiregion"
REGION_GATEWAY_UNIT="/etc/systemd/system/multiregion-gateway@.service"

if [[ "$(id -u)" -ne 0 ]]; then
    echo "请使用 sudo bash 执行此升级脚本。" >&2
    exit 1
fi

for command in curl python3 systemctl visudo install iptables; do
    command -v "$command" >/dev/null 2>&1 || {
        echo "缺少必要命令：$command" >&2
        exit 1
    }
done

[[ -d "$PREFIX/app" && -d "$PREFIX/config" && -f "$PREFIX/venv/bin/python" ]] || {
    echo "没有找到现有项目目录或 Python 虚拟环境：$PREFIX；为避免误装，已停止。" >&2
    exit 1
}
[[ -x "$HELPER" && -f "$SUDOERS" && -f "$REGION_GATEWAY_UNIT" ]] || {
    echo "没有找到现有地区网关控制程序、systemd 模板或 sudoers 文件；为避免覆盖未知安装，已停止。" >&2
    exit 1
}
id "$APP_USER" >/dev/null 2>&1 || {
    echo "项目运行用户不存在：$APP_USER" >&2
    exit 1
}

REV="$(curl -fsSL "https://api.github.com/repos/$REPO/commits/$BRANCH" | python3 -c 'import json,sys; print(json.load(sys.stdin)["sha"])')"
[[ "$REV" =~ ^[0-9a-f]{40}$ ]] || {
    echo "无法确定 GitHub 分支版本，停止升级。" >&2
    exit 1
}
BASE_URL="https://raw.githubusercontent.com/$REPO/$REV"
TMP="$(mktemp -d /tmp/multiregion-upgrade.XXXXXX)"
STAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP="$PREFIX/backups/upgrade-$STAMP"
mkdir -p "$BACKUP"
chmod 0700 "$BACKUP"

FILES=(
    "app/web_admin_multiregion_v3_credentials.py"
    "app/singbox_link_parser_multiregion.py"
    "app/docker_bridge.py"
    "bin/manage_region_gateway.py"
    "systemd/multiregion-gateway@.service"
)
DESTS=(
    "$PREFIX/app/web_admin_multiregion_v3_credentials.py"
    "$PREFIX/app/singbox_link_parser_multiregion.py"
    "$PREFIX/app/docker_bridge.py"
    "$HELPER"
    "$REGION_GATEWAY_UNIT"
)
MODES=("0640" "0640" "0640" "0755" "0644")
OWNERS=("$APP_USER:$APP_GROUP" "$APP_USER:$APP_GROUP" "$APP_USER:$APP_GROUP" "root:root" "root:root")
INSTALLED=0
SUDOERS_INSTALLED=0
COMMITTED=0

rollback() {
    local status=$?
    if [[ "$COMMITTED" -eq 0 && "$INSTALLED" -gt 0 ]]; then
        echo "升级未完成，正在恢复原文件……" >&2
        local i
        for ((i=0; i<INSTALLED; i++)); do
            if [[ -f "$BACKUP/${i}.bak" ]]; then
                cp -a "$BACKUP/${i}.bak" "${DESTS[$i]}"
            else
                rm -f "${DESTS[$i]}"
            fi
        done
        if [[ "$SUDOERS_INSTALLED" -eq 1 ]]; then
            cp -a "$BACKUP/sudoers.bak" "$SUDOERS"
        fi
        # Re-read the restored unit file without restarting any gateway.
        systemctl daemon-reload || true
        systemctl restart "$ADMIN_SERVICE" || true
        echo "已恢复升级前文件。备份位置：$BACKUP" >&2
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap rollback EXIT

for i in "${!FILES[@]}"; do
    curl -fsSL "$BASE_URL/${FILES[$i]}" -o "$TMP/${i}.new"
    test -s "$TMP/${i}.new"
    if [[ -e "${DESTS[$i]}" ]]; then
        cp -a "${DESTS[$i]}" "$BACKUP/${i}.bak"
    fi
done
cp -a "$SUDOERS" "$BACKUP/sudoers.bak"

python3 - "$TMP" <<'PY'
import ast
import pathlib
import sys
root = pathlib.Path(sys.argv[1])
for name in ("0.new", "1.new", "2.new", "3.new"):
    ast.parse((root / name).read_text(encoding="utf-8"), filename=name)
unit = (root / "4.new").read_text(encoding="utf-8")
assert "Wants=network-online.target multiregion-singbox.service docker.service" in unit
assert "Requisite=multiregion-singbox.service" not in unit
assert "After=network-online.target multiregion-singbox.service docker.service" in unit
assert "firewall-sync-region %i" in unit
assert "firewall-remove-region %i" in unit
assert "Requires=multiregion-singbox.service" not in unit
print("Python 语法和地区网关 systemd 依赖检查通过。")
PY

for i in "${!FILES[@]}"; do
    install -o "${OWNERS[$i]%:*}" -g "${OWNERS[$i]#*:}" -m "${MODES[$i]}" "$TMP/${i}.new" "${DESTS[$i]}"
    INSTALLED=$((INSTALLED + 1))
done

# Apply the new dependency graph for future service operations only.
# daemon-reload does not restart running gateway or sing-box processes.
systemctl daemon-reload

if ! grep -Fq "$HELPER activate-region [A-Z][A-Z]" "$SUDOERS"; then
    cp "$SUDOERS" "$TMP/sudoers.new"
    printf '%s\n' "multiregion ALL=(root) NOPASSWD: $HELPER activate-region [A-Z][A-Z]" >> "$TMP/sudoers.new"
    chmod 0440 "$TMP/sudoers.new"
    visudo -cf "$TMP/sudoers.new" >/dev/null
    install -o root -g root -m 0440 "$TMP/sudoers.new" "$SUDOERS"
    SUDOERS_INSTALLED=1
else
    visudo -cf "$SUDOERS" >/dev/null
fi

# The upstream-change handler invokes this exact command through sudo -n.
# Add the narrowly scoped region argument rule without widening helper access.
if ! grep -Fq "$HELPER refresh-region [A-Z][A-Z]" "$SUDOERS"; then
    cp "$SUDOERS" "$TMP/sudoers.new"
    printf '%s\n' "multiregion ALL=(root) NOPASSWD: $HELPER refresh-region [A-Z][A-Z]" >> "$TMP/sudoers.new"
    chmod 0440 "$TMP/sudoers.new"
    visudo -cf "$TMP/sudoers.new" >/dev/null
    install -o root -g root -m 0440 "$TMP/sudoers.new" "$SUDOERS"
    SUDOERS_INSTALLED=1
else
    visudo -cf "$SUDOERS" >/dev/null
fi

systemctl restart "$ADMIN_SERVICE"
systemctl is-active --quiet "$ADMIN_SERVICE"
# The installed systemd unit's ExecStartPost performs the configured local /healthz check.
# Avoid assuming a fixed admin port: it is configurable at first installation.

COMMITTED=1
echo
echo "升级成功。"
echo "GitHub commit: $REV"
echo "备份位置：$BACKUP"
echo "已更新：管理后台、节点配置解析器、Docker 网桥检测模块、地区网关控制程序、自动防火墙管理及地区网关 systemd 模板。"
echo "已执行 systemctl daemon-reload，仅重新加载服务定义，没有重启地区网关或共享 sing-box。"
echo "已校验一键启动所需 sudoers 权限，并由 systemd 自动恢复/清理代理入口防火墙规则。"
echo "仅重启了 $ADMIN_SERVICE。"
echo "旧版账号网关、共享 sing-box 和所有其他生产服务均未在升级阶段停止或重启。"
echo "首次点击地区详情页“一键启动此地区代理”时，才会迁移旧版统一网关。"
