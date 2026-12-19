#!/usr/bin/env python3
"""Root-owned controller for one isolated region gateway instance."""
from __future__ import annotations

import argparse
import grp
import ipaddress
import json
import os
from pathlib import Path
import socket
import shutil
import shlex
import re
import stat
import pwd
import subprocess
import sys
import tempfile
import time

PREFIX = Path("/opt/multiregion-proxy")
DB_PATH = PREFIX / "data" / "nodes.db"
CONFIG_DIR = PREFIX / "config"
AGGREGATE_CONFIG = CONFIG_DIR / "gateway-endpoints.json"
GATEWAY_DIR = Path("/var/lib/multiregion-proxy/gateways")
MODE_FILE = Path("/var/lib/multiregion-proxy/access-mode.json")
SERVICE_PREFIX = "multiregion-gateway@"
PUBLIC_HOST = "0.0.0.0"
APP_PYTHON = PREFIX / "venv" / "bin" / "python"
APP_SCRIPT = PREFIX / "app" / "singbox_link_parser_multiregion.py"
DATA_DIR = PREFIX / "data"
SECRETS_DIR = PREFIX / "secrets"
REPORT_FILE = CONFIG_DIR / "entrypoints-report.json"
SINGBOX_CONFIG = CONFIG_DIR / "sing-box-region-entrypoints.json"
CREDENTIALS_FILE = SECRETS_DIR / "singbox-internal-credentials.txt"

APP_DIR = PREFIX / "app"
if not APP_DIR.is_dir():
    APP_DIR = Path(__file__).resolve().parents[1] / "app"
sys.path.insert(0, str(APP_DIR))
from docker_bridge import detect_internal_host



def normalize_region(value: str) -> str:
    code = str(value).upper()
    if len(code) != 2 or not code.isascii() or not code.isalpha():
        raise ValueError("地区代码必须是两个英文字母")
    return code


def hosts_overlap(a: str, b: str) -> bool:
    """Whether two IPv4 TCP listeners on the same port overlap."""
    a = str(a or "127.0.0.1")
    b = str(b or "127.0.0.1")
    if a == b or a == "0.0.0.0" or b == "0.0.0.0":
        return True
    try:
        return ipaddress.ip_address(a) == ipaddress.ip_address(b)
    except ValueError:
        return False


def validate_endpoint_conflicts(rows: list[dict], listen_host: str | None = None) -> None:
    """Validate TCP collisions across both independent listener ranges."""
    active = []
    for row in rows:
        code = normalize_region(row.get("region_code", ""))
        protocol = row.get("protocol")
        if protocol not in ("socks5", "http"):
            raise ValueError(f"{code} 的入口协议无效")
        if "internal_enabled" in row:
            listeners = []
            if row.get("internal_enabled"):
                listeners.append(("internal", detect_internal_host(), row.get("internal_port")))
            if row.get("external_enabled"):
                listeners.append(("external", PUBLIC_HOST, row.get("external_port")))
        else:
            listeners = [("legacy", listen_host or detect_internal_host(), row.get("listen_port"))] if row.get("enabled") else []
        for mode, host, raw_port in listeners:
            port = int(raw_port or 0)
            if not 1 <= port <= 65535:
                raise ValueError(f"{code}/{protocol}/{mode} 的启用入口端口无效")
            for other in active:
                if port == other["port"] and hosts_overlap(host, other["host"]):
                    raise ValueError(
                        f"端口冲突：{code}/{protocol}/{mode} 与 "
                        f"{other['region']}/{other['protocol']}/{other['mode']} "
                        f"都占用 {host}:{port}"
                    )
            active.append({
                "region": code, "protocol": protocol,
                "mode": mode, "port": port, "host": host,
            })



def read_app_json(path: Path, *, missing_ok: bool = False):
    """Read an application-owned JSON file without following symlinks."""
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except FileNotFoundError:
        if missing_ok:
            return None
        raise
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise RuntimeError(f"应用配置不是普通文件，拒绝读取：{path}")
        if info.st_uid != pwd.getpwnam("multiregion").pw_uid:
            raise RuntimeError(f"应用配置所有者异常，拒绝读取：{path}")
        if info.st_size > 16 * 1024 * 1024:
            raise RuntimeError(f"应用配置文件过大，拒绝读取：{path}")
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            fd = -1
            data = handle.read(16 * 1024 * 1024 + 1)
        if len(data) > 16 * 1024 * 1024:
            raise RuntimeError(f"应用配置文件过大，拒绝读取：{path}")
        return json.loads(data)
    finally:
        if fd >= 0:
            os.close(fd)


def load_mode() -> str:
    try:
        mode = json.loads(MODE_FILE.read_text(encoding="utf-8")).get("mode", "internal")
    except (OSError, ValueError, TypeError):
        mode = "internal"
    if mode not in ("internal", "public"):
        raise ValueError("访问模式配置无效")
    return mode


def load_endpoint_rows() -> list[dict]:
    output = checked_app("gateway-db", "list-endpoints")
    try:
        rows = json.loads(output.splitlines()[-1])
    except (ValueError, IndexError, TypeError) as exc:
        raise RuntimeError("应用程序返回的入口数据库数据无效") from exc
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise RuntimeError("应用程序返回的入口数据库数据格式无效")
    return rows


def validate_gateway_directory() -> None:
    group_id = grp.getgrnam("multiregion").gr_gid
    for directory in (GATEWAY_DIR.parent, GATEWAY_DIR):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise RuntimeError(f"地区网关配置路径不是普通目录：{directory}")
        if info.st_uid != 0 or info.st_gid != group_id or stat.S_IMODE(info.st_mode) != 0o750:
            raise RuntimeError(f"地区网关配置目录权限异常，要求 root:multiregion 0750：{directory}")


def atomic_json(path: Path, value: dict) -> None:
    validate_gateway_directory()
    if path.parent != GATEWAY_DIR:
        raise RuntimeError("拒绝写入地区网关配置目录以外的路径")
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(value, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp_name, 0o640)
        os.chown(temp_name, -1, grp.getgrnam("multiregion").gr_gid)
        os.replace(temp_name, path)
    finally:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass


FIREWALL_CHAIN = "MULTIREGION-PROXY"
FIREWALL_CONFIG = Path("/etc/multiregion-proxy/firewall.json")
FIREWALL_BACKENDS = ("iptables", "ufw", "manual", "none")


def is_project_iptables_rule(line: str) -> bool:
    """Return whether an iptables -S rule carries a project-owned MRP comment."""
    try:
        tokens = shlex.split(line)
    except ValueError:
        return False
    return any(
        tokens[index] == "--comment" and tokens[index + 1].startswith("MRP:")
        for index in range(len(tokens) - 1)
    )


def load_firewall_config() -> dict:
    if not FIREWALL_CONFIG.exists():
        return {"internal": "iptables", "external": "iptables"}
    info = FIREWALL_CONFIG.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o022:
        raise RuntimeError("防火墙配置必须是 root 所有的普通文件，且不可被组/其他用户写入")
    try:
        config = json.loads(FIREWALL_CONFIG.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"无法读取防火墙配置：{exc}") from exc
    if not isinstance(config, dict):
        raise RuntimeError("防火墙配置格式无效")
    result = {}
    for scope in ("internal", "external"):
        backend = config.get(scope, "iptables")
        if backend not in FIREWALL_BACKENDS:
            raise RuntimeError(f"{scope} 防火墙后端无效：{backend}")
        result[scope] = backend
    return result


def _ufw_checked(*args: str) -> subprocess.CompletedProcess:
    binary = shutil.which("ufw") or "/usr/sbin/ufw"
    result = subprocess.run([binary, *args], text=True, capture_output=True, timeout=30, check=False)
    if result.returncode:
        detail = (result.stderr or result.stdout or "ufw 执行失败").strip()
        raise RuntimeError(f"ufw {' '.join(args)} 失败：{detail}")
    return result


def _sync_ufw_rules(rules: list[list[str]]) -> None:
    status = _ufw_checked("status", "numbered").stdout
    numbers = []
    for line in status.splitlines():
        if "MRP:" not in line:
            continue
        match = re.match(r"^\[\s*(\d+)\]", line.strip())
        if match:
            numbers.append(int(match.group(1)))
    for number in sorted(numbers, reverse=True):
        _ufw_checked("--force", "delete", str(number))
    for rule in rules:
        if "-i" in rule:
            iface = rule[rule.index("-i") + 1]
            source = rule[rule.index("-s") + 1]
            dest = rule[rule.index("-d") + 1]
            port = rule[rule.index("--dport") + 1]
            comment = rule[rule.index("--comment") + 1]
            _ufw_checked("allow", "in", "on", iface, "from", source, "to", dest,
                         "port", port, "proto", "tcp", "comment", comment)
        else:
            port = rule[rule.index("--dport") + 1]
            comment = rule[rule.index("--comment") + 1]
            _ufw_checked("allow", port + "/tcp", "comment", comment)


def run_iptables(*args: str) -> subprocess.CompletedProcess:
    """Run an IPv4 filter-table iptables command with the xtables lock."""
    binary = shutil.which("iptables") or "/usr/sbin/iptables"
    try:
        return subprocess.run(
            [binary, "-w", "-t", "filter", *args],
            text=True, capture_output=True, timeout=20, check=False,
        )
    except FileNotFoundError:
        return subprocess.CompletedProcess([binary, *args], 127, "", "iptables 未安装")


def detect_internal_network() -> dict:
    """Return the selected Docker bridge interface, address and connected subnet."""
    address = detect_internal_host()
    result = subprocess.run(
        ["ip", "-j", "-4", "addr", "show", "type", "bridge"],
        check=True, capture_output=True, text=True, timeout=5,
    )
    try:
        interfaces = json.loads(result.stdout or "[]")
    except json.JSONDecodeError as exc:
        raise RuntimeError("Docker 网桥地址信息不是有效 JSON") from exc
    for interface in interfaces:
        for item in interface.get("addr_info", []):
            if item.get("family") != "inet" or item.get("local") != address:
                continue
            prefix = int(item.get("prefixlen", 0))
            network = ipaddress.ip_network(f"{address}/{prefix}", strict=False)
            return {
                "interface": str(interface.get("ifname") or ""),
                "address": address,
                "network": str(network),
            }
    raise RuntimeError(f"无法找到内部代理监听地址 {address} 对应的 Docker 网桥和子网")


def build_firewall_rules(rows: list[dict], active_regions: set[str]) -> list[list[str]]:
    """Build narrowly scoped INPUT accept rules for active internal/public listeners."""
    rules = []
    internal_network = None
    for row in rows:
        code = normalize_region(row.get("region_code", ""))
        if code not in active_regions:
            continue
        protocol = str(row.get("protocol", "")).lower()
        if protocol not in ("socks5", "http"):
            raise ValueError(f"{code} 的防火墙入口协议无效")
        if row.get("internal_enabled"):
            port = int(row.get("internal_port") or 0)
            if not 1 <= port <= 65535:
                raise ValueError(f"{code}/{protocol}/internal 防火墙端口无效")
            if internal_network is None:
                internal_network = detect_internal_network()
            interface = internal_network["interface"]
            if not interface or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", interface):
                raise RuntimeError("检测到的 Docker 网桥接口名称无效")
            comment = f"MRP:{code}:{protocol}:internal:{port}"
            rules.append([
                "-i", interface,
                "-s", internal_network["network"],
                "-d", internal_network["address"],
                "-p", "tcp", "--dport", str(port),
                "-m", "comment", "--comment", comment,
                "-j", "ACCEPT",
            ])
        if row.get("external_enabled"):
            port = int(row.get("external_port") or 0)
            if not 1 <= port <= 65535:
                raise ValueError(f"{code}/{protocol}/external 防火墙端口无效")
            comment = f"MRP:{code}:{protocol}:external:{port}"
            rules.append([
                "-p", "tcp", "--dport", str(port),
                "-m", "comment", "--comment", comment,
                "-j", "ACCEPT",
            ])
    return rules


def _iptables_checked(*args: str) -> None:
    result = run_iptables(*args)
    if result.returncode:
        detail = (result.stderr or result.stdout or "iptables 执行失败").strip()
        raise RuntimeError(f"iptables {' '.join(args)} 失败：{detail}")


def sync_firewall(include_regions=(), exclude_regions=()) -> None:
    """Reconcile independently selected internal/external firewall backends."""
    included = {normalize_region(code) for code in include_regions}
    excluded = {normalize_region(code) for code in exclude_regions}
    rows = load_endpoint_rows()
    codes = sorted({normalize_region(row.get("region_code", "")) for row in rows if row.get("region_code")})
    active = set()
    for code in codes:
        if code in excluded:
            continue
        if code in included or run_systemctl(
            "is-active", "--quiet", f"{SERVICE_PREFIX}{code}.service"
        ).returncode == 0:
            active.add(code)

    config = load_firewall_config()
    # Do not even inspect Docker bridge addressing for scopes delegated to the
    # cloud console or intentionally left unmanaged.
    rule_rows = [
        dict(row,
             internal_enabled=bool(row.get("internal_enabled")) and config["internal"] in ("iptables", "ufw"),
             external_enabled=bool(row.get("external_enabled")) and config["external"] in ("iptables", "ufw"))
        for row in rows
    ]
    all_rules = build_firewall_rules(rule_rows, active)
    def scope_of(rule):
        return "internal" if "-i" in rule else "external"
    iptables_rules = [r for r in all_rules if config[scope_of(r)] == "iptables"]
    ufw_rules = [r for r in all_rules if config[scope_of(r)] == "ufw"]

    ufw_available = shutil.which("ufw") is not None or Path("/usr/sbin/ufw").exists()
    ufw_active = False
    if ufw_available:
        ufw_active = "inactive" not in _ufw_checked("status").stdout.lower()
    if "ufw" in config.values() and not ufw_available:
        raise RuntimeError("配置选择了 UFW，但系统未安装 ufw")
    if "ufw" in config.values() and not ufw_active:
        raise RuntimeError("配置选择了 UFW，但 UFW 当前未启用；拒绝静默跳过")
    if ufw_active and "iptables" in config.values():
        raise RuntimeError("检测到 UFW 正在运行，不能同时使用原生 iptables 后端；请统一选择 UFW 或停用 UFW 后使用 iptables")
    if ufw_available:
        _sync_ufw_rules(ufw_rules)

    if "iptables" in config.values():
        created = run_iptables("-N", FIREWALL_CHAIN)
        if created.returncode:
            existing = run_iptables("-S", FIREWALL_CHAIN)
            if existing.returncode:
                detail = (created.stderr or created.stdout or "无法创建专用防火墙链").strip()
                raise RuntimeError(f"创建代理防火墙链失败：{detail}")
            foreign_rules = [
                line for line in (existing.stdout or "").splitlines()
                if line.startswith(f"-A {FIREWALL_CHAIN} ") and not is_project_iptables_rule(line)
            ]
            if foreign_rules:
                raise RuntimeError(f"防火墙链 {FIREWALL_CHAIN} 已存在非本项目规则，拒绝清空或覆盖")
        while run_iptables("-C", "INPUT", "-j", FIREWALL_CHAIN).returncode == 0:
            _iptables_checked("-D", "INPUT", "-j", FIREWALL_CHAIN)
        _iptables_checked("-I", "INPUT", "1", "-j", FIREWALL_CHAIN)
        _iptables_checked("-F", FIREWALL_CHAIN)
        for rule in iptables_rules:
            _iptables_checked("-A", FIREWALL_CHAIN, *rule)
        for rule in iptables_rules:
            if run_iptables("-C", FIREWALL_CHAIN, *rule).returncode:
                raise RuntimeError("代理 iptables 规则写入后复核失败")
    else:
        existing = run_iptables("-S", FIREWALL_CHAIN)
        if existing.returncode == 0:
            foreign_rules = [
                line for line in (existing.stdout or "").splitlines()
                if line.startswith(f"-A {FIREWALL_CHAIN} ") and not is_project_iptables_rule(line)
            ]
            if foreign_rules:
                raise RuntimeError(f"防火墙链 {FIREWALL_CHAIN} 含有非本项目规则，拒绝清理")
            while run_iptables("-C", "INPUT", "-j", FIREWALL_CHAIN).returncode == 0:
                _iptables_checked("-D", "INPUT", "-j", FIREWALL_CHAIN)
            _iptables_checked("-F", FIREWALL_CHAIN)
            _iptables_checked("-X", FIREWALL_CHAIN)

    print(f"代理入口防火墙已同步：活动地区 {len(active)} 个；内部={config['internal']}，外部={config['external']}；iptables {len(iptables_rules)} 条，UFW {len(ufw_rules)} 条。manual/none 不修改宿主机防火墙。")


def firewall_sync_region(region: str) -> None:
    """Called as root by systemd immediately before a region gateway starts."""
    sync_firewall(include_regions={normalize_region(region)})


def firewall_remove_region(region: str) -> None:
    """Called as root by systemd after a region gateway stops or fails."""
    sync_firewall(exclude_regions={normalize_region(region)})


def run_systemctl(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["/usr/bin/systemctl", *args],
        text=True, capture_output=True, timeout=45,
    )



def run_as_app(*args: str, timeout: int = 180) -> subprocess.CompletedProcess:
    """Run the project CLI with the unprivileged application account."""
    env = {
        **os.environ,
        "MULTIREGION_DATA_DIR": str(DATA_DIR),
        "MULTIREGION_CONFIG_DIR": str(CONFIG_DIR),
        "MULTIREGION_SECRETS_DIR": str(SECRETS_DIR),
        "PYTHONIOENCODING": "utf-8",
    }
    return subprocess.run(
        ["/usr/sbin/runuser", "-u", "multiregion", "--",
         "/usr/bin/env", *[f"{key}={value}" for key, value in env.items()
                          if key.startswith("MULTIREGION_") or key == "PYTHONIOENCODING"],
         str(APP_PYTHON), str(APP_SCRIPT), "--db", str(DB_PATH), *map(str, args)],
        text=True, capture_output=True, timeout=timeout, check=False,
    )


def checked_app(*args: str, timeout: int = 180) -> str:
    result = run_as_app(*args, timeout=timeout)
    output = "\n".join(part.strip() for part in (result.stdout, result.stderr) if part.strip())
    if result.returncode:
        raise RuntimeError(output or f"项目命令执行失败：{args[0] if args else ''}")
    return output


def generate_global_config() -> None:
    """Regenerate sing-box and region gateway config from the live DB."""
    mode = load_mode()
    listen_host = PUBLIC_HOST if mode == "public" else detect_internal_host()
    output = checked_app(
        "entrypoints",
        "--output", SINGBOX_CONFIG,
        "--report", REPORT_FILE,
        "--credentials", CREDENTIALS_FILE,
        "--gateway-config", AGGREGATE_CONFIG,
        "--internal-port-start", "24000",
        "--api-port", "29090",
        "--listen", listen_host,
    )
    check = subprocess.run(
        ["/usr/sbin/runuser", "-u", "multiregion", "--",
         str(PREFIX / "bin" / "sing-box"), "check", "-c", str(SINGBOX_CONFIG)],
        text=True, capture_output=True, timeout=30, check=False,
    )
    if check.returncode:
        raise RuntimeError((check.stderr or check.stdout or "sing-box 配置校验失败").strip())
    print(output)


def migrate_legacy_gateway() -> None:
    """One-time, explicitly authorized migration from the old shared gateway."""
    service = "multiregion-account-gateway.service"
    active = run_systemctl("is-active", "--quiet", service).returncode == 0
    enabled = run_systemctl("is-enabled", "--quiet", service).returncode == 0
    if active:
        result = run_systemctl("stop", service)
        if result.returncode:
            raise RuntimeError((result.stderr or result.stdout or "旧版账号网关停止失败").strip())
    if enabled:
        result = run_systemctl("disable", service)
        if result.returncode:
            raise RuntimeError((result.stderr or result.stdout or "旧版账号网关取消开机启动失败").strip())
    if run_systemctl("is-active", "--quiet", service).returncode == 0:
        raise RuntimeError("旧版账号网关停止后仍处于 active 状态")
    print("旧版全地区账号网关已停止并禁用；后续由独立地区网关接管。")


def activate_region(region: str) -> None:
    """Provision and start one region if it has at least one valid upstream profile."""
    code = normalize_region(region)
    checked_app("gateway-db", "validate-region", code)

    migrate_legacy_gateway()
    print(checked_app("endpoint", "init"))
    service = f"{SERVICE_PREFIX}{code}.service"
    service_was_enabled = run_systemctl("is-enabled", "--quiet", service).returncode == 0
    if not service_was_enabled:
        settings_path = CONFIG_DIR / "endpoint-port-settings.json"
        try:
            settings = read_app_json(settings_path, missing_ok=True) or {}
            initial_mode = settings.get("initial_mode", "internal")
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            initial_mode = "internal"
        if initial_mode not in ("internal", "public"):
            initial_mode = "internal"
        checked_app("gateway-db", "activate-region", code, initial_mode)

    checked_app("gateway-db", "validate-ports", code)
    generate_global_config()
    singbox_active = run_systemctl(
        "is-active", "--quiet", "multiregion-singbox.service"
    ).returncode == 0
    if singbox_active:
        result = run_systemctl("restart", "multiregion-singbox.service")
    else:
        result = run_systemctl("enable", "multiregion-singbox.service")
        if result.returncode:
            raise RuntimeError((result.stderr or result.stdout or "共享 sing-box 开机启用失败").strip())
        result = run_systemctl("start", "multiregion-singbox.service")
    if result.returncode:
        raise RuntimeError((result.stderr or result.stdout or "共享 sing-box 启动/重启失败").strip())
    if run_systemctl("is-active", "--quiet", "multiregion-singbox.service").returncode:
        raise RuntimeError("共享 sing-box 启动后未处于 active 状态")
    sync_all()
    region_config = json.loads((GATEWAY_DIR / f"{code}.json").read_text(encoding="utf-8"))
    verify_region_listeners(code, region_config.get("endpoints", []))
    firewall_sync_region(code)
    print(f"{code} 已启动：多上游出口、内外双入口与防火墙规则通过检查。")


def probe_new_ports(endpoints: list[dict], previous: dict | None) -> None:
    # Skip only an unchanged binding already owned by this region's old gateway.
    old_bindings = {
        (str(item.get("listen_host", "")), int(item.get("listen_port", 0)))
        for item in (previous or {}).get("endpoints", [])
    }
    for item in endpoints:
        host = str(item["listen_host"])
        port = int(item["listen_port"])
        if (host, port) in old_bindings:
            continue
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.bind((host, port))
        except OSError as exc:
            raise RuntimeError(
                f"代理端口 {host}:{port} 无法绑定，可能已被其他服务占用：{exc}"
            ) from exc
        finally:
            sock.close()


def verify_region_listeners(region: str, endpoints: list[dict]) -> None:
    """Wait for newly started gateway sockets before declaring activation failed."""
    code = normalize_region(region)
    service = f"{SERVICE_PREFIX}{code}.service"
    active = run_systemctl("is-active", "--quiet", service).returncode == 0
    if not endpoints:
        if active:
            raise RuntimeError(f"{code} 没有启用入口，但地区网关仍处于 active 状态")
        return
    if not active:
        raise RuntimeError(f"{code} 配置有启用入口，但地区网关未处于 active 状态")

    # systemctl start for Type=simple returns once the process is spawned,
    # not necessarily after its TCP listeners have finished binding.
    # Retry briefly to avoid rolling back a healthy gateway during startup.
    for endpoint in endpoints:
        host = str(endpoint["listen_host"])
        port = int(endpoint["listen_port"])
        connect_host = "127.0.0.1" if host == "0.0.0.0" else host
        deadline = time.monotonic() + 8.0
        last_error: OSError | None = None
        while time.monotonic() < deadline:
            if run_systemctl("is-active", "--quiet", service).returncode != 0:
                raise RuntimeError(f"{code} 网关在监听检查期间退出")
            try:
                with socket.create_connection((connect_host, port), timeout=1):
                    last_error = None
                    break
            except OSError as exc:
                last_error = exc
                time.sleep(0.1)
        if last_error is not None:
            raise RuntimeError(
                f"{code} 网关虽已 active，但 {host}:{port} 等待 8 秒后仍未能建立 TCP 连接：{last_error}"
            ) from last_error


def restore_region_service_state(
    region: str, was_active: bool, was_enabled: bool, previous_endpoints: list[dict]
) -> None:
    code = normalize_region(region)
    service = f"{SERVICE_PREFIX}{code}.service"

    def checked(*args: str, fallback: str) -> None:
        result = run_systemctl(*args)
        if result.returncode:
            detail = (result.stderr or result.stdout or fallback).strip()
            raise RuntimeError(detail)

    active = run_systemctl("is-active", "--quiet", service).returncode == 0
    if was_active:
        if active:
            checked("restart", service, fallback=f"{code} 原服务恢复重启失败")
        else:
            checked("start", service, fallback=f"{code} 原服务恢复启动失败")
    elif active:
        checked("stop", service, fallback=f"{code} 回滚后停止新服务失败")

    enabled = run_systemctl("is-enabled", "--quiet", service).returncode == 0
    if was_enabled and not enabled:
        checked("enable", service, fallback=f"{code} 恢复开机启动状态失败")
    elif not was_enabled and enabled:
        checked("disable", service, fallback=f"{code} 恢复禁用状态失败")

    final_active = run_systemctl("is-active", "--quiet", service).returncode == 0
    final_enabled = run_systemctl("is-enabled", "--quiet", service).returncode == 0
    if final_active != was_active:
        raise RuntimeError(f"{code} 网关 active 状态未恢复到变更前状态")
    if final_enabled != was_enabled:
        raise RuntimeError(f"{code} 网关 enabled 状态未恢复到变更前状态")
    if was_active and previous_endpoints:
        verify_region_listeners(code, previous_endpoints)



def apply_endpoint_transaction(
    region: str, protocol: str, action: str, value: int | None = None,
    access_mode: str = "internal",
) -> None:
    """Transactionally update one internal or external listener for one region."""
    code = normalize_region(region)
    if protocol not in ("socks5", "http"):
        raise ValueError("协议只能是 socks5 或 http")
    if access_mode not in ("internal", "public"):
        raise ValueError("入口模式只能是 internal 或 public")
    if action not in ("set", "enable", "disable"):
        raise ValueError("入口操作无效")
    if action == "set" and (value is None or not 1 <= int(value) <= 65535):
        raise ValueError("端口范围必须是 1-65535")

    service = f"{SERVICE_PREFIX}{code}.service"
    service_was_active = run_systemctl("is-active", "--quiet", service).returncode == 0
    service_was_enabled = run_systemctl("is-enabled", "--quiet", service).returncode == 0
    snapshot_output = checked_app(
        "gateway-db", "endpoint-apply", code, protocol, access_mode, action,
        *([str(int(value))] if action == "set" else []),
    )
    try:
        snapshot = json.loads(snapshot_output.splitlines()[-1])
    except (ValueError, IndexError, TypeError) as exc:
        raise RuntimeError("应用程序未返回有效的数据库回滚快照") from exc
    if snapshot.get("region") != code or snapshot.get("protocol") != protocol:
        raise RuntimeError("应用程序返回的数据库回滚快照与本次操作不匹配")
    try:
        aggregate = None
        candidate_config = {"endpoints": []}
        aggregate = read_app_json(AGGREGATE_CONFIG, missing_ok=True)
        if aggregate is not None:
            candidate_rows = load_endpoint_rows()
            validate_endpoint_conflicts(candidate_rows)
            candidate_config = build_region_config(code, aggregate, candidate_rows, load_mode())
            path = GATEWAY_DIR / f"{code}.json"
            previous_config = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None
            probe_new_ports(candidate_config["endpoints"], previous_config if service_was_active else None)
    
    
        sync_region(code)
        if aggregate is not None:
            path = GATEWAY_DIR / f"{code}.json"
            if not path.is_file():
                raise RuntimeError(f"{code} 地区网关配置文件未生成")
            expected = (json.dumps(candidate_config, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            if path.read_bytes() != expected:
                raise RuntimeError(f"{code} 地区网关配置与数据库变更不一致")
            singbox_active = run_systemctl("is-active", "--quiet", "multiregion-singbox.service").returncode == 0
            expected_active = bool(candidate_config["endpoints"]) and (service_was_active or singbox_active)
            expected_enabled = bool(candidate_config["endpoints"]) and (
                service_was_enabled or (not service_was_active and singbox_active)
            )
            actual_active = run_systemctl("is-active", "--quiet", service).returncode == 0
            actual_enabled = run_systemctl("is-enabled", "--quiet", service).returncode == 0
            if actual_active != expected_active:
                raise RuntimeError(f"{code} 网关 active 状态与目标状态不一致")
            if actual_enabled != expected_enabled:
                raise RuntimeError(f"{code} 网关 enabled 状态与目标状态不一致")
            if singbox_active:
                verify_region_listeners(code, candidate_config["endpoints"])
        print(f"{code} {access_mode} {protocol} 入口操作 {action} 已完成并通过配置/服务检查。")
    except Exception as apply_error:
        rollback_errors = []
        database_restored = False
        try:
            rollback_output = checked_app(
                "gateway-db", "endpoint-rollback",
                json.dumps(snapshot, ensure_ascii=False, separators=(",", ":")),
            )
            database_restored = "数据库回滚完成并通过复核" in rollback_output
            if not database_restored:
                raise RuntimeError("应用程序未确认数据库回滚")

        except Exception as exc:
            rollback_errors.append(f"数据库回滚失败：{exc}")

        restored_config = None
        if database_restored:
            try:
                sync_region(code)
            except Exception as exc:
                rollback_errors.append(f"地区配置重新同步失败：{exc}")
            if aggregate is not None:
                try:
                    restored_rows = load_endpoint_rows()
                    restored_config = build_region_config(code, aggregate, restored_rows, load_mode())
                    path = GATEWAY_DIR / f"{code}.json"
                    expected = (json.dumps(restored_config, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
                    if not path.is_file() or path.read_bytes() != expected:
                        raise RuntimeError("恢复后的地区配置与数据库内容不一致")
                except Exception as exc:
                    rollback_errors.append(f"地区配置回滚核验失败：{exc}")
            try:
                restore_region_service_state(
                    code, service_was_active, service_was_enabled,
                    (restored_config or {}).get("endpoints", []),
                )
            except Exception as exc:
                rollback_errors.append(f"地区网关服务回滚失败：{exc}")

        if rollback_errors:
            raise RuntimeError(
                f"入口应用失败：{apply_error}；回滚未能完全确认：" + "；".join(rollback_errors)
            ) from apply_error
        raise RuntimeError(
            f"入口应用失败；数据库、地区配置和该国服务状态已恢复并复核：{apply_error}"
        ) from apply_error


def build_region_config(region: str, aggregate: dict, rows: list[dict], mode: str) -> dict:
    code = normalize_region(region)
    region_rows = [row for row in rows if str(row.get("region_code", "")).upper() == code]
    upstream = aggregate.get("upstreams", {}).get(code)
    if not isinstance(upstream, dict):
        return {"region_code": code, "endpoints": [], "upstreams": {}}

    endpoints = []
    for row in region_rows:
        protocol = row.get("protocol")
        if protocol not in ("socks5", "http"):
            raise ValueError(f"{code} 存在不支持的入口协议：{protocol}")
        if "internal_enabled" in row:
            if row.get("internal_enabled"):
                port = int(row.get("internal_port") or 0)
                if not 1 <= port <= 65535:
                    raise ValueError(f"{code}/{protocol}/internal 启用入口端口无效")
                endpoints.append({
                    "region_code": code, "protocol": protocol,
                    "access_mode": "internal", "listen_host": detect_internal_host(),
                    "listen_port": port,
                })
            if row.get("external_enabled"):
                port = int(row.get("external_port") or 0)
                if not 1 <= port <= 65535:
                    raise ValueError(f"{code}/{protocol}/external 启用入口端口无效")
                endpoints.append({
                    "region_code": code, "protocol": protocol,
                    "access_mode": "public", "listen_host": PUBLIC_HOST,
                    "listen_port": port,
                })
        elif row.get("enabled"):
            port = int(row.get("listen_port") or 0)
            if not 1 <= port <= 65535:
                raise ValueError(f"{code}/{protocol} 启用入口端口无效")
            endpoints.append({
                "region_code": code, "protocol": protocol,
                "listen_host": PUBLIC_HOST if mode == "public" else detect_internal_host(),
                "listen_port": port,
            })
    endpoints.sort(key=lambda item: (item["listen_port"], item["protocol"], item.get("access_mode", "")))
    return {"region_code": code, "endpoints": endpoints, "upstreams": {code: upstream}}


def sync_region(region: str) -> None:
    code = normalize_region(region)
    legacy_active = run_systemctl(
        "is-active", "--quiet", "multiregion-account-gateway.service"
    ).returncode == 0
    if legacy_active:
        raise RuntimeError(
            "检测到旧版全地区网关 multiregion-account-gateway.service 仍在运行。"
            "请先安排停机窗口执行旧版服务迁移，再同步地区网关配置。"
        )
    aggregate = read_app_json(AGGREGATE_CONFIG, missing_ok=True)
    if aggregate is None:
        print(f"{code} 尚未生成全地区代理配置；仅保存入口数据库，不启动网关。")
        return

    rows = load_endpoint_rows()
    mode = load_mode()
    host = PUBLIC_HOST if mode == "public" else detect_internal_host()
    validate_endpoint_conflicts(rows)
    updated = build_region_config(code, aggregate, rows, mode)

    path = GATEWAY_DIR / f"{code}.json"
    previous_bytes = path.read_bytes() if path.exists() else None
    previous = json.loads(previous_bytes.decode("utf-8")) if previous_bytes else None
    previous_endpoints = (previous or {}).get("endpoints", [])
    endpoints = updated["endpoints"]
    new_bytes = (json.dumps(updated, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    service = f"{SERVICE_PREFIX}{code}.service"
    was_active = run_systemctl("is-active", "--quiet", service).returncode == 0
    was_enabled = run_systemctl("is-enabled", "--quiet", service).returncode == 0
    singbox_active = run_systemctl(
        "is-active", "--quiet", "multiregion-singbox.service"
    ).returncode == 0

    def checked(*args: str, fallback: str) -> None:
        result = run_systemctl(*args)
        if result.returncode:
            detail = (result.stderr or result.stdout or fallback).strip()
            raise RuntimeError(detail)

    if previous_bytes == new_bytes:
        if not endpoints:
            if was_active:
                checked("stop", service, fallback=f"{code} 网关停止失败")
            if was_enabled:
                checked("disable", service, fallback=f"{code} 网关取消开机启动失败")
            if run_systemctl("is-active", "--quiet", service).returncode == 0:
                raise RuntimeError(f"{code} 网关执行 stop 后仍处于 active 状态")
        elif singbox_active and not was_active:
            if not was_enabled:
                checked("enable", service, fallback=f"{code} 网关启用失败")
            checked("start", service, fallback=f"{code} 网关启动失败")
            verify_region_listeners(code, endpoints)
        elif was_active:
            verify_region_listeners(code, endpoints)
        print(f"{code} 配置没有变化；该国网关状态检查通过。")
        return

    probe_new_ports(endpoints, previous if was_active else None)
    try:
        atomic_json(path, updated)
        if not endpoints:
            if was_active:
                checked("stop", service, fallback=f"{code} 网关停止失败")
            if was_enabled:
                checked("disable", service, fallback=f"{code} 网关取消开机启动失败")
            if run_systemctl("is-active", "--quiet", service).returncode == 0:
                raise RuntimeError(f"{code} 网关执行 stop 后仍处于 active 状态")
            print(f"{code} 没有启用的外部入口；该国网关已停止。")
            return

        if not was_active and not singbox_active:
            print(f"{code} 配置已更新；共享 sing-box 尚未运行，地区网关保持停止状态。")
            return

        if was_active:
            checked("restart", service, fallback=f"{code} 网关重启失败")
        else:
            if not was_enabled:
                checked("enable", service, fallback=f"{code} 网关启用失败")
            checked("start", service, fallback=f"{code} 网关启动失败")
        verify_region_listeners(code, endpoints)
        print(f"{code} 地区网关已按新入口配置更新，监听检查通过。")
    except Exception as apply_error:
        rollback_errors = []
        try:
            if previous_bytes is None:
                path.unlink(missing_ok=True)
                if path.exists():
                    raise RuntimeError("新建的地区配置文件未能删除")
            else:
                atomic_json(path, previous)
                if path.read_bytes() != previous_bytes:
                    raise RuntimeError("恢复后的地区配置文件内容校验不一致")
        except Exception as exc:
            rollback_errors.append(f"地区配置回滚失败：{exc}")

        try:
            currently_active = run_systemctl(
                "is-active", "--quiet", service
            ).returncode == 0
            currently_enabled = run_systemctl(
                "is-enabled", "--quiet", service
            ).returncode == 0
            if was_active:
                if currently_active:
                    checked("restart", service, fallback=f"{code} 旧配置网关重启失败")
                else:
                    checked("start", service, fallback=f"{code} 旧配置网关恢复启动失败")
                if previous_endpoints:
                    verify_region_listeners(code, previous_endpoints)
            else:
                if currently_active:
                    checked("stop", service, fallback=f"{code} 回滚时停止新网关失败")
                if was_enabled and not currently_enabled:
                    checked("enable", service, fallback=f"{code} 恢复开机启动状态失败")
                elif not was_enabled and currently_enabled:
                    checked("disable", service, fallback=f"{code} 恢复禁用状态失败")
            final_active = run_systemctl(
                "is-active", "--quiet", service
            ).returncode == 0
            final_enabled = run_systemctl(
                "is-enabled", "--quiet", service
            ).returncode == 0
            if final_active != was_active:
                raise RuntimeError("网关 active 状态与变更前不一致")
            if final_enabled != was_enabled:
                raise RuntimeError("网关 enabled 状态与变更前不一致")
        except Exception as exc:
            rollback_errors.append(f"地区网关服务回滚失败：{exc}")

        if rollback_errors:
            raise RuntimeError(
                f"{code} 网关应用失败：{apply_error}；回滚未能完全确认："
                + "；".join(rollback_errors)
            ) from apply_error
        raise RuntimeError(
            f"{code} 网关应用失败；地区配置和服务状态已恢复：{apply_error}"
        ) from apply_error


def sync_all() -> None:
    codes = sorted({
        str(row.get("region_code", "")).upper()
        for row in load_endpoint_rows()
        if row.get("region_code")
    })
    errors = []
    for code in codes:
        try:
            sync_region(code)
        except Exception as exc:
            errors.append(f"{code}: {exc}")
    if errors:
        raise RuntimeError("；".join(errors))
    print(f"已同步全部 {len(codes)} 个地区的独立网关配置。")


def refresh_region(region: str) -> None:
    """Refresh shared sing-box config and synchronize only the changed region."""
    code = normalize_region(region)
    generate_global_config()
    legacy_active = run_systemctl(
        "is-active", "--quiet", "multiregion-account-gateway.service"
    ).returncode == 0
    if legacy_active:
        print("全局配置已自动更新；旧版统一网关仍在运行，未擅自中断它。点击地区详情页“一键启动”时才执行迁移。")
        return
    active = run_systemctl("is-active", "--quiet", "multiregion-singbox.service").returncode == 0
    if active:
        result = run_systemctl("restart", "multiregion-singbox.service")
        if result.returncode or run_systemctl("is-active", "--quiet", "multiregion-singbox.service").returncode:
            raise RuntimeError((result.stderr or result.stdout or "共享 sing-box 重启失败").strip())
    sync_region(code)
    print(f"全局配置已自动刷新；仅同步了本次变更的 {code} 地区网关。")


def refresh_all() -> None:
    generate_global_config()
    legacy_active = run_systemctl(
        "is-active", "--quiet", "multiregion-account-gateway.service"
    ).returncode == 0
    if legacy_active:
        print("全局配置已自动更新；旧版统一网关仍在运行，未擅自中断它。点击地区详情页“一键启动”时才执行迁移。")
        return
    active = run_systemctl("is-active", "--quiet", "multiregion-singbox.service").returncode == 0
    if active:
        result = run_systemctl("restart", "multiregion-singbox.service")
        if result.returncode or run_systemctl("is-active", "--quiet", "multiregion-singbox.service").returncode:
            raise RuntimeError((result.stderr or result.stdout or "共享 sing-box 重启失败").strip())
        sync_all()
        print("全局配置已自动刷新；共享 sing-box 已重载，各地区网关已核验。")
        return
    sync_all()
    print("共享 sing-box 当前未运行；全局配置已自动更新，未擅自启动代理服务。")


def main() -> int:
    if os.geteuid() != 0:
        print("此命令必须通过受限 sudo 规则以 root 运行。", file=sys.stderr)
        return 2
    try:
        validate_gateway_directory()
    except Exception as exc:
        print(f"地区网关配置目录安全检查失败：{exc}", file=sys.stderr)
        return 1
    parser = argparse.ArgumentParser(description="Manage isolated region gateway instances")
    sub = parser.add_subparsers(dest="command", required=True)
    sync = sub.add_parser("sync-region")
    sync.add_argument("region")
    activate = sub.add_parser("activate-region")
    activate.add_argument("region")
    endpoint_set = sub.add_parser("endpoint-set")
    endpoint_set.add_argument("region")
    endpoint_set.add_argument("protocol", choices=("socks5", "http"))
    endpoint_set.add_argument("mode", choices=("internal", "public"))
    endpoint_set.add_argument("port", type=int)
    endpoint_state = sub.add_parser("endpoint-state")
    endpoint_state.add_argument("region")
    endpoint_state.add_argument("protocol", choices=("socks5", "http"))
    endpoint_state.add_argument("mode", choices=("internal", "public"))
    endpoint_state.add_argument("action", choices=("enable", "disable"))
    sub.add_parser("sync-all")
    sub.add_parser("refresh-all")
    refresh = sub.add_parser("refresh-region")
    refresh.add_argument("region")
    firewall_sync = sub.add_parser("firewall-sync-region")
    firewall_sync.add_argument("region")
    firewall_remove = sub.add_parser("firewall-remove-region")
    firewall_remove.add_argument("region")
    args = parser.parse_args()
    try:
        if args.command == "sync-region":
            sync_region(args.region)
        elif args.command == "activate-region":
            activate_region(args.region)
        elif args.command == "endpoint-set":
            apply_endpoint_transaction(args.region, args.protocol, "set", args.port, args.mode)
        elif args.command == "endpoint-state":
            apply_endpoint_transaction(args.region, args.protocol, args.action, access_mode=args.mode)
        elif args.command == "sync-all":
            sync_all()
        elif args.command == "refresh-all":
            refresh_all()
        elif args.command == "refresh-region":
            refresh_region(args.region)
        elif args.command == "firewall-sync-region":
            firewall_sync_region(args.region)
        elif args.command == "firewall-remove-region":
            firewall_remove_region(args.region)
        return 0
    except Exception as exc:
        print(f"地区网关更新失败：{exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
