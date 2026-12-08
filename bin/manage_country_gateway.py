#!/usr/bin/env python3
"""Root-owned controller for one isolated country gateway instance."""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
from pathlib import Path
import grp
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time

PREFIX = Path("/opt/multicountry-proxy")
DB_PATH = PREFIX / "data" / "nodes.db"
CONFIG_DIR = PREFIX / "config"
AGGREGATE_CONFIG = CONFIG_DIR / "gateway-endpoints.json"
GATEWAY_DIR = CONFIG_DIR / "gateways"
MODE_FILE = Path("/var/lib/multicountry-proxy/access-mode.json")
SERVICE_PREFIX = "multicountry-gateway@"
INTERNAL_HOST = "172.17.0.1"
PUBLIC_HOST = "0.0.0.0"
APP_PYTHON = PREFIX / "venv" / "bin" / "python"
APP_SCRIPT = PREFIX / "app" / "singbox_link_parser_multicountry.py"
DATA_DIR = PREFIX / "data"
SECRETS_DIR = PREFIX / "secrets"
REPORT_FILE = CONFIG_DIR / "entrypoints-report.json"
SINGBOX_CONFIG = CONFIG_DIR / "sing-box-country-entrypoints.json"
CREDENTIALS_FILE = SECRETS_DIR / "singbox-internal-credentials.txt"


def normalize_country(value: str) -> str:
    code = str(value).upper()
    if len(code) != 2 or not code.isascii() or not code.isalpha():
        raise ValueError("国家代码必须是两个英文字母")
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
        code = normalize_country(row.get("country_code", ""))
        protocol = row.get("protocol")
        if protocol not in ("socks5", "http"):
            raise ValueError(f"{code} 的入口协议无效")
        if "internal_enabled" in row:
            listeners = []
            if row.get("internal_enabled"):
                listeners.append(("internal", INTERNAL_HOST, row.get("internal_port")))
            if row.get("external_enabled"):
                listeners.append(("external", PUBLIC_HOST, row.get("external_port")))
        else:
            listeners = [("legacy", listen_host or INTERNAL_HOST, row.get("listen_port"))] if row.get("enabled") else []
        for mode, host, raw_port in listeners:
            port = int(raw_port or 0)
            if not 1 <= port <= 65535:
                raise ValueError(f"{code}/{protocol}/{mode} 的启用入口端口无效")
            for other in active:
                if port == other["port"] and hosts_overlap(host, other["host"]):
                    raise ValueError(
                        f"端口冲突：{code}/{protocol}/{mode} 与 "
                        f"{other['country']}/{other['protocol']}/{other['mode']} "
                        f"都占用 {host}:{port}"
                    )
            active.append({
                "country": code, "protocol": protocol,
                "mode": mode, "port": port, "host": host,
            })


def load_mode() -> str:
    try:
        mode = json.loads(MODE_FILE.read_text(encoding="utf-8")).get("mode", "internal")
    except (OSError, ValueError, TypeError):
        mode = "internal"
    if mode not in ("internal", "public"):
        raise ValueError("访问模式配置无效")
    return mode


def load_endpoint_rows() -> list[dict]:
    if not DB_PATH.is_file():
        raise FileNotFoundError(f"节点数据库不存在：{DB_PATH}")
    uri = DB_PATH.as_uri() + "?mode=ro"
    with sqlite3.connect(uri, uri=True) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("""
            SELECT UPPER(g.country_code) AS country_code,
                   e.protocol, e.enabled, e.listen_host, e.listen_port,
                   e.internal_enabled, e.internal_port,
                   e.external_enabled, e.external_port
            FROM proxy_endpoints e
            JOIN country_groups g ON g.id=e.group_id
            ORDER BY UPPER(g.country_code), e.protocol
        """).fetchall()
    return [dict(row) for row in rows]


def atomic_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(value, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp_name, 0o640)
        os.chown(temp_name, -1, grp.getgrnam("multicountry").gr_gid)
        os.replace(temp_name, path)
    finally:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass


def run_systemctl(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["/usr/bin/systemctl", *args],
        text=True, capture_output=True, timeout=45,
    )



def run_as_app(*args: str, timeout: int = 180) -> subprocess.CompletedProcess:
    """Run the project CLI with the unprivileged application account."""
    env = {
        **os.environ,
        "MULTICOUNTRY_DATA_DIR": str(DATA_DIR),
        "MULTICOUNTRY_CONFIG_DIR": str(CONFIG_DIR),
        "MULTICOUNTRY_SECRETS_DIR": str(SECRETS_DIR),
        "PYTHONIOENCODING": "utf-8",
    }
    return subprocess.run(
        ["/usr/sbin/runuser", "-u", "multicountry", "--",
         "/usr/bin/env", *[f"{key}={value}" for key, value in env.items()
                          if key.startswith("MULTICOUNTRY_") or key == "PYTHONIOENCODING"],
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
    """Regenerate sing-box and country gateway config from the live DB."""
    mode = load_mode()
    listen_host = PUBLIC_HOST if mode == "public" else INTERNAL_HOST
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
    os.chmod(SINGBOX_CONFIG, 0o640)
    os.chown(SINGBOX_CONFIG, -1, grp.getgrnam("multicountry").gr_gid)
    os.chmod(AGGREGATE_CONFIG, 0o640)
    os.chown(AGGREGATE_CONFIG, -1, grp.getgrnam("multicountry").gr_gid)
    os.chmod(CREDENTIALS_FILE, 0o600)
    os.chown(CREDENTIALS_FILE, -1, grp.getgrnam("multicountry").gr_gid)
    os.chmod(REPORT_FILE, 0o640)
    os.chown(REPORT_FILE, -1, grp.getgrnam("multicountry").gr_gid)
    check = subprocess.run(
        [str(PREFIX / "bin" / "sing-box"), "check", "-c", str(SINGBOX_CONFIG)],
        text=True, capture_output=True, timeout=30, check=False,
    )
    if check.returncode:
        raise RuntimeError((check.stderr or check.stdout or "sing-box 配置校验失败").strip())
    print(output)


def migrate_legacy_gateway() -> None:
    """One-time, explicitly authorized migration from the old shared gateway."""
    service = "multicountry-account-gateway.service"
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
    print("旧版全国家账号网关已停止并禁用；后续由独立国家网关接管。")


def activate_country(country: str) -> None:
    """Provision and start one country if it has at least one valid upstream profile."""
    code = normalize_country(country)
    with sqlite3.connect(DB_PATH) as conn:
        tables = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )}
        if "upstream_profiles" in tables:
            valid_profiles = conn.execute("""
                SELECT COUNT(*)
                FROM upstream_profiles p
                JOIN country_groups g ON g.id=p.group_id
                JOIN nodes n ON n.id=p.node_id
                WHERE UPPER(g.country_code)=? AND p.enabled=1
                  AND n.status='active' AND n.enabled=1
                  AND n.exit_ip IS NOT NULL AND n.exit_ip!=''
                  AND n.country_code IS NOT NULL
                  AND UPPER(n.country_code)=UPPER(g.country_code)
                  AND n.group_id=g.id
            """, (code,)).fetchone()[0]
            if not valid_profiles:
                raise RuntimeError(f"{code} 没有检测成功且出口国家匹配的启用上游方案，请先在国家详情页添加或修复上游。")
        else:
            selected = conn.execute("""
                SELECT n.id, n.status, n.enabled, n.exit_ip, UPPER(n.country_code),
                       UPPER(g.country_code)
                FROM country_selections s
                JOIN nodes n ON n.id=s.node_id
                JOIN country_groups g ON g.id=s.group_id
                WHERE UPPER(g.country_code)=?
            """, (code,)).fetchone()
            if not selected:
                raise RuntimeError(f"{code} 尚未选择可用出口节点。")
            if selected[1] != "active" or not selected[2] or not selected[3] or selected[4] != selected[5]:
                raise RuntimeError(f"{code} 当前出口节点不可用或出口国家不匹配，请重新选择节点。")

    migrate_legacy_gateway()
    print(checked_app("endpoint", "init"))
    service = f"{SERVICE_PREFIX}{code}.service"
    service_was_enabled = run_systemctl("is-enabled", "--quiet", service).returncode == 0
    if not service_was_enabled:
        settings_path = CONFIG_DIR / "endpoint-port-settings.json"
        try:
            settings = json.loads(settings_path.read_text(encoding="utf-8"))
            initial_mode = settings.get("initial_mode", "internal")
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            initial_mode = "internal"
        if initial_mode not in ("internal", "public"):
            initial_mode = "internal"
        with sqlite3.connect(DB_PATH, timeout=15) as init_conn:
            init_conn.execute("BEGIN IMMEDIATE")
            if initial_mode == "internal":
                init_conn.execute("""
                    UPDATE proxy_endpoints
                    SET internal_enabled=1, enabled=1, listen_host='172.17.0.1'
                    WHERE group_id=(SELECT id FROM country_groups WHERE UPPER(country_code)=?)
                      AND internal_enabled=0 AND external_enabled=0
                """, (code,))
            else:
                init_conn.execute("""
                    UPDATE proxy_endpoints
                    SET external_enabled=1, enabled=0
                    WHERE group_id=(SELECT id FROM country_groups WHERE UPPER(country_code)=?)
                      AND internal_enabled=0 AND external_enabled=0
                """, (code,))
            init_conn.commit()
    with sqlite3.connect(DB_PATH, timeout=15) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("BEGIN IMMEDIATE")
        rows = conn.execute("""
            SELECT e.id, e.internal_port, e.external_port
            FROM proxy_endpoints e
            JOIN country_groups g ON g.id=e.group_id
            WHERE UPPER(g.country_code)=?
        """, (code,)).fetchall()
        if len(rows) != 2 or any(not row["internal_port"] or not row["external_port"] for row in rows):
            raise RuntimeError(f"{code} 的内部/外部 SOCKS5 / HTTP 入口端口未能完整分配。")
        conn.commit()

    generate_global_config()
    singbox_active = run_systemctl(
        "is-active", "--quiet", "multicountry-singbox.service"
    ).returncode == 0
    if singbox_active:
        result = run_systemctl("restart", "multicountry-singbox.service")
    else:
        result = run_systemctl("enable", "multicountry-singbox.service")
        if result.returncode:
            raise RuntimeError((result.stderr or result.stdout or "共享 sing-box 开机启用失败").strip())
        result = run_systemctl("start", "multicountry-singbox.service")
    if result.returncode:
        raise RuntimeError((result.stderr or result.stdout or "共享 sing-box 启动/重启失败").strip())
    if run_systemctl("is-active", "--quiet", "multicountry-singbox.service").returncode:
        raise RuntimeError("共享 sing-box 启动后未处于 active 状态")
    sync_all()
    country_config = json.loads((GATEWAY_DIR / f"{code}.json").read_text(encoding="utf-8"))
    verify_country_listeners(code, country_config.get("endpoints", []))
    print(f"{code} 已启动：多上游出口与内外双入口配置通过检查。")


def probe_new_ports(endpoints: list[dict], previous: dict | None) -> None:
    # Skip only an unchanged binding already owned by this country's old gateway.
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


def verify_country_listeners(country: str, endpoints: list[dict]) -> None:
    """Wait for newly started gateway sockets before declaring activation failed."""
    code = normalize_country(country)
    service = f"{SERVICE_PREFIX}{code}.service"
    active = run_systemctl("is-active", "--quiet", service).returncode == 0
    if not endpoints:
        if active:
            raise RuntimeError(f"{code} 没有启用入口，但国家网关仍处于 active 状态")
        return
    if not active:
        raise RuntimeError(f"{code} 配置有启用入口，但国家网关未处于 active 状态")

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


def restore_country_service_state(
    country: str, was_active: bool, was_enabled: bool, previous_endpoints: list[dict]
) -> None:
    code = normalize_country(country)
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
        verify_country_listeners(code, previous_endpoints)


def endpoint_rows_from_connection(conn: sqlite3.Connection) -> list[dict]:
    conn.row_factory = sqlite3.Row
    rows = conn.execute("""
        SELECT UPPER(g.country_code) AS country_code,
               e.protocol, e.enabled, e.listen_host, e.listen_port,
               e.internal_enabled, e.internal_port,
               e.external_enabled, e.external_port
        FROM proxy_endpoints e
        JOIN country_groups g ON g.id=e.group_id
        ORDER BY UPPER(g.country_code), e.protocol
    """).fetchall()
    return [dict(row) for row in rows]


def apply_endpoint_transaction(
    country: str, protocol: str, action: str, value: int | None = None,
    access_mode: str = "internal",
) -> None:
    """Transactionally update one internal or external listener for one country."""
    code = normalize_country(country)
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
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    old_row = None
    old_values = None
    aggregate = None
    candidate_config = {"endpoints": []}
    port_column = "internal_port" if access_mode == "internal" else "external_port"
    enabled_column = "internal_enabled" if access_mode == "internal" else "external_enabled"
    try:
        conn.execute("BEGIN IMMEDIATE")
        old_row = conn.execute("""
            SELECT e.id, e.enabled, e.listen_host, e.listen_port,
                   e.internal_enabled, e.internal_port,
                   e.external_enabled, e.external_port
            FROM proxy_endpoints e
            JOIN country_groups g ON g.id=e.group_id
            WHERE UPPER(g.country_code)=? AND e.protocol=?
        """, (code, protocol)).fetchone()
        if old_row is None:
            raise RuntimeError(f"{code} 的 {protocol} 入口不存在，请先初始化入口")
        old_values = {key: old_row[key] for key in (
            "enabled", "listen_host", "listen_port",
            "internal_enabled", "internal_port", "external_enabled", "external_port",
        )}

        if action == "set":
            if access_mode == "internal":
                conn.execute("""
                    UPDATE proxy_endpoints
                    SET internal_port=?, listen_port=?, updated_at=CURRENT_TIMESTAMP WHERE id=?
                """, (int(value), int(value), int(old_row["id"])))
            else:
                conn.execute("""
                    UPDATE proxy_endpoints
                    SET external_port=?, updated_at=CURRENT_TIMESTAMP WHERE id=?
                """, (int(value), int(old_row["id"])))
        else:
            current_port = old_row[port_column]
            if action == "enable" and not current_port:
                raise RuntimeError("该入口尚未设置端口，不能启用")
            if access_mode == "internal":
                conn.execute("""
                    UPDATE proxy_endpoints
                    SET internal_enabled=?, enabled=?, updated_at=CURRENT_TIMESTAMP WHERE id=?
                """, (1 if action == "enable" else 0, 1 if action == "enable" else 0, int(old_row["id"])))
            else:
                conn.execute(
                    f"UPDATE proxy_endpoints SET {enabled_column}=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                    (1 if action == "enable" else 0, int(old_row["id"])),
                )

        candidate_rows = endpoint_rows_from_connection(conn)
        validate_endpoint_conflicts(candidate_rows)
        if AGGREGATE_CONFIG.is_file():
            aggregate = json.loads(AGGREGATE_CONFIG.read_text(encoding="utf-8"))
            candidate_config = build_country_config(code, aggregate, candidate_rows, load_mode())
            path = GATEWAY_DIR / f"{code}.json"
            previous_config = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None
            probe_new_ports(candidate_config["endpoints"], previous_config if service_was_active else None)
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    try:
        sync_country(code)
        if aggregate is not None:
            path = GATEWAY_DIR / f"{code}.json"
            if not path.is_file():
                raise RuntimeError(f"{code} 国家网关配置文件未生成")
            expected = (json.dumps(candidate_config, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            if path.read_bytes() != expected:
                raise RuntimeError(f"{code} 国家网关配置与数据库变更不一致")
            singbox_active = run_systemctl("is-active", "--quiet", "multicountry-singbox.service").returncode == 0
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
                verify_country_listeners(code, candidate_config["endpoints"])
        print(f"{code} {access_mode} {protocol} 入口操作 {action} 已完成并通过配置/服务检查。")
    except Exception as apply_error:
        rollback_errors = []
        database_restored = False
        try:
            with sqlite3.connect(DB_PATH, timeout=15) as rollback_conn:
                rollback_conn.row_factory = sqlite3.Row
                rollback_conn.execute("BEGIN IMMEDIATE")
                rollback_conn.execute("""
                    UPDATE proxy_endpoints
                    SET enabled=?, listen_host=?, listen_port=?,
                        internal_enabled=?, internal_port=?,
                        external_enabled=?, external_port=?, updated_at=CURRENT_TIMESTAMP
                    WHERE id=?
                """, (
                    old_values["enabled"], old_values["listen_host"], old_values["listen_port"],
                    old_values["internal_enabled"], old_values["internal_port"],
                    old_values["external_enabled"], old_values["external_port"], int(old_row["id"]),
                ))
                rollback_conn.commit()
                restored_row = rollback_conn.execute("""
                    SELECT enabled, listen_host, listen_port,
                           internal_enabled, internal_port, external_enabled, external_port
                    FROM proxy_endpoints WHERE id=?
                """, (int(old_row["id"]),)).fetchone()
                if restored_row is None or any(
                    restored_row[key] != old_values[key] for key in old_values
                ):
                    raise RuntimeError("数据库回滚后复核值不一致")
                database_restored = True
        except Exception as exc:
            rollback_errors.append(f"数据库回滚失败：{exc}")

        restored_config = None
        if database_restored:
            try:
                sync_country(code)
            except Exception as exc:
                rollback_errors.append(f"国家配置重新同步失败：{exc}")
            if aggregate is not None:
                try:
                    restored_rows = load_endpoint_rows()
                    restored_config = build_country_config(code, aggregate, restored_rows, load_mode())
                    path = GATEWAY_DIR / f"{code}.json"
                    expected = (json.dumps(restored_config, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
                    if not path.is_file() or path.read_bytes() != expected:
                        raise RuntimeError("恢复后的国家配置与数据库内容不一致")
                except Exception as exc:
                    rollback_errors.append(f"国家配置回滚核验失败：{exc}")
            try:
                restore_country_service_state(
                    code, service_was_active, service_was_enabled,
                    (restored_config or {}).get("endpoints", []),
                )
            except Exception as exc:
                rollback_errors.append(f"国家网关服务回滚失败：{exc}")

        if rollback_errors:
            raise RuntimeError(
                f"入口应用失败：{apply_error}；回滚未能完全确认：" + "；".join(rollback_errors)
            ) from apply_error
        raise RuntimeError(
            f"入口应用失败；数据库、国家配置和该国服务状态已恢复并复核：{apply_error}"
        ) from apply_error


def build_country_config(country: str, aggregate: dict, rows: list[dict], mode: str) -> dict:
    code = normalize_country(country)
    country_rows = [row for row in rows if str(row.get("country_code", "")).upper() == code]
    upstream = aggregate.get("upstreams", {}).get(code)
    if not isinstance(upstream, dict):
        return {"country_code": code, "endpoints": [], "upstreams": {}}

    endpoints = []
    for row in country_rows:
        protocol = row.get("protocol")
        if protocol not in ("socks5", "http"):
            raise ValueError(f"{code} 存在不支持的入口协议：{protocol}")
        if "internal_enabled" in row:
            if row.get("internal_enabled"):
                port = int(row.get("internal_port") or 0)
                if not 1 <= port <= 65535:
                    raise ValueError(f"{code}/{protocol}/internal 启用入口端口无效")
                endpoints.append({
                    "country_code": code, "protocol": protocol,
                    "access_mode": "internal", "listen_host": INTERNAL_HOST,
                    "listen_port": port,
                })
            if row.get("external_enabled"):
                port = int(row.get("external_port") or 0)
                if not 1 <= port <= 65535:
                    raise ValueError(f"{code}/{protocol}/external 启用入口端口无效")
                endpoints.append({
                    "country_code": code, "protocol": protocol,
                    "access_mode": "public", "listen_host": PUBLIC_HOST,
                    "listen_port": port,
                })
        elif row.get("enabled"):
            port = int(row.get("listen_port") or 0)
            if not 1 <= port <= 65535:
                raise ValueError(f"{code}/{protocol} 启用入口端口无效")
            endpoints.append({
                "country_code": code, "protocol": protocol,
                "listen_host": PUBLIC_HOST if mode == "public" else INTERNAL_HOST,
                "listen_port": port,
            })
    endpoints.sort(key=lambda item: (item["listen_port"], item["protocol"], item.get("access_mode", "")))
    return {"country_code": code, "endpoints": endpoints, "upstreams": {code: upstream}}


def sync_country(country: str) -> None:
    code = normalize_country(country)
    legacy_active = run_systemctl(
        "is-active", "--quiet", "multicountry-account-gateway.service"
    ).returncode == 0
    if legacy_active:
        raise RuntimeError(
            "检测到旧版全国家网关 multicountry-account-gateway.service 仍在运行。"
            "请先安排停机窗口执行旧版服务迁移，再同步国家网关配置。"
        )
    if not AGGREGATE_CONFIG.is_file():
        print(f"{code} 尚未生成全国家代理配置；仅保存入口数据库，不启动网关。")
        return

    aggregate = json.loads(AGGREGATE_CONFIG.read_text(encoding="utf-8"))
    rows = load_endpoint_rows()
    mode = load_mode()
    host = PUBLIC_HOST if mode == "public" else INTERNAL_HOST
    validate_endpoint_conflicts(rows)
    updated = build_country_config(code, aggregate, rows, mode)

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
        "is-active", "--quiet", "multicountry-singbox.service"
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
            verify_country_listeners(code, endpoints)
        elif was_active:
            verify_country_listeners(code, endpoints)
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
            print(f"{code} 配置已更新；共享 sing-box 尚未运行，国家网关保持停止状态。")
            return

        if was_active:
            checked("restart", service, fallback=f"{code} 网关重启失败")
        else:
            if not was_enabled:
                checked("enable", service, fallback=f"{code} 网关启用失败")
            checked("start", service, fallback=f"{code} 网关启动失败")
        verify_country_listeners(code, endpoints)
        print(f"{code} 国家网关已按新入口配置更新，监听检查通过。")
    except Exception as apply_error:
        rollback_errors = []
        try:
            if previous_bytes is None:
                path.unlink(missing_ok=True)
                if path.exists():
                    raise RuntimeError("新建的国家配置文件未能删除")
            else:
                atomic_json(path, previous)
                if path.read_bytes() != previous_bytes:
                    raise RuntimeError("恢复后的国家配置文件内容校验不一致")
        except Exception as exc:
            rollback_errors.append(f"国家配置回滚失败：{exc}")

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
                    verify_country_listeners(code, previous_endpoints)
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
            rollback_errors.append(f"国家网关服务回滚失败：{exc}")

        if rollback_errors:
            raise RuntimeError(
                f"{code} 网关应用失败：{apply_error}；回滚未能完全确认："
                + "；".join(rollback_errors)
            ) from apply_error
        raise RuntimeError(
            f"{code} 网关应用失败；国家配置和服务状态已恢复：{apply_error}"
        ) from apply_error


def sync_all() -> None:
    uri = DB_PATH.resolve().as_uri() + "?mode=ro"
    with sqlite3.connect(uri, uri=True) as conn:
        codes = [str(row[0]).upper() for row in conn.execute(
            "SELECT country_code FROM country_groups ORDER BY country_code"
        )]
    errors = []
    for code in codes:
        try:
            sync_country(code)
        except Exception as exc:
            errors.append(f"{code}: {exc}")
    if errors:
        raise RuntimeError("；".join(errors))
    print(f"已同步全部 {len(codes)} 个国家的独立网关配置。")


def refresh_all() -> None:
    generate_global_config()
    legacy_active = run_systemctl(
        "is-active", "--quiet", "multicountry-account-gateway.service"
    ).returncode == 0
    if legacy_active:
        print("全局配置已自动更新；旧版统一网关仍在运行，未擅自中断它。点击国家详情页“一键启动”时才执行迁移。")
        return
    active = run_systemctl("is-active", "--quiet", "multicountry-singbox.service").returncode == 0
    if active:
        result = run_systemctl("restart", "multicountry-singbox.service")
        if result.returncode or run_systemctl("is-active", "--quiet", "multicountry-singbox.service").returncode:
            raise RuntimeError((result.stderr or result.stdout or "共享 sing-box 重启失败").strip())
        sync_all()
        print("全局配置已自动刷新；共享 sing-box 已重载，各国家网关已核验。")
        return
    sync_all()
    print("共享 sing-box 当前未运行；全局配置已自动更新，未擅自启动代理服务。")


def main() -> int:
    if os.geteuid() != 0:
        print("此命令必须通过受限 sudo 规则以 root 运行。", file=sys.stderr)
        return 2
    parser = argparse.ArgumentParser(description="Manage isolated country gateway instances")
    sub = parser.add_subparsers(dest="command", required=True)
    sync = sub.add_parser("sync-country")
    sync.add_argument("country")
    activate = sub.add_parser("activate-country")
    activate.add_argument("country")
    endpoint_set = sub.add_parser("endpoint-set")
    endpoint_set.add_argument("country")
    endpoint_set.add_argument("protocol", choices=("socks5", "http"))
    endpoint_set.add_argument("mode", choices=("internal", "public"))
    endpoint_set.add_argument("port", type=int)
    endpoint_state = sub.add_parser("endpoint-state")
    endpoint_state.add_argument("country")
    endpoint_state.add_argument("protocol", choices=("socks5", "http"))
    endpoint_state.add_argument("mode", choices=("internal", "public"))
    endpoint_state.add_argument("action", choices=("enable", "disable"))
    sub.add_parser("sync-all")
    sub.add_parser("refresh-all")
    args = parser.parse_args()
    try:
        if args.command == "sync-country":
            sync_country(args.country)
        elif args.command == "activate-country":
            activate_country(args.country)
        elif args.command == "endpoint-set":
            apply_endpoint_transaction(args.country, args.protocol, "set", args.port, args.mode)
        elif args.command == "endpoint-state":
            apply_endpoint_transaction(args.country, args.protocol, args.action, access_mode=args.mode)
        elif args.command == "sync-all":
            sync_all()
        elif args.command == "refresh-all":
            refresh_all()
        return 0
    except Exception as exc:
        print(f"国家网关更新失败：{exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
