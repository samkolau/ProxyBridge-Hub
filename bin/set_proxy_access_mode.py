#!/usr/bin/env python3
"""Root-owned access-mode controller for isolated country gateway instances."""
from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile

PREFIX = Path("/opt/multicountry-proxy")
DB_PATH = PREFIX / "data" / "nodes.db"
MODE_FILE = Path("/var/lib/multicountry-proxy/access-mode.json")
COUNTRY_HELPER = "/usr/local/sbin/multicountry-manage-country-gateway"


def atomic_mode(mode: str) -> None:
    MODE_FILE.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=".access-mode.", dir=str(MODE_FILE.parent))
    try:
        with open(fd, "w", encoding="utf-8", closefd=True) as handle:
            json.dump({"mode": mode}, handle)
            handle.write("\n")
            handle.flush()
        import os
        os.chmod(name, 0o640)
        os.chown(name, 0, __import__("grp").getgrnam("multicountry").gr_gid)
        os.replace(name, MODE_FILE)
    finally:
        try:
            Path(name).unlink()
        except FileNotFoundError:
            pass


def countries() -> list[str]:
    uri = DB_PATH.resolve().as_uri() + "?mode=ro"
    with sqlite3.connect(uri, uri=True) as conn:
        return [str(row[0]).upper() for row in conn.execute(
            "SELECT country_code FROM country_groups ORDER BY country_code"
        )]


def sync_all(codes: list[str]) -> list[str]:
    errors = []
    for code in codes:
        result = subprocess.run(
            [COUNTRY_HELPER, "sync-country", code],
            text=True, capture_output=True, timeout=60,
        )
        if result.returncode:
            errors.append(f"{code}: {(result.stderr or result.stdout or '更新失败').strip()}")
    return errors


def apply(mode: str) -> None:
    if mode not in ("internal", "public"):
        raise ValueError("仅允许 internal 或 public")
    old_mode = "internal"
    try:
        old_mode = json.loads(MODE_FILE.read_text(encoding="utf-8")).get("mode", "internal")
    except (OSError, ValueError, TypeError):
        pass
    if old_mode not in ("internal", "public"):
        old_mode = "internal"

    with sqlite3.connect(DB_PATH, timeout=15) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("""
            SELECT id, enabled, internal_enabled, external_enabled
            FROM proxy_endpoints
        """).fetchall()
        snapshot = [tuple(row) for row in rows]
        if mode == "internal":
            conn.execute("""
                UPDATE proxy_endpoints
                SET internal_enabled=CASE WHEN internal_enabled=1 OR external_enabled=1 THEN 1 ELSE 0 END,
                    external_enabled=0,
                    enabled=CASE WHEN internal_enabled=1 OR external_enabled=1 THEN 1 ELSE 0 END,
                    listen_host='172.17.0.1'
            """)
        else:
            missing = conn.execute("""
                SELECT COUNT(*) FROM proxy_endpoints
                WHERE external_port IS NULL OR external_port < 1
            """).fetchone()[0]
            if missing:
                raise RuntimeError("部分国家尚未分配外部端口，请先执行入口初始化")
            conn.execute("""
                UPDATE proxy_endpoints
                SET external_enabled=CASE WHEN internal_enabled=1 OR external_enabled=1 THEN 1 ELSE 0 END,
                    internal_enabled=0, enabled=0
            """)
        conn.commit()

    atomic_mode(mode)
    if not (PREFIX / "config" / "sing-box-country-entrypoints.json").is_file():
        print(f"默认访问模式已保存为：{mode}；代理配置尚未生成，稍后启动时生效。")
        return

    codes = countries()
    errors = sync_all(codes)
    if errors:
        with sqlite3.connect(DB_PATH, timeout=15) as conn:
            conn.executemany("""
                UPDATE proxy_endpoints
                SET enabled=?, internal_enabled=?, external_enabled=?
                WHERE id=?
            """, [(row[1], row[2], row[3], row[0]) for row in snapshot])
            conn.commit()
        atomic_mode(old_mode)
        rollback_errors = sync_all(codes)
        detail = "；".join(errors)
        if rollback_errors:
            detail += "；回滚时仍有错误：" + "；".join(rollback_errors)
        raise RuntimeError("批量入口模式切换失败，已恢复原入口开关。 " + detail)
    print(
        f"批量入口模式已切换为：{mode}。已逐个更新 {len(codes)} 个国家网关；"
        "内部/外部独立开关仍可在国家详情页分别调整。共享 sing-box 未重启。"
    )


def main() -> int:
    if __import__("os").geteuid() != 0:
        print("此命令必须通过 sudo 运行。", file=sys.stderr)
        return 2
    if len(sys.argv) != 2:
        print("用法：set_proxy_access_mode.py internal|public", file=sys.stderr)
        return 2
    try:
        apply(sys.argv[1])
        return 0
    except Exception as exc:
        print(f"访问模式切换失败：{exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
