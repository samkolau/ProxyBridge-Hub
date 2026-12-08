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
    old = "internal"
    try:
        old = json.loads(MODE_FILE.read_text(encoding="utf-8")).get("mode", "internal")
    except (OSError, ValueError, TypeError):
        pass
    if old not in ("internal", "public"):
        old = "internal"
    if not (PREFIX / "config" / "sing-box-country-entrypoints.json").is_file():
        atomic_mode(mode)
        print(f"访问模式已保存为：{mode}。尚未生成代理配置，稍后同步国家网关时生效。")
        return
    codes = countries()
    atomic_mode(mode)
    errors = sync_all(codes)
    if errors:
        atomic_mode(old)
        rollback_errors = sync_all(codes)
        detail = "；".join(errors)
        if rollback_errors:
            detail += "；回滚时仍有错误：" + "；".join(rollback_errors)
        raise RuntimeError("访问模式切换失败，已恢复旧模式。 " + detail)
    print(f"访问模式已切换为：{mode}。已逐个更新 {len(codes)} 个国家网关；共享 sing-box 未重启。")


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
