#!/usr/bin/env python3
"""Root-owned access-mode controller for isolated country gateway instances."""
from __future__ import annotations

import grp
import json
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys
import tempfile

PREFIX = Path("/opt/multicountry-proxy")
DB_PATH = PREFIX / "data" / "nodes.db"
APP_PYTHON = PREFIX / "venv" / "bin" / "python"
APP_SCRIPT = PREFIX / "app" / "singbox_link_parser_multicountry.py"
DATA_DIR = PREFIX / "data"
CONFIG_DIR = PREFIX / "config"
SECRETS_DIR = PREFIX / "secrets"
MODE_FILE = Path("/var/lib/multicountry-proxy/access-mode.json")
STATE_DIR = MODE_FILE.parent
COUNTRY_HELPER = "/usr/local/sbin/multicountry-manage-country-gateway"


def validate_state_directory() -> None:
    group_id = grp.getgrnam("multicountry").gr_gid
    info = STATE_DIR.lstat()
    if not stat.S_ISDIR(info.st_mode):
        raise RuntimeError(f"状态路径不是普通目录：{STATE_DIR}")
    if info.st_uid != 0 or info.st_gid != group_id or stat.S_IMODE(info.st_mode) != 0o750:
        raise RuntimeError(f"状态目录权限异常，要求 root:multicountry 0750：{STATE_DIR}")


def read_mode() -> str:
    validate_state_directory()
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(MODE_FILE), flags)
    except FileNotFoundError:
        return "internal"
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or info.st_gid != grp.getgrnam("multicountry").gr_gid
                or stat.S_IMODE(info.st_mode) != 0o640):
            raise RuntimeError("访问模式文件权限异常，拒绝读取")
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            fd = -1
            data = handle.read(65537)
        if len(data) > 65536:
            raise RuntimeError("访问模式文件过大")
        mode = json.loads(data).get("mode", "internal")
        if mode not in ("internal", "public"):
            raise RuntimeError("访问模式文件内容无效")
        return mode
    finally:
        if fd >= 0:
            os.close(fd)


def atomic_mode(mode: str) -> None:
    if mode not in ("internal", "public"):
        raise ValueError("仅允许 internal 或 public")
    validate_state_directory()
    if MODE_FILE.parent != STATE_DIR:
        raise RuntimeError("访问模式文件路径无效")
    fd, name = tempfile.mkstemp(prefix=".access-mode.", dir=str(STATE_DIR))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump({"mode": mode}, handle)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chown(name, 0, grp.getgrnam("multicountry").gr_gid)
        os.chmod(name, 0o640)
        os.replace(name, MODE_FILE)
        dir_fd = os.open(str(STATE_DIR), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        try:
            Path(name).unlink()
        except FileNotFoundError:
            pass


def run_as_app(*args: str, timeout: int = 180) -> subprocess.CompletedProcess:
    env = {
        "MULTICOUNTRY_DATA_DIR": str(DATA_DIR),
        "MULTICOUNTRY_CONFIG_DIR": str(CONFIG_DIR),
        "MULTICOUNTRY_SECRETS_DIR": str(SECRETS_DIR),
        "PYTHONIOENCODING": "utf-8",
    }
    return subprocess.run(
        ["/usr/sbin/runuser", "-u", "multicountry", "--",
         "/usr/bin/env", *[f"{key}={value}" for key, value in env.items()],
         str(APP_PYTHON), str(APP_SCRIPT), "--db", str(DB_PATH), *map(str, args)],
        text=True, capture_output=True, timeout=timeout, check=False,
    )


def checked_app(*args: str, timeout: int = 180) -> str:
    result = run_as_app(*args, timeout=timeout)
    if result.returncode:
        output = "\n".join(part.strip() for part in (result.stdout, result.stderr) if part.strip())
        raise RuntimeError(output or "应用程序数据库操作失败")
    return result.stdout.strip()


def parse_json_output(output: str, expected_type):
    for line in reversed(output.splitlines()):
        try:
            value = json.loads(line)
        except (ValueError, TypeError):
            continue
        if isinstance(value, expected_type):
            return value
    raise RuntimeError("应用程序未返回有效的结构化数据")


def has_global_config() -> bool:
    path = CONFIG_DIR / "sing-box-country-entrypoints.json"
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(info.st_mode):
        raise RuntimeError("全局 sing-box 配置不是普通文件，拒绝继续")
    if info.st_uid != pwd.getpwnam("multicountry").pw_uid:
        raise RuntimeError("全局 sing-box 配置所有者异常，拒绝继续")
    return True


def countries() -> list[str]:
    values = parse_json_output(checked_app("gateway-db", "list-countries"), list)
    result = []
    for value in values:
        code = str(value).upper()
        if len(code) != 2 or not code.isascii() or not code.isalpha():
            raise RuntimeError("应用程序返回了无效国家代码")
        result.append(code)
    return sorted(set(result))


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
    old_mode = read_mode()
    snapshot_output = checked_app("gateway-db", "access-mode-apply", mode)
    snapshot = parse_json_output(snapshot_output, list)
    codes: list[str] = []

    try:
        atomic_mode(mode)
        if not has_global_config():
            print(f"默认访问模式已保存为：{mode}；代理配置尚未生成，稍后启动时生效。")
            return
        codes = countries()
        errors = sync_all(codes)
        if errors:
            raise RuntimeError("；".join(errors))
        print(
            f"批量入口模式已切换为：{mode}。已逐个更新 {len(codes)} 个国家网关；"
            "内部/外部独立开关仍可在国家详情页分别调整。共享 sing-box 未重启。"
        )
    except Exception as apply_error:
        rollback_errors = []
        try:
            output = checked_app(
                "gateway-db", "access-mode-rollback",
                json.dumps(snapshot, ensure_ascii=False, separators=(",", ":")),
            )
            if "访问模式数据库回滚完成并通过复核" not in output:
                raise RuntimeError("应用程序未确认数据库回滚")
        except Exception as exc:
            rollback_errors.append(f"数据库回滚失败：{exc}")
        try:
            atomic_mode(old_mode)
        except Exception as exc:
            rollback_errors.append(f"访问模式文件回滚失败：{exc}")
        if codes:
            rollback_errors.extend(sync_all(codes))
        if rollback_errors:
            raise RuntimeError(
                f"批量入口模式切换失败：{apply_error}；回滚未能完全确认：" + "；".join(rollback_errors)
            ) from apply_error
        raise RuntimeError(f"批量入口模式切换失败，数据库、访问模式文件和国家网关配置已恢复：{apply_error}") from apply_error


def main() -> int:
    if os.geteuid() != 0:
        print("此命令必须通过受限 sudo 规则以 root 运行。", file=sys.stderr)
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
