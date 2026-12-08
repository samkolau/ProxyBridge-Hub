#!/usr/bin/env python3
"""Root-owned, narrowly scoped helper for switching authenticated gateway binds."""
from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

PREFIX = Path('/opt/multicountry-proxy')
CONFIG_DIR = PREFIX / 'config'
GATEWAY_CONFIG = CONFIG_DIR / 'gateway-endpoints.json'
MODE_FILE = Path('/var/lib/multicountry-proxy/access-mode.json')
SERVICE = 'multicountry-account-gateway.service'
INTERNAL_HOST = '172.17.0.1'
PUBLIC_HOST = '0.0.0.0'


def build_updated_config(config: dict, mode: str) -> dict:
    if mode not in ('internal', 'public'):
        raise ValueError('access mode must be internal or public')
    updated = json.loads(json.dumps(config))
    endpoints = updated.get('endpoints')
    if not isinstance(endpoints, list) or not endpoints:
        raise ValueError('网关配置中没有可用入口，请先生成代理配置')
    host = INTERNAL_HOST if mode == 'internal' else PUBLIC_HOST
    for item in endpoints:
        if not isinstance(item, dict):
            raise ValueError('网关入口配置格式无效')
        protocol = item.get('protocol')
        port = item.get('listen_port')
        if protocol not in ('socks5', 'http') or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError('网关入口协议或端口无效')
        item['listen_host'] = host
    if not isinstance(updated.get('upstreams'), dict) or not updated['upstreams']:
        raise ValueError('网关配置缺少 sing-box 上游')
    return updated


def atomic_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f'.{path.name}.', dir=str(path.parent))
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            json.dump(value, handle, ensure_ascii=False, indent=2)
            handle.write('\n')
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp_name, 0o640)
        os.chown(temp_name, -1, __import__('grp').getgrnam('multicountry').gr_gid)
        os.replace(temp_name, path)
    finally:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass


def run_systemctl(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(['/usr/bin/systemctl', *args], text=True, capture_output=True, timeout=45)


def probe_ports(config: dict) -> None:
    """Check configured TCP ports when the gateway is stopped."""
    for endpoint in config.get('endpoints', []):
        port = int(endpoint['listen_port'])
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.bind(('0.0.0.0', port))
        except OSError as exc:
            raise RuntimeError(f'代理端口 {port} 无法绑定，可能已被其他服务占用：{exc}') from exc
        finally:
            sock.close()


def apply(mode: str) -> None:
    if mode not in ('internal', 'public'):
        raise ValueError('仅允许 internal 或 public')
    if not GATEWAY_CONFIG.exists():
        atomic_json(MODE_FILE, {'mode': mode})
        print('已保存访问模式；尚未生成网关配置，稍后生成配置时生效。')
        return

    original_bytes = GATEWAY_CONFIG.read_bytes()
    original = json.loads(original_bytes.decode('utf-8'))
    updated = build_updated_config(original, mode)
    previous_mode = {
        'mode': 'public' if any(x.get('listen_host') == PUBLIC_HOST for x in original.get('endpoints', [])) else 'internal'
    }
    original_mode_bytes = MODE_FILE.read_bytes() if MODE_FILE.exists() else None
    if original_mode_bytes is not None:
        try:
            saved_mode = json.loads(original_mode_bytes.decode('utf-8'))
            if saved_mode.get('mode') in ('internal', 'public'):
                previous_mode = saved_mode
        except Exception:
            pass

    active = run_systemctl('is-active', '--quiet', SERVICE).returncode == 0
    if not active:
        probe_ports(updated)
    try:
        atomic_json(GATEWAY_CONFIG, updated)
        atomic_json(MODE_FILE, {'mode': mode})
    except Exception:
        fd, temp_name = tempfile.mkstemp(prefix='.gateway-write-rollback.', dir=str(CONFIG_DIR))
        try:
            with os.fdopen(fd, 'wb') as handle:
                handle.write(original_bytes)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temp_name, 0o640)
            os.chown(temp_name, -1, __import__('grp').getgrnam('multicountry').gr_gid)
            os.replace(temp_name, GATEWAY_CONFIG)
        finally:
            try:
                os.unlink(temp_name)
            except FileNotFoundError:
                pass
        if original_mode_bytes is None:
            MODE_FILE.unlink(missing_ok=True)
        else:
            atomic_json(MODE_FILE, previous_mode)
        raise

    if not active:
        print(f'已保存访问模式：{mode}。网关当前未运行，启动时将使用新监听地址。')
        return

    result = run_systemctl('restart', SERVICE)
    if result.returncode == 0 and run_systemctl('is-active', '--quiet', SERVICE).returncode == 0:
        print(f'代理访问模式已切换为：{mode}')
        return

    # Restore both files and attempt to restore the previous live state.
    fd, temp_name = tempfile.mkstemp(prefix='.gateway-rollback.', dir=str(CONFIG_DIR))
    try:
        with os.fdopen(fd, 'wb') as handle:
            handle.write(original_bytes)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp_name, 0o640)
        os.chown(temp_name, -1, __import__('grp').getgrnam('multicountry').gr_gid)
        os.replace(temp_name, GATEWAY_CONFIG)
    finally:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass
    atomic_json(MODE_FILE, previous_mode)
    rollback = run_systemctl('restart', SERVICE)
    detail = (result.stderr or result.stdout or '端口可能冲突或服务启动失败').strip()
    if rollback.returncode:
        detail += '; 回滚重启也失败，请检查 systemctl status 和 journalctl'
    raise RuntimeError(f'切换失败，已恢复原配置。原因：{detail}')


def main() -> int:
    if os.geteuid() != 0:
        print('此命令必须通过受限 sudo 规则以 root 运行。', file=sys.stderr)
        return 2
    if len(sys.argv) != 2 or sys.argv[1] not in ('internal', 'public'):
        print('用法：set_proxy_access_mode.py internal|public', file=sys.stderr)
        return 2
    try:
        apply(sys.argv[1])
        return 0
    except Exception as exc:
        print(f'切换访问模式失败：{exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
