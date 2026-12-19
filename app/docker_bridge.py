#!/usr/bin/env python3
"""Discover the host IPv4 address used by active Docker bridge networks."""
from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import subprocess

OVERRIDE_FILE = Path("/etc/multiregion-proxy/internal-listen-host")


def _valid_private_ipv4(value: str) -> str:
    address = ipaddress.ip_address(str(value).strip())
    if address.version != 4 or not address.is_private or address.is_loopback or address.is_link_local:
        raise ValueError("内部监听地址必须是有效的私有 IPv4 地址")
    return str(address)


def select_bridge_address(interfaces: list[dict], bridge_port_counts: dict[str, int] | None = None) -> str:
    """Choose the busiest active private Docker bridge; reject ambiguous ties."""
    bridge_port_counts = bridge_port_counts or {}
    candidates = []
    for item in interfaces:
        name = str(item.get("ifname", ""))
        if not name:
            continue
        count = int(bridge_port_counts.get(name, 0))
        for info in item.get("addr_info", []):
            if info.get("family") != "inet":
                continue
            try:
                address = _valid_private_ipv4(info.get("local", ""))
            except (ValueError, TypeError):
                continue
            candidates.append((count, name, address))
    if not candidates:
        raise RuntimeError(
            "未检测到可用的 Docker 私有网桥。请确认 Docker bridge 网络正在运行，"
            "或在 /etc/multiregion-proxy/internal-listen-host 中指定网桥网关 IPv4。"
        )

    active = [item for item in candidates if item[0] > 0]
    if active:
        best_count = max(item[0] for item in active)
        best = {(name, address) for count, name, address in active if count == best_count}
        if len(best) != 1:
            raise RuntimeError(
                "检测到多个活跃 Docker 网桥，无法安全地自动选择内部监听地址；"
                "请在 /etc/multiregion-proxy/internal-listen-host 中指定目标网桥网关 IPv4。"
            )
        return next(iter(best))[1]

    docker0 = [item for item in candidates if item[1] == "docker0"]
    if len(docker0) == 1:
        return docker0[0][2]
    if len(candidates) == 1:
        return candidates[0][2]
    raise RuntimeError(
        "检测到多个 Docker 网桥但没有活跃容器，无法自动选择；"
        "请在 /etc/multiregion-proxy/internal-listen-host 中指定目标网桥网关 IPv4。"
    )


def detect_internal_host() -> str:
    """Return an explicit override or discover the active Docker bridge gateway."""
    override = os.environ.get("MULTIREGION_INTERNAL_LISTEN_HOST", "").strip()
    if not override and OVERRIDE_FILE.is_file():
        override = OVERRIDE_FILE.read_text(encoding="utf-8").strip()
    if override:
        return _valid_private_ipv4(override)

    try:
        result = subprocess.run(
            ["ip", "-j", "-4", "addr", "show", "type", "bridge"],
            check=True, capture_output=True, text=True, timeout=5,
        )
        interfaces = json.loads(result.stdout or "[]")
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"读取 Docker 网桥地址失败：{exc}") from exc

    counts = {}
    for item in interfaces:
        name = str(item.get("ifname", ""))
        bridge_dir = Path("/sys/class/net") / name / "brif"
        try:
            counts[name] = sum(1 for _ in bridge_dir.iterdir())
        except OSError:
            counts[name] = 0
    return select_bridge_address(interfaces, counts)
