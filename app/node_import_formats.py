#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Multi-format node import helpers for ProxyBridge Hub.

Converts Clash YAML and common subscription payloads into sing-box outbounds.
No database operations live here; callers reuse the existing import pipeline.
"""
import base64
import binascii
import json
import re
from urllib.parse import urlsplit


def _truth(value):
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _tls(proxy):
    tls = {}
    if proxy.get("sni") or proxy.get("servername"):
        tls["server_name"] = str(proxy.get("sni") or proxy.get("servername"))
    if proxy.get("skip-cert-verify") is not None:
        tls["insecure"] = _truth(proxy.get("skip-cert-verify"))
    fp = proxy.get("client-fingerprint")
    if fp:
        tls["utls"] = {"enabled": True, "fingerprint": str(fp)}
    alpn = proxy.get("alpn")
    if isinstance(alpn, str):
        alpn = [x.strip() for x in alpn.split(",") if x.strip()]
    if isinstance(alpn, list) and alpn:
        tls["alpn"] = [str(x) for x in alpn]
    return {"enabled": True, **tls}


def _transport(proxy, outbound, protocol):
    network = str(proxy.get("network") or proxy.get("net") or "tcp").lower()
    if network in ("ws", "websocket"):
        opts = proxy.get("ws-opts") or {}
        path = opts.get("path") or proxy.get("ws-path") or "/"
        headers = opts.get("headers") or proxy.get("ws-headers") or {}
        transport = {"type": "ws", "path": str(path)}
        if isinstance(headers, dict) and headers:
            transport["headers"] = {str(k): str(v) for k, v in headers.items()}
        outbound["transport"] = transport
    elif network == "grpc":
        opts = proxy.get("grpc-opts") or {}
        service = opts.get("grpc-service-name") or proxy.get("service-name") or proxy.get("serviceName")
        transport = {"type": "grpc"}
        if service:
            transport["service_name"] = str(service)
        outbound["transport"] = transport
    elif network not in ("tcp", "raw", ""):
        raise ValueError(f"暂不支持 {protocol} 传输方式：{network}")


def _convert_clash_proxy(proxy, index):
    if not isinstance(proxy, dict):
        raise ValueError("节点项目不是 YAML 对象")
    protocol = str(proxy.get("type") or "").lower()
    name = str(proxy.get("name") or f"{protocol.upper() or 'NODE'}-{index}")
    server = proxy.get("server")
    port = proxy.get("port")
    if not isinstance(server, str) or not server.strip():
        raise ValueError("缺少 server")
    if isinstance(port, bool) or not str(port).isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError("port 必须是 1–65535 的整数")
    outbound = {
        "type": protocol,
        "tag": f"clash-{index}-{re.sub(r'[^A-Za-z0-9_.-]+', '-', name)[:48]}",
        "server": server.strip(),
        "server_port": int(port),
    }
    if protocol in ("vmess", "vless"):
        uuid = proxy.get("uuid")
        if not uuid:
            raise ValueError("缺少 uuid")
        outbound["uuid"] = str(uuid)
        if protocol == "vmess":
            outbound["alter_id"] = int(proxy.get("alterId") or proxy.get("alter-id") or 0)
            outbound["security"] = str(proxy.get("cipher") or "auto")
        if protocol == "vless" and proxy.get("flow"):
            outbound["flow"] = str(proxy["flow"])
        reality_opts = proxy.get("reality-opts") or proxy.get("reality_opts") or {}
        if _truth(proxy.get("tls")) or proxy.get("servername") or proxy.get("sni") or reality_opts:
            tls = _tls(proxy)
            if protocol == "vless" and isinstance(reality_opts, dict):
                public_key = reality_opts.get("public-key") or reality_opts.get("public_key")
                short_id = reality_opts.get("short-id") or reality_opts.get("short_id")
                if public_key:
                    tls["reality"] = {"enabled": True, "public_key": str(public_key)}
                    if short_id:
                        tls["reality"]["short_id"] = str(short_id)
            outbound["tls"] = tls
        _transport(proxy, outbound, protocol)
    elif protocol in ("trojan", "anytls", "hysteria2", "hy2"):
        password = proxy.get("password")
        if not password:
            raise ValueError("缺少 password")
        outbound["type"] = "hysteria2" if protocol == "hy2" else protocol
        outbound["password"] = str(password)
        outbound["tls"] = _tls(proxy)
        if protocol == "anytls":
            # Clash Meta uses seconds for these session timers; sing-box expects
            # Go duration strings such as "30s".
            for source_key, target_key in (
                ("idle-session-check-interval", "idle_session_check_interval"),
                ("idle-session-timeout", "idle_session_timeout"),
            ):
                value = proxy.get(source_key)
                if value is not None:
                    if isinstance(value, bool):
                        raise ValueError(f"{source_key} 必须是有效的时间长度")
                    if isinstance(value, (int, float)):
                        if value < 0:
                            raise ValueError(f"{source_key} 不能小于 0")
                        outbound[target_key] = f"{value:g}s"
                    else:
                        duration = str(value).strip()
                        if re.fullmatch(r"\\d+(?:\\.\\d+)?", duration):
                            duration += "s"
                        elif not re.fullmatch(r"\\d+(?:\\.\\d+)?(?:ns|us|µs|ms|s|m|h)", duration):
                            raise ValueError(f"{source_key} 必须是有效的时间长度")
                        outbound[target_key] = duration
            minimum = proxy.get("min-idle-session")
            if minimum is not None:
                if isinstance(minimum, bool) or not str(minimum).isdigit():
                    raise ValueError("min-idle-session 必须是非负整数")
                outbound["min_idle_session"] = int(minimum)
            # Clash's udp flag is a capability hint; sing-box AnyTLS has no
            # corresponding outbound boolean and carries UDP over its session.
        if protocol in ("hysteria2", "hy2"):
            for src, dst in (("up", "up_mbps"), ("down", "down_mbps"),
                             ("up-speed", "up_mbps"), ("down-speed", "down_mbps")):
                value = proxy.get(src)
                if value is not None:
                    try:
                        outbound[dst] = int(str(value).lower().replace("mbps", "").strip())
                    except ValueError:
                        pass
            obfs = proxy.get("obfs")
            if isinstance(obfs, dict) and obfs.get("type"):
                outbound["obfs"] = {"type": str(obfs["type"])}
                if obfs.get("password"):
                    outbound["obfs"]["password"] = str(obfs["password"])
            elif isinstance(obfs, str) and obfs:
                outbound["obfs"] = {"type": obfs}
                if proxy.get("obfs-password"):
                    outbound["obfs"]["password"] = str(proxy["obfs-password"])
    elif protocol == "ss":
        method = proxy.get("cipher") or proxy.get("method")
        password = proxy.get("password")
        if not method or password is None:
            raise ValueError("Shadowsocks 缺少 cipher/method 或 password")
        outbound.update({"type": "shadowsocks", "method": str(method), "password": str(password)})
        plugin = str(proxy.get("plugin") or "").strip().lower()
        if plugin:
            if plugin != "obfs":
                raise ValueError(f"暂不支持 Clash Shadowsocks 插件：{plugin}")
            plugin_opts = proxy.get("plugin-opts") or {}
            if not isinstance(plugin_opts, dict):
                raise ValueError("Shadowsocks obfs 的 plugin-opts 必须是对象")
            mode = str(plugin_opts.get("mode") or "").strip().lower()
            if mode not in {"http", "tls"}:
                raise ValueError("Shadowsocks obfs 的 mode 仅支持 http 或 tls")
            opts = [f"obfs={mode}"]
            host = plugin_opts.get("host")
            if host:
                opts.append(f"obfs-host={str(host).strip()}")
            unsupported = set(plugin_opts) - {"mode", "host"}
            if unsupported:
                raise ValueError(
                    "Shadowsocks obfs 暂不支持这些 plugin-opts 参数："
                    + ", ".join(sorted(str(x) for x in unsupported))
                )
            outbound["plugin"] = "obfs-local"
            outbound["plugin_opts"] = ";".join(opts)
        if proxy.get("udp") is False:
            outbound["network"] = "tcp"
    elif protocol in ("socks5", "socks", "http"):
        outbound["type"] = "socks" if protocol in ("socks", "socks5") else "http"
        if protocol in ("socks", "socks5"):
            outbound["version"] = "5"
        if proxy.get("username") is not None:
            outbound["username"] = str(proxy["username"])
        if proxy.get("password") is not None:
            outbound["password"] = str(proxy["password"])
        if protocol == "http" and _truth(proxy.get("tls")):
            outbound["tls"] = _tls(proxy)
    elif protocol == "tuic":
        uuid, password = proxy.get("uuid"), proxy.get("password")
        if not uuid or password is None:
            raise ValueError("TUIC 缺少 uuid 或 password")
        outbound.update({"uuid": str(uuid), "password": str(password), "tls": _tls(proxy)})
        for key in ("congestion-controller", "udp-relay-mode", "heartbeat-interval"):
            if proxy.get(key) is not None:
                mapped = {"congestion-controller": "congestion_control",
                          "udp-relay-mode": "udp_relay_mode",
                          "heartbeat-interval": "heartbeat"}[key]
                outbound[mapped] = str(proxy[key])
    else:
        raise ValueError(f"暂不支持 Clash 节点协议：{protocol or '缺少 type'}")
    return name, outbound


def _decode_base64_payload(text):
    compact = re.sub(r"\s+", "", text)
    if not compact or len(compact) < 16 or not re.fullmatch(r"[A-Za-z0-9_+/=-]+", compact):
        return None
    if len(compact) % 4 == 1:
        return None
    try:
        raw = compact.encode("ascii")
        raw += b"=" * (-len(raw) % 4)
        decoded = base64.urlsafe_b64decode(raw)
        value = decoded.decode("utf-8-sig")
        if not value.strip() or "\x00" in value:
            return None
        return value
    except (ValueError, UnicodeDecodeError, binascii.Error):
        return None


def parse_import_content(text, parse_link, read_singbox_json):
    """Return (parsed, errors, detected_format)."""
    source = (text or "").strip().lstrip("\ufeff")
    if not source:
        return [], [(1, "导入内容为空")], "unknown"

    # Decode common Base64 subscription bodies; repeat once for nested wrappers.
    decoded = _decode_base64_payload(source)
    if decoded:
        source = decoded.strip()
        nested = _decode_base64_payload(source)
        if nested:
            source = nested.strip()

    # sing-box JSON config or outbound array
    if source.startswith("{") or source.startswith("["):
        try:
            data = json.loads(source)
            if isinstance(data, (dict, list)):
                parsed, errors = read_singbox_json_from_data(data)
                return parsed, errors, "sing-box JSON"
        except Exception:
            pass

    # Clash YAML (safe_load only; no custom constructors).
    if re.search(r"(?m)^\s*proxies\s*:", source) or re.match(r"(?s)^\s*-\s+", source):
        try:
            import yaml
        except ImportError as exc:
            return [], [(1, "Clash YAML 解析依赖 PyYAML 未安装")], "Clash YAML"
        try:
            data = yaml.safe_load(source)
            proxies = data if isinstance(data, list) else data.get("proxies") if isinstance(data, dict) else None
            if not isinstance(proxies, list):
                raise ValueError("YAML 中没有 proxies 列表")
            parsed, errors = [], []
            for index, proxy in enumerate(proxies, 1):
                try:
                    parsed.append(_convert_clash_proxy(proxy, index))
                except Exception as exc:
                    errors.append((index, str(exc)))
            return parsed, errors, "Clash YAML"
        except Exception as exc:
            return [], [(1, f"Clash YAML 解析失败：{exc}")], "Clash YAML"

    # Protocol URI list. Ignore blank/comment lines; preserve item-level errors.
    parsed, errors = [], []
    for line_no, raw in enumerate(source.splitlines(), 1):
        item = raw.strip().strip("'\"")
        if not item or item.startswith("#") or item.startswith("//"):
            continue
        try:
            scheme = urlsplit(item).scheme.lower()
            if not scheme:
                raise ValueError("不是有效的分享链接")
            parsed.append(parse_link(item, len(parsed) + 1))
        except Exception as exc:
            errors.append((line_no, str(exc)))
    return parsed, errors, "Base64 订阅" if decoded else "分享链接"


def read_singbox_json_from_data(data):
    # Kept separate so JSON text is parsed without creating a temporary file.
    if isinstance(data, list):
        outbounds = data
    elif isinstance(data, dict):
        outbounds = data.get("outbounds")
    else:
        outbounds = None
    if not isinstance(outbounds, list):
        raise ValueError("JSON 顶层必须包含 outbounds 数组或为 outbound 数组")
    from copy import deepcopy
    parsed, errors = [], []
    allowed = {"vless", "vmess", "trojan", "shadowsocks", "hysteria2",
               "http", "socks", "tuic", "anytls"}
    for index, original in enumerate(outbounds, 1):
        try:
            if not isinstance(original, dict):
                raise ValueError("outbound 项不是 JSON 对象")
            outbound = deepcopy(original)
            protocol = str(outbound.get("type") or "").lower()
            if protocol not in allowed:
                raise ValueError(f"不导入此 outbound 类型：{protocol or '缺少 type'}")
            server, port = outbound.get("server"), outbound.get("server_port")
            if not isinstance(server, str) or not server.strip():
                raise ValueError("缺少有效的 server")
            if isinstance(port, bool) or not str(port).isdigit() or not 1 <= int(port) <= 65535:
                raise ValueError("server_port 必须是 1–65535 的整数")
            outbound["server"], outbound["server_port"] = server.strip(), int(port)
            if protocol in {"vless", "vmess", "tuic"} and not outbound.get("uuid"):
                raise ValueError("缺少 uuid")
            if protocol in {"trojan", "hysteria2", "anytls"} and not outbound.get("password"):
                raise ValueError("缺少 password")
            if protocol == "shadowsocks" and (not outbound.get("method") or outbound.get("password") is None):
                raise ValueError("Shadowsocks 缺少 method 或 password")
            name = str(outbound.get("tag") or f"{protocol.upper()}-{index}")
            outbound["tag"] = f"json-{index}-{re.sub(r'[^A-Za-z0-9_.-]+', '-', name)[:48]}"
            parsed.append((name, outbound))
        except Exception as exc:
            errors.append((index, str(exc)))
    return parsed, errors
