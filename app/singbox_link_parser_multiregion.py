#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
sing-box 节点管理器（本地 Windows 版）
保留原有 VLESS / VMess / Hysteria2 解析，并增加 Trojan / Shadowsocks、
SQLite 去重、单节点出口 IP 检测和 GeoLite2 地区识别。

依赖：
    pip install maxminddb

文件默认放置：
    singbox_link_parser.py
    nodes.txt
    GeoLite2-Country.mmdb
    nodes.db                 (自动创建)

常用命令：
    python singbox_link_parser.py import
    python singbox_link_parser.py list
    python singbox_link_parser.py detect
    python singbox_link_parser.py export

import 只检测新导入的节点；detect 只检测尚未成功识别出口 IP 的节点。
检测按顺序逐个进行，不会同时启动全部节点。
"""

import argparse
import base64
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import sqlite3
import secrets
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

SCRIPT_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("MULTIREGION_DATA_DIR", SCRIPT_DIR.parent / "data")).resolve()
CONFIG_DIR = Path(os.environ.get("MULTIREGION_CONFIG_DIR", SCRIPT_DIR.parent / "config")).resolve()
DEFAULT_INPUT = DATA_DIR / "nodes.txt"
DEFAULT_DB = DATA_DIR / "nodes.db"
DEFAULT_GEOIP = DATA_DIR / "GeoLite2-Country.mmdb"
DEFAULT_CONFIG = CONFIG_DIR / "sing-box-test.json"
DEFAULT_TEST_PORT = 20808
IP_CHECK_URL = "https://api.ipify.org"


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def one(query, key, default=""):
    values = query.get(key)
    return values[0] if values else default


def to_bool(value):
    return str(value).lower() in {"1", "true", "yes", "on"}


def decode_vmess_payload(payload):
    raw = payload.strip()
    raw += "=" * (-len(raw) % 4)
    try:
        decoded = base64.urlsafe_b64decode(raw.encode("ascii"))
        return json.loads(decoded.decode("utf-8"))
    except Exception as exc:
        raise ValueError(f"VMess Base64/JSON 解码失败：{exc}") from exc


def safe_tag(name, index, protocol):
    base = re.sub(r"[^A-Za-z0-9_.-]+", "-", name).strip("-._")
    if not base:
        base = f"{protocol}-{index}"
    return f"node-{index:03d}-{base[:48]}"


def parse_vless(link, index):
    u = urlsplit(link)
    if not u.hostname or not u.port or not u.username:
        raise ValueError("VLESS 链接缺少 UUID、服务器地址或端口")

    q = parse_qs(u.query, keep_blank_values=True)
    name = unquote(u.fragment) or f"VLESS-{index}"
    network = one(q, "type", "tcp").lower()
    security = one(q, "security", "none").lower()

    outbound = {
        "type": "vless",
        "tag": safe_tag(name, index, "vless"),
        "server": u.hostname,
        "server_port": u.port,
        "uuid": unquote(u.username),
    }

    flow = one(q, "flow")
    if flow:
        outbound["flow"] = flow

    if network in {"raw", "tcp", ""}:
        outbound["network"] = "tcp"
    elif network in {"ws", "grpc", "httpupgrade", "http", "xhttp"}:
        transport_type = "http" if network == "xhttp" else network
        outbound["transport"] = {"type": transport_type}
        if network == "ws":
            path, host = one(q, "path"), one(q, "host")
            if path:
                outbound["transport"]["path"] = path
            if host:
                outbound["transport"]["headers"] = {"Host": host}
        elif network == "grpc":
            service_name = one(q, "serviceName") or one(q, "service_name")
            if service_name:
                outbound["transport"]["service_name"] = service_name
        else:
            path = one(q, "path")
            if path:
                outbound["transport"]["path"] = path
    else:
        raise ValueError(f"暂不支持的 VLESS transport：{network}")

    if security in {"tls", "reality"}:
        tls = {"enabled": True}
        server_name = one(q, "sni")
        if server_name:
            tls["server_name"] = server_name
        fingerprint = one(q, "fp")
        if fingerprint:
            tls["utls"] = {"enabled": True, "fingerprint": fingerprint}
        if security == "reality":
            public_key, short_id = one(q, "pbk"), one(q, "sid")
            if not public_key:
                raise ValueError("VLESS Reality 缺少 pbk 公钥参数")
            reality = {"enabled": True, "public_key": public_key}
            if short_id:
                reality["short_id"] = short_id
            tls["reality"] = reality
        outbound["tls"] = tls
    elif security not in {"", "none"}:
        raise ValueError(f"暂不支持的 VLESS security：{security}")

    return name, outbound


def parse_hysteria2(link, index):
    u = urlsplit(link)
    if u.scheme.lower() not in {"hysteria2", "hy2"}:
        raise ValueError("不是 Hysteria 2 链接")
    if not u.hostname or not u.port or not u.username:
        raise ValueError("HY2 链接缺少密码、服务器地址或端口")

    q = parse_qs(u.query, keep_blank_values=True)
    name = unquote(u.fragment) or f"HY2-{index}"
    outbound = {
        "type": "hysteria2",
        "tag": safe_tag(name, index, "hy2"),
        "server": u.hostname,
        "server_port": u.port,
        "password": unquote(u.username),
        "tls": {"enabled": True},
    }

    sni = one(q, "sni")
    if sni:
        outbound["tls"]["server_name"] = sni
    if "insecure" in q:
        outbound["tls"]["insecure"] = to_bool(one(q, "insecure"))

    obfs = one(q, "obfs")
    obfs_password = one(q, "obfs-password") or one(q, "obfs_password")
    if obfs:
        outbound["obfs"] = {"type": obfs}
        if obfs_password:
            outbound["obfs"]["password"] = obfs_password

    pin_sha256 = one(q, "pinSHA256")
    if pin_sha256:
        outbound["tls"]["certificate_public_key_sha256"] = [pin_sha256]
    return name, outbound


def parse_vmess(link, index):
    payload = link.split("://", 1)[1].split("#", 1)[0]
    data = decode_vmess_payload(payload)
    server, port, uuid = data.get("add") or data.get("address"), data.get("port"), data.get("id")
    if not server or not port or not uuid:
        raise ValueError("VMess JSON 缺少 add/port/id")

    name = unquote(link.split("#", 1)[1]) if "#" in link else ""
    name = name or data.get("ps") or f"VMess-{index}"
    network = (data.get("net") or "tcp").lower()
    security = (data.get("tls") or "").lower()

    outbound = {
        "type": "vmess",
        "tag": safe_tag(name, index, "vmess"),
        "server": server,
        "server_port": int(port),
        "uuid": uuid,
        "security": data.get("scy") or "auto",
        "alter_id": int(data.get("aid") or 0),
    }

    if network in {"tcp", "raw", ""}:
        outbound["network"] = "tcp"
    elif network in {"ws", "grpc", "httpupgrade", "http"}:
        transport = {"type": network}
        path, host = data.get("path") or "", data.get("host") or ""
        if network == "ws":
            if path:
                transport["path"] = path
            if host:
                transport["headers"] = {"Host": host}
        elif network == "grpc":
            if path:
                transport["service_name"] = path.lstrip("/")
        elif path:
            transport["path"] = path
        outbound["transport"] = transport
    else:
        raise ValueError(f"暂不支持的 VMess transport：{network}")

    if security in {"tls", "reality"}:
        tls = {"enabled": True}
        sni = data.get("sni") or data.get("host") or ""
        if sni:
            tls["server_name"] = sni
        fp = data.get("fp") or ""
        if fp:
            tls["utls"] = {"enabled": True, "fingerprint": fp}
        outbound["tls"] = tls
    elif security not in {"", "none"}:
        raise ValueError(f"暂不支持的 VMess TLS 类型：{security}")
    return name, outbound


def parse_trojan(link, index):
    u = urlsplit(link)
    if not u.hostname or not u.port or u.username is None:
        raise ValueError("Trojan 链接缺少密码、服务器地址或端口")
    q = parse_qs(u.query, keep_blank_values=True)
    name = unquote(u.fragment) or f"Trojan-{index}"
    outbound = {
        "type": "trojan",
        "tag": safe_tag(name, index, "trojan"),
        "server": u.hostname,
        "server_port": u.port,
        "password": unquote(u.username),
        "tls": {"enabled": True},
    }
    sni = one(q, "sni") or one(q, "peer")
    if sni:
        outbound["tls"]["server_name"] = sni
    fp = one(q, "fp")
    if fp:
        outbound["tls"]["utls"] = {"enabled": True, "fingerprint": fp}
    if "allowInsecure" in q or "insecure" in q:
        outbound["tls"]["insecure"] = to_bool(one(q, "allowInsecure") or one(q, "insecure"))
    network = one(q, "type", "tcp").lower()
    if network in {"ws", "websocket"}:
        transport = {"type": "ws"}
        path, host = one(q, "path"), one(q, "host")
        if path:
            transport["path"] = path
        if host:
            transport["headers"] = {"Host": host}
        outbound["transport"] = transport
    elif network not in {"tcp", "raw", ""}:
        raise ValueError(f"暂不支持的 Trojan transport：{network}")
    return name, outbound


def parse_shadowsocks(link, index):
    u = urlsplit(link)
    if u.scheme.lower() != "ss":
        raise ValueError("不是 Shadowsocks 链接")
    name = unquote(u.fragment) or f"SS-{index}"
    # SIP002: ss://BASE64(method:password)@host:port
    if u.hostname and u.port:
        userinfo = u.username or ""
        decoded = userinfo
        try:
            pad = "=" * (-len(decoded) % 4)
            decoded = base64.urlsafe_b64decode((decoded + pad).encode()).decode()
        except Exception:
            decoded = unquote(decoded)
        if ":" not in decoded:
            raise ValueError("SS 用户信息无法解析为 method:password")
        method, password = decoded.split(":", 1)
        server, port = u.hostname, u.port
    else:
        # Legacy form: ss://BASE64(method:password@host:port)
        payload = link.split("://", 1)[1].split("#", 1)[0]
        payload = unquote(payload)
        payload += "=" * (-len(payload) % 4)
        try:
            decoded = base64.urlsafe_b64decode(payload.encode()).decode()
            method_password, server_port = decoded.rsplit("@", 1)
            method, password = method_password.split(":", 1)
            server, port_text = server_port.rsplit(":", 1)
            port = int(port_text)
        except Exception as exc:
            raise ValueError(f"旧格式 SS 链接解析失败：{exc}") from exc
    if not server or not port or not method:
        raise ValueError("SS 链接缺少服务器、端口或加密方式")
    outbound = {
        "type": "shadowsocks",
        "tag": safe_tag(name, index, "ss"),
        "server": server,
        "server_port": int(port),
        "method": method,
        "password": password,
    }
    return name, outbound




def _parse_tls_query(query, default_enabled=False):
    security = one(query, "security", "").lower()
    enabled = default_enabled or security == "tls" or to_bool(one(query, "tls", "false"))
    if not enabled:
        return None
    tls = {"enabled": True}
    server_name = one(query, "sni") or one(query, "peer")
    if server_name:
        tls["server_name"] = server_name
    if "insecure" in query or "allowInsecure" in query or "allow_insecure" in query:
        tls["insecure"] = to_bool(one(query, "insecure") or one(query, "allowInsecure") or one(query, "allow_insecure"))
    fingerprint = one(query, "fp")
    if fingerprint:
        tls["utls"] = {"enabled": True, "fingerprint": fingerprint}
    alpn = one(query, "alpn")
    if alpn:
        tls["alpn"] = [item for item in alpn.split(",") if item]
    return tls


def parse_http(link, index):
    u = urlsplit(link)
    if u.scheme.lower() not in {"http", "https"} or not u.hostname or not u.port:
        raise ValueError("HTTP 代理链接缺少服务器地址或端口")
    q = parse_qs(u.query, keep_blank_values=True)
    name = unquote(u.fragment) or f"HTTP-{index}"
    outbound = {"type": "http", "tag": safe_tag(name, index, "http"),
                "server": u.hostname, "server_port": u.port}
    if u.username is not None:
        outbound["username"] = unquote(u.username)
    if u.password is not None:
        outbound["password"] = unquote(u.password)
    tls = _parse_tls_query(q, default_enabled=u.scheme.lower() == "https")
    if tls:
        outbound["tls"] = tls
    return name, outbound


def parse_socks(link, index):
    u = urlsplit(link)
    if u.scheme.lower() not in {"socks", "socks5"} or not u.hostname or not u.port:
        raise ValueError("SOCKS 链接缺少服务器地址或端口")
    q = parse_qs(u.query, keep_blank_values=True)
    name = unquote(u.fragment) or f"SOCKS-{index}"
    outbound = {"type": "socks", "tag": safe_tag(name, index, "socks"),
                "server": u.hostname, "server_port": u.port,
                "version": one(q, "version", "5")}
    if u.username is not None:
        outbound["username"] = unquote(u.username)
    if u.password is not None:
        outbound["password"] = unquote(u.password)
    tls = _parse_tls_query(q)
    if tls:
        outbound["tls"] = tls
    return name, outbound


def parse_tuic(link, index):
    u = urlsplit(link)
    if u.scheme.lower() != "tuic" or not u.hostname or not u.port or not u.username or u.password is None:
        raise ValueError("TUIC 链接缺少 UUID、密码、服务器地址或端口")
    q = parse_qs(u.query, keep_blank_values=True)
    name = unquote(u.fragment) or f"TUIC-{index}"
    outbound = {"type": "tuic", "tag": safe_tag(name, index, "tuic"),
                "server": u.hostname, "server_port": u.port,
                "uuid": unquote(u.username), "password": unquote(u.password),
                "tls": {"enabled": True}}
    sni = one(q, "sni") or one(q, "peer")
    if sni:
        outbound["tls"]["server_name"] = sni
    alpn = one(q, "alpn")
    if alpn:
        outbound["tls"]["alpn"] = [item for item in alpn.split(",") if item]
    fp = one(q, "fp")
    if fp:
        outbound["tls"]["utls"] = {"enabled": True, "fingerprint": fp}
    for key in ("congestion_control", "udp_relay_mode", "heartbeat"):
        value = one(q, key)
        if value:
            outbound[key] = value
    if "zero_rtt_handshake" in q:
        outbound["zero_rtt_handshake"] = to_bool(one(q, "zero_rtt_handshake"))
    if "insecure" in q or "allow_insecure" in q:
        outbound["tls"]["insecure"] = to_bool(one(q, "insecure") or one(q, "allow_insecure"))
    if "disable_sni" in q:
        outbound["tls"]["disable_sni"] = to_bool(one(q, "disable_sni"))
    return name, outbound


def parse_anytls(link, index):
    u = urlsplit(link)
    if u.scheme.lower() != "anytls" or not u.hostname or not u.port:
        raise ValueError("AnyTLS 链接缺少服务器地址或端口")
    password = u.password if u.password is not None else u.username
    if not password:
        raise ValueError("AnyTLS 链接缺少密码")
    q = parse_qs(u.query, keep_blank_values=True)
    name = unquote(u.fragment) or f"AnyTLS-{index}"
    outbound = {"type": "anytls", "tag": safe_tag(name, index, "anytls"),
                "server": u.hostname, "server_port": u.port,
                "password": unquote(password), "tls": {"enabled": True}}
    sni = one(q, "sni") or one(q, "peer")
    if sni:
        outbound["tls"]["server_name"] = sni
    fp = one(q, "fp")
    if fp:
        outbound["tls"]["utls"] = {"enabled": True, "fingerprint": fp}
    if "insecure" in q or "allow_insecure" in q:
        outbound["tls"]["insecure"] = to_bool(one(q, "insecure") or one(q, "allow_insecure"))
    alpn = one(q, "alpn")
    if alpn:
        outbound["tls"]["alpn"] = [item for item in alpn.split(",") if item]
    return name, outbound


NATIVE_JSON_PROTOCOLS = {
    "vless", "vmess", "trojan", "shadowsocks", "hysteria2",
    "http", "socks", "tuic", "anytls",
}


def read_singbox_json(path):
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        raise ValueError(f"sing-box JSON 文件读取或解析失败：{exc}") from exc
    if isinstance(data, list):
        outbounds = data
    elif isinstance(data, dict):
        outbounds = data.get("outbounds")
    else:
        outbounds = None
    if not isinstance(outbounds, list):
        raise ValueError("JSON 顶层必须是 sing-box 配置对象（包含 outbounds 数组）或 outbound 数组")
    parsed, errors = [], []
    for index, original in enumerate(outbounds, 1):
        try:
            if not isinstance(original, dict):
                raise ValueError("outbound 项不是 JSON 对象")
            outbound = json.loads(json.dumps(original, ensure_ascii=False))
            protocol = str(outbound.get("type") or "").lower()
            if protocol not in NATIVE_JSON_PROTOCOLS:
                raise ValueError(f"不导入此 outbound 类型：{protocol or '缺少 type'}")
            server = outbound.get("server")
            port = outbound.get("server_port")
            if not isinstance(server, str) or not server.strip():
                raise ValueError("缺少有效的 server")
            if isinstance(port, bool) or not str(port).isdigit() or not 1 <= int(port) <= 65535:
                raise ValueError("server_port 必须是 1–65535 的整数")
            outbound["server"] = server.strip()
            outbound["server_port"] = int(port)
            if protocol in {"vless", "vmess", "tuic"} and not outbound.get("uuid"):
                raise ValueError("缺少 uuid")
            if protocol in {"trojan", "hysteria2", "anytls"} and not outbound.get("password"):
                raise ValueError("缺少 password")
            if protocol == "shadowsocks" and (not outbound.get("method") or outbound.get("password") is None):
                raise ValueError("Shadowsocks 缺少 method 或 password")
            name = str(outbound.get("tag") or f"{protocol.upper()}-{index}")
            outbound["tag"] = safe_tag(name, index, protocol)
            parsed.append((name, outbound))
        except Exception as exc:
            errors.append((index, str(exc)))
    return parsed, errors


def parse_link(link, index):
    scheme = urlsplit(link).scheme.lower()
    parsers = {
        "vless": parse_vless,
        "hysteria2": parse_hysteria2,
        "hy2": parse_hysteria2,
        "vmess": parse_vmess,
        "trojan": parse_trojan,
        "ss": parse_shadowsocks,
        "http": parse_http,
        "https": parse_http,
        "socks": parse_socks,
        "socks5": parse_socks,
        "tuic": parse_tuic,
        "anytls": parse_anytls,
    }
    if scheme not in parsers:
        raise ValueError(f"暂不支持的协议：{scheme or '未知'}")
    return parsers[scheme](link, index)


def fingerprint(outbound):
    # tag 和备注不参与指纹；认证字段只参与哈希，不写入日志。
    normalized = dict(outbound)
    normalized.pop("tag", None)
    payload = json.dumps(normalized, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def connect_db(path):
    import sqlite3
    from initialize_database import initialize_nodes_db
    initialize_nodes_db(path)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS nodes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            fingerprint TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            protocol TEXT NOT NULL,
            server TEXT NOT NULL,
            server_port INTEGER NOT NULL,
            outbound_json TEXT NOT NULL,
            exit_ip TEXT,
            region_code TEXT,
            region_name TEXT,
            status TEXT NOT NULL DEFAULT 'pending',
            checked_at TEXT,
            last_success_at TEXT,
            created_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL
        )
    """)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_nodes_region ON nodes(region_code)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_nodes_status ON nodes(status)")
    conn.commit()
    return conn


def read_nodes_file(path):
    if not path.exists():
        raise FileNotFoundError(f"找不到节点文件：{path}")
    parsed, errors = [], []
    lines = path.read_text(encoding="utf-8-sig").splitlines()
    for line_no, raw in enumerate(lines, 1):
        link = raw.strip()
        if not link or link.startswith("#"):
            continue
        try:
            name, outbound = parse_link(link, len(parsed) + 1)
            parsed.append((name, outbound))
        except Exception as exc:
            errors.append((line_no, str(exc)))
    return parsed, errors


def import_outbound_records(args, parsed, errors, source_label):
    conn = connect_db(args.db)
    added, recheck_existing, duplicates = [], [], 0
    now = utc_now()
    try:
        for name, outbound in parsed:
            fp = fingerprint(outbound)
            row = conn.execute(
                "SELECT id, status, exit_ip, region_code FROM nodes WHERE fingerprint=?",
                (fp,),
            ).fetchone()
            if row:
                conn.execute("UPDATE nodes SET name=?, last_seen_at=? WHERE fingerprint=?",
                             (name, now, fp))
                duplicates += 1
                if row["status"] != "active" or not row["exit_ip"] or not row["region_code"]:
                    recheck_existing.append(row["id"])
                continue
            conn.execute("""
                INSERT INTO nodes (
                    fingerprint,name,protocol,server,server_port,outbound_json,
                    status,created_at,last_seen_at
                ) VALUES (?,?,?,?,?,?,?,?,?)
            """, (fp, name, outbound["type"], outbound["server"], int(outbound["server_port"]),
                  json.dumps(outbound, ensure_ascii=False), "pending", now, now))
            added.append(conn.execute("SELECT last_insert_rowid()").fetchone()[0])
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    check_ids = sorted(set(added + recheck_existing))
    print(f"导入完成：新增 {len(added)} 条，已存在/重复 {duplicates} 条，其中需要重新检测 {len(recheck_existing)} 条。")
    for item_no, message in errors:
        print(f"解析失败：第 {item_no} 项：{message}")
    if check_ids and not args.no_detect:
        print(f"\n开始逐个检测{source_label}中的新增节点及需要重测的已有节点（不会并发启动全部节点）……")
        print("本次参与检测节点ID：" + ",".join(str(x) for x in check_ids), flush=True)
        detect_ids(args, check_ids)
    elif check_ids:
        print("已跳过自动检测；之后可在节点管理页重新检测。")
    if not parsed:
        print("没有解析到有效节点。")
    return 0


def import_nodes(args):
    parsed, errors = read_nodes_file(args.input)
    return import_outbound_records(args, parsed, errors, "分享链接")


def import_json_nodes(args):
    try:
        parsed, errors = read_singbox_json(args.input)
    except ValueError as exc:
        print(f"JSON 导入失败：{exc}")
        return 1
    return import_outbound_records(args, parsed, errors, "sing-box JSON")


def import_mixed_nodes(args):
    try:
        from node_import_formats import parse_import_content
        source = args.input.read_text(encoding="utf-8-sig")
        parsed, errors, detected_format = parse_import_content(
            source, parse_link, read_singbox_json
        )
    except Exception as exc:
        print(f"多格式导入失败：{exc}")
        return 1
    print(f"自动识别输入格式：{detected_format}")
    return import_outbound_records(args, parsed, errors, detected_format)


def find_executable(value, fallback):
    candidate = value or fallback
    found = shutil.which(candidate)
    if found:
        return found
    p = Path(candidate)
    if p.exists():
        return str(p.resolve())
    raise FileNotFoundError(f"找不到 sing-box：{candidate}")


def find_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def load_geoip(path):
    if not path.exists():
        raise FileNotFoundError(f"找不到 GeoIP 数据库：{path}")
    try:
        import maxminddb
    except ImportError as exc:
        raise RuntimeError("缺少 maxminddb 模块，请运行：python -m pip install maxminddb") from exc
    try:
        reader = maxminddb.open_database(str(path))
        metadata = reader.metadata()
        if not hasattr(metadata, "database_type"):
            reader.close()
            raise RuntimeError("无法识别 MMDB 数据库格式")
        return reader
    except Exception as exc:
        raise RuntimeError(f"GeoIP 数据库无法打开：{exc}") from exc


def geoip_region(reader, ip_text):
    record = reader.get(ip_text) or {}
    region = record.get("country") or record.get("registered_country") or {}
    code = region.get("iso_code")
    names = region.get("names") or {}
    name = names.get("zh-CN") or names.get("en") or code
    return code, name


def probe_one(node, singbox, geoip_reader, timeout):
    outbound = json.loads(node["outbound_json"])
    outbound["tag"] = "probe-out"
    port = find_free_port()
    config = {
        "log": {"level": "warn"},
        "inbounds": [{
            "type": "socks",
            "tag": "probe-in",
            "listen": "127.0.0.1",
            "listen_port": port,
        }],
        "outbounds": [outbound, {"type": "direct", "tag": "direct"}],
        "route": {"final": "probe-out"},
    }

    with tempfile.TemporaryDirectory(prefix="sb-node-probe-") as temp_dir:
        config_path = Path(temp_dir) / "config.json"
        config_path.write_text(json.dumps(config, ensure_ascii=False), encoding="utf-8")
        check = subprocess.run(
            [singbox, "check", "-c", str(config_path)],
            capture_output=True, text=True, timeout=20,
        )
        if check.returncode != 0:
            detail = (check.stderr or check.stdout or "sing-box 配置检查失败").strip()
            raise RuntimeError(f"配置检查失败：{detail[-700:]}")

        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        proc = subprocess.Popen(
            [singbox, "run", "-c", str(config_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creationflags,
        )
        try:
            # 等待本地 SOCKS 监听启动，并检查进程是否提前退出。
            ready = False
            for _ in range(30):
                if proc.poll() is not None:
                    raise RuntimeError(f"sing-box 提前退出，退出码 {proc.returncode}")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                        ready = True
                        break
                except OSError:
                    time.sleep(0.2)
            if not ready:
                raise RuntimeError("等待本地 SOCKS 入口启动超时")

            curl = shutil.which("curl.exe") or shutil.which("curl")
            if not curl:
                raise RuntimeError("找不到 curl；请安装系统 curl 并确认 PATH 可用")
            result = subprocess.run(
                [
                    curl, "--fail", "--silent", "--show-error",
                    "--connect-timeout", str(min(timeout, 12)),
                    "--max-time", str(timeout),
                    "--socks5-hostname", f"127.0.0.1:{port}",
                    IP_CHECK_URL,
                ],
                capture_output=True, text=True, timeout=timeout + 5,
            )
            if result.returncode != 0:
                detail = (result.stderr or result.stdout or "出口 IP 查询失败").strip()
                raise RuntimeError(detail[-500:])
            ip_text = result.stdout.strip()
            ipaddress.ip_address(ip_text)
            code, region_name = geoip_region(geoip_reader, ip_text)
            if not code:
                return ip_text, None, None, "unknown"
            return ip_text, code, region_name, "active"
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)


def detect_ids(args, ids=None):
    singbox = find_executable(args.singbox, os.environ.get("MULTIREGION_SINGBOX_BIN", str(SCRIPT_DIR / ("sing-box.exe" if os.name == "nt" else "sing-box"))))
    reader = load_geoip(args.geoip)
    conn = connect_db(args.db)
    if ids is None:
        rows = conn.execute(
            "SELECT * FROM nodes WHERE status!='active' OR exit_ip IS NULL ORDER BY id"
        ).fetchall()
    else:
        placeholders = ",".join("?" for _ in ids)
        rows = conn.execute(
            f"SELECT * FROM nodes WHERE id IN ({placeholders}) ORDER BY id", ids
        ).fetchall() if ids else []

    if not rows:
        print("没有需要检测的节点。")
    try:
        for i, node in enumerate(rows, 1):
            print(f"[{i}/{len(rows)}] 检测节点 #{node['id']} {node['name']} ({node['protocol']}) ……", flush=True)
            try:
                ip_text, code, region_name, status = probe_one(
                    node, singbox, reader, args.timeout
                )

                if status != "active" or not ip_text:
                    conn.execute(
                        "UPDATE nodes SET status='failed', checked_at=? WHERE id=?",
                        (utc_now(), node["id"]),
                    )
                    conn.commit()
                    print(
                        f"    检测失败，已保留节点 #{node['id']}："
                        f"status={status}, IP={ip_text or '无'}"
                    )
                    continue

                if not code:
                    conn.execute("""
                        UPDATE nodes SET exit_ip=?,status='active',
                        checked_at=?,last_success_at=? WHERE id=?
                    """, (ip_text, utc_now(), utc_now(), node["id"]))
                    conn.commit()
                    print(f"    连通性检测成功：出口 {ip_text}；GeoIP 暂时无法识别地区，保留在未分类区。")
                    continue

                conn.execute("""
                    UPDATE nodes SET exit_ip=?,region_code=?,region_name=?,
                    status='active',checked_at=?,last_success_at=? WHERE id=?
                """, (
                    ip_text, code, region_name, utc_now(),
                    utc_now(), node["id"],
                ))
                conn.commit()

                label = f"{code} / {region_name}"
                print(f"    成功：出口 {ip_text} | {label}")
            except Exception as exc:
                conn.execute(
                    "UPDATE nodes SET status='failed', checked_at=? WHERE id=?",
                    (utc_now(), node["id"]),
                )
                conn.commit()
                print(f"    检测失败，已保留节点 #{node['id']}：{exc}")
    finally:
        reader.close()
        conn.close()
    return 0

def add_region_group(args):
    import sqlite3

    name = args.name.strip()
    code = args.code.strip().upper()

    if not name:
        raise ValueError("地区分类名称不能为空")

    if not re.fullmatch(r"[A-Z]{2}", code):
        raise ValueError("地区代码必须是两个英文字母，例如 TH、JP、US")

    conn = connect_db(args.db)
    try:
        conn.execute(
            """
            INSERT INTO region_groups (name, region_code, created_at)
            VALUES (?, ?, ?)
            """,
            (name, code, utc_now()),
        )
        conn.commit()
        print(f"地区分类创建成功：{name} ({code})")
    except sqlite3.IntegrityError:
        conn.rollback()
        raise ValueError(f"地区代码 {code} 已经存在，不能重复创建")
    finally:
        conn.close()

    return 0


def list_region_groups(args):
    conn = connect_db(args.db)

    rows = conn.execute("""
        SELECT
            g.id,
            g.name,
            g.region_code,
            COUNT(n.id) AS node_count,
            COALESCE(SUM(
                CASE WHEN n.region_code = g.region_code THEN 1 ELSE 0 END
            ), 0) AS matched_count,
            COALESCE(SUM(
                CASE
                    WHEN n.region_code IS NOT NULL
                     AND n.region_code != g.region_code
                    THEN 1 ELSE 0
                END
            ), 0) AS mismatched_count
        FROM region_groups g
        LEFT JOIN nodes n ON n.group_id = g.id
        GROUP BY g.id
        ORDER BY g.region_code
    """).fetchall()

    if not rows:
        print("目前没有地区分类。")
    else:
        print(f"地区分类数量：{len(rows)}")
        print("-" * 75)

        for row in rows:
            print(
                f"ID：{row['id']} | "
                f"{row['name']} ({row['region_code']}) | "
                f"节点：{row['node_count']} | "
                f"地区匹配：{row['matched_count']} | "
                f"地区不匹配：{row['mismatched_count']}"
            )

    conn.close()
    return 0


def delete_region_group(args):
    conn = connect_db(args.db)

    group = conn.execute(
        "SELECT * FROM region_groups WHERE id=?",
        (args.id,),
    ).fetchone()

    if not group:
        conn.close()
        raise ValueError(f"找不到 ID 为 {args.id} 的地区分类")

    node_count = conn.execute(
        "SELECT COUNT(*) FROM nodes WHERE group_id=?",
        (args.id,),
    ).fetchone()[0]

    endpoint_count = conn.execute(
        "SELECT COUNT(*) FROM proxy_endpoints WHERE group_id=?",
        (args.id,),
    ).fetchone()[0]

    selection_count = conn.execute(
        "SELECT COUNT(*) FROM region_selections WHERE group_id=?",
        (args.id,),
    ).fetchone()[0]

    print(f"准备删除分类：{group['name']} ({group['region_code']})")
    print(f"关联节点：{node_count}")
    print(f"代理入口：{endpoint_count}")
    print(f"当前节点选择记录：{selection_count}")

    if not args.yes:
        conn.close()
        print("尚未删除。确认后请添加 --yes 参数重新执行。")
        return 1

    conn.execute(
        "DELETE FROM region_groups WHERE id=?",
        (args.id,),
    )
    conn.commit()
    conn.close()

    print("地区分类已删除。")
    print("原分类下的节点已恢复为未分类状态。")
    print("关联的节点选择记录和代理入口记录已按外键规则删除。")

    return 0


def check_one_node(args):
    """手动检测单个节点；失败保留节点及上一次成功的出口信息。"""

    singbox = find_executable(
        args.singbox,
        os.environ.get("MULTIREGION_SINGBOX_BIN", str(SCRIPT_DIR / ("sing-box.exe" if os.name == "nt" else "sing-box"))),
    )
    reader = load_geoip(args.geoip)
    conn = connect_db(args.db)

    try:
        node = conn.execute(
            "SELECT * FROM nodes WHERE id=?",
            (args.id,),
        ).fetchone()

        if not node:
            raise ValueError(f"找不到节点 ID：{args.id}")

        print(f"开始手动检测节点 #{node['id']}：{node['name']}")

        try:
            ip_text, code, region_name, status = probe_one(
                node, singbox, reader, args.timeout
            )

            if status != "active" or not ip_text:
                conn.execute(
                    """
                    UPDATE nodes
                    SET status='failed', checked_at=?
                    WHERE id=?
                    """,
                    (utc_now(), node["id"]),
                )
                conn.commit()
                print(f"检测失败：节点 #{node['id']}，未能取得出口 IP。")
                print("已保留节点记录及上一次成功的出口信息。")
                return 1

            if not code:
                conn.execute(
                    """
                    UPDATE nodes
                    SET exit_ip=?, status='active', checked_at=?, last_success_at=?
                    WHERE id=?
                    """,
                    (ip_text, utc_now(), utc_now(), node["id"]),
                )
                conn.commit()
                print(f"节点 #{node['id']} 连通性检测成功，出口 IP：{ip_text}")
                print("GeoIP 暂时无法识别地区，节点保留在未分类区，可手动归类。")
                return 0

            old_code = (node["region_code"] or "").upper()
            new_code = code.upper()

            conn.execute(
                """
                UPDATE nodes
                SET exit_ip=?,
                    region_code=?,
                    region_name=?,
                    status='active',
                    checked_at=?,
                    last_success_at=?
                WHERE id=?
                """,
                (
                    ip_text,
                    new_code,
                    region_name,
                    utc_now(),
                    utc_now(),
                    node["id"],
                ),
            )

            # 如果出口地区发生变化，取消原来的当前节点选择。
            if old_code and old_code != new_code:
                removed = conn.execute(
                    "DELETE FROM region_selections WHERE node_id=?",
                    (node["id"],),
                ).rowcount

                if removed:
                    print("出口地区已变化，原分类的当前节点选择已自动取消。")

            conn.commit()

            print(f"检测成功：节点 #{node['id']}")
            print(f"出口 IP：{ip_text}")
            print(f"实际出口地区：{new_code} / {region_name}")

            if old_code and old_code != new_code:
                print(f"原出口地区：{old_code}")
                print("请根据新的实际出口地区手动移动分类。")

            return 0

        except Exception as exc:
            conn.execute(
                """
                UPDATE nodes
                SET status='failed', checked_at=?
                WHERE id=?
                """,
                (utc_now(), node["id"]),
            )
            conn.commit()

            print(f"检测失败：{exc}")
            print("已保留节点记录及上一次成功的出口信息。")
            return 1

    finally:
        reader.close()
        conn.close()


def check_pending_nodes(args):
    """顺序重新检测数据库中所有未成功识别的节点，失败时保留节点记录。"""
    conn = connect_db(args.db)
    try:
        rows = conn.execute("""
            SELECT id, name
            FROM nodes
            WHERE status != 'active'
               OR exit_ip IS NULL OR exit_ip = ''
            ORDER BY id
        """).fetchall()
        node_ids = [row["id"] for row in rows]
    finally:
        conn.close()

    if not node_ids:
        print("没有需要重新检测的节点。")
        print("仍将执行一次地区自动归类，处理此前已检测成功但尚未归类的节点。")
        auto_group_nodes(argparse.Namespace(db=args.db))
        return 0

    print(f"准备重新检测 {len(node_ids)} 条节点；逐条执行，不会并发启动 sing-box。")
    success_count = 0
    failed_count = 0
    for index, node_id in enumerate(node_ids, 1):
        print(f"\n===== [{index}/{len(node_ids)}] 节点 #{node_id} =====", flush=True)
        result = check_one_node(argparse.Namespace(
            db=args.db,
            geoip=args.geoip,
            singbox=args.singbox,
            id=node_id,
            timeout=args.timeout,
        ))
        if result == 0:
            success_count += 1
        else:
            failed_count += 1

    print("\n批量重新检测完成：")
    print(f"成功：{success_count} 条")
    print(f"未成功：{failed_count} 条（记录保留，可再次检测）")
    print("\n===== 检测后自动归类 =====")
    auto_group_nodes(argparse.Namespace(db=args.db))
    return 0

def check_all_nodes(args):
    """按顺序重新检测数据库中的全部节点，不删除或重建节点记录。"""
    conn = connect_db(args.db)
    try:
        rows = conn.execute("SELECT id FROM nodes ORDER BY id").fetchall()
        node_ids = [row["id"] for row in rows]
    finally:
        conn.close()

    if not node_ids:
        print("节点数据库为空，没有可检测的节点。")
        auto_group_nodes(argparse.Namespace(db=args.db))
        return 0

    print(f"准备重新检测全部 {len(node_ids)} 条节点；逐条执行，不会并发启动 sing-box。")
    success_count = 0
    failed_count = 0
    for index, node_id in enumerate(node_ids, 1):
        print(f"\n===== [{index}/{len(node_ids)}] 节点 #{node_id} =====", flush=True)
        result = check_one_node(argparse.Namespace(
            db=args.db, geoip=args.geoip, singbox=args.singbox,
            id=node_id, timeout=args.timeout,
        ))
        if result == 0:
            success_count += 1
        else:
            failed_count += 1
    print(f"\n全部节点检测完成：成功 {success_count} 条，未成功 {failed_count} 条。")
    print("\n===== 检测后自动归类 =====")
    auto_group_nodes(argparse.Namespace(db=args.db))
    return 0


def move_node(args):
    conn = connect_db(args.db)

    node = conn.execute(
        "SELECT id, name, region_code, group_id FROM nodes WHERE id=?",
        (args.id,),
    ).fetchone()

    if not node:
        conn.close()
        raise ValueError(f"找不到节点 ID：{args.id}")

    group = conn.execute(
        "SELECT id, name, region_code FROM region_groups WHERE id=?",
        (args.group_id,),
    ).fetchone()

    if not group:
        conn.close()
        raise ValueError(f"找不到地区分类 ID：{args.group_id}")

    if not node["region_code"]:
        conn.close()
        raise ValueError(
            f"节点 #{args.id} 没有已识别的出口地区，不能归类。"
        )

    if node["region_code"].upper() != group["region_code"].upper():
        conn.close()
        raise ValueError(
            f"地区不匹配：节点实际出口地区为 {node['region_code']}，"
            f"目标分类为 {group['region_code']}。"
        )


    old_group_id = node["group_id"]

    conn.execute(
        "UPDATE nodes SET group_id=? WHERE id=?",
        (group["id"], node["id"]),
    )

    # 移动分类时，清除该节点在原分类中的当前选择记录。
    if old_group_id is not None and old_group_id != group["id"]:
        conn.execute(
            "DELETE FROM region_selections WHERE node_id=? AND group_id=?",
            (node["id"], old_group_id),
        )

    conn.commit()

    conn.close()

    print(
        f"节点移动成功：#{node['id']} {node['name']} "
        f"→ {group['name']} ({group['region_code']})"
    )

    return 0


def ungroup_node(args):
    conn = connect_db(args.db)

    node = conn.execute(
        "SELECT id, name, group_id FROM nodes WHERE id=?",
        (args.id,),
    ).fetchone()

    if not node:
        conn.close()
        raise ValueError(f"找不到节点 ID：{args.id}")

    if node["group_id"] is None:
        conn.close()
        print(f"节点 #{args.id} 本来就没有所属分类。")
        return 0

    conn.execute(
        "UPDATE nodes SET group_id=NULL WHERE id=?",
        (args.id,),
    )
    conn.commit()
    conn.close()

    print(f"节点已移出分类：#{node['id']} {node['name']}")
    return 0


def select_node(args):
    """将指定节点设为所属地区的当前使用节点。"""
    conn = connect_db(args.db)

    try:
        conn.execute("BEGIN IMMEDIATE")

        node = conn.execute("""
            SELECT
                n.id,
                n.name,
                n.status,
                n.enabled,
                n.group_id,
                n.region_code,
                n.exit_ip,
                g.name AS group_name,
                g.region_code AS group_region_code
            FROM nodes n
            LEFT JOIN region_groups g ON g.id = n.group_id
            WHERE n.id = ?
        """, (args.id,)).fetchone()

        if not node:
            raise ValueError(f"找不到节点 ID：{args.id}")

        if node["group_id"] is None:
            raise ValueError(
                f"节点 #{args.id} 尚未归入地区分类，不能设为当前节点。"
            )

        if node["status"] != "active":
            raise ValueError(
                f"节点 #{args.id} 状态不是 active，不能选择。"
            )

        if not node["enabled"]:
            raise ValueError(
                f"节点 #{args.id} 已禁用，不能选择。"
            )

        if not node["exit_ip"] or not node["region_code"]:
            raise ValueError(
                f"节点 #{args.id} 缺少出口 IP 或地区信息，不能选择。"
            )

        if node["region_code"].upper() != node["group_region_code"].upper():
            raise ValueError(
                f"节点 #{args.id} 的实际出口地区与所属分类不一致。"
            )

        now = utc_now()

        conn.execute("""
            INSERT INTO region_selections (group_id, node_id, selected_at)
            VALUES (?, ?, ?)
            ON CONFLICT(group_id) DO UPDATE SET
                node_id = excluded.node_id,
                selected_at = excluded.selected_at
        """, (node["group_id"], node["id"], now))
        conn.execute("""
            INSERT INTO upstream_profiles
                (profile_key, group_id, name, node_id, enabled, created_at, updated_at)
            VALUES (?, ?, '上游1', ?, 1, ?, ?)
            ON CONFLICT(profile_key) DO UPDATE SET
                node_id=excluded.node_id, enabled=1, updated_at=excluded.updated_at
        """, (f"default-{node['group_id']}", node["group_id"], node["id"], now, now))

        conn.commit()

        print("当前节点选择成功：")
        print(
            f"地区：{node['group_name']} "
            f"({node['group_region_code']})"
        )
        print(f"节点：#{node['id']} {node['name']}")
        print(f"出口 IP：{node['exit_ip']}")
        print("SOCKS5 和 HTTP 将共用此节点。")

    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    return 0


def list_current_nodes(args):
    """查看所有地区当前选择的节点。"""
    conn = connect_db(args.db)

    try:
        rows = conn.execute("""
            SELECT
                g.id AS group_id,
                g.name AS group_name,
                g.region_code,
                n.id AS node_id,
                n.name AS node_name,
                n.protocol,
                n.exit_ip,
                n.status,
                n.enabled,
                s.selected_at
            FROM region_groups g
            LEFT JOIN region_selections s
                ON s.group_id = g.id
            LEFT JOIN nodes n
                ON n.id = s.node_id
            ORDER BY g.region_code
        """).fetchall()

        print(f"地区分类数量：{len(rows)}")
        print("-" * 90)

        selected_count = 0

        for row in rows:
            if row["node_id"] is None:
                print(
                    f"{row['group_name']} ({row['region_code']})"
                    "：尚未选择当前节点"
                )
                continue

            selected_count += 1

            print(
                f"{row['group_name']} ({row['region_code']})"
                f" | 节点 #{row['node_id']}"
                f" | {row['protocol']}"
                f" | {row['exit_ip']}"
                f" | {row['node_name']}"
            )

            if row["status"] != "active" or not row["enabled"]:
                print("    警告：当前选择的节点已失效或被禁用。")

        print("-" * 90)
        print(f"已选择当前节点的地区：{selected_count}")

    finally:
        conn.close()

    return 0


def unselect_node(args):
    """取消指定地区的当前节点选择。"""
    conn = connect_db(args.db)

    try:
        group = conn.execute("""
            SELECT id, name, region_code
            FROM region_groups
            WHERE id = ?
        """, (args.group_id,)).fetchone()

        if not group:
            raise ValueError(
                f"找不到地区分类 ID：{args.group_id}"
            )

        cursor = conn.execute(
            "DELETE FROM region_selections WHERE group_id = ?",
            (args.group_id,),
        )
        conn.commit()

        if cursor.rowcount:
            print(
                f"已取消 {group['name']} "
                f"({group['region_code']}) 的当前节点选择。"
            )
        else:
            print(
                f"{group['name']} ({group['region_code']}) "
                "原本就没有选择当前节点。"
            )

    finally:
        conn.close()

    return 0

def list_nodes(args):
    conn = connect_db(args.db)

    rows = conn.execute("""
        SELECT
            n.id,
            n.name,
            n.protocol,
            n.server,
            n.server_port,
            n.exit_ip,
            n.region_code,
            n.region_name,
            n.status,
            n.enabled,
            n.group_id,
            g.name AS group_name,
            g.region_code AS group_region_code
        FROM nodes n
        LEFT JOIN region_groups g ON g.id = n.group_id
        ORDER BY
            n.region_code IS NULL,
            n.region_code,
            n.id
    """).fetchall()

    if not rows:
        print("数据库中还没有节点。")
    else:
        print(f"节点总数：{len(rows)}")

        for r in rows:
            region = (
                f"{r['region_code']} / {r['region_name']}"
                if r["region_code"]
                else "Unknown"
            )

            group = (
                f"{r['group_name']} ({r['group_region_code']})"
                if r["group_id"] is not None
                else "未分类"
            )

            ip = r["exit_ip"] or "-"

            enabled = "启用" if r["enabled"] else "禁用"

            print(
                f"#{r['id']:>3} | "
                f"{r['protocol']:<11} | "
                f"{region:<22} | "
                f"{r['status']:<7} | "
                f"{enabled:<4} | "
                f"{group:<20} | "
                f"{r['name']} | "
                f"{ip} | "
                f"{r['server']}:{r['server_port']}"
            )

    conn.close()
    return 0

def export_config(args):
    conn = connect_db(args.db)
    rows = conn.execute("SELECT * FROM nodes ORDER BY id").fetchall()
    if not rows:
        conn.close()
        print("数据库中没有节点。")
        return 1
    parsed = []
    for i, row in enumerate(rows, 1):
        outbound = json.loads(row["outbound_json"])
        outbound["tag"] = safe_tag(row["name"], i, outbound["type"])
        parsed.append({"name": row["name"], "outbound": outbound})
    conn.close()
    config = build_config(parsed, args.listen, args.port)
    args.output.write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"已导出 {len(parsed)} 条节点到：{args.output}")
    print(f"本地测试入口：{args.listen}:{args.port}")
    return 0


def build_config(parsed, listen="127.0.0.1", port=DEFAULT_TEST_PORT):
    outbounds = [item["outbound"] for item in parsed]
    tags = [item["outbound"]["tag"] for item in parsed]
    if not tags:
        raise ValueError("没有有效节点")
    return {
        "log": {"level": "info"},
        "inbounds": [{
            "type": "mixed", "tag": "local-test-in",
            "listen": listen, "listen_port": port,
        }],
        "outbounds": outbounds + [
            {"type": "selector", "tag": "test-select", "outbounds": tags + ["direct"], "default": tags[0]},
            {"type": "direct", "tag": "direct"},
        ],
        "route": {"final": "test-select"},
    }



DEFAULT_INTERNAL_START_PORT = 30400
DEFAULT_EXTERNAL_START_PORT = 31001
PORT_RANGE_SIZE = 600

REGION_PORTS = {
    "US": (30400, 30401),
    "JP": (30402, 30403),
    "SG": (30404, 30405),
    "HK": (30406, 30407),
    "TW": (30408, 30409),
    "AE": (30410, 30411),
    "MY": (30412, 30413),
    "BR": (30414, 30415),
    "VN": (30416, 30417),
}


def load_region_ports(setting_key="internal_start_port", default_start=DEFAULT_INTERNAL_START_PORT):
    """Load a stable per-region port map for one listener range."""
    path = CONFIG_DIR / "endpoint-port-settings.json"
    try:
        settings = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
        if setting_key == "internal_start_port":
            start = int(settings.get(setting_key, settings.get("start_port", default_start)))
        else:
            internal_start = int(settings.get("internal_start_port", settings.get("start_port", DEFAULT_INTERNAL_START_PORT)))
            start = int(settings.get(setting_key, internal_start + PORT_RANGE_SIZE + 1))
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        start = default_start
    if not 1024 <= start <= 65535 - PORT_RANGE_SIZE + 1:
        start = default_start
    return {
        code: (start + index * 2, start + index * 2 + 1)
        for index, code in enumerate(REGION_PORTS)
    }


REGION_PORTS = load_region_ports()
EXTERNAL_REGION_PORTS = load_region_ports("external_start_port", DEFAULT_EXTERNAL_START_PORT)



def read_active_region_nodes(db_path):
    """
    只读取 region_selections 中手动选择的当前节点。
    不探测节点，不修改数据库，不自动回退到其他节点。
    """
    db_path = Path(db_path).resolve()

    if not db_path.exists():
        raise FileNotFoundError(f"节点数据库不存在：{db_path}")

    uri = db_path.as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row

    try:
        status_rows = conn.execute("""
            SELECT status, COUNT(*) AS n
            FROM nodes
            GROUP BY status
        """).fetchall()

        status_counts = {
            r["status"]: r["n"]
            for r in status_rows
        }

        # 统计已经选择、但当前不符合使用条件的记录
        invalid_count = conn.execute("""
            SELECT COUNT(*)
            FROM region_selections s
            LEFT JOIN region_groups g
                ON g.id = s.group_id
            LEFT JOIN nodes n
                ON n.id = s.node_id
            WHERE
                g.id IS NULL
                OR n.id IS NULL
                OR n.status != 'active'
                OR COALESCE(n.enabled, 0) != 1
                OR n.exit_ip IS NULL
                OR n.exit_ip = ''
                OR n.region_code IS NULL
                OR UPPER(n.region_code) != UPPER(g.region_code)
                OR n.group_id != g.id
        """).fetchone()[0]

        rows = conn.execute("""
            SELECT
                n.id,
                n.name,
                n.protocol,
                n.outbound_json,
                n.exit_ip,
                n.region_code,
                n.last_success_at,
                g.name AS group_name,
                g.region_code AS group_region_code
            FROM region_selections s
            JOIN region_groups g
                ON g.id = s.group_id
            JOIN nodes n
                ON n.id = s.node_id
            WHERE n.status = 'active'
              AND n.enabled = 1
              AND n.exit_ip IS NOT NULL
              AND n.exit_ip != ''
              AND n.region_code IS NOT NULL
              AND UPPER(n.region_code) = UPPER(g.region_code)
              AND n.group_id = g.id
            ORDER BY g.region_code
        """).fetchall()

    finally:
        conn.close()

    regions = {}

    for row in rows:
        code = row["group_region_code"].upper()

        outbound = json.loads(row["outbound_json"])
        tag = f"node-{row['id']:04d}"
        outbound["tag"] = tag

        regions[code] = {
            "region_name": row["group_name"],
            "nodes": [{
                "id": row["id"],
                "name": row["name"],
                "protocol": row["protocol"],
                "exit_ip": row["exit_ip"],
                "last_success_at": row["last_success_at"],
                "tag": tag,
                "outbound": outbound,
            }],
        }

    return regions, status_counts, invalid_count


def build_region_pools(args):
    regions, status_counts, invalid_count = read_active_region_nodes(args.db)

    if not regions:
        raise RuntimeError(
            "没有可用的手动选择节点，请先使用 node select 选择节点。"
        )

    outbounds = []

    report = {
        "database": str(args.db.resolve()),
        "status_counts": status_counts,
        "region_count": len(regions),
        "selected_node_count": 0,
        "invalid_selections": invalid_count,
        "regions": {},
        "note": "仅导出数据库中手动选择的当前节点；不使用自动轮换或节点探测。",
    }

    for code, data in sorted(regions.items()):
        node = data["nodes"][0]

        outbounds.append(node["outbound"])

        report["selected_node_count"] += 1

        report["regions"][code] = {
            "region_name": data["region_name"],
            "node_count": 1,
            "selected_node": {
                k: node[k]
                for k in (
                    "id",
                    "name",
                    "protocol",
                    "exit_ip",
                    "last_success_at",
                    "tag",
                )
            },
        }

    args.output.write_text(
        json.dumps(
            {"outbounds": outbounds},
            ensure_ascii=False,
            indent=2,
        ) + "\n",
        encoding="utf-8",
    )

    args.report.write_text(
        json.dumps(report, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    print("手动选择节点配置生成完成")
    print(f"数据库节点总数：{sum(status_counts.values())}")
    print(f"已选择地区：{len(regions)}")
    print(f"已导出节点：{len(outbounds)}")
    print(f"无效选择记录：{invalid_count}")

    for code, data in sorted(regions.items()):
        node = data["nodes"][0]
        print(
            f"{code} / {data['region_name']}: "
            f"节点 #{node['id']} | "
            f"{node['protocol']} | "
            f"{node['exit_ip']}"
        )

    print(f"\n配置文件：{args.output.resolve()}")
    print(f"统计报告：{args.report.resolve()}")
    print("本次只读取数据库，没有执行节点检测或修改数据库。")

    return 0


def normalize_endpoint_protocol(value):
    value = value.lower().strip()
    aliases = {
        "socks": "socks5",
        "socks5": "socks5",
        "http": "http",
    }
    if value not in aliases:
        raise ValueError("协议只能是 socks5 或 http")
    return aliases[value]


def init_proxy_endpoints(args):
    """Initialize both independent listener ranges without overwriting assigned ports."""
    conn = connect_db(args.db)
    now = utc_now()
    created = 0
    assigned = 0

    def port_is_free(port):
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            probe.bind(("0.0.0.0", int(port)))
            return True
        except OSError:
            return False
        finally:
            probe.close()

    settings_path = CONFIG_DIR / "endpoint-port-settings.json"
    try:
        settings = json.loads(settings_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        settings = {}
    internal_start = int(settings.get("internal_start_port", settings.get("start_port", DEFAULT_INTERNAL_START_PORT)))
    external_start = int(settings.get("external_start_port", internal_start + PORT_RANGE_SIZE + 1))
    initial_mode = settings.get("initial_mode", "internal")
    if initial_mode not in ("internal", "public"):
        initial_mode = "internal"
    if not 1024 <= internal_start <= 65535 - PORT_RANGE_SIZE + 1:
        raise ValueError("内部入口起始端口超出有效范围（需预留 600 个端口）")
    if not 1024 <= external_start <= 65535 - PORT_RANGE_SIZE + 1:
        raise ValueError("外部入口起始端口超出有效范围（需预留 600 个端口）")
    internal_end = internal_start + PORT_RANGE_SIZE - 1
    external_end = external_start + PORT_RANGE_SIZE - 1
    if not (internal_end < external_start or external_end < internal_start):
        raise ValueError("内外入口各预留 600 个 TCP 端口，两个范围不能重叠")

    internal_map = {
        code: (internal_start + index * 2, internal_start + index * 2 + 1)
        for index, code in enumerate(REGION_PORTS)
    }
    external_map = {
        code: (external_start + index * 2, external_start + index * 2 + 1)
        for index, code in enumerate(REGION_PORTS)
    }
    try:
        conn.execute("BEGIN IMMEDIATE")
        groups = conn.execute("""
            SELECT id, region_code FROM region_groups
            ORDER BY UPPER(region_code), id
        """).fetchall()
        active_region_codes = {str(group["region_code"]).upper() for group in groups}
        reserved = {
            int(port)
            for code in active_region_codes
            for mapping in (internal_map, external_map)
            for port in mapping.get(code, ())
        }
        existing = conn.execute("""
            SELECT internal_port, external_port, listen_port FROM proxy_endpoints
        """).fetchall()
        used = {
            int(port)
            for row in existing
            for port in (row["internal_port"], row["external_port"], row["listen_port"])
            if port
        }

        internal_next = internal_start
        external_next = external_start

        def allocate_port(preferred, mode):
            nonlocal internal_next, external_next
            if preferred:
                candidate = int(preferred)
                if candidate not in used and port_is_free(candidate):
                    used.add(candidate)
                    return candidate
            if mode == "internal":
                while internal_next <= internal_start + PORT_RANGE_SIZE - 1:
                    candidate = internal_next
                    internal_next += 1
                    if candidate in used or candidate in reserved or not port_is_free(candidate):
                        continue
                    used.add(candidate)
                    return candidate
            else:
                while external_next <= external_start + PORT_RANGE_SIZE - 1:
                    candidate = external_next
                    external_next += 1
                    if candidate in used or candidate in reserved or not port_is_free(candidate):
                        continue
                    used.add(candidate)
                    return candidate
            raise RuntimeError(f"预留的 600 个{mode}代理 TCP 端口已用完或均不可用，请调整端口范围。")

        for group in groups:
            code = str(group["region_code"]).upper()
            preferred_internal = internal_map.get(code)
            preferred_external = external_map.get(code)
            for index, protocol in enumerate(("socks5", "http")):
                row = conn.execute("""
                    SELECT id, listen_port, internal_port, external_port,
                           enabled, internal_enabled, external_enabled
                    FROM proxy_endpoints
                    WHERE group_id=? AND protocol=?
                """, (group["id"], protocol)).fetchone()

                if row is None:
                    internal_port = allocate_port(
                        preferred_internal[index] if preferred_internal else None, "internal"
                    )
                    external_port = allocate_port(
                        preferred_external[index] if preferred_external else None, "external"
                    )
                    internal_enabled = 0
                    external_enabled = 0
                    conn.execute("""
                        INSERT INTO proxy_endpoints
                            (group_id, protocol, enabled, listen_host, listen_port,
                             internal_enabled, internal_port, external_enabled, external_port,
                             username, created_at, updated_at)
                        VALUES (?, ?, ?, '172.17.0.1', ?, ?, ?, ?, ?, 'localproxy', ?, ?)
                    """, (
                        group["id"], protocol, internal_enabled, internal_port,
                        internal_enabled, internal_port, external_enabled, external_port, now, now,
                    ))
                    created += 1
                    assigned += 2
                    continue

                internal_port = row["internal_port"] or row["listen_port"]
                external_port = row["external_port"]
                if not internal_port:
                    internal_port = allocate_port(
                        preferred_internal[index] if preferred_internal else None, "internal"
                    )
                    assigned += 1
                if not external_port:
                    external_port = allocate_port(
                        preferred_external[index] if preferred_external else None, "external"
                    )
                    assigned += 1
                internal_enabled = int(row["internal_enabled"] if row["internal_enabled"] is not None else row["enabled"])
                external_enabled = int(row["external_enabled"] or 0)
                conn.execute("""
                    UPDATE proxy_endpoints
                    SET enabled=?, listen_host='172.17.0.1', listen_port=?,
                        internal_enabled=?, internal_port=?,
                        external_enabled=?, external_port=?, updated_at=?
                    WHERE id=?
                """, (
                    internal_enabled, internal_port, internal_enabled, internal_port,
                    external_enabled, external_port, now, row["id"],
                ))

        conn.commit()
        print(f"入口初始化完成：新增记录 {created} 条，自动分配端口 {assigned} 个。")
        print(f"内部端口段起始：{internal_start}；外部端口段起始：{external_start}。")
        print(f"内部与外部入口使用独立端口；首次一键启动地区代理时默认启用 {initial_mode} 入口。")
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    return 0


def list_proxy_endpoints(args):
    conn = connect_db(args.db)

    try:
        rows = conn.execute("""
            SELECT
                g.region_code,
                g.name AS region_name,
                e.protocol,
                e.enabled,
                e.listen_host,
                e.listen_port,
                e.internal_enabled,
                e.internal_port,
                e.external_enabled,
                e.external_port
            FROM proxy_endpoints e
            JOIN region_groups g ON g.id = e.group_id
            ORDER BY g.region_code,
                CASE e.protocol
                    WHEN 'socks5' THEN 1
                    ELSE 2
                END
        """).fetchall()

        if not rows:
            print("尚未初始化入口配置，请先执行 endpoint init。")
            return 0

        print(f"{'地区':<8} {'协议':<8} {'状态':<8} {'监听地址'}")
        print("-" * 55)

        for row in rows:
            status = "启用" if row["enabled"] else "停用"
            port = row["listen_port"]
            address = (
                f"{row['listen_host']}:{port}"
                if port else "未分配端口"
            )

            print(
                f"{row['region_code']:<8} "
                f"{row['protocol']:<8} "
                f"{status:<8} "
                f"{address}"
            )

    finally:
        conn.close()

    return 0


def set_proxy_endpoint(args):
    protocol = normalize_endpoint_protocol(args.protocol)
    region = args.region.upper()
    mode = getattr(args, "mode", "internal")
    if mode not in ("internal", "public"):
        raise ValueError("入口模式只能是 internal 或 public")
    if not 1 <= args.port <= 65535:
        raise ValueError("端口范围必须是 1-65535")
    conn = connect_db(args.db)
    try:
        row = conn.execute("""
            SELECT e.id, e.internal_enabled, e.internal_port,
                   e.external_enabled, e.external_port
            FROM proxy_endpoints e
            JOIN region_groups g ON g.id=e.group_id
            WHERE UPPER(g.region_code)=? AND e.protocol=?
        """, (region, protocol)).fetchone()
        if not row:
            raise RuntimeError(f"{region} 的 {protocol} 入口不存在，请先执行 endpoint init。")
        if mode == "internal":
            conflict = conn.execute("""
                SELECT COUNT(*) FROM proxy_endpoints
                WHERE id!=? AND (
                    (internal_enabled=1 AND internal_port=?) OR
                    (external_enabled=1 AND external_port=?)
                )
            """, (row["id"], args.port, args.port)).fetchone()[0]
            if conflict or (row["external_enabled"] and row["external_port"] == args.port):
                raise RuntimeError("该端口已被内部或外部监听入口占用。")
            conn.execute("""
                UPDATE proxy_endpoints SET internal_port=?, listen_port=?, updated_at=?
                WHERE id=?
            """, (args.port, args.port, utc_now(), row["id"]))
        else:
            conflict = conn.execute("""
                SELECT COUNT(*) FROM proxy_endpoints
                WHERE id!=? AND (
                    (internal_enabled=1 AND internal_port=?) OR
                    (external_enabled=1 AND external_port=?)
                )
            """, (row["id"], args.port, args.port)).fetchone()[0]
            if conflict or (row["internal_enabled"] and row["internal_port"] == args.port):
                raise RuntimeError("该端口已被内部或外部监听入口占用。")
            conn.execute("""
                UPDATE proxy_endpoints SET external_port=?, updated_at=?
                WHERE id=?
            """, (args.port, utc_now(), row["id"]))
        conn.commit()
        print(f"{region} {protocol} {mode} 端口已设置为 {args.port}")
    finally:
        conn.close()
    return 0


def clear_proxy_endpoint(args):
    protocol = normalize_endpoint_protocol(args.protocol)
    region = args.region.upper()
    mode = getattr(args, "mode", "internal")
    conn = connect_db(args.db)
    try:
        row = conn.execute("""
            SELECT e.id FROM proxy_endpoints e
            JOIN region_groups g ON g.id=e.group_id
            WHERE UPPER(g.region_code)=? AND e.protocol=?
        """, (region, protocol)).fetchone()
        if not row:
            raise RuntimeError(f"{region} 的 {protocol} 入口不存在。")
        if mode == "internal":
            conn.execute("""
                UPDATE proxy_endpoints SET internal_port=NULL, listen_port=NULL,
                    internal_enabled=0, enabled=0, updated_at=? WHERE id=?
            """, (utc_now(), row["id"]))
        else:
            conn.execute("""
                UPDATE proxy_endpoints SET external_port=NULL, external_enabled=0,
                    updated_at=? WHERE id=?
            """, (utc_now(), row["id"]))
        conn.commit()
        print(f"{region} {protocol} {mode} 入口端口已清空。")
    finally:
        conn.close()
    return 0


def change_proxy_endpoint_state(args):
    region = args.region.upper()
    protocol = normalize_endpoint_protocol(args.protocol)
    mode = getattr(args, "mode", "internal")
    if mode not in ("internal", "public"):
        raise ValueError("入口模式只能是 internal 或 public")
    enabled = 1 if args.action == "enable" else 0
    port_column = "internal_port" if mode == "internal" else "external_port"
    enabled_column = "internal_enabled" if mode == "internal" else "external_enabled"
    conn = connect_db(args.db)
    try:
        row = conn.execute(f"""
            SELECT e.id, e.internal_port, e.external_port,
                   e.{port_column} AS listener_port,
                   e.internal_enabled, e.external_enabled
            FROM proxy_endpoints e
            JOIN region_groups g ON g.id=e.group_id
            WHERE UPPER(g.region_code)=? AND e.protocol=?
        """, (region, protocol)).fetchone()
        if not row:
            raise RuntimeError(f"{region} 的 {protocol} 入口不存在，请先执行 endpoint init。")
        if enabled and not row["listener_port"]:
            raise RuntimeError("该入口尚未设置端口，请先执行 endpoint set。")
        if enabled:
            conflict = conn.execute("""
                SELECT COUNT(*) FROM proxy_endpoints
                WHERE id!=? AND (
                    (internal_enabled=1 AND internal_port=?) OR
                    (external_enabled=1 AND external_port=?)
                )
            """, (row["id"], row["listener_port"], row["listener_port"])).fetchone()[0]
            other_enabled = row["external_enabled"] if mode == "internal" else row["internal_enabled"]
            other_port = row["external_port"] if mode == "internal" else row["internal_port"]
            if conflict or (other_enabled and other_port == row["listener_port"]):
                raise RuntimeError("该监听端口已被内部或外部入口占用。")
        if mode == "internal":
            conn.execute("""
                UPDATE proxy_endpoints SET internal_enabled=?, enabled=?, updated_at=?
                WHERE id=?
            """, (enabled, enabled, utc_now(), row["id"]))
        else:
            conn.execute("""
                UPDATE proxy_endpoints SET external_enabled=?, updated_at=?
                WHERE id=?
            """, (enabled, utc_now(), row["id"]))
        conn.commit()
        print(f"{region} {protocol} {mode} 入口已{'启用' if enabled else '停用'}。")
    finally:
        conn.close()
    return 0


def read_active_region_profiles(db_path):
    """Read enabled upstream profiles whose selected nodes passed region validation."""
    db_path = Path(db_path).resolve()
    if not db_path.exists():
        raise FileNotFoundError(f"节点数据库不存在：{db_path}")
    uri = db_path.as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    try:
        status_rows = conn.execute("SELECT status, COUNT(*) AS n FROM nodes GROUP BY status").fetchall()
        status_counts = {row["status"]: row["n"] for row in status_rows}
        total_profiles = conn.execute("SELECT COUNT(*) FROM upstream_profiles WHERE enabled=1").fetchone()[0]
        rows = conn.execute("""
            SELECT p.id, p.profile_key, p.name, p.group_id, p.node_id,
                   n.name AS node_name, n.protocol, n.outbound_json, n.exit_ip,
                   n.region_code AS node_region_code, n.status, n.enabled AS node_enabled,
                   g.name AS region_name, g.region_code AS group_region_code,
                   n.group_id AS node_group_id, n.last_success_at
            FROM upstream_profiles p
            JOIN region_groups g ON g.id=p.group_id
            JOIN nodes n ON n.id=p.node_id
            WHERE p.enabled=1
            ORDER BY UPPER(g.region_code), p.id
        """).fetchall()
    finally:
        conn.close()

    regions = {}
    invalid_count = 0
    for row in rows:
        valid = (
            row["status"] == "active"
            and row["node_enabled"] == 1
            and bool(row["exit_ip"])
            and bool(row["node_region_code"])
            and str(row["node_region_code"]).upper() == str(row["group_region_code"]).upper()
            and row["node_group_id"] == row["group_id"]
        )
        if not valid:
            invalid_count += 1
            continue
        code = str(row["group_region_code"]).upper()
        outbound = json.loads(row["outbound_json"])
        tag = f"node-{row['node_id']:04d}"
        outbound["tag"] = tag
        regions.setdefault(code, {
            "group_id": row["group_id"],
            "region_name": row["region_name"],
            "profiles": [],
        })
        regions[code]["profiles"].append({
            "id": row["id"],
            "profile_key": row["profile_key"],
            "name": row["name"],
            "node_id": row["node_id"],
            "node_name": row["node_name"],
            "protocol": row["protocol"],
            "exit_ip": row["exit_ip"],
            "last_success_at": row["last_success_at"],
            "tag": tag,
            "outbound": outbound,
        })
    invalid_count += max(0, total_profiles - len(rows))
    return regions, status_counts, invalid_count


def build_region_entrypoints(args):
    """Generate private sing-box SOCKS inbounds plus per-region profile mapping."""
    schema_conn = connect_db(args.db)
    schema_conn.close()
    regions, status_counts, invalid_count = read_active_region_profiles(args.db)
    if not regions:
        raise RuntimeError("没有可用的上游方案，未生成入口配置。")

    # Profile schema and legacy-profile migration are initialized before this read-only export.
    db_path = Path(args.db).resolve()
    db_uri = db_path.as_uri() + "?mode=ro"
    conn = sqlite3.connect(db_uri, uri=True)
    conn.row_factory = sqlite3.Row
    try:
        endpoint_rows = conn.execute("""
            SELECT g.region_code, e.protocol, e.enabled,
                   e.listen_host, e.listen_port,
                   e.internal_enabled, e.internal_port,
                   e.external_enabled, e.external_port
            FROM proxy_endpoints e
            JOIN region_groups g ON g.id = e.group_id
            WHERE e.internal_enabled=1 OR e.external_enabled=1
            ORDER BY g.region_code, e.protocol
        """).fetchall()
    finally:
        conn.close()

    endpoints = {}
    reserved_gateway_ports = set()
    for row in endpoint_rows:
        code = row["region_code"].upper()
        item = dict(row)
        endpoints.setdefault(code, []).append(item)
        if item.get("internal_enabled") and item.get("internal_port"):
            reserved_gateway_ports.add(int(item["internal_port"]) + int(args.port_offset))
        if item.get("external_enabled") and item.get("external_port"):
            reserved_gateway_ports.add(int(item["external_port"]) + int(args.port_offset))

    used_singbox_ports = set()
    username = args.username
    password = args.password
    if args.credentials.exists():
        try:
            saved = args.credentials.read_text(encoding="utf-8")
            saved_user = re.search(r"(?m)^用户名：(.+)$", saved)
            saved_password = re.search(r"(?m)^密码：(.+)$", saved)
            if saved_user and saved_password:
                if not args.password:
                    password = saved_password.group(1).strip()
                if args.username == "localproxy":
                    username = saved_user.group(1).strip()
        except OSError:
            pass
    password = password or secrets.token_urlsafe(24)

    inbounds, outbounds, route_rules = [], [], []
    gateway_endpoints, gateway_upstreams = [], {}
    used_public = set()
    outbound_tags = set()
    report = {
        "architecture": "account-gateway -> per-profile private sing-box SOCKS5 inbound",
        "listen": "gateway owns client ports; sing-box binds 127.0.0.1 only",
        "api": "127.0.0.1:9090",
        "status_counts": status_counts,
        "region_count": 0,
        "profile_count": 0,
        "selected_node_count": 0,
        "invalid_selections": invalid_count,
        "regions": {},
        "automatic_failover": False,
        "automatic_node_switching": False,
        "note": "每个地区可配置多个手动上游方案；账号绑定方案；不同方案允许选择同一原始节点。",
    }

    internal_start = int(args.internal_port_start)
    if not 1024 <= internal_start <= 65535:
        raise RuntimeError("内部 sing-box 端口起始值必须在 1024-65535。")

    for code, data in sorted(regions.items()):
        region_endpoints = endpoints.get(code, [])
        profile_configs = {}
        profile_reports = []
        for profile in data["profiles"]:
            profile_id = int(profile["id"])
            internal_port = internal_start + profile_id
            while internal_port in reserved_gateway_ports or internal_port in used_singbox_ports:
                internal_port += 1
            if not 1 <= internal_port <= 65535:
                raise RuntimeError(
                    f"{code}/{profile['name']} 的 sing-box 内部端口超出范围；请调整 internal-port-start 或减少上游方案数量。"
                )
            used_singbox_ports.add(internal_port)
            node_tag = profile["tag"]
            inbound_tag = f"in-socks-{code.lower()}-{profile_id}"
            inbounds.append({
                "type": "socks",
                "tag": inbound_tag,
                "listen": "127.0.0.1",
                "listen_port": internal_port,
                "users": [{"username": username, "password": password}],
            })
            if node_tag not in outbound_tags:
                outbounds.append(profile["outbound"])
                outbound_tags.add(node_tag)
            route_rules.append({
                "inbound": [inbound_tag],
                "action": "route",
                "outbound": node_tag,
            })
            profile_configs[profile["profile_key"]] = {
                "host": "127.0.0.1",
                "port": internal_port,
                "username": username,
                "password": password,
                "profile_name": profile["name"],
                "node_id": profile["node_id"],
                "node_name": profile["node_name"],
            }
            profile_reports.append({
                "profile_key": profile["profile_key"],
                "name": profile["name"],
                "node_id": profile["node_id"],
                "node_name": profile["node_name"],
                "protocol": profile["protocol"],
                "exit_ip": profile["exit_ip"],
                "sing_box_internal": f"127.0.0.1:{internal_port}",
                "tag": node_tag,
            })

        default_profile = next(
            (p["profile_key"] for p in data["profiles"] if p["profile_key"] == f"default-{data['group_id']}"),
            data["profiles"][0]["profile_key"],
        )
        gateway_upstreams[code] = {
            "default_profile": default_profile,
            "profiles": profile_configs,
        }

        region_report = {
            "region_name": data["region_name"],
            "profile_count": len(profile_reports),
            "profiles": profile_reports,
            "automatic_failover": False,
        }
        for endpoint in region_endpoints:
            protocol = endpoint["protocol"]
            if protocol not in ("socks5", "http"):
                raise RuntimeError(f"{code} 存在不支持的入口协议：{protocol}")
            listeners = []
            if endpoint.get("internal_enabled"):
                listeners.append(("internal", "172.17.0.1", endpoint.get("internal_port")))
            if endpoint.get("external_enabled"):
                listeners.append(("public", "0.0.0.0", endpoint.get("external_port")))
            if "internal_enabled" not in endpoint and endpoint.get("enabled"):
                listeners.append(("internal", endpoint.get("listen_host", "172.17.0.1"), endpoint.get("listen_port")))
            for access_mode, source_host, raw_port in listeners:
                source_port = int(raw_port or 0)
                port = source_port + int(args.port_offset)
                host = args.listen or source_host
                if not source_port or not 1 <= port <= 65535:
                    raise RuntimeError(f"{code} {protocol}/{access_mode} 入口端口无效或偏移后超出范围。")
                for old_host, old_port, old_code, old_protocol in used_public:
                    overlap = host == old_host or host == "0.0.0.0" or old_host == "0.0.0.0"
                    if port == old_port and overlap:
                        raise RuntimeError(
                            f"监听端口冲突：{code}/{protocol}/{access_mode} 与 "
                            f"{old_code}/{old_protocol} 都占用 {host}:{port}"
                        )
                used_public.add((host, port, code, protocol))
                gateway_endpoints.append({
                    "region_code": code,
                    "protocol": protocol,
                    "access_mode": access_mode,
                    "listen_host": host,
                    "listen_port": port,
                })
                region_report.setdefault(protocol, {})[access_mode] = {
                    "listen": f"{host}:{port}", "owner": "account_gateway"
                }
        report["regions"][code] = region_report
        report["profile_count"] += len(profile_reports)
        report["selected_node_count"] += len(profile_reports)

    if not gateway_upstreams:
        raise RuntimeError("没有可用的上游方案，未生成配置。")

    outbounds.append({"type": "direct", "tag": "direct"})
    api_port = int(args.api_port)
    if not 1 <= api_port <= 65535:
        raise RuntimeError("sing-box API 端口超出有效范围。")
    config = {
        "log": {"level": args.log_level, "timestamp": True},
        "experimental": {"clash_api": {"external_controller": f"127.0.0.1:{api_port}"}},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {"rules": route_rules, "final": "direct"},
    }
    gateway_config = {"endpoints": gateway_endpoints, "upstreams": gateway_upstreams}

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.gateway_config.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    args.gateway_config.write_text(json.dumps(gateway_config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    args.credentials.write_text(
        "sing-box 内部入口认证信息（仅供本机 account_gateway 使用）\n"
        f"用户名：{username}\n密码：{password}\n\n不要公开分享此文件。\n",
        encoding="utf-8",
    )
    try:
        os.chmod(args.output, 0o600)
        os.chmod(args.gateway_config, 0o600)
        os.chmod(args.credentials, 0o600)
    except OSError:
        pass
    report["region_count"] = len(report["regions"])
    report["config"] = str(args.output.resolve())
    report["gateway_config"] = str(args.gateway_config.resolve())
    report["credentials_file"] = str(args.credentials.resolve())
    args.report.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    print("地区代理配置生成完成（尚未启动任何服务）")
    print(f"启用地区数：{report['region_count']}")
    print(f"上游方案数量：{report['profile_count']}")
    print(f"sing-box 内部入口数量：{len(inbounds)}")
    print(f"网关入口数量：{len(gateway_endpoints)}")
    print(f"无效上游方案：{invalid_count}")
    for code, data in sorted(report["regions"].items()):
        print(f"{code} / {data['region_name']}: {data['profile_count']} 个上游方案")
        for profile in data["profiles"]:
            print(
                f"  {profile['name']}: 节点 #{profile['node_id']} "
                f"{profile['protocol']} / {profile['exit_ip']} / {profile['sing_box_internal']}"
            )
    print(f"\nsing-box 配置：{args.output.resolve()}")
    print(f"网关配置：{args.gateway_config.resolve()}")
    print(f"统计报告：{args.report.resolve()}")
    print("本次没有启动 sing-box 或 account_gateway，也没有执行节点检测。")
    return 0


def auto_group_nodes(args):
    conn = connect_db(args.db)

    try:
        # 先为所有已识别出口地区创建缺失的分类；不识别地区的节点保持未分类。
        conn.execute("BEGIN IMMEDIATE")
        region_rows = conn.execute("""
            SELECT region_code, MAX(region_name) AS region_name
            FROM nodes
            WHERE status='active'
              AND region_code IS NOT NULL AND region_code != ''
            GROUP BY UPPER(region_code)
        """).fetchall()
        created = 0
        for region in region_rows:
            code = str(region["region_code"]).upper()
            name = (region["region_name"] or code).strip()
            if not re.fullmatch(r"[A-Z]{2}", code):
                continue
            cursor = conn.execute("""
                INSERT OR IGNORE INTO region_groups (name, region_code, created_at)
                VALUES (?, ?, ?)
            """, (name, code, utc_now()))
            created += max(0, cursor.rowcount)

        rows = conn.execute("""
            SELECT n.id, n.region_code, g.id AS group_id, g.name AS group_name
            FROM nodes n
            JOIN region_groups g ON UPPER(n.region_code) = UPPER(g.region_code)
            WHERE n.status='active'
              AND n.region_code IS NOT NULL AND n.region_code != ''
              AND (n.group_id IS NULL OR n.group_id != g.id)
            ORDER BY n.region_code, n.id
        """).fetchall()

        moved = {}
        for node in rows:
            conn.execute(
                "UPDATE nodes SET group_id=? WHERE id=? AND status='active' AND (group_id IS NULL OR group_id != ?)",
                (node["group_id"], node["id"], node["group_id"]),
            )
            if conn.execute("SELECT changes()").fetchone()[0]:
                code = node["region_code"].upper()
                moved[code] = moved.get(code, 0) + 1

        conn.commit()
        print(f"自动创建地区分类：{created} 个")
        print("自动归类完成：")
        total = 0
        for code, count in sorted(moved.items()):
            group = conn.execute(
                "SELECT name FROM region_groups WHERE UPPER(region_code)=?",
                (code,),
            ).fetchone()
            print(f"  {code} / {group['name']}：{count} 条")
            total += count
        print(f"总计归类：{total} 条")

        remaining = conn.execute("""
            SELECT COUNT(*) FROM nodes
            WHERE status='active' AND group_id IS NULL
        """).fetchone()[0]
        print(f"仍未分类的有效节点：{remaining} 条（通常是地区尚未识别）")

    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    return 0



def gateway_db_list_regions(args):
    conn = connect_db(args.db)
    try:
        rows = conn.execute("SELECT UPPER(region_code) FROM region_groups ORDER BY UPPER(region_code)").fetchall()
        print(json.dumps([str(row[0]) for row in rows], ensure_ascii=False))
    finally:
        conn.close()
    return 0


def gateway_db_access_mode_apply(args):
    import sqlite3
    mode = args.mode
    if mode not in ("internal", "public"):
        raise ValueError("仅允许 internal 或 public")
    conn = connect_db(args.db)
    try:
        conn.execute("BEGIN IMMEDIATE")
        rows = conn.execute("""
            SELECT id, enabled, internal_enabled, external_enabled, listen_host
            FROM proxy_endpoints ORDER BY id
        """).fetchall()
        snapshot = [[int(row["id"]), int(row["enabled"]), int(row["internal_enabled"]),
                     int(row["external_enabled"]), str(row["listen_host"])] for row in rows]
        if mode == "public":
            missing = conn.execute("""
                SELECT COUNT(*) FROM proxy_endpoints
                WHERE external_port IS NULL OR external_port < 1
            """).fetchone()[0]
            if missing:
                raise RuntimeError("部分地区尚未分配外部端口，请先执行入口初始化")
            conn.execute("""
                UPDATE proxy_endpoints
                SET external_enabled=CASE WHEN internal_enabled=1 OR external_enabled=1 THEN 1 ELSE 0 END,
                    internal_enabled=0, enabled=0
            """)
        else:
            conn.execute("""
                UPDATE proxy_endpoints
                SET internal_enabled=CASE WHEN internal_enabled=1 OR external_enabled=1 THEN 1 ELSE 0 END,
                    external_enabled=0,
                    enabled=CASE WHEN internal_enabled=1 OR external_enabled=1 THEN 1 ELSE 0 END,
                    listen_host='172.17.0.1'
            """)
        conn.commit()
        print(json.dumps(snapshot, ensure_ascii=False, separators=(",", ":")))
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    return 0


def gateway_db_access_mode_rollback(args):
    import sqlite3
    snapshot = json.loads(args.snapshot)
    if not isinstance(snapshot, list):
        raise ValueError("访问模式回滚快照格式无效")
    seen = set()
    normalized = []
    for row in snapshot:
        if (not isinstance(row, list) or len(row) != 5
                or any(not isinstance(value, int) for value in row[:4])
                or not isinstance(row[4], str)
                or row[0] <= 0 or row[1] not in (0, 1)
                or row[2] not in (0, 1) or row[3] not in (0, 1)
                or row[0] in seen):
            raise ValueError("访问模式回滚快照包含无效记录")
        seen.add(row[0])
        normalized.append(row)
    conn = connect_db(args.db)
    try:
        conn.execute("BEGIN IMMEDIATE")
        for row_id, enabled, internal_enabled, external_enabled, listen_host in normalized:
            conn.execute("""
                UPDATE proxy_endpoints
                SET enabled=?, internal_enabled=?, external_enabled=?, listen_host=?
                WHERE id=?
            """, (enabled, internal_enabled, external_enabled, listen_host, row_id))
            if conn.execute("SELECT changes()").fetchone()[0] != 1:
                raise RuntimeError(f"入口记录 {row_id} 回滚失败")
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    print("访问模式数据库回滚完成并通过复核")
    return 0


def gateway_db_validate_region(args):
    import sqlite3
    code = args.region.upper()
    conn = connect_db(args.db)
    try:
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "upstream_profiles" in tables:
            profile_total = conn.execute("""
                SELECT COUNT(*) FROM upstream_profiles p
                JOIN region_groups g ON g.id=p.group_id
                WHERE UPPER(g.region_code)=?
            """, (code,)).fetchone()[0]
            if not profile_total:
                raise RuntimeError(
                    f"{code} 尚未添加上游线路。请先在地区详情页“上游线路管理”中添加上游，"
                    "并选择检测成功且出口地区匹配的节点。"
                )
            enabled_total = conn.execute("""
                SELECT COUNT(*) FROM upstream_profiles p
                JOIN region_groups g ON g.id=p.group_id
                WHERE UPPER(g.region_code)=? AND p.enabled=1
            """, (code,)).fetchone()[0]
            if not enabled_total:
                raise RuntimeError(
                    f"{code} 已有上游线路，但没有启用的上游。请先添加或启用至少一条上游线路。"
                )
            count = conn.execute("""
                SELECT COUNT(*) FROM upstream_profiles p
                JOIN region_groups g ON g.id=p.group_id
                JOIN nodes n ON n.id=p.node_id
                WHERE UPPER(g.region_code)=? AND p.enabled=1
                  AND n.status='active' AND n.enabled=1
                  AND n.exit_ip IS NOT NULL AND n.exit_ip!=''
                  AND n.region_code IS NOT NULL
                  AND UPPER(n.region_code)=UPPER(g.region_code)
                  AND n.group_id=g.id
            """, (code,)).fetchone()[0]
            if not count:
                raise RuntimeError(
                    f"{code} 没有检测成功且出口地区匹配的启用上游方案。"
                    "请先到“添加节点”页面重新检测节点，再回到地区详情页修复上游绑定。"
                )
        else:
            selected = conn.execute("""
                SELECT n.id, n.status, n.enabled, n.exit_ip, UPPER(n.region_code), UPPER(g.region_code)
                FROM region_selections s
                JOIN nodes n ON n.id=s.node_id
                JOIN region_groups g ON g.id=s.group_id
                WHERE UPPER(g.region_code)=?
            """, (code,)).fetchone()
            if not selected:
                raise RuntimeError(f"{code} 尚未选择可用出口节点。")
            if selected[1] != "active" or not selected[2] or not selected[3] or selected[4] != selected[5]:
                raise RuntimeError(f"{code} 当前出口节点不可用或出口地区不匹配，请重新选择节点。")
    finally:
        conn.close()
    return 0


def gateway_db_activate_region(args):
    import sqlite3
    code = args.region.upper()
    if args.mode not in ("internal", "public"):
        raise ValueError("入口模式只能是 internal 或 public")
    conn = connect_db(args.db)
    try:
        conn.execute("BEGIN IMMEDIATE")
        if args.mode == "internal":
            conn.execute("""
                UPDATE proxy_endpoints
                SET internal_enabled=1, enabled=1, listen_host='172.17.0.1'
                WHERE group_id=(SELECT id FROM region_groups WHERE UPPER(region_code)=?)
                  AND internal_enabled=0 AND external_enabled=0
            """, (code,))
        else:
            conn.execute("""
                UPDATE proxy_endpoints
                SET external_enabled=1, enabled=0
                WHERE group_id=(SELECT id FROM region_groups WHERE UPPER(region_code)=?)
                  AND internal_enabled=0 AND external_enabled=0
            """, (code,))
        rows = conn.execute("""
            SELECT e.id, e.internal_port, e.external_port
            FROM proxy_endpoints e JOIN region_groups g ON g.id=e.group_id
            WHERE UPPER(g.region_code)=?
        """, (code,)).fetchall()
        if len(rows) != 2 or any(not row["internal_port"] or not row["external_port"] for row in rows):
            raise RuntimeError(f"{code} 的内部/外部 SOCKS5 / HTTP 入口端口未能完整分配。")
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    print(f"{code} 入口初始模式已设置并通过端口检查：{args.mode}")
    return 0



def gateway_db_validate_ports(args):
    import sqlite3
    code = args.region.upper()
    conn = connect_db(args.db)
    try:
        rows = conn.execute("""
            SELECT e.id, e.internal_port, e.external_port
            FROM proxy_endpoints e JOIN region_groups g ON g.id=e.group_id
            WHERE UPPER(g.region_code)=?
        """, (code,)).fetchall()
        if len(rows) != 2 or any(not row["internal_port"] or not row["external_port"] for row in rows):
            raise RuntimeError(f"{code} 的内部/外部 SOCKS5 / HTTP 入口端口未能完整分配。")
    finally:
        conn.close()
    return 0


def gateway_db_list_endpoints(args):
    import sqlite3
    conn = connect_db(args.db)
    try:
        rows = conn.execute("""
            SELECT UPPER(g.region_code) AS region_code,
                   e.protocol, e.enabled, e.listen_host, e.listen_port,
                   e.internal_enabled, e.internal_port,
                   e.external_enabled, e.external_port
            FROM proxy_endpoints e
            JOIN region_groups g ON g.id=e.group_id
            ORDER BY UPPER(g.region_code), e.protocol
        """).fetchall()
        print(json.dumps([dict(row) for row in rows], ensure_ascii=False))
    finally:
        conn.close()
    return 0


def _gateway_db_endpoint_rows(conn):
    rows = conn.execute("""
        SELECT UPPER(g.region_code) AS region_code,
               e.protocol, e.enabled, e.listen_host, e.listen_port,
               e.internal_enabled, e.internal_port,
               e.external_enabled, e.external_port
        FROM proxy_endpoints e JOIN region_groups g ON g.id=e.group_id
    """).fetchall()
    return [dict(row) for row in rows]


def _gateway_db_validate_endpoint_rows(rows):
    active = []
    for row in rows:
        code = str(row.get("region_code", "")).upper()
        if row.get("protocol") not in ("socks5", "http"):
            raise ValueError(f"{code} 的入口协议无效")
        listeners = []
        if "internal_enabled" in row:
            if row.get("internal_enabled"):
                listeners.append(("172.17.0.1", row.get("internal_port")))
            if row.get("external_enabled"):
                listeners.append(("0.0.0.0", row.get("external_port")))
        elif row.get("enabled"):
            listeners.append((row.get("listen_host") or "172.17.0.1", row.get("listen_port")))
        for host, raw_port in listeners:
            port = int(raw_port or 0)
            if not 1 <= port <= 65535:
                raise ValueError(f"{code} 启用入口端口无效")
            for old_host, old_port, old_code, old_protocol in active:
                overlap = host == old_host or host == "0.0.0.0" or old_host == "0.0.0.0"
                if port == old_port and overlap:
                    raise ValueError(f"端口冲突：{code}/{row['protocol']} 与 {old_code}/{old_protocol} 都占用 {host}:{port}")
            active.append((host, port, code, row["protocol"]))


def gateway_db_endpoint_apply(args):
    import sqlite3
    code = args.region.upper()
    protocol = args.protocol
    mode = args.mode
    action = args.action
    if len(code) != 2 or not code.isascii() or not code.isalpha():
        raise ValueError("地区代码必须是两个英文字母")
    if protocol not in ("socks5", "http") or mode not in ("internal", "public"):
        raise ValueError("入口协议或模式无效")
    if action not in ("set", "enable", "disable"):
        raise ValueError("入口操作无效")
    if action == "set" and (args.port is None or not 1 <= args.port <= 65535):
        raise ValueError("端口范围必须是 1-65535")
    conn = connect_db(args.db)
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("""
            SELECT e.id, e.enabled, e.listen_host, e.listen_port,
                   e.internal_enabled, e.internal_port, e.external_enabled, e.external_port
            FROM proxy_endpoints e JOIN region_groups g ON g.id=e.group_id
            WHERE UPPER(g.region_code)=? AND e.protocol=?
        """, (code, protocol)).fetchone()
        if row is None:
            raise RuntimeError(f"{code} 的 {protocol} 入口不存在，请先初始化入口")
        old_values = {key: row[key] for key in (
            "enabled", "listen_host", "listen_port", "internal_enabled",
            "internal_port", "external_enabled", "external_port"
        )}
        port_col = "internal_port" if mode == "internal" else "external_port"
        enabled_col = "internal_enabled" if mode == "internal" else "external_enabled"
        if action == "set":
            if mode == "internal":
                conn.execute("UPDATE proxy_endpoints SET internal_port=?, listen_port=?, updated_at=CURRENT_TIMESTAMP WHERE id=?", (args.port, args.port, row["id"]))
            else:
                conn.execute("UPDATE proxy_endpoints SET external_port=?, updated_at=CURRENT_TIMESTAMP WHERE id=?", (args.port, row["id"]))
        else:
            current = row[port_col]
            if action == "enable" and not current:
                raise RuntimeError("该入口尚未设置端口，不能启用")
            enabled = 1 if action == "enable" else 0
            if mode == "internal":
                conn.execute("UPDATE proxy_endpoints SET internal_enabled=?, enabled=?, updated_at=CURRENT_TIMESTAMP WHERE id=?", (enabled, enabled, row["id"]))
            else:
                conn.execute(f"UPDATE proxy_endpoints SET {enabled_col}=?, updated_at=CURRENT_TIMESTAMP WHERE id=?", (enabled, row["id"]))
        _gateway_db_validate_endpoint_rows(_gateway_db_endpoint_rows(conn))
        snapshot = {"region": code, "protocol": protocol, "row_id": int(row["id"]), "old_values": old_values}
        conn.commit()
        print(json.dumps(snapshot, ensure_ascii=False, separators=(",", ":")))
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    return 0


def gateway_db_endpoint_rollback(args):
    import sqlite3
    snapshot = json.loads(args.snapshot)
    code = str(snapshot.get("region", "")).upper()
    protocol = snapshot.get("protocol")
    row_id = snapshot.get("row_id")
    old = snapshot.get("old_values")
    required = {"enabled", "listen_host", "listen_port", "internal_enabled", "internal_port", "external_enabled", "external_port"}
    if len(code) != 2 or protocol not in ("socks5", "http") or not isinstance(row_id, int) or not isinstance(old, dict) or set(old) != required:
        raise ValueError("数据库回滚快照格式无效")
    conn = connect_db(args.db)
    try:
        conn.execute("BEGIN IMMEDIATE")
        found = conn.execute("""
            SELECT e.id FROM proxy_endpoints e JOIN region_groups g ON g.id=e.group_id
            WHERE e.id=? AND e.protocol=? AND UPPER(g.region_code)=?
        """, (row_id, protocol, code)).fetchone()
        if not found:
            raise RuntimeError("数据库回滚目标记录不存在或不匹配")
        conn.execute("""
            UPDATE proxy_endpoints
            SET enabled=?, listen_host=?, listen_port=?, internal_enabled=?, internal_port=?,
                external_enabled=?, external_port=?, updated_at=CURRENT_TIMESTAMP WHERE id=?
        """, (old["enabled"], old["listen_host"], old["listen_port"], old["internal_enabled"],
              old["internal_port"], old["external_enabled"], old["external_port"], row_id))
        restored = conn.execute("""
            SELECT enabled, listen_host, listen_port, internal_enabled, internal_port,
                   external_enabled, external_port FROM proxy_endpoints WHERE id=?
        """, (row_id,)).fetchone()
        if restored is None or any(restored[k] != old[k] for k in required):
            raise RuntimeError("数据库回滚后复核值不一致")
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    print("数据库回滚完成并通过复核")
    return 0



def main():
    parser = argparse.ArgumentParser(
        description="sing-box 节点导入、SQLite 去重、出口 IP 检测和 GeoLite2 地区识别"
    )
    parser.add_argument("--db", type=Path, default=DEFAULT_DB, help="SQLite 数据库路径")
    parser.add_argument("--geoip", type=Path, default=DEFAULT_GEOIP, help="GeoLite2 MMDB 路径")
    parser.add_argument("--singbox", default=None, help="sing-box 可执行文件路径")
    sub = parser.add_subparsers(dest="command")

    p_import = sub.add_parser("import", help="导入 nodes.txt；只自动检测新节点")
    p_import.add_argument("-i", "--input", type=Path, default=DEFAULT_INPUT)
    p_import.add_argument("--no-detect", action="store_true", help="导入后暂不检测")
    p_import.add_argument("--timeout", type=int, default=20)
    p_import.set_defaults(func=import_nodes)

    p_import_json = sub.add_parser("import-json", help="导入 sing-box 原生 JSON 配置或 outbound 数组")
    p_import_json.add_argument("-i", "--input", type=Path, required=True)
    p_import_json.add_argument("--no-detect", action="store_true", help="导入后暂不检测")
    p_import_json.add_argument("--timeout", type=int, default=20)
    p_import_json.set_defaults(func=import_json_nodes)

    p_import_mixed = sub.add_parser("import-mixed", help="自动识别分享链接、Base64、Clash YAML 或 sing-box JSON")
    p_import_mixed.add_argument("-i", "--input", type=Path, required=True)
    p_import_mixed.add_argument("--no-detect", action="store_true", help="导入后暂不检测")
    p_import_mixed.add_argument("--timeout", type=int, default=20)
    p_import_mixed.set_defaults(func=import_mixed_nodes)

    p_detect = sub.add_parser("detect", help="检测尚未成功识别的节点")
    p_detect.add_argument("--timeout", type=int, default=20)
    p_detect.set_defaults(func=lambda a: detect_ids(a))

    p_list = sub.add_parser("list", help="查看节点数据库")
    p_list.set_defaults(func=list_nodes)

    # 地区分类管理
    p_group = sub.add_parser("group", help="地区分类管理")
    group_sub = p_group.add_subparsers(dest="group_command")

    p_group_add = group_sub.add_parser("add", help="创建地区分类")
    p_group_add.add_argument("--name", required=True, help="分类名称，例如泰国")
    p_group_add.add_argument("--code", required=True, help="ISO 地区代码，例如 TH")
    p_group_add.set_defaults(func=add_region_group)

    p_group_list = group_sub.add_parser("list", help="查看地区分类")
    p_group_list.set_defaults(func=list_region_groups)

    p_group_delete = group_sub.add_parser("delete", help="删除地区分类")
    p_group_delete.add_argument("--id", type=int, required=True)
    p_group_delete.add_argument(
        "--yes",
        action="store_true",
        help="确认删除分类及其关联的入口和选择记录",
    )
    p_group_delete.set_defaults(func=delete_region_group)

    # 节点分类管理
    p_node = sub.add_parser("node", help="节点分类管理")
    node_sub = p_node.add_subparsers(dest="node_command")

    p_node_move = node_sub.add_parser("move", help="移动节点到地区分类")
    p_node_move.add_argument("--id", type=int, required=True, help="节点 ID")
    p_node_move.add_argument("--group-id", type=int, required=True, help="目标分类 ID")
    p_node_move.set_defaults(func=move_node)

    p_node_check = node_sub.add_parser(
        "check",
        help="手动检测单个节点的出口 IP 和地区",
    )
    p_node_check.add_argument(
        "--id",
        type=int,
        required=True,
        help="要检测的节点 ID",
    )
    p_node_check.add_argument(
        "--timeout",
        type=int,
        default=20,
        help="出口 IP 查询超时时间（秒）",
    )
    p_node_check.set_defaults(func=check_one_node)

    p_node_check_pending = node_sub.add_parser(
        "check-pending",
        help="顺序重新检测所有未成功识别的节点，失败记录也会保留",
    )
    p_node_check_pending.add_argument(
        "--timeout", type=int, default=20,
        help="每条节点的出口 IP 查询超时时间（秒）",
    )
    p_node_check_pending.set_defaults(func=check_pending_nodes)

    p_node_check_all = node_sub.add_parser(
        "check-all",
        help="按顺序重新检测数据库中的全部节点",
    )
    p_node_check_all.add_argument(
        "--timeout", type=int, default=20,
        help="每条节点的出口 IP 查询超时时间（秒）",
    )
    p_node_check_all.set_defaults(func=check_all_nodes)

    p_node_ungroup = node_sub.add_parser("ungroup", help="将节点移出分类")
    p_node_ungroup.add_argument("--id", type=int, required=True, help="节点 ID")
    p_node_ungroup.set_defaults(func=ungroup_node)

    p_node_auto = node_sub.add_parser(
        "auto-group",
        help="根据实际出口地区自动归类节点",
    )
    p_node_auto.set_defaults(func=auto_group_nodes)


    p_node_select = node_sub.add_parser(
        "select",
        help="选择地区当前使用节点",
    )
    p_node_select.add_argument(
        "--id",
        type=int,
        required=True,
        help="节点 ID",
    )
    p_node_select.set_defaults(func=select_node)

    p_node_current = node_sub.add_parser(
        "current",
        help="查看各地区当前选择的节点",
    )
    p_node_current.set_defaults(func=list_current_nodes)

    p_node_unselect = node_sub.add_parser(
        "unselect",
        help="取消地区当前节点选择",
    )
    p_node_unselect.add_argument(
        "--group-id",
        type=int,
        required=True,
        help="地区分类 ID",
    )
    p_node_unselect.set_defaults(func=unselect_node)

    p_pool = sub.add_parser("pool", help="统计可用节点并生成地区节点池片段")
    p_pool.add_argument("-o", "--output", type=Path, default=CONFIG_DIR / "sing-box-region-pools.json")
    p_pool.add_argument("--report", type=Path, default=CONFIG_DIR / "region-pool-report.json")
    p_pool.set_defaults(func=build_region_pools)

    p_entry = sub.add_parser("entrypoints", help="生成每个地区的 SOCKS5 / HTTP 本地入口配置")
    p_entry.add_argument("-o", "--output", type=Path, default=CONFIG_DIR / "sing-box-region-entrypoints.json")
    p_entry.add_argument("--report", type=Path, default=CONFIG_DIR / "region-entrypoints-report.json")
    p_entry.add_argument("--credentials", type=Path, default=CONFIG_DIR / "region-proxy-credentials.txt")
    p_entry.add_argument("--gateway-config", type=Path, default=CONFIG_DIR / "gateway-endpoints.json")
    p_entry.add_argument("--internal-port-start", type=int, default=24000)
    p_entry.add_argument("--api-port", type=int, default=29090, help="sing-box 本机 API 端口")
    p_entry.add_argument("--listen", default=None, help="覆盖网关监听地址；本地测试建议 127.0.0.1")
    p_entry.add_argument("--port-offset", type=int, default=0, help="网关入口端口偏移；本地测试可用 10000 避免占用正式端口")
    p_entry.add_argument("--username", default="localproxy")
    p_entry.add_argument("--password", default=None, help="不指定时自动生成随机密码")
    p_entry.add_argument("--log-level", default="info", choices=["trace", "debug", "info", "warn", "error", "fatal", "panic"])
    p_entry.set_defaults(func=build_region_entrypoints)


    p_gateway_db = sub.add_parser("gateway-db", help="受控的地区网关数据库事务")
    gateway_db_sub = p_gateway_db.add_subparsers(dest="gateway_db_command", required=True)
    p_gv = gateway_db_sub.add_parser("validate-region")
    p_gv.add_argument("region")
    p_gv.set_defaults(func=gateway_db_validate_region)
    p_ga = gateway_db_sub.add_parser("activate-region")
    p_ga.add_argument("region")
    p_ga.add_argument("mode", choices=("internal", "public"))
    p_ga.set_defaults(func=gateway_db_activate_region)
    p_gvp = gateway_db_sub.add_parser("validate-ports")
    p_gvp.add_argument("region")
    p_gvp.set_defaults(func=gateway_db_validate_ports)
    p_gl = gateway_db_sub.add_parser("list-endpoints")
    p_gl.set_defaults(func=gateway_db_list_endpoints)
    p_ge = gateway_db_sub.add_parser("endpoint-apply")
    p_ge.add_argument("region")
    p_ge.add_argument("protocol", choices=("socks5", "http"))
    p_ge.add_argument("mode", choices=("internal", "public"))
    p_ge.add_argument("action", choices=("set", "enable", "disable"))
    p_ge.add_argument("port", nargs="?", type=int)
    p_ge.set_defaults(func=gateway_db_endpoint_apply)
    p_gr = gateway_db_sub.add_parser("endpoint-rollback")
    p_gr.add_argument("snapshot")
    p_gr.set_defaults(func=gateway_db_endpoint_rollback)
    p_gr = gateway_db_sub.add_parser("list-regions")
    p_gr.set_defaults(func=gateway_db_list_regions)
    p_gma = gateway_db_sub.add_parser("access-mode-apply")
    p_gma.add_argument("mode", choices=("internal", "public"))
    p_gma.set_defaults(func=gateway_db_access_mode_apply)
    p_gmr = gateway_db_sub.add_parser("access-mode-rollback")
    p_gmr.add_argument("snapshot")
    p_gmr.set_defaults(func=gateway_db_access_mode_rollback)

    # 地区代理入口管理
    p_endpoint = sub.add_parser("endpoint", help="地区代理入口管理")
    endpoint_sub = p_endpoint.add_subparsers(dest="endpoint_command")

    p_endpoint_init = endpoint_sub.add_parser(
        "init", help="初始化各地区 SOCKS5 / HTTP 入口"
    )
    p_endpoint_init.set_defaults(func=init_proxy_endpoints)

    p_endpoint_list = endpoint_sub.add_parser(
        "list", help="查看各地区入口配置"
    )
    p_endpoint_list.set_defaults(func=list_proxy_endpoints)

    p_endpoint_set = endpoint_sub.add_parser(
        "set", help="设置地区入口端口"
    )
    p_endpoint_set.add_argument("--region", required=True, help="地区代码，例如 AE")
    p_endpoint_set.add_argument("--protocol", required=True, choices=["socks5", "http"])
    p_endpoint_set.add_argument("--port", required=True, type=int)
    p_endpoint_set.add_argument("--mode", choices=["internal", "public"], default="internal")
    p_endpoint_set.set_defaults(func=set_proxy_endpoint)

    p_endpoint_clear = endpoint_sub.add_parser("clear", help="清空地区入口端口")
    p_endpoint_clear.add_argument("--region", required=True)
    p_endpoint_clear.add_argument("--protocol", required=True, choices=["socks5", "http"])
    p_endpoint_clear.add_argument("--mode", choices=["internal", "public"], default="internal")
    p_endpoint_clear.set_defaults(func=clear_proxy_endpoint)

    for action in ("enable", "disable"):
        p_state = endpoint_sub.add_parser(
            action, help=f"{'启用' if action == 'enable' else '停用'}地区入口"
        )
        p_state.add_argument("--region", required=True)
        p_state.add_argument("--protocol", required=True, choices=["socks5", "http"])
        p_state.add_argument("--mode", choices=["internal", "public"], default="internal")
        p_state.set_defaults(
            func=change_proxy_endpoint_state,
            action=action,
        )

    p_export = sub.add_parser("export", help="导出全部节点为 sing-box 测试配置")
    p_export.add_argument("-o", "--output", type=Path, default=DEFAULT_CONFIG)
    p_export.add_argument("--listen", default="127.0.0.1")
    p_export.add_argument("--port", type=int, default=DEFAULT_TEST_PORT)
    p_export.set_defaults(func=export_config)

    # 兼容旧版：不带子命令时仍按原方式生成 sing-box-test.json。
    if len(sys.argv) == 1:
        parsed, errors = read_nodes_file(DEFAULT_INPUT)
        if not parsed:
            print("没有解析到有效节点。")
            for line_no, message in errors:
                print(f"第 {line_no} 行：{message}")
            return 1
        config = build_config(
            [{"name": n, "outbound": o} for n, o in parsed]
        )
        DEFAULT_CONFIG.write_text(
            json.dumps(config, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        print(f"成功解析：{len(parsed)} 条，配置已生成：{DEFAULT_CONFIG}")
        for line_no, message in errors:
            print(f"  ERR 第 {line_no} 行：{message}")
        print("本模式只生成配置，不启动 sing-box，也不连接节点。")
        return 0 if not errors else 1

    args = parser.parse_args()
    if not args.command:
        parser.print_help()
        return 2
    try:
        return args.func(args)
    except Exception as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
