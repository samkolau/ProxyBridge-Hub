#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""TCP-only SOCKS5 / HTTP account gateway.

External SOCKS5: username/password + CONNECT only (UDP ASSOCIATE/BIND rejected).
External HTTP: Basic proxy authentication; CONNECT and one-shot HTTP requests.
Upstream: a local sing-box SOCKS5 inbound.

Account passwords are stored as PBKDF2-HMAC-SHA256 hashes. Live sessions and
traffic rates are published to SQLite once per second so a separate CLI or web
process can display online connections and current rates.
"""

import argparse
import asyncio
import base64
import getpass
import json
from functools import partial
import hashlib
import hmac
import os
import secrets
import socket
import sqlite3
import struct
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("MULTIREGION_DATA_DIR", BASE_DIR.parent / "data")).resolve()
DEFAULT_DB = DATA_DIR / "account-gateway.db"
CHUNK = 64 * 1024
HASH_ROUNDS = 310_000
STATS_INTERVAL = 1.0

# Generous defaults for long-lived IPTV sessions; can be tuned after deployment.
MAX_CONNECTIONS = 1024
MAX_ACCOUNT_CONNECTIONS = 128
SOCKS_AUTH_TIMEOUT = 15
AUTH_FAILURE_WINDOW = 60
AUTH_FAILURE_LIMIT = 20
AUTH_BLOCK_SECONDS = 60
AUTH_FAILURE_MAX_CLIENTS = 10000
AUTH_HASH_CONCURRENCY = 4


def now_text():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def db_connect(path):
    conn = sqlite3.connect(str(path), timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=10000")
    return conn


def init_db(path):
    """Create or safely migrate the isolated gateway account database.

    Legacy accounts are assigned region_code=ZZ (unassigned); no region is
    guessed. IDs, password hashes, notes, enabled state and traffic totals are
    retained. A timestamped SQLite backup is created before any migration.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with db_connect(path) as conn:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "accounts" not in tables:
            conn.execute("""CREATE TABLE accounts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                region_code TEXT NOT NULL DEFAULT 'ZZ',
                protocol TEXT NOT NULL CHECK(protocol IN ('socks5','http')),
                username TEXT NOT NULL,
                salt BLOB NOT NULL,
                password_hash BLOB NOT NULL,
                note TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                last_connect TEXT,
                bytes_up INTEGER NOT NULL DEFAULT 0,
                bytes_down INTEGER NOT NULL DEFAULT 0,
                UNIQUE(region_code, protocol, username)
            )""")
        else:
            cols = {r[1] for r in conn.execute("PRAGMA table_info(accounts)")}
            unique_region = False
            for idx in conn.execute("PRAGMA index_list(accounts)"):
                if idx[2]:
                    names = [x[2] for x in conn.execute(f"PRAGMA index_info('{idx[1]}')")]
                    if names == ['region_code', 'protocol', 'username']:
                        unique_region = True
            if 'region_code' not in cols or not unique_region:
                from datetime import datetime
                backup = path.with_name(path.stem + '.before-region-migration-' + datetime.now().strftime('%Y%m%d-%H%M%S') + path.suffix)
                if path.exists() and path.stat().st_size:
                    backup_conn = sqlite3.connect(str(backup))
                    try:
                        conn.backup(backup_conn)
                    finally:
                        backup_conn.close()
                conn.commit()
                conn.execute("PRAGMA foreign_keys=OFF")
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("""CREATE TABLE accounts_new (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    region_code TEXT NOT NULL DEFAULT 'ZZ',
                    protocol TEXT NOT NULL CHECK(protocol IN ('socks5','http')),
                    username TEXT NOT NULL,
                    salt BLOB NOT NULL,
                    password_hash BLOB NOT NULL,
                    note TEXT NOT NULL DEFAULT '',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    last_connect TEXT,
                    bytes_up INTEGER NOT NULL DEFAULT 0,
                    bytes_down INTEGER NOT NULL DEFAULT 0,
                    UNIQUE(region_code, protocol, username)
                )""")
                old_cols = {r[1] for r in conn.execute("PRAGMA table_info(accounts)")}
                region_expr = "region_code" if "region_code" in old_cols else "'ZZ'"
                conn.execute(f"""INSERT INTO accounts_new
                    (id,region_code,protocol,username,salt,password_hash,note,enabled,created_at,last_connect,bytes_up,bytes_down)
                    SELECT id,{region_expr},protocol,username,salt,password_hash,note,enabled,created_at,last_connect,bytes_up,bytes_down FROM accounts""")
                if "gateway_sessions" in tables:
                    conn.execute("""CREATE TABLE sessions_new (
                        session_id TEXT PRIMARY KEY, account_id INTEGER NOT NULL,
                        protocol TEXT NOT NULL, started_at TEXT NOT NULL,
                        bytes_up INTEGER NOT NULL DEFAULT 0, bytes_down INTEGER NOT NULL DEFAULT 0,
                        upload_rate INTEGER NOT NULL DEFAULT 0, download_rate INTEGER NOT NULL DEFAULT 0,
                        updated_at TEXT NOT NULL,
                        FOREIGN KEY(account_id) REFERENCES accounts_new(id) ON DELETE CASCADE
                    )""")
                    conn.execute("""INSERT INTO sessions_new
                        SELECT session_id,account_id,protocol,started_at,bytes_up,bytes_down,upload_rate,download_rate,updated_at
                        FROM gateway_sessions""")
                    conn.execute("DROP TABLE gateway_sessions")
                conn.execute("DROP TABLE accounts")
                conn.execute("ALTER TABLE accounts_new RENAME TO accounts")
                if "sessions_new" in {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}:
                    conn.execute("ALTER TABLE sessions_new RENAME TO gateway_sessions")
                conn.commit()
                conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("""CREATE TABLE IF NOT EXISTS gateway_sessions (
            session_id TEXT PRIMARY KEY, account_id INTEGER NOT NULL,
            protocol TEXT NOT NULL, started_at TEXT NOT NULL,
            bytes_up INTEGER NOT NULL DEFAULT 0, bytes_down INTEGER NOT NULL DEFAULT 0,
            upload_rate INTEGER NOT NULL DEFAULT 0, download_rate INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL,
            FOREIGN KEY(account_id) REFERENCES accounts(id) ON DELETE CASCADE
        )""")
        cols = {r[1] for r in conn.execute("PRAGMA table_info(accounts)")}
        if "upstream_profile_key" not in cols:
            conn.execute("ALTER TABLE accounts ADD COLUMN upstream_profile_key TEXT NOT NULL DEFAULT ''")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_gateway_sessions_account ON gateway_sessions(account_id)")
        conn.commit()


def make_password_hash(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, HASH_ROUNDS)
    return salt, digest


def add_account(path, region_code, protocol, username, password, note, upstream_profile_key=""):
    region_code = str(region_code).upper()
    if len(region_code) != 2 or not region_code.isalpha():
        raise ValueError("地区代码必须是两个英文字母")
    if protocol not in ("socks5", "http"):
        raise ValueError("protocol 必须是 socks5 或 http")
    if not username or len(username.encode("utf-8")) > 255:
        raise ValueError("用户名不能为空，且 UTF-8 长度不能超过 255 字节")
    if not password or len(password.encode("utf-8")) > 255:
        raise ValueError("密码不能为空，且 UTF-8 长度不能超过 255 字节")
    salt, digest = make_password_hash(password)
    with db_connect(path) as conn:
        conn.execute("""
            INSERT INTO accounts
                (region_code, protocol, username, salt, password_hash, note, enabled, created_at, upstream_profile_key)
            VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)
        """, (region_code, protocol, username, salt, digest, note, now_text(), str(upstream_profile_key or "")))
        conn.commit()


def verify_account(path, region_code, protocol, username, password):
    # SOCKS5 RFC 1929 的用户名/密码字段最多 255 字节；HTTP Basic 也统一限制，
    # 避免超长凭据触发不必要的 PBKDF2 计算。
    if len(str(username).encode("utf-8")) > 255 or len(str(password).encode("utf-8")) > 255:
        return None
    with db_connect(path) as conn:
        row = conn.execute("""
            SELECT * FROM accounts
            WHERE region_code=? AND protocol=? AND username=? AND enabled=1
        """, (region_code.upper(), protocol, username)).fetchone()
    if row is None:
        make_password_hash(password, b"\0" * 16)
        return None
    candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), row["salt"], HASH_ROUNDS)
    if not hmac.compare_digest(candidate, row["password_hash"]):
        return None
    return dict(row)


def list_accounts(path):
    with db_connect(path) as conn:
        rows = conn.execute("""
            SELECT a.id, a.region_code, a.protocol, a.username, a.note, a.enabled, a.created_at,
                   a.last_connect, a.bytes_up, a.bytes_down, a.upstream_profile_key,
                   COUNT(s.session_id) AS active_connections,
                   COALESCE(SUM(s.upload_rate), 0) AS upload_rate,
                   COALESCE(SUM(s.download_rate), 0) AS download_rate
            FROM accounts a
            LEFT JOIN gateway_sessions s ON s.account_id=a.id
            GROUP BY a.id
            ORDER BY a.region_code, a.protocol, a.id
        """).fetchall()
    return rows


def set_account_enabled(path, account_id, enabled):
    with db_connect(path) as conn:
        cur = conn.execute("UPDATE accounts SET enabled=? WHERE id=?", (1 if enabled else 0, account_id))
        conn.commit()
        return cur.rowcount > 0


def account_enabled(path, account_id):
    with db_connect(path) as conn:
        row = conn.execute("SELECT enabled FROM accounts WHERE id=?", (account_id,)).fetchone()
    return bool(row and row["enabled"])


def set_account_upstream_profile(path, account_id, profile_key):
    profile_key = str(profile_key or "").strip()
    if len(profile_key) > 128:
        raise ValueError("上游方案标识过长")
    with db_connect(path) as conn:
        cur = conn.execute(
            "UPDATE accounts SET upstream_profile_key=? WHERE id=?",
            (profile_key, account_id),
        )
        conn.commit()
        return cur.rowcount > 0


def set_account_region(path, account_id, region_code):
    region_code = region_code.upper()
    if len(region_code) != 2 or not region_code.isalpha():
        raise ValueError("地区代码必须是两个英文字母")
    with db_connect(path) as conn:
        cur = conn.execute("UPDATE accounts SET region_code=? WHERE id=?", (region_code, account_id))
        conn.commit()
        return cur.rowcount > 0


def update_account_password(path, account_id, password):
    if not password or len(password.encode("utf-8")) > 255:
        raise ValueError("密码不能为空，且 UTF-8 长度不能超过 255 字节")
    salt, digest = make_password_hash(password)
    with db_connect(path) as conn:
        cur = conn.execute("UPDATE accounts SET salt=?, password_hash=? WHERE id=?", (salt, digest, account_id))
        conn.commit()
        return cur.rowcount > 0


def update_account_note(path, account_id, note):
    with db_connect(path) as conn:
        cur = conn.execute("UPDATE accounts SET note=? WHERE id=?", (note, account_id))
        conn.commit()
        return cur.rowcount > 0


def delete_account(path, account_id):
    with db_connect(path) as conn:
        cur = conn.execute("DELETE FROM accounts WHERE id=?", (account_id,))
        conn.commit()
        return cur.rowcount > 0


async def read_exact(reader, n):
    return await reader.readexactly(n)


async def read_socks_address(reader, atyp):
    if atyp == 1:
        host = socket.inet_ntop(socket.AF_INET, await read_exact(reader, 4))
    elif atyp == 3:
        size = (await read_exact(reader, 1))[0]
        host = (await read_exact(reader, size)).decode("idna")
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, await read_exact(reader, 16))
    else:
        raise ValueError("unsupported ATYP")
    port = struct.unpack("!H", await read_exact(reader, 2))[0]
    return host, port


async def upstream_socks_connect(host, port, upstream_host, upstream_port, upstream_user, upstream_password):
    reader, writer = await asyncio.wait_for(asyncio.open_connection(upstream_host, upstream_port), timeout=15)
    try:
        writer.write(b"\x05\x01\x02" if upstream_user else b"\x05\x01\x00")
        await writer.drain()
        method = await asyncio.wait_for(read_exact(reader, 2), timeout=10)
        if method[0] != 5 or method[1] == 0xFF:
            raise ConnectionError("上游 sing-box SOCKS5 不接受认证方式")
        if method[1] == 2:
            u, p = upstream_user.encode(), upstream_password.encode()
            if len(u) > 255 or len(p) > 255:
                raise ValueError("上游认证字段过长")
            writer.write(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
            await writer.drain()
            if await asyncio.wait_for(read_exact(reader, 2), timeout=10) != b"\x01\x00":
                raise ConnectionError("上游 sing-box SOCKS5 认证失败")
        elif method[1] != 0:
            raise ConnectionError("上游 sing-box 选择了不支持的认证方式")

        try:
            addr = socket.inet_pton(socket.AF_INET, host)
            atyp = 1
        except OSError:
            try:
                addr = socket.inet_pton(socket.AF_INET6, host)
                atyp = 4
            except OSError:
                encoded = host.encode("idna")
                if len(encoded) > 255:
                    raise ValueError("目标域名过长")
                atyp, addr = 3, bytes([len(encoded)]) + encoded
        writer.write(b"\x05\x01\x00" + bytes([atyp]) + addr + struct.pack("!H", port))
        await writer.drain()
        head = await asyncio.wait_for(read_exact(reader, 4), timeout=20)
        if head[0] != 5:
            raise ConnectionError("上游 SOCKS5 响应格式错误")
        if head[1] != 0:
            raise ConnectionError(f"上游连接目标失败，REP={head[1]}")
        await read_socks_address(reader, head[3])
        return reader, writer
    except Exception:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        raise


class Gateway:
    def __init__(self, args):
        self.args = args
        self.region = (getattr(args, "region", None) or "").upper() or None
        self.db = Path(args.db)
        self.active = {}       # account_id -> set(StreamWriter)
        self.sessions = {}     # session_id -> live session dict
        self.connection_count = 0
        self.auth_failures = {}  # client_ip -> [deque(failure_times), blocked_until, last_seen]
        self.auth_semaphore = asyncio.Semaphore(AUTH_HASH_CONCURRENCY)
        self.config = json.loads(Path(args.config).read_text(encoding="utf-8")) if args.config else {}
        self.upstreams = self.config.get("upstreams", {})
        self.endpoints = self.config.get("endpoints", [])

    def upstream_for(self, account):
        region = str(account["region_code"]).upper()
        item = self.upstreams.get(region)
        if not isinstance(item, dict):
            raise ConnectionError(f"未配置地区 {region} 的 sing-box 上游")

        # New format: one region contains multiple named upstream profiles.
        # Accounts are pinned to a profile key; an empty key is kept compatible
        # with legacy accounts and resolves to the region's default profile.
        if isinstance(item.get("profiles"), dict):
            profile_key = str(account.get("upstream_profile_key") or item.get("default_profile") or "")
            selected = item["profiles"].get(profile_key)
            if not isinstance(selected, dict):
                raise ConnectionError(
                    f"账号 {account.get('id')} 绑定的上游方案 {profile_key or '(默认)'} 不存在或未启用"
                )
            return selected

        # Backward compatibility with the previous single-upstream config.
        if "host" in item and "port" in item:
            return item
        raise ConnectionError(f"地区 {region} 的上游配置格式无效")

    async def start(self):
        if not self.upstreams:
            raise RuntimeError("地区网关配置必须包含 upstreams")
        if self.region and set(self.upstreams) != {self.region}:
            raise RuntimeError("地区网关配置包含其他地区的上游，拒绝启动")
        if not self.endpoints:
            raise RuntimeError("该地区没有启用的外部入口，不应启动网关服务")
        seen = set()
        for endpoint in self.endpoints:
            region = str(endpoint.get("region_code", "")).upper()
            protocol = endpoint.get("protocol")
            host = endpoint.get("listen_host", "127.0.0.1")
            port = int(endpoint.get("listen_port", 0))
            if (region not in self.upstreams
                    or (self.region and region != self.region)
                    or protocol not in ("socks5", "http")
                    or not 1 <= port <= 65535):
                raise ValueError(f"无效网关入口配置：{endpoint}")
            if (host, port) in seen:
                raise ValueError(f"监听端口重复：{host}:{port}")
            seen.add((host, port))

        # Bind every socket before changing the live-session table. If any port
        # is occupied, close already-bound sockets and leave DB state untouched.
        servers = []
        try:
            for endpoint in self.endpoints:
                region = str(endpoint["region_code"]).upper()
                protocol = endpoint["protocol"]
                host = endpoint.get("listen_host", "127.0.0.1")
                port = int(endpoint["listen_port"])
                callback = self.handle_socks if protocol == "socks5" else self.handle_http
                server = await asyncio.start_server(
                    partial(callback, region_code=region), host, port,
                    limit=65536, start_serving=False,
                )
                servers.append(server)
                print(f"[{region} {protocol.upper()} TCP] {host}:{port}")
        except Exception:
            for server in servers:
                server.close()
            await asyncio.gather(*(server.wait_closed() for server in servers), return_exceptions=True)
            raise

        with db_connect(self.db) as conn:
            if self.region:
                conn.execute("""
                    DELETE FROM gateway_sessions
                    WHERE account_id IN (
                        SELECT id FROM accounts WHERE region_code=?
                    )
                """, (self.region,))
            else:
                conn.execute("DELETE FROM gateway_sessions")
            conn.commit()
        for server in servers:
            await server.start_serving()

        print(f"[地区上游数] {len(self.upstreams)}")
        print(f"[账号数据库] {self.db}")
        monitor = asyncio.create_task(self.monitor_disabled_accounts())
        stats_task = asyncio.create_task(self.publish_live_stats())
        try:
            await asyncio.gather(*(server.serve_forever() for server in servers))
        finally:
            for server in servers:
                server.close()
            await asyncio.gather(*(server.wait_closed() for server in servers), return_exceptions=True)
            monitor.cancel()
            stats_task.cancel()
            await asyncio.gather(monitor, stats_task, return_exceptions=True)
            for writers in self.active.values():
                for writer in list(writers):
                    writer.close()
            with db_connect(self.db) as conn:
                if self.region:
                    conn.execute("""
                        DELETE FROM gateway_sessions
                        WHERE account_id IN (
                            SELECT id FROM accounts WHERE region_code=?
                        )
                    """, (self.region,))
                else:
                    conn.execute("DELETE FROM gateway_sessions")
                conn.commit()

    async def monitor_disabled_accounts(self):
        while True:
            await asyncio.sleep(0.75)
            for account_id, writers in list(self.active.items()):
                if not account_enabled(self.db, account_id):
                    print(f"[账号停用] account_id={account_id}，关闭 {len(writers)} 条连接")
                    for writer in list(writers):
                        writer.close()

    async def publish_live_stats(self):
        previous = time.monotonic()
        while True:
            await asyncio.sleep(STATS_INTERVAL)
            current = time.monotonic()
            elapsed = max(current - previous, 0.001)
            previous = current
            with db_connect(self.db) as conn:
                for session_id, session in list(self.sessions.items()):
                    total_up = session["up"]
                    total_down = session["down"]
                    delta_up = total_up - session["flushed_up"]
                    delta_down = total_down - session["flushed_down"]
                    rate_up = int(max(0, total_up - session["sample_up"]) / elapsed)
                    rate_down = int(max(0, total_down - session["sample_down"]) / elapsed)
                    session["sample_up"] = total_up
                    session["sample_down"] = total_down
                    session["rate_up"] = rate_up
                    session["rate_down"] = rate_down
                    session["flushed_up"] = total_up
                    session["flushed_down"] = total_down
                    conn.execute("""
                        UPDATE accounts SET bytes_up=bytes_up+?, bytes_down=bytes_down+?
                        WHERE id=?
                    """, (delta_up, delta_down, session["account_id"]))
                    conn.execute("""
                        UPDATE gateway_sessions
                        SET bytes_up=?, bytes_down=?, upload_rate=?, download_rate=?, updated_at=?
                        WHERE session_id=?
                    """, (total_up, total_down, rate_up, rate_down, now_text(), session_id))
                conn.commit()

    def register(self, account, protocol, writer):
        session_id = uuid.uuid4().hex
        session = {
            "id": session_id,
            "account_id": account["id"],
            "protocol": protocol,
            "writer": writer,
            "up": 0,
            "down": 0,
            "flushed_up": 0,
            "flushed_down": 0,
            "sample_up": 0,
            "sample_down": 0,
            "rate_up": 0,
            "rate_down": 0,
            "started_at": now_text(),
        }
        self.sessions[session_id] = session
        self.active.setdefault(account["id"], set()).add(writer)
        with db_connect(self.db) as conn:
            conn.execute("UPDATE accounts SET last_connect=? WHERE id=?", (now_text(), account["id"]))
            conn.execute("""
                INSERT INTO gateway_sessions
                    (session_id, account_id, protocol, started_at, updated_at)
                VALUES (?, ?, ?, ?, ?)
            """, (session_id, account["id"], protocol, session["started_at"], now_text()))
            conn.commit()
        return session

    def unregister(self, session):
        if not session:
            return
        session_id = session["id"]
        account_id = session["account_id"]
        # Persist any bytes received since the last one-second stats update.
        delta_up = session["up"] - session["flushed_up"]
        delta_down = session["down"] - session["flushed_down"]
        with db_connect(self.db) as conn:
            conn.execute("UPDATE accounts SET bytes_up=bytes_up+?, bytes_down=bytes_down+? WHERE id=?",
                         (delta_up, delta_down, account_id))
            conn.execute("DELETE FROM gateway_sessions WHERE session_id=?", (session_id,))
            conn.commit()
        self.sessions.pop(session_id, None)
        writers = self.active.get(account_id)
        if writers:
            writers.discard(session["writer"])
            if not writers:
                self.active.pop(account_id, None)

    def admit_connection(self):
        if self.connection_count >= MAX_CONNECTIONS:
            return False
        self.connection_count += 1
        return True

    def release_connection(self):
        self.connection_count = max(0, self.connection_count - 1)

    def account_connection_limit_reached(self, account):
        return len(self.active.get(account["id"], ())) >= MAX_ACCOUNT_CONNECTIONS

    @staticmethod
    def client_ip(writer):
        peer = writer.get_extra_info("peername")
        return str(peer[0]) if isinstance(peer, tuple) and peer else "unknown"

    def auth_rate_limited(self, client_ip):
        now = time.monotonic()
        state = self.auth_failures.get(client_ip)
        if state is None:
            return False
        failures, blocked_until, _last_seen = state
        if blocked_until > now:
            return True
        while failures and now - failures[0] > AUTH_FAILURE_WINDOW:
            failures.popleft()
        if not failures:
            self.auth_failures.pop(client_ip, None)
            return False
        state[2] = now
        return False

    def record_auth_failure(self, client_ip):
        now = time.monotonic()
        state = self.auth_failures.get(client_ip)
        if state is None:
            if len(self.auth_failures) >= AUTH_FAILURE_MAX_CLIENTS:
                for old_ip, old_state in list(self.auth_failures.items()):
                    if now - old_state[2] > AUTH_FAILURE_WINDOW + AUTH_BLOCK_SECONDS:
                        self.auth_failures.pop(old_ip, None)
                if len(self.auth_failures) >= AUTH_FAILURE_MAX_CLIENTS:
                    self.auth_failures.pop(next(iter(self.auth_failures)))
            state = [deque(), 0.0, now]
            self.auth_failures[client_ip] = state
        failures, _blocked_until, _last_seen = state
        while failures and now - failures[0] > AUTH_FAILURE_WINDOW:
            failures.popleft()
        failures.append(now)
        state[2] = now
        if len(failures) >= AUTH_FAILURE_LIMIT:
            state[1] = now + AUTH_BLOCK_SECONDS
            failures.clear()

    def clear_auth_failures(self, client_ip):
        self.auth_failures.pop(client_ip, None)

    async def verify_client_account(self, writer, region_code, protocol, username, password):
        client_ip = self.client_ip(writer)
        if self.auth_rate_limited(client_ip):
            return None
        async with self.auth_semaphore:
            # Re-check after waiting: queued requests must not keep running
            # expensive hashes after this IP has crossed the failure threshold.
            if self.auth_rate_limited(client_ip):
                return None
            account = await asyncio.to_thread(
                verify_account, self.db, region_code, protocol, username, password
            )
        if account:
            self.clear_auth_failures(client_ip)
        else:
            self.record_auth_failure(client_ip)
        return account

    async def authenticate_socks(self, reader, writer, region_code):
        # Bound the entire RFC 1929 exchange, including every credential field.
        return await asyncio.wait_for(
            self._authenticate_socks(reader, writer, region_code),
            timeout=SOCKS_AUTH_TIMEOUT,
        )

    async def _authenticate_socks(self, reader, writer, region_code):
        head = await asyncio.wait_for(read_exact(reader, 2), timeout=10)
        if head[0] != 5:
            return None
        methods = await asyncio.wait_for(read_exact(reader, head[1]), timeout=10)
        if 2 not in methods:
            writer.write(b"\x05\xff")
            await writer.drain()
            return None
        writer.write(b"\x05\x02")
        await writer.drain()
        if await asyncio.wait_for(read_exact(reader, 1), timeout=10) != b"\x01":
            return None
        ulen = (await read_exact(reader, 1))[0]
        username = (await read_exact(reader, ulen)).decode("utf-8", "strict")
        plen = (await read_exact(reader, 1))[0]
        password = (await read_exact(reader, plen)).decode("utf-8", "strict")
        account = await self.verify_client_account(writer, region_code, "socks5", username, password)
        writer.write(b"\x01\x00" if account else b"\x01\x01")
        await writer.drain()
        return account

    async def handle_socks(self, reader, writer, region_code):
        if not self.admit_connection():
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return
        session = None
        try:
            account = await self.authenticate_socks(reader, writer, region_code)
            if not account:
                return
            req = await asyncio.wait_for(read_exact(reader, 4), timeout=15)
            ver, cmd, _rsv, atyp = req
            if ver != 5:
                return
            if cmd != 1:
                writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                return
            host, port = await asyncio.wait_for(read_socks_address(reader, atyp), timeout=15)
            if self.account_connection_limit_reached(account):
                writer.write(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                return
            session = self.register(account, "socks5", writer)
            try:
                upstream = self.upstream_for(account)
                up_reader, up_writer = await upstream_socks_connect(
                    host, port, upstream["host"], int(upstream["port"]),
                    upstream.get("username", ""), upstream.get("password", "")
                )
            except Exception as exc:
                print(f"[SOCKS 上游失败] account_id={account['id']}: {exc}")
                writer.write(b"\x05\x04\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                return
            writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            await self.relay(reader, writer, up_reader, up_writer, session)
        except (asyncio.IncompleteReadError, ConnectionError, asyncio.TimeoutError, ValueError, UnicodeError):
            pass
        except Exception as exc:
            print(f"[SOCKS 错误] {exc}")
        finally:
            self.unregister(session)
            self.release_connection()
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def handle_http(self, reader, writer, region_code):
        if not self.admit_connection():
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return
        session = None
        up_writer = None
        try:
            header = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=15)
            if len(header) > 32768:
                raise ValueError("HTTP header too large")
            lines = header.decode("iso-8859-1").split("\r\n")
            parts = lines[0].split(" ", 2)
            if len(parts) != 3:
                raise ValueError("invalid HTTP request line")
            method, target, version = parts
            headers = {}
            for line in lines[1:]:
                if line and ":" in line:
                    key, value = line.split(":", 1)
                    headers[key.strip().lower()] = value.strip()
            auth_value = headers.get("proxy-authorization", "")
            if not auth_value.lower().startswith("basic "):
                await self.http_error(writer, 407, "Proxy Authentication Required", b"Proxy authentication required")
                return
            try:
                decoded = base64.b64decode(auth_value.split(None, 1)[1], validate=True)
                username, password = decoded.decode("utf-8").split(":", 1)
            except Exception:
                await self.http_error(writer, 407, "Proxy Authentication Required", b"Invalid proxy credentials")
                return
            account = await self.verify_client_account(writer, region_code, "http", username, password)
            if not account:
                await self.http_error(writer, 407, "Proxy Authentication Required", b"Invalid proxy credentials")
                return
            if self.account_connection_limit_reached(account):
                await self.http_error(writer, 429, "Too Many Requests", b"Account connection limit reached")
                return

            if method.upper() == "CONNECT":
                if ":" not in target:
                    raise ValueError("CONNECT target must include port")
                host, port_text = target.rsplit(":", 1)
                host, port = host.strip("[]"), int(port_text)
                session = self.register(account, "http", writer)
                upstream = self.upstream_for(account)
                up_reader, up_writer = await upstream_socks_connect(
                    host, port, upstream["host"], int(upstream["port"]),
                    upstream.get("username", ""), upstream.get("password", "")
                )
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
                await self.relay(reader, writer, up_reader, up_writer, session)
                up_writer = None
                return

            parsed = urlsplit(target)
            if parsed.scheme != "http" or not parsed.hostname:
                await self.http_error(writer, 400, "Bad Request", b"Use absolute-form HTTP URL or CONNECT")
                return
            host, port = parsed.hostname, parsed.port or 80
            session = self.register(account, "http", writer)
            upstream = self.upstream_for(account)
            up_reader, up_writer = await upstream_socks_connect(
                host, port, upstream["host"], int(upstream["port"]),
                upstream.get("username", ""), upstream.get("password", "")
            )
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            out_lines = [f"{method} {path} {version}"]
            for line in lines[1:]:
                if not line:
                    continue
                key = line.split(":", 1)[0].strip().lower()
                if key in ("proxy-authorization", "proxy-connection", "connection"):
                    continue
                out_lines.append(line)
            out_lines.append("Connection: close")
            out_header = ("\r\n".join(out_lines) + "\r\n\r\n").encode("iso-8859-1")
            up_writer.write(out_header)
            await up_writer.drain()
            session["up"] += len(out_header)
            await self.relay(reader, writer, up_reader, up_writer, session)
            up_writer = None
        except (asyncio.IncompleteReadError, ConnectionError, asyncio.TimeoutError, ValueError, UnicodeError) as exc:
            if not writer.is_closing():
                await self.http_error(writer, 400, "Bad Request", str(exc).encode("utf-8", "replace"))
        except Exception as exc:
            print(f"[HTTP 错误] {exc}")
            if not writer.is_closing():
                await self.http_error(writer, 502, "Bad Gateway", b"Proxy upstream error")
        finally:
            self.unregister(session)
            self.release_connection()
            if up_writer:
                up_writer.close()
                try:
                    await up_writer.wait_closed()
                except Exception:
                    pass
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def http_error(self, writer, code, reason, body):
        if writer.is_closing():
            return
        body = body[:2048]
        response = (
            f"HTTP/1.1 {code} {reason}\r\n"
            "Proxy-Authenticate: Basic realm=\"TCP Proxy\"\r\n"
            "Connection: close\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n\r\n"
        ).encode("ascii") + body
        writer.write(response)
        await writer.drain()

    async def relay(self, client_reader, client_writer, upstream_reader, upstream_writer, session):
        async def pipe(reader, writer, key):
            while True:
                data = await reader.read(CHUNK)
                if not data:
                    break
                session[key] += len(data)
                writer.write(data)
                await writer.drain()
            try:
                writer.write_eof()
            except (AttributeError, OSError, RuntimeError):
                pass

        tasks = [
            asyncio.create_task(pipe(client_reader, upstream_writer, "up")),
            asyncio.create_task(pipe(upstream_reader, client_writer, "down")),
        ]
        try:
            _done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            upstream_writer.close()
            try:
                await upstream_writer.wait_closed()
            except Exception:
                pass


def command_add(args):
    init_db(args.db)
    password = getpass.getpass("代理账号密码: ")
    confirm = getpass.getpass("再次输入密码: ")
    if password != confirm:
        raise SystemExit("两次密码不一致")
    add_account(args.db, args.region, args.protocol, args.username, password, args.note)
    print("账号创建成功（密码仅保存为 PBKDF2 哈希）")


def command_list(args):
    init_db(args.db)
    rows = list_accounts(args.db)
    if not rows:
        print("暂无账号")
        return
    print("ID 地区 协议 用户名 状态 在线连接 上传速率 下载速率 累计上传 累计下载 备注 上次连接")
    for r in rows:
        print(
            f'{r["id"]} {r["region_code"]} {r["protocol"]} {r["username"]} '
            f'{"启用" if r["enabled"] else "停用"} {r["active_connections"]} '
            f'{r["upload_rate"]}/s {r["download_rate"]}/s '
            f'{r["bytes_up"]} {r["bytes_down"]} {r["note"]} {r["last_connect"] or "-"}'
        )


def command_stats(args):
    init_db(args.db)
    while True:
        rows = list_accounts(args.db)
        print("\033[2J\033[H", end="")
        print(f"账号实时状态  {now_text()}  (Ctrl+C 退出)")
        print("ID 协议 用户名 状态 在线 上传速率 下载速率 累计上传 累计下载")
        for r in rows:
            print(
                f'{r["id"]} {r["region_code"]} {r["protocol"]} {r["username"]} '
                f'{"启用" if r["enabled"] else "停用"} {r["active_connections"]} '
                f'{r["upload_rate"]} B/s {r["download_rate"]} B/s '
                f'{r["bytes_up"]} B {r["bytes_down"]} B'
            )
        if not args.watch:
            break
        time.sleep(max(0.5, args.interval))


def command_state(args, enabled):
    init_db(args.db)
    if not set_account_enabled(args.db, args.id, enabled):
        raise SystemExit("账号 ID 不存在")
    print("已启用" if enabled else "已停用；运行中的网关将在约 1 秒内关闭该账号连接")


def command_password(args):
    init_db(args.db)
    password = getpass.getpass("新代理账号密码: ")
    confirm = getpass.getpass("再次输入新密码: ")
    if password != confirm:
        raise SystemExit("两次密码不一致")
    if not update_account_password(args.db, args.id, password):
        raise SystemExit("账号 ID 不存在")
    print("密码已更新；已有连接不会因此自动断开")


def command_note(args):
    init_db(args.db)
    if not update_account_note(args.db, args.id, args.note):
        raise SystemExit("账号 ID 不存在")
    print("备注已更新")


def command_delete(args):
    init_db(args.db)
    if not args.yes:
        confirm = input(f"确认删除账号 ID={args.id}？输入 yes 继续: ").strip().lower()
        if confirm != "yes":
            print("已取消")
            return
    if not delete_account(args.db, args.id):
        raise SystemExit("账号 ID 不存在")
    print("账号已删除；运行中的网关会在约 1 秒内关闭该账号连接")


def build_parser():
    p = argparse.ArgumentParser(description="TCP-only SOCKS5 / HTTP account gateway")
    p.add_argument("--db", default=str(DEFAULT_DB), help="账号数据库路径")
    sub = p.add_subparsers(dest="command", required=True)

    add = sub.add_parser("add")
    add.add_argument("--region", required=True, help="ISO 3166-1 alpha-2 地区代码")
    add.add_argument("--protocol", choices=["socks5", "http"], required=True)
    add.add_argument("--username", required=True)
    add.add_argument("--note", default="")
    add.set_defaults(func=command_add)

    ls = sub.add_parser("list")
    ls.set_defaults(func=command_list)

    stats = sub.add_parser("stats")
    stats.add_argument("--watch", action="store_true", help="持续刷新实时统计")
    stats.add_argument("--interval", type=float, default=1.0)
    stats.set_defaults(func=command_stats)

    en = sub.add_parser("enable")
    en.add_argument("--id", type=int, required=True)
    en.set_defaults(func=lambda a: command_state(a, True))

    dis = sub.add_parser("disable")
    dis.add_argument("--id", type=int, required=True)
    dis.set_defaults(func=lambda a: command_state(a, False))

    pw = sub.add_parser("password")
    pw.add_argument("--id", type=int, required=True)
    pw.set_defaults(func=command_password)

    note = sub.add_parser("note")
    note.add_argument("--id", type=int, required=True)
    note.add_argument("--value", required=True, help="新的备注")
    note.set_defaults(func=lambda a: command_note_with_value(a))

    delete = sub.add_parser("delete")
    delete.add_argument("--id", type=int, required=True)
    delete.add_argument("--yes", action="store_true", help="跳过二次确认")
    delete.set_defaults(func=command_delete)

    serve = sub.add_parser("serve")
    serve.add_argument("--config", required=True, help="地区专属 gateway 配置文件")
    serve.add_argument("--region", default=None, help="地区代码；systemd 模板实例必须指定")
    serve.set_defaults(func=command_serve)
    return p


def command_note_with_value(args):
    args.note = args.value
    command_note(args)


def command_serve(args):
    init_db(args.db)
    gateway = Gateway(args)
    try:
        asyncio.run(gateway.start())
    except KeyboardInterrupt:
        print("\n网关已停止")


if __name__ == "__main__":
    parser = build_parser()
    args = parser.parse_args()
    if args.command == "serve":
        command_serve(args)
    else:
        args.func(args)
