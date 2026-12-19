
#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
sing-box 节点管理后台 - 只读版

功能：
1. 节点仪表盘
2. 地区分类详情页
3. 节点出口地区与分类匹配情况
4. 当前选择节点
5. SOCKS5 / HTTP 入口状态

只读 SQLite，不修改数据库，不启动 sing-box。
"""

import sqlite3
import ipaddress
import urllib.request
import http.client
import socket
import subprocess
import signal
import sys
import secrets
import hmac
import os
import re
import tempfile
import threading
import json
import hashlib
import getpass
import time
from urllib.parse import quote, urlsplit
import pycountry
from babel import Locale

from pathlib import Path
from docker_bridge import detect_internal_host
from markupsafe import escape as html_escape

from flask import (
    Flask,
    render_template_string,
    abort,
    url_for,
    redirect,
    request,
    flash,
    session,
    jsonify,
)


# ============================================================
# 基础配置
# ============================================================

SCRIPT_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("MULTIREGION_DATA_DIR", SCRIPT_DIR.parent / "data")).resolve()
CONFIG_DIR = Path(os.environ.get("MULTIREGION_CONFIG_DIR", SCRIPT_DIR.parent / "config")).resolve()
SECRETS_DIR = Path(os.environ.get("MULTIREGION_SECRETS_DIR", SCRIPT_DIR.parent / "secrets")).resolve()
for _directory in (DATA_DIR, CONFIG_DIR, SECRETS_DIR):
    _directory.mkdir(parents=True, exist_ok=True)


def _internal_proxy_host():
    return detect_internal_host()
DB_PATH = DATA_DIR / "nodes.db"
ACCOUNT_DB_PATH = DATA_DIR / "account-gateway.db"
ADMIN_AUTH_PATH = SECRETS_DIR / "admin-auth.json"
GATEWAY_MODULE_PATH = SCRIPT_DIR / "account_gateway_multiregion.py"
ADMIN_HASH_ROUNDS = 310_000
PUBLIC_PROXY_HOST_PATH = CONFIG_DIR / "proxy-public-host.txt"
ACCESS_MODE_PATH = Path("/var/lib/multiregion-proxy/access-mode.json")
GATEWAY_HELPER = Path(os.environ.get("MULTIREGION_GATEWAY_HELPER", "/usr/local/sbin/multiregion-manage-region-gateway"))
_pending_credentials = {}
_PUBLIC_IP_CACHE = {"value": "", "expires": 0.0}

HOST = "127.0.0.1"
PORT = 5000

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024 + 64 * 1024

# 只有安装器明确配置了受信任的本机反向代理时才信任转发头。
# 公网 HTTP 直连和 SSH/本机模式不能信任客户端自行伪造的 X-Forwarded-*。
_trust_proxy_headers = os.environ.get("MULTIREGION_TRUST_PROXY_HEADERS", "1").strip().lower() in ("1", "true", "yes", "on")
if _trust_proxy_headers:
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=0)

# 首次启动时建立空白数据库；不会导入任何节点或创建默认账号。
from initialize_database import initialize_nodes_db, initialize_account_db
initialize_nodes_db(DB_PATH)
initialize_account_db(ACCOUNT_DB_PATH)

# ============================================================
# Web 会话与 CSRF 安全设置
# ============================================================

SESSION_KEY_PATH = SECRETS_DIR / "flask-session.key"
if SESSION_KEY_PATH.exists():
    app.secret_key = SESSION_KEY_PATH.read_text(encoding="utf-8").strip()
else:
    _session_key = secrets.token_urlsafe(48)
    SESSION_KEY_PATH.write_text(_session_key, encoding="utf-8")
    try:
        os.chmod(SESSION_KEY_PATH, 0o600)
    except OSError:
        pass
    app.secret_key = _session_key

# SSH 隧道默认通过本机 HTTP 访问；只有明确配置 HTTPS 反向代理时才启用 Secure Cookie。
# Cookie Path 使用根路径，兼容直接访问 / 以及 Apache 子路径 /admin/。
_admin_https = os.environ.get("MULTIREGION_ADMIN_HTTPS", "0").strip().lower() in ("1", "true", "yes", "on")
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    SESSION_COOKIE_SECURE=_admin_https,
    SESSION_COOKIE_PATH="/",
    PERMANENT_SESSION_LIFETIME=8 * 60 * 60,
)

_login_failures = {}

def _load_gateway_module():
    import importlib.util
    spec = importlib.util.spec_from_file_location("account_gateway_multiregion", GATEWAY_MODULE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError("找不到 account_gateway_multiregion.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def _admin_auth_record():
    if not ADMIN_AUTH_PATH.exists():
        return None
    return json.loads(ADMIN_AUTH_PATH.read_text(encoding="utf-8"))

def initialize_admin_password():
    if ADMIN_AUTH_PATH.exists():
        raise SystemExit(f"管理员密码文件已存在：{ADMIN_AUTH_PATH}")
    first = getpass.getpass("设置 Web 管理员密码（至少 12 位）: ")
    second = getpass.getpass("再次输入管理员密码: ")
    if first != second or len(first) < 12:
        raise SystemExit("两次密码必须一致，且至少 12 位")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", first.encode("utf-8"), salt, ADMIN_HASH_ROUNDS)
    ADMIN_AUTH_PATH.write_text(json.dumps({
        "version": 1, "salt": salt.hex(), "password_hash": digest.hex(),
        "rounds": ADMIN_HASH_ROUNDS,
    }, indent=2), encoding="utf-8")
    try:
        os.chmod(ADMIN_AUTH_PATH, 0o600)
    except OSError:
        pass
    print(f"管理员凭据已保存：{ADMIN_AUTH_PATH}")

def _check_admin_password(password):
    record = _admin_auth_record()
    if not record:
        return False
    candidate = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(record["salt"]),
        int(record.get("rounds", ADMIN_HASH_ROUNDS)),
    )
    return hmac.compare_digest(candidate, bytes.fromhex(record["password_hash"]))

def _atomic_write_private_file(path, content):
    """Atomically replace a private credential file with mode 0600."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp_name, 0o600)
        os.replace(temp_name, path)
    finally:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass


def _rotate_session_signing_key():
    """Invalidate every existing admin session after a credential change."""
    new_key = secrets.token_urlsafe(48)
    _atomic_write_private_file(SESSION_KEY_PATH, new_key)
    app.secret_key = new_key


def get_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)

    return session["csrf_token"]

@app.before_request
def check_csrf_token():
    if request.method == "POST":
        submitted = request.form.get("csrf_token", "")
        expected = session.get("csrf_token", "")

        if (
            not submitted
            or not expected
            or not hmac.compare_digest(submitted, expected)
        ):
            abort(400)

@app.before_request
def require_admin_login():
    if request.endpoint in ("admin_login", "admin_healthz", "favicon", "favicon_svg") or request.endpoint is None:
        return None
    if not session.get("admin_authenticated"):
        return redirect(url_for("admin_login", next=request.path))


# ============================================================
# 统一管理后台外壳：固定侧栏、分组导航、移动端抽屉
# ============================================================

APP_SHELL_STYLE = """
<style id="proxybridge-app-shell-style">
:root {
    --pbh-bg: #0b1220;
    --pbh-surface: #111c2e;
    --pbh-surface-raised: #162338;
    --pbh-border: #26364d;
    --pbh-text: #e7eef8;
    --pbh-muted: #91a1b8;
    --pbh-accent: #36c6ad;
    --pbh-accent-soft: rgba(54,198,173,.13);
    --pbh-sidebar-width: 258px;
}
html { scroll-behavior: smooth; scroll-padding-top: 24px; }
.pbh-connection-examples { background:#101b2d !important; color:#e7eef8 !important; border-color:#33465f !important; }
.pbh-connection-examples h3,.pbh-connection-examples p,.pbh-connection-examples strong { color:#e7eef8 !important; }
.pbh-connection-examples code { background:#1b2940 !important; color:#d8b4fe !important; border:1px solid #3b4263 !important; }
.pbh-brand-name { display:block; max-width:190px; white-space:normal; line-height:1.45; font-size:14px; }
.pbh-brand-sub { display:block; white-space:normal; line-height:1.5; font-size:10px; }
body {
    background: var(--pbh-bg) !important;
    color: var(--pbh-text) !important;
}
.pbh-sidebar {
    position: fixed;
    inset: 0 auto 0 0;
    z-index: 1200;
    display: flex;
    flex-direction: column;
    width: var(--pbh-sidebar-width);
    padding: 22px 16px 16px;
    color: #e7eef8;
    background: #0d1728;
    border-right: 1px solid #223149;
    box-shadow: 12px 0 36px rgba(0,0,0,.12);
}
.pbh-brand {
    display: block;
    padding: 3px 9px 24px;
    color: #f5f8fc;
    text-decoration: none;
}
.pbh-brand-title-row {
    display: flex;
    align-items: center;
    gap: 9px;
    min-width: 0;
}
.pbh-brand-mark {
    display: grid;
    place-items: center;
    box-sizing: border-box;
    flex: 0 0 48px;
    width: 48px;
    height: 48px;
    overflow: visible;
    border-radius: 14px;
    color: #dffcff;
    background: radial-gradient(circle at 50% 42%,#123b59 0,#0b2038 62%,#09172a 100%);
    border: 1px solid rgba(39,190,255,.38);
    box-shadow: 0 0 18px rgba(0,183,255,.18), inset 0 0 16px rgba(0,153,255,.12);
}
.pbh-brand-mark svg { display:block; flex:0 0 42px; width:42px; height:42px; overflow:visible; }
.pbh-brand-mark .pbh-logo-orbit { transform-origin:32px 32px; animation:pbh-orbit 3.2s linear infinite; }
.pbh-brand-mark .pbh-logo-core { transform-origin:32px 32px; animation:pbh-core 2.4s ease-in-out infinite; }
.pbh-brand-mark .pbh-logo-node { animation:pbh-node 2.4s ease-in-out infinite; }
.pbh-brand-mark .pbh-logo-node:nth-of-type(2n) { animation-delay:.35s; }
@keyframes pbh-orbit { to { transform:rotate(360deg); } }
@keyframes pbh-core { 0%,100% { opacity:.82; filter:drop-shadow(0 0 2px #00c8ff); } 50% { opacity:1; filter:drop-shadow(0 0 7px #00d9ff); } }
@keyframes pbh-node { 0%,100% { opacity:.78; } 50% { opacity:1; filter:drop-shadow(0 0 4px #00d9ff); } }
@media (prefers-reduced-motion: reduce) {
    .pbh-brand-mark .pbh-logo-orbit, .pbh-brand-mark .pbh-logo-core, .pbh-brand-mark .pbh-logo-node { animation:none !important; }
}
.pbh-brand-name { display:block; min-width:0; font-size:14px; line-height:1.4; font-weight:750; letter-spacing:.1px; }
.pbh-brand-sub { display:block; margin-top:7px; color:#8496af; font-size:10px; line-height:1.45; letter-spacing:.8px; }
.pbh-brand-desc { display:block; margin-top:3px; color:#71839b; font-size:10px; line-height:1.5; letter-spacing:0; }
.pbh-nav-label {
    padding: 10px 10px 8px;
    color: #71839c;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 1.5px;
    text-transform: uppercase;
}
.pbh-nav { display:flex; flex-direction:column; gap:5px; }
.pbh-nav-link, .pbh-nav-group summary {
    display:flex;
    align-items:center;
    gap:11px;
    min-height:43px;
    padding:0 11px;
    border:1px solid transparent;
    border-radius:9px;
    color:#aebbd0;
    font-size:13px;
    font-weight:550;
    text-decoration:none;
    cursor:pointer;
    list-style:none;
    transition:background .16s ease,color .16s ease,border-color .16s ease;
}
.pbh-nav-link:hover, .pbh-nav-group summary:hover {
    color:#f5fbff;
    background:#17263b;
    text-decoration:none;
}
.pbh-nav-link.active {
    color:#73e2cb;
    background:var(--pbh-accent-soft);
    border-color:rgba(54,198,173,.2);
}
.pbh-nav-icon { display:grid; place-items:center; width:19px; height:19px; flex:0 0 19px; color:currentColor; }
.pbh-nav-icon svg { width:18px; height:18px; fill:none; stroke:currentColor; stroke-width:1.7; stroke-linecap:round; stroke-linejoin:round; }
.pbh-nav-chevron { margin-left:auto; color:#6e819a; font-size:12px; transition:transform .16s ease; }
.pbh-nav-group[open] .pbh-nav-chevron { transform:rotate(90deg); }
.pbh-nav-group summary::-webkit-details-marker { display:none; }
.pbh-subnav { display:flex; flex-direction:column; gap:3px; margin:4px 0 7px 20px; padding-left:13px; border-left:1px solid #2a3a50; }
.pbh-subnav .pbh-nav-link { min-height:36px; padding-left:12px; font-size:12px; }
.pbh-sidebar-spacer { flex:1; min-height:18px; }
.pbh-sidebar-foot { padding:14px 9px 0; border-top:1px solid #223149; }
.pbh-session { display:flex; align-items:center; gap:8px; margin-bottom:13px; color:#8fa1b8; font-size:11px; }
.pbh-session-dot { width:7px; height:7px; border-radius:50%; background:#36c6ad; box-shadow:0 0 0 4px rgba(54,198,173,.1); }
.pbh-logout { width:100%; display:flex; align-items:center; gap:9px; padding:9px 10px; border:1px solid #293a51; border-radius:8px; color:#b5c1d2; background:transparent; font-size:12px; text-align:left; }
.pbh-logout:hover { color:#fff; background:#17263b; }
.pbh-main { min-height:100vh; margin-left:var(--pbh-sidebar-width); }
.pbh-topbar {
    position:sticky; top:0; z-index:900;
    display:flex; align-items:center; gap:12px;
    min-height:56px; padding:0 30px;
    color:#9aabc1; background:rgba(11,18,32,.88);
    border-bottom:1px solid rgba(38,54,77,.8);
    backdrop-filter:blur(14px);
}
.pbh-topbar-title { color:#dbe6f4; font-size:12px; font-weight:600; }
.pbh-topbar-tag { margin-left:auto; padding:5px 9px; border:1px solid #2b3d54; border-radius:6px; color:#91a1b8; font-size:10px; letter-spacing:.8px; }
.pbh-menu-toggle { display:none; align-items:center; justify-content:center; width:34px; height:34px; padding:0; border:1px solid #31435b; border-radius:8px; color:#dce8f7; background:#17263b; }
.pbh-overlay { display:none; }
.pbh-main header {
    margin:22px 30px 0;
    padding:23px 27px;
    border:1px solid #26364d;
    border-radius:14px;
    background:linear-gradient(120deg,#14243a,#101c2f);
    box-shadow:0 12px 30px rgba(0,0,0,.13);
}
.pbh-main header h1, .pbh-main header h2 { color:#f0f5fc; }
.pbh-main header p { color:#9aabc1; }
.pbh-main main {
    width:auto; max-width:none;
    margin:0; padding:25px 30px 48px;
}
.pbh-main h1, .pbh-main h2, .pbh-main h3, .pbh-main h4 { color:#eaf1fa; }
.pbh-main p, .pbh-main li, .pbh-main label { color:inherit; }
.pbh-main .panel, .pbh-main .card, .pbh-main .form-panel {
    color:#dce6f3;
    background:#111d30;
    border-color:#283950;
    box-shadow:0 8px 24px rgba(0,0,0,.10);
}
.pbh-main .card .label, .pbh-main .muted, .pbh-main .management-note { color:#91a1b8; }
.pbh-main th { color:#aebbd0; background:#17263a; border-color:#2a3b52; }
.pbh-main td { color:#dce6f3; border-color:#26364d; }
.pbh-main tbody tr:hover { background:rgba(65,105,145,.10); }
.pbh-main .selected-row { background:rgba(54,198,173,.09); }
.pbh-main .empty { color:#91a1b8; }
.pbh-main a { color:#65cbb9; }
.pbh-main a:hover { color:#8be8d7; }
.pbh-main button, .pbh-main .btn {
    border-color:#36516a;
    color:#d9f8f1;
    background:#1c3b4b;
}
.pbh-main button:hover, .pbh-main .btn:hover { background:#245568; }
.pbh-main button.danger, .pbh-main .danger { color:#ffb4aa; border-color:#70413f; background:#382526; }
.pbh-main button.danger:hover, .pbh-main .danger:hover { background:#4b2b2a; }
.pbh-main input, .pbh-main select, .pbh-main textarea {
    color:#e5edf7;
    background:#0c1728;
    border-color:#35465d;
}
.pbh-main input::placeholder, .pbh-main textarea::placeholder { color:#71839b; }
.pbh-main .status { color:#c5d0df; background:#26364b; }
.pbh-main .status.good { color:#8be0b1; background:#17392f; }
.pbh-main .status.warn { color:#f4cd82; background:#41351f; }
.pbh-main .status.off { color:#aab6c6; background:#283344; }
.pbh-main .notice { color:#c6d4e5; background:#172a3c; border:1px solid #2c455a; }
.pbh-main .flash { color:#d9e7f4; background:#2d2a20; border:1px solid #5b4b2d; }
.pbh-main .back-link { display:none !important; }
.pbh-main footer { color:#8293aa; }
@media (max-width: 980px) {
    .pbh-sidebar { transform:translateX(-102%); transition:transform .22s ease; }
    .pbh-sidebar.is-open { transform:translateX(0); }
    .pbh-main { margin-left:0; }
    .pbh-menu-toggle { display:inline-flex; }
    .pbh-overlay { position:fixed; inset:0; z-index:1100; background:rgba(2,8,18,.62); }
    body.pbh-nav-open .pbh-overlay { display:block; }
    .pbh-topbar { padding:0 18px; }
    .pbh-main header { margin:16px 16px 0; }
    .pbh-main main { padding:20px 16px 36px; }
}
@media (max-width: 560px) {
    .pbh-main header { padding:18px; }
    .pbh-main main { padding:16px 12px 28px; }
    .pbh-topbar { min-height:52px; }
    .pbh-topbar-tag { display:none; }
}
</style>
"""


@app.after_request
def inject_admin_shell(response):
    """Wrap authenticated HTML pages in one shared sidebar layout without changing business routes."""
    if response.status_code != 200 or "text/html" not in response.content_type.lower() or response.direct_passthrough:
        return response

    html = response.get_data(as_text=True)
    if "<head" not in html.lower():
        return response

    # Favicon 声明同时覆盖登录页和已登录页面。
    if 'rel="icon"' not in html.lower():
        html = re.sub(
            r"(<head\b[^>]*>)",
            lambda m: m.group(1) + '<link rel="icon" type="image/svg+xml" href="/favicon.svg?v=1"><link rel="alternate icon" href="/favicon.ico?v=1">',
            html,
            count=1,
            flags=re.IGNORECASE,
        )

    if (
        not session.get("admin_authenticated")
        or request.endpoint in ("admin_login", "admin_healthz", "favicon", "favicon_svg", "credential_result")
        or "</body>" not in html.lower()
    ):
        response.set_data(html)
        return response

    csrf = html_escape(get_csrf_token())
    nav = f"""
    <aside class="pbh-sidebar" id="pbh-sidebar">
      <a class="pbh-brand" href="/">
        <span class="pbh-brand-title-row">
          <span class="pbh-brand-mark" aria-label="ProxyBridge Hub"><svg viewBox="0 0 64 64" role="img" aria-hidden="true">
            <g class="pbh-logo-orbit" fill="none" stroke="#168bdc" stroke-width="1.5" opacity=".9"><circle cx="32" cy="32" r="27" stroke-dasharray="42 14 18 10"/><path d="M8 20a27 27 0 0 1 47-5" stroke="#00d9ff" stroke-width="2.4" stroke-linecap="round"/></g>
            <g fill="none" stroke="#12b9f2" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round"><path d="M32 9 51 20v24L32 55 13 44V20z"/><path d="m32 20 10 6v12l-10 6-10-6V26z" stroke="#47e6ff" stroke-width="2.6"/><path d="M32 9v11M51 20 42 26M51 44l-9-6M32 55V44M13 44l9-6M13 20l9 6"/></g>
            <g class="pbh-logo-node" fill="#8af5ff"><circle cx="32" cy="9" r="3.5"/><circle cx="51" cy="20" r="3.5"/><circle cx="51" cy="44" r="3.5"/><circle cx="32" cy="55" r="3.5"/><circle cx="13" cy="44" r="3.5"/><circle cx="13" cy="20" r="3.5"/></g>
            <path class="pbh-logo-core" d="m32 23 8 4.5v9L32 41l-8-4.5v-9z" fill="#16bce9" stroke="#b8fbff" stroke-width="1.2"/>
          </svg></span>
          <span class="pbh-brand-name">多协议代理桥接与流量中转管理平台</span>
        </span>
        <span class="pbh-brand-sub">Multi-Protocol Proxy Gateway</span>
        <span class="pbh-brand-desc">多协议上游 · 统一代理入口 · 智能路由与流量管理</span>
      </a>
      <div class="pbh-nav-label">工作台</div>
      <nav class="pbh-nav" aria-label="主导航">
        <a class="pbh-nav-link" data-nav="dashboard" href="/">
          <span class="pbh-nav-icon"><svg viewBox="0 0 24 24"><rect x="3" y="3" width="8" height="8" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="11" width="7" height="10" rx="1.5"/><rect x="3" y="14" width="8" height="7" rx="1.5"/></svg></span>仪表盘
        </a>
        <details class="pbh-nav-group" id="pbh-node-group">
          <summary><span class="pbh-nav-icon"><svg viewBox="0 0 24 24"><rect x="4" y="4" width="16" height="6" rx="1.5"/><rect x="4" y="14" width="16" height="6" rx="1.5"/><path d="M8 7h.01M8 17h.01M12 7h4M12 17h4"/></svg></span>节点管理<span class="pbh-nav-chevron">›</span></summary>
          <div class="pbh-subnav">
            <a class="pbh-nav-link" data-nav="add-nodes" href="{url_for('add_nodes_page')}">添加节点</a>
            <a class="pbh-nav-link" data-nav="nodes" href="/?view=nodes">节点概览</a>
            <a class="pbh-nav-link" data-nav="active-nodes" href="{url_for('failed_nodes_page', status='active')}">有效节点</a>
            <a class="pbh-nav-link" data-nav="failed-nodes" href="{url_for('failed_nodes_page', status='failed')}">检测失败节点</a>
          </div>
        </details>
        <a class="pbh-nav-link" data-nav="regions" href="/?view=regions">
          <span class="pbh-nav-icon"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a15 15 0 0 1 0 18M12 3a15 15 0 0 0 0 18"/></svg></span>地区与上游
        </a>
        <a class="pbh-nav-link" data-nav="monitor" href="/?view=monitor">
          <span class="pbh-nav-icon"><svg viewBox="0 0 24 24"><path d="M3 12h4l3-8 4 16 3-8h4"/></svg></span>连接监控
        </a>
        <a class="pbh-nav-link" data-nav="settings" href="/?view=settings">
          <span class="pbh-nav-icon"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1-1.8 3.1-.2-.1a1.7 1.7 0 0 0-1.8.1l-.2.1h-3.6l-.1-.2a1.7 1.7 0 0 0-1.5-1h-.2l-3.1-1.8.1-.2a1.7 1.7 0 0 0-.1-1.8l-.1-.2V11l.2-.1a1.7 1.7 0 0 0 1-1.5v-.2l1.8-3.1.2.1a1.7 1.7 0 0 0 1.8-.1l.2-.1h3.6l.1.2a1.7 1.7 0 0 0 1.5 1h.2l3.1 1.8-.1.2a1.7 1.7 0 0 0 .1 1.8l.1.2z"/></svg></span>系统设置
        </a>
      </nav>
      <div class="pbh-sidebar-spacer"></div>
      <div class="pbh-sidebar-foot">
        <div class="pbh-session"><span class="pbh-session-dot"></span>管理员会话已保护</div>
        <form method="post" action="{url_for('admin_logout')}">
          <input type="hidden" name="csrf_token" value="{csrf}">
          <button class="pbh-logout" type="submit">↪　退出管理</button>
        </form>
      </div>
    </aside>
    <button class="pbh-overlay" id="pbh-overlay" type="button" aria-label="关闭导航"></button>
    <div class="pbh-main" id="pbh-main">
      <div class="pbh-topbar">
        <button class="pbh-menu-toggle" id="pbh-menu-toggle" type="button" aria-label="打开导航">☰</button>
        <span class="pbh-topbar-title" id="pbh-page-title">管理工作台</span>
        <span class="pbh-topbar-tag">ADMIN CONSOLE</span>
      </div>
    """
    html = re.sub(r"(<head\b[^>]*>)", lambda m: m.group(1) + APP_SHELL_STYLE, html, count=1, flags=re.IGNORECASE)
    html = re.sub(r"(<body\b[^>]*>)", lambda m: m.group(1) + nav, html, count=1, flags=re.IGNORECASE)
    script = """
    <script id="pbh-app-shell-script">
    (() => {
      const sidebar = document.getElementById("pbh-sidebar");
      const overlay = document.getElementById("pbh-overlay");
      const toggle = document.getElementById("pbh-menu-toggle");
      const title = document.getElementById("pbh-page-title");
      const closeMenu = () => {
        sidebar?.classList.remove("is-open");
        document.body.classList.remove("pbh-nav-open");
      };
      toggle?.addEventListener("click", () => {
        sidebar?.classList.toggle("is-open");
        document.body.classList.toggle("pbh-nav-open");
      });
      overlay?.addEventListener("click", closeMenu);

      const path = window.location.pathname;
      const hash = window.location.hash;
      const params = new URLSearchParams(window.location.search);
      const view = path === "/" ? (params.get("view") || "dashboard") : "";
      let active = view || "dashboard";
      if (path.startsWith("/region/") || hash === "#region-management") active = "regions";
      else if (path === "/nodes/add") active = "add-nodes";
      else if (path === "/nodes/active") active = "active-nodes";
      else if (path === "/nodes/failed") active = "failed-nodes";
      else if (hash === "#node-management") active = "nodes";
      else if (hash === "#gateway-monitor") active = "monitor";
      else if (hash === "#proxy-public-address") active = "settings";

      if (path === "/") {
        const views = {
          dashboard: ["使用流程（请按顺序操作）", "代理入口概况"],
          monitor: ["实时连接监控"],
          nodes: ["节点检测状态"],
          regions: ["未分类节点", "地区分类管理与节点分布"],
          settings: ["系统设置"]
        };
        const keep = views[view] || views.dashboard;
        document.querySelectorAll(".pbh-main .section").forEach(section => {
          const name = (section.querySelector("h2")?.textContent || "").trim();
          if (!keep.includes(name)) section.remove();
        });
        const cards = document.querySelector(".pbh-main .cards");
        if (cards) cards.style.display = view === "dashboard" ? "" : "none";
        document.querySelectorAll(".pbh-main .cards .card").forEach(card => {
          if ((card.querySelector(".label")?.textContent || "").trim() === "当前选择节点") card.remove();
        });
        document.querySelectorAll(".pbh-main .section").forEach(section => {
          if ((section.querySelector("h2")?.textContent || "").trim() === "当前使用节点") section.remove();
        });
        if (view === "regions") {
          const unclassified = [...document.querySelectorAll(".pbh-main .section")].find(x => (x.querySelector("h2")?.textContent || "").trim() === "未分类节点");
          const region = [...document.querySelectorAll(".pbh-main .section")].find(x => (x.querySelector("h2")?.textContent || "").trim() === "地区分类管理与节点分布");
          const form = region?.querySelector('form[action*="auto-group"]');
          const panel = unclassified?.querySelector(".panel");
          if (form && panel) { const wrap=form.parentElement; panel.insertBefore(form,panel.firstChild); wrap?.remove(); }
        }
        if (view === "settings") {
          const section=[...document.querySelectorAll(".pbh-main .section")].find(x=>(x.querySelector("h2")?.textContent||"").trim()==="系统设置");
          section?.querySelectorAll(".panel").forEach(panel=>{if((panel.textContent||"").includes("公网连接地址"))panel.remove();});
        }
        const names={dashboard:"仪表盘",monitor:"实时连接监控",nodes:"节点管理",regions:"地区与上游",settings:"系统设置"};
        if(title) title.textContent=names[view]||names.dashboard;
        document.title=(names[view]||names.dashboard)+" · Multi-Protocol Proxy Gateway";
      }

      document.querySelectorAll(".pbh-nav-link[data-nav]").forEach(link => {
        const selected = link.dataset.nav === active;
        link.classList.toggle("active", selected);
        if (selected) link.setAttribute("aria-current", "page");
        else link.removeAttribute("aria-current");
      });
      if (["add-nodes","nodes","active-nodes","failed-nodes"].includes(active)) {
        document.getElementById("pbh-node-group")?.setAttribute("open", "");
      }
      if (title) {
        const page = (document.title || "管理工作台").split(/[|—]/)[0].trim();
        title.textContent = page || "管理工作台";
      }
      document.querySelectorAll("a").forEach(link => {
        if ((link.textContent || "").trim().replace(/^←\\s*/, "") === "返回仪表盘") {
          link.style.display = "none";
        }
      });
      sidebar?.querySelectorAll("a").forEach(link => link.addEventListener("click", closeMenu));
    })();
    </script>
    """
    html = re.sub(r"</body\s*>", lambda m: script + "</div></body>", html, count=1, flags=re.IGNORECASE)
    response.set_data(html)
    return response


# ============================================================
# ISO 地区数据：中文名称、英文名称、地区代码
# ============================================================

REGION_LOCALE = Locale.parse("zh_Hans_CN")

REGION_NAMES_ZH = {
    region.alpha_2: (
        REGION_LOCALE.territories.get(region.alpha_2)
        or region.name
    )
    for region in pycountry.countries
}

REGION_OPTIONS = [
    {
        "code": region.alpha_2,
        "zh": REGION_NAMES_ZH[region.alpha_2],
        "en": region.name,
    }
    for region in pycountry.countries
]

REGION_OPTIONS.sort(key=lambda item: item["zh"])

@app.context_processor
def inject_region_options():
    return {
        "region_options": REGION_OPTIONS,
    }

# ============================================================
# 数据库只读连接
# ============================================================

def open_readonly_db():
    if not DB_PATH.exists():
        raise FileNotFoundError(f"找不到数据库：{DB_PATH}")

    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only = ON")

    return conn


def open_writable_db():
    """仅供经过 CSRF 与二次确认的节点删除操作使用。"""
    if not DB_PATH.exists():
        raise FileNotFoundError(f"找不到数据库：{DB_PATH}")

    conn = sqlite3.connect(str(DB_PATH), timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


# ============================================================
# 仪表盘数据
# ============================================================

def get_dashboard_data():
    conn = open_readonly_db()

    try:
        total_nodes = conn.execute("""
            SELECT COUNT(*) FROM nodes
        """).fetchone()[0]

        enabled_nodes = conn.execute("""
            SELECT COUNT(*)
            FROM nodes
            WHERE enabled = 1 AND status = 'active'
        """).fetchone()[0]

        status_rows = conn.execute("""
            SELECT status, COUNT(*) AS total
            FROM nodes
            GROUP BY status
            ORDER BY status
        """).fetchall()

        status_counts = [
            {
                "status": row["status"] or "未知",
                "count": row["total"],
            }
            for row in status_rows
        ]

        region_rows = conn.execute("""
            SELECT
                g.id,
                g.name,
                g.region_code,
                COUNT(CASE WHEN n.status = 'active' THEN 1 END) AS node_count,
                SUM(
                    CASE
                        WHEN n.status = 'active'
                         AND n.enabled = 1
                        THEN 1 ELSE 0
                    END
                ) AS active_count
            FROM region_groups g
            LEFT JOIN nodes n
                ON n.group_id = g.id
            GROUP BY
                g.id,
                g.name,
                g.region_code
            ORDER BY g.region_code
        """).fetchall()

        regions = [dict(row) for row in region_rows]

        selected_rows = conn.execute("""
            SELECT
                g.name AS region_name,
                g.region_code,
                n.id AS node_id,
                n.name AS node_name,
                n.protocol,
                n.exit_ip,
                n.status,
                n.enabled
            FROM region_selections cs
            JOIN region_groups g
                ON g.id = cs.group_id
            JOIN nodes n
                ON n.id = cs.node_id
            WHERE n.status = 'active' AND n.enabled = 1
            ORDER BY g.region_code
        """).fetchall()

        selected_nodes = [dict(row) for row in selected_rows]

        endpoint_stats = conn.execute("""
            SELECT
                COUNT(*) * 2 AS total,
                SUM(COALESCE(internal_enabled,0) + COALESCE(external_enabled,0)) AS enabled,
                COUNT(*) * 2 - SUM(COALESCE(internal_enabled,0) + COALESCE(external_enabled,0)) AS disabled
            FROM proxy_endpoints
        """).fetchone()

        endpoint_rows = conn.execute("""
            SELECT
                g.id AS group_id,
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
            JOIN region_groups g
                ON g.id = e.group_id
            ORDER BY
                g.region_code,
                CASE e.protocol
                    WHEN 'socks5' THEN 1
                    ELSE 2
                END
        """).fetchall()

        # 未分类节点：只显示尚未归入任何地区分类的节点
        unclassified_nodes = conn.execute(
            """
            SELECT
                n.id,
                n.name,
                n.protocol,
                n.exit_ip,
                n.region_code,
                n.region_name,
                n.status,
                n.enabled,
                n.checked_at,
                (
                    SELECT g.id
                    FROM region_groups g
                    WHERE UPPER(g.region_code) = UPPER(n.region_code)
                    LIMIT 1
                ) AS matching_group_id,
                (
                    SELECT g.name
                    FROM region_groups g
                    WHERE UPPER(g.region_code) = UPPER(n.region_code)
                    LIMIT 1
                ) AS matching_group_name
            FROM nodes n
            WHERE n.group_id IS NULL
              AND n.status = 'active'
              AND n.exit_ip IS NOT NULL AND n.exit_ip != ''
            ORDER BY n.id DESC
            """
        ).fetchall()

        return {
            "total_nodes": total_nodes,
            "enabled_nodes": enabled_nodes,
            "status_counts": status_counts,
            "regions": regions,
            "unclassified_nodes": unclassified_nodes,
            "unclassified_total": len(unclassified_nodes),
            "selected_nodes": selected_nodes,
            "endpoint_total": endpoint_stats["total"] or 0,
            "endpoint_enabled": endpoint_stats["enabled"] or 0,
            "endpoint_disabled": endpoint_stats["disabled"] or 0,
            "endpoints": [dict(row) for row in endpoint_rows],
        }

    finally:
        conn.close()

# ============================================================
# 调用现有节点管理 CLI
# ============================================================

MAIN_SCRIPT = SCRIPT_DIR / "singbox_link_parser_multiregion.py"


def run_node_command(*args, timeout=30):
    """
    调用主脚本现有管理命令。
    不在 Web 中重复实现节点选择和数据库更新逻辑。
    """

    if not MAIN_SCRIPT.exists():
        return False, "找不到 singbox_link_parser.py"

    command = [
        sys.executable,
        str(MAIN_SCRIPT),
        "--db", str(DB_PATH),
        *[str(arg) for arg in args],
    ]

    try:
        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"

        result = subprocess.run(
            command,
            cwd=str(SCRIPT_DIR),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=timeout,
            check=False,
        )

        output = "\n".join(
            part.strip()
            for part in (result.stdout, result.stderr)
            if part.strip()
        )

        if result.returncode == 0:
            return True, output or "操作成功"

        return False, output or f"命令执行失败，退出代码：{result.returncode}"

    except subprocess.TimeoutExpired:
        return False, "执行超时，请检查主脚本运行情况"

    except Exception as exc:
        app.logger.exception("调用节点管理命令失败")
        return False, str(exc)

def node_check_history_path():
    return DATA_DIR / "node-check-history.log"


def append_node_check_history(message):
    path = node_check_history_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    with path.open("a", encoding="utf-8") as handle:
        handle.write(f"\n===== {stamp} =====\n{message.rstrip()}\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def start_pending_node_check_job(all_nodes=False):
    """在后台顺序重测节点，并把完整过程保存在添加节点页。"""
    job_dir = DATA_DIR / "jobs"
    job_dir.mkdir(parents=True, exist_ok=True)
    pid_path = job_dir / "node-check.pid"
    log_path = node_check_history_path()

    if pid_path.exists():
        try:
            old_pid = int(pid_path.read_text(encoding="ascii").strip())
            os.kill(old_pid, 0)
            return False, f"批量检测任务正在运行（PID {old_pid}）。"
        except (ValueError, ProcessLookupError, PermissionError, OSError):
            pid_path.unlink(missing_ok=True)

    command = [
        sys.executable, str(MAIN_SCRIPT),
        "--db", str(DB_PATH),
        "node", "check-all" if all_nodes else "check-pending",
        "--timeout", "20",
    ]
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUNBUFFERED"] = "1"
    try:
        with log_path.open("a", encoding="utf-8") as log_file:
            process = subprocess.Popen(
                command,
                cwd=str(SCRIPT_DIR),
                stdout=log_file,
                stderr=subprocess.STDOUT,
                env=env,
                start_new_session=True,
                close_fds=True,
            )
        pid_path.write_text(str(process.pid), encoding="ascii")
        try:
            os.chmod(pid_path, 0o600)
            os.chmod(log_path, 0o600)
        except OSError:
            pass
        task_name = "全部节点" if all_nodes else "未成功节点"
        return True, f"{task_name}重新检测已在后台启动（PID {process.pid}），请到“添加节点”页查看过程记录。"
    except Exception as exc:
        app.logger.exception("启动批量节点检测失败")
        return False, str(exc)


@app.route("/nodes/check-pending", methods=["POST"])
def check_pending_nodes_web():
    conn = open_readonly_db()
    try:
        count = conn.execute("""
            SELECT COUNT(*) FROM nodes
            WHERE status != 'active'
               OR exit_ip IS NULL OR exit_ip = ''
        """).fetchone()[0]
    finally:
        conn.close()
    if not count:
        flash("目前没有需要重新检测的节点。", "success")
        return redirect(url_for("add_nodes_page"))
    success, message = start_pending_node_check_job()
    flash(message, "success" if success else "error")
    app.logger.info("批量节点重新检测请求：count=%s success=%s", count, success)
    return redirect(url_for("add_nodes_page"))


@app.route("/unclassified/<int:node_id>/assign", methods=["POST"])
def manually_assign_unclassified_node(node_id):
    try:
        group_id = int(request.form.get("group_id", "0"))
    except (TypeError, ValueError):
        flash("请选择有效的地区分类。", "error")
        return redirect(url_for("dashboard"))

    conn = sqlite3.connect(str(DB_PATH), timeout=30)
    try:
        conn.row_factory = sqlite3.Row
        node = conn.execute(
            "SELECT id, status, exit_ip, region_code FROM nodes WHERE id=?",
            (node_id,),
        ).fetchone()
        group = conn.execute(
            "SELECT id, name, region_code FROM region_groups WHERE id=?",
            (group_id,),
        ).fetchone()
        if node is None or node["status"] != "active" or not node["exit_ip"]:
            flash("只能手动归类已成功取得出口 IP 的节点。", "error")
        elif node["region_code"]:
            flash("该节点已识别出口地区，请使用自动归类或地区详情页移动分类。", "error")
        elif group is None:
            flash("目标地区分类不存在。", "error")
        else:
            conn.execute("UPDATE nodes SET group_id=? WHERE id=?", (group_id, node_id))
            conn.commit()
            append_node_check_history(
                f"手动归类节点 #{node_id} 到 {group['name']} ({group['region_code']})"
            )
            flash(
                f"节点 #{node_id} 已手动归入 {group['name']} ({group['region_code']})。"
                "实际出口地区仍标记为未知。",
                "success",
            )
    except Exception as exc:
        conn.rollback()
        flash(f"手动归类失败：{exc}", "error")
    finally:
        conn.close()
    return redirect(url_for("dashboard"))


@app.route("/nodes/auto-group", methods=["POST"])
def auto_group_nodes_web():
    success, message = run_node_command("node", "auto-group", timeout=120)
    append_node_check_history("批量创建地区分类并归类成功节点\\n" + message)
    if success:
        flash("批量地区分类处理完成：" + message, "success")
    else:
        flash("批量地区分类处理失败：" + message, "error")
    # 允许从添加节点页调用，避免操作后跳离检测记录页面。
    if request.form.get("return_to") == "add_nodes":
        return redirect(url_for("add_nodes_page"))
    return redirect(url_for("dashboard"))


@app.route("/nodes/check-all", methods=["POST"])
def check_all_nodes_web():
    conn = open_readonly_db()
    try:
        count = conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0]
    finally:
        conn.close()
    if not count:
        flash("节点数据库为空，没有可检测的节点。", "error")
        return redirect(url_for("add_nodes_page"))
    success, message = start_pending_node_check_job(all_nodes=True)
    flash(message, "success" if success else "error")
    app.logger.info("全部节点重新检测请求：count=%s success=%s", count, success)
    return redirect(url_for("add_nodes_page"))


@app.route("/api/nodes/check-history")
def node_check_history_api():
    """为添加节点页提供实时检测日志和后台任务状态。"""
    pid_path = DATA_DIR / "jobs" / "node-check.pid"
    running = False
    pid = None

    if pid_path.exists():
        try:
            pid = int(pid_path.read_text(encoding="ascii").strip())
            os.kill(pid, 0)
            # 避免 PID 被系统复用后误判为检测任务仍在运行。
            command_line = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", "replace")
            running = str(MAIN_SCRIPT) in command_line and any(token in command_line for token in ("node", "import"))
        except (ValueError, ProcessLookupError, FileNotFoundError, PermissionError, OSError):
            running = False

        if not running:
            try:
                pid_path.unlink(missing_ok=True)
            except OSError:
                pass

    history = ""
    history_path = node_check_history_path()
    if history_path.exists():
        try:
            history = history_path.read_text(encoding="utf-8", errors="replace")[-30000:]
        except OSError:
            history = "读取检测记录失败。"

    response = jsonify({
        "history": history,
        "running": running,
        "pid": pid if running else None,
        "updated_at": time.time(),
    })
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    return response


@app.route("/nodes/check-stop", methods=["POST"])
def stop_node_check_job():
    """Stop the active node-check process group and discard its remaining queue."""
    job_dir = DATA_DIR / "jobs"
    pid_path = job_dir / "node-check.pid"
    if not pid_path.exists():
        flash("当前没有正在运行的检测任务。", "error")
        return redirect(url_for("add_nodes_page"))

    try:
        pid = int(pid_path.read_text(encoding="ascii").strip())
        command_line = Path(f"/proc/{pid}/cmdline").read_bytes().replace(
            b"\x00", b" "
        ).decode("utf-8", "replace")
        if str(MAIN_SCRIPT) not in command_line or not any(
            token in command_line for token in ("node", "import")
        ):
            if pid_path.exists() and pid_path.read_text(encoding="ascii").strip() == str(pid):
                pid_path.unlink(missing_ok=True)
            flash("检测进程已结束或状态已过期。", "error")
            return redirect(url_for("add_nodes_page"))

        # 检测子进程使用 start_new_session=True，PID 同时是其独立进程组 ID。
        os.killpg(pid, signal.SIGTERM)
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            try:
                Path(f"/proc/{pid}/cmdline").read_bytes()
            except (FileNotFoundError, ProcessLookupError, PermissionError, OSError):
                break
            time.sleep(0.1)

        # 防止 CLI 已退出但其启动的 sing-box 子进程仍留在同一进程组。
        try:
            os.killpg(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

        if pid_path.exists() and pid_path.read_text(encoding="ascii").strip() == str(pid):
            pid_path.unlink(missing_ok=True)
        append_node_check_history(
            f"已停止当前检测任务（PID {pid}）；本批次尚未检测的节点已取消，已完成结果保留。"
        )
        flash("当前检测任务已停止，剩余待检测节点已取消。现在可以立即导入新批次。", "success")
    except (ValueError, ProcessLookupError, FileNotFoundError):
        try:
            pid_path.unlink(missing_ok=True)
        except OSError:
            pass
        flash("检测任务已经结束，无需停止。", "error")
    except PermissionError:
        flash("没有权限停止检测进程，请检查后台服务运行用户。", "error")
    except Exception as exc:
        app.logger.exception("停止节点检测任务失败")
        flash(f"停止检测任务失败：{exc}", "error")

    return redirect(url_for("add_nodes_page"))


@app.route("/nodes/check-history/clear", methods=["POST"])
def clear_node_check_history():
    path = node_check_history_path()
    try:
        path.write_text("", encoding="utf-8")
        os.chmod(path, 0o600)
        flash("检测过程记录已清空；nodes.db 中的节点和检测状态不会删除。", "success")
    except OSError as exc:
        flash(f"清空检测记录失败：{exc}", "error")
    return redirect(url_for("add_nodes_page"))


@app.route("/unclassified/<int:node_id>/check", methods=["POST"])
def check_unclassified_node(node_id):
    conn = open_readonly_db()
    try:
        node = conn.execute(
            "SELECT id, group_id FROM nodes WHERE id=?", (node_id,)
        ).fetchone()
    finally:
        conn.close()
    if node is None or node["group_id"] is not None:
        abort(404)
    success, message = run_node_command(
        "node", "check", "--id", node_id, "--timeout", 30, timeout=90,
    )
    append_node_check_history(f"手动检测节点 #{node_id}\n{message}")
    if success:
        flash(f"节点 #{node_id} 手动检测完成。{message}", "success")
    else:
        flash(f"节点 #{node_id} 检测未成功：{message}", "error")
    app.logger.info("未分类节点手动检测：node=%s success=%s", node_id, success)
    return redirect(url_for("dashboard"))


def sync_region_gateway(region_code):
    """同步并仅重启指定地区的 gateway 实例。"""
    code = str(region_code).upper()
    if not re.fullmatch(r"[A-Z]{2}", code):
        return False, "地区代码无效"
    if not GATEWAY_HELPER.exists():
        return False, "地区网关控制程序不存在，请重新运行升级程序"
    try:
        result = subprocess.run(
            ["/usr/bin/sudo", "-n", str(GATEWAY_HELPER), "sync-region", code],
            capture_output=True, text=True, timeout=75, check=False,
        )
        detail = "\n".join(
            part.strip() for part in (result.stdout, result.stderr) if part.strip()
        )
        return result.returncode == 0, detail or ("同步成功" if result.returncode == 0 else "地区网关同步失败")
    except Exception as exc:
        app.logger.exception("同步地区网关失败：%s", code)
        return False, str(exc)

def activate_region_gateway(region_code):
    code = str(region_code).upper()
    if not re.fullmatch(r"[A-Z]{2}", code):
        return False, "地区代码无效"
    if not GATEWAY_HELPER.exists():
        return False, "地区网关控制程序不存在，请重新部署项目文件"
    try:
        result = subprocess.run(
            ["/usr/bin/sudo", "-n", str(GATEWAY_HELPER), "activate-region", code],
            capture_output=True, text=True, timeout=240, check=False,
        )
        detail = "\n".join(
            part.strip() for part in (result.stdout, result.stderr) if part.strip()
        )
        return result.returncode == 0, detail or (
            "地区代理已启动" if result.returncode == 0 else "地区代理启动失败"
        )
    except Exception as exc:
        app.logger.exception("一键启动地区代理失败：%s", code)
        return False, str(exc)


def refresh_all_region_gateways():
    if not GATEWAY_HELPER.exists():
        return False, "地区网关控制程序不存在，请重新部署项目文件"
    try:
        result = subprocess.run(
            ["/usr/bin/sudo", "-n", str(GATEWAY_HELPER), "refresh-all"],
            capture_output=True, text=True, timeout=240, check=False,
        )
        detail = "\n".join(
            part.strip() for part in (result.stdout, result.stderr) if part.strip()
        )
        return result.returncode == 0, detail or (
            "全局代理配置已自动刷新" if result.returncode == 0 else "全局代理配置刷新失败"
        )
    except Exception as exc:
        app.logger.exception("自动刷新全局代理配置失败")
        return False, str(exc)


def run_endpoint_transaction(command, region_code, protocol, mode, value=None):
    """通过 root-owned controller 原子协调数据库、配置与单国 gateway。"""
    code = str(region_code).upper()
    protocol = str(protocol).lower()
    if not re.fullmatch(r"[A-Z]{2}", code):
        return False, "地区代码无效"
    if protocol not in ("socks5", "http"):
        return False, "代理协议无效"
    if command not in ("endpoint-set", "endpoint-state"):
        return False, "入口操作无效"
    if not GATEWAY_HELPER.exists():
        return False, "地区网关控制程序不存在，请重新安装项目文件"
    if mode not in ("internal", "public"):
        return False, "入口模式无效"
    args = ["/usr/bin/sudo", "-n", str(GATEWAY_HELPER), command, code, protocol, mode]
    if value is not None:
        args.append(str(value))
    try:
        result = subprocess.run(
            args, capture_output=True, text=True, timeout=150, check=False,
        )
        detail = "\n".join(
            part.strip() for part in (result.stdout, result.stderr) if part.strip()
        )
        return result.returncode == 0, detail or (
            "入口事务完成" if result.returncode == 0 else "入口事务失败"
        )
    except Exception as exc:
        app.logger.exception("地区入口事务执行失败：%s/%s", code, protocol)
        return False, str(exc)



def region_activation_blockers(data):
    """Return actionable, beginner-friendly blockers before starting a region."""
    region = data.get("region") or {}
    code = str(region.get("region_code") or "").upper()
    region_name = region.get("name") or code or "当前地区"
    profiles = data.get("upstream_profiles") or []
    valid_profiles = data.get("valid_upstream_profiles") or []
    blockers = []

    if not data.get("node_count"):
        blockers.append(
            "第 1 步：当前地区还没有原始节点。请先进入“添加节点”，导入 VLESS / VMess / "
            "Hysteria2 / Trojan / Shadowsocks 节点，等待检测完成，再将检测成功且出口地区为 "
            f"{code} 的节点归入“{region_name}”。"
        )
        return blockers

    if not profiles:
        if not data.get("profile_nodes"):
            blockers.append(
                f"第 1 步：{region_name} 暂无可用于上游的节点。请先到“添加节点”检测节点，"
                f"再将出口地区为 {code} 的成功节点归入本地区。"
            )
        blockers.append(
            f"第 2 步：尚未添加上游线路。请在本页“上游线路管理”中点击“添加上游”，"
            "选择一条检测成功、出口地区匹配的节点并保存。"
        )
        return blockers

    if not valid_profiles:
        enabled_profiles = [profile for profile in profiles if profile.get("enabled")]
        if not enabled_profiles:
            blockers.append(
                "当前没有启用的上游线路。请在“上游线路管理”中添加一条新的上游线路，"
                "并为它选择检测成功且出口地区匹配的节点。"
            )
            return blockers

        for profile in enabled_profiles:
            name = profile.get("name") or "未命名上游"
            node_id = profile.get("node_id")
            node_status = str(profile.get("node_status") or "").lower()
            if node_status != "active":
                status_label = {
                    "pending": "尚未检测",
                    "failed": "检测失败",
                    "checking": "正在检测",
                }.get(node_status, "检测状态异常")
                blockers.append(
                    f"上游“{name}”绑定的节点 #{node_id} {status_label}。"
                    "请先到“添加节点”页面重新检测，等待检测成功后再回来启动。"
                )
            elif not profile.get("node_enabled"):
                blockers.append(
                    f"上游“{name}”绑定的节点 #{node_id} 已停用。"
                    "请在本地区选择其他已启用且检测成功的节点。"
                )
            elif not profile.get("exit_ip"):
                blockers.append(
                    f"上游“{name}”绑定的节点 #{node_id} 没有有效出口 IP。"
                    "请重新检测该节点，或更换其他检测成功的节点。"
                )
            elif not profile.get("node_region_code") or str(profile.get("node_region_code")).upper() != code:
                actual = profile.get("node_region_code") or "未知"
                blockers.append(
                    f"上游“{name}”绑定的节点 #{node_id} 出口地区为 {actual}，"
                    f"与当前地区 {code} 不一致。请重新检测并归入正确地区，或更换为 {code} 节点。"
                )
            elif profile.get("node_group_id") != profile.get("group_id"):
                blockers.append(
                    f"上游“{name}”绑定的节点 #{node_id} 不属于当前地区分类。"
                    "请在本地区重新选择一条可用节点并保存上游。"
                )

        if not blockers:
            blockers.append(
                "尚无可用的启用上游线路。请检查“上游线路管理”，确认至少一条线路已启用，"
                "且绑定的节点检测成功、已启用并且出口地区与当前地区一致。"
            )
    return blockers


# ============================================================
# 地区详情数据
# ============================================================

def get_region_detail(group_id):
    conn = open_readonly_db()

    try:
        region_row = conn.execute("""
            SELECT id, name, region_code
            FROM region_groups
            WHERE id = ?
        """, (group_id,)).fetchone()

        if region_row is None:
            return None

        region = dict(region_row)

        region_groups = conn.execute("""
            SELECT id, name, region_code
            FROM region_groups
            ORDER BY region_code, id
        """).fetchall()

        region_groups = [dict(row) for row in region_groups]

        node_rows = conn.execute("""
            SELECT
                id,
                name,
                protocol,
                exit_ip,
                region_code,
                region_name,
                status,
                enabled,
                checked_at,
                last_success_at
            FROM nodes
            WHERE group_id = ?
            ORDER BY
                CASE WHEN status = 'active' THEN 0 ELSE 1 END,
                CASE WHEN enabled = 1 THEN 0 ELSE 1 END,
                id
        """, (group_id,)).fetchall()

        nodes = []

        for row in node_rows:
            item = dict(row)

            # region_code 是节点检测出口 IP 后得到的 GeoIP 地区代码
            actual_code = (item.get("region_code") or "").upper()
            expected_code = (region.get("region_code") or "").upper()

            item["move_targets"] = [
                group for group in region_groups
                if (group.get("region_code") or "").upper() == actual_code
                and group["id"] != group_id
            ]

            item["region_matched"] = (
                bool(actual_code)
                and actual_code == expected_code
            )

            item["selectable"] = (
                item["status"] == "active"
                and item["enabled"] == 1
                and bool(item["exit_ip"])
                and bool(actual_code)
                and actual_code == expected_code
            )

            nodes.append(item)

        profile_rows = conn.execute("""
            SELECT p.profile_key, p.group_id, p.name, p.node_id, p.enabled,
                   n.name AS node_name, n.protocol AS node_protocol,
                   n.exit_ip, n.status AS node_status, n.enabled AS node_enabled,
                   n.region_code AS node_region_code,
                   g.region_code AS group_region_code,
                   n.group_id AS node_group_id
            FROM upstream_profiles p
            JOIN nodes n ON n.id=p.node_id
            LEFT JOIN region_groups g ON g.id=p.group_id
            WHERE p.group_id=?
            ORDER BY p.id
        """, (group_id,)).fetchall()

        endpoint_rows = conn.execute("""
            SELECT
                protocol,
                enabled,
                listen_host,
                listen_port,
                internal_enabled,
                internal_port,
                external_enabled,
                external_port
            FROM proxy_endpoints
            WHERE group_id = ?
            ORDER BY
                CASE protocol
                    WHEN 'socks5' THEN 1
                    ELSE 2
                END
        """, (group_id,)).fetchall()

        endpoints = [dict(row) for row in endpoint_rows]
        upstream_profiles = []
        for row in profile_rows:
            profile = dict(row)
            profile["selectable"] = (
                profile["node_status"] == "active"
                and profile["node_enabled"] == 1
                and bool(profile["exit_ip"])
                and bool(profile["node_region_code"])
                and (profile.get("node_region_code") or "").upper()
                    == (profile.get("group_region_code") or "").upper()
                and profile["node_group_id"] == profile["group_id"]
            )
            upstream_profiles.append(profile)

        matched_count = sum(
            1 for node in nodes if node["region_matched"]
        )

        return {
            "region": region,
            "region_groups": region_groups,
            "nodes": nodes,
            "upstream_profiles": upstream_profiles,
            "valid_upstream_profiles": [profile for profile in upstream_profiles if profile["enabled"] and profile["selectable"]],
            "profile_nodes": [node for node in nodes if node["selectable"]],
            "endpoints": endpoints,
            "node_count": len(nodes),
            "matched_count": matched_count,
            "mismatched_count": len(nodes) - matched_count,
        }

    finally:
        conn.close()
# ============================================================
# 地区多上游方案管理
# ============================================================

def _profile_node_is_selectable(group_id, node_id):
    conn = open_readonly_db()
    try:
        row = conn.execute("""
            SELECT n.id
            FROM nodes n
            JOIN region_groups g ON g.id=?
            WHERE n.id=? AND n.group_id=g.id
              AND n.status='active' AND n.enabled=1
              AND n.exit_ip IS NOT NULL AND n.exit_ip!=''
              AND n.region_code IS NOT NULL
              AND UPPER(n.region_code)=UPPER(g.region_code)
        """, (group_id, node_id)).fetchone()
        return row is not None
    finally:
        conn.close()


def _refresh_after_profile_change(region_code):
    """Refresh shared sing-box config, then sync only the changed region."""
    code = str(region_code).upper()
    if not re.fullmatch(r"[A-Z]{2}", code):
        return False, "地区代码无效"
    if not GATEWAY_HELPER.exists():
        return False, "地区网关控制程序不存在，请重新部署项目文件"
    try:
        result = subprocess.run(
            ["/usr/bin/sudo", "-n", str(GATEWAY_HELPER), "refresh-region", code],
            capture_output=True, text=True, timeout=240, check=False,
        )
        detail = "\n".join(
            part.strip() for part in (result.stdout, result.stderr) if part.strip()
        )
        return result.returncode == 0, detail or (
            "上游配置刷新成功" if result.returncode == 0 else "上游配置刷新失败"
        )
    except Exception as exc:
        app.logger.exception("定向刷新地区上游配置失败：%s", code)
        return False, str(exc)


@app.route("/region/<int:group_id>/upstreams/add", methods=["POST"])
def region_upstream_add(group_id):
    data = get_region_detail(group_id)
    if data is None:
        abort(404)
    try:
        node_id = int(request.form.get("node_id", "0"))
        name = request.form.get("name", "").strip()
        if not _profile_node_is_selectable(group_id, node_id):
            raise ValueError("只能选择检测成功、出口地区与当前地区一致的节点")
        conn = open_writable_db()
        try:
            if not name:
                existing_names = {
                    row[0] for row in conn.execute(
                        "SELECT name FROM upstream_profiles WHERE group_id=?",
                        (group_id,),
                    ).fetchall()
                }
                number = 1
                while f"上游{number}" in existing_names:
                    number += 1
                name = f"上游{number}"
            if len(name) > 64:
                raise ValueError("上游名称不能超过 64 个字符")
            profile_key = "up-" + secrets.token_hex(12)
            now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            conn.execute("""
                INSERT INTO upstream_profiles
                    (profile_key, group_id, name, node_id, enabled, created_at, updated_at)
                VALUES (?, ?, ?, ?, 1, ?, ?)
            """, (profile_key, group_id, name, node_id, now, now))
            conn.commit()
        finally:
            conn.close()
        ok, message = _refresh_after_profile_change(data["region"]["region_code"])
        if not ok:
            with open_writable_db() as rollback:
                rollback.execute("DELETE FROM upstream_profiles WHERE profile_key=?", (profile_key,))
                rollback.commit()
            _refresh_after_profile_change(data["region"]["region_code"])
            raise RuntimeError(f"上游已回滚；刷新失败：{message}")
        flash(f"已添加 {name}，并生成独立 sing-box 出口。{message}", "success")
    except Exception as exc:
        flash(f"添加上游失败：{exc}", "error")
    return redirect(url_for("region_detail", group_id=group_id) + "#region-upstreams")


@app.route("/region/<int:group_id>/upstreams/<profile_key>/update", methods=["POST"])
def region_upstream_update(group_id, profile_key):
    data = get_region_detail(group_id)
    if data is None:
        abort(404)
    try:
        node_id = int(request.form.get("node_id", "0"))
        name = request.form.get("name", "").strip()
        if not name or len(name) > 64:
            raise ValueError("上游名称不能为空，且不能超过 64 个字符")
        if not _profile_node_is_selectable(group_id, node_id):
            raise ValueError("只能选择检测成功、出口地区与当前地区一致的节点")
        conn = open_writable_db()
        try:
            old = conn.execute(
                "SELECT name, node_id FROM upstream_profiles WHERE profile_key=? AND group_id=?",
                (profile_key, group_id),
            ).fetchone()
            if old is None:
                abort(404)
            conn.execute("""
                UPDATE upstream_profiles
                SET name=?, node_id=?, updated_at=?
                WHERE profile_key=? AND group_id=?
            """, (name, node_id, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), profile_key, group_id))
            conn.commit()
        finally:
            conn.close()
        ok, message = _refresh_after_profile_change(data["region"]["region_code"])
        if not ok:
            with open_writable_db() as rollback:
                rollback.execute("""
                    UPDATE upstream_profiles SET name=?, node_id=?
                    WHERE profile_key=? AND group_id=?
                """, (old["name"], old["node_id"], profile_key, group_id))
                rollback.commit()
            _refresh_after_profile_change(data["region"]["region_code"])
            raise RuntimeError(f"原上游配置已恢复；刷新失败：{message}")
        flash(f"上游方案已更新。{message}", "success")
    except Exception as exc:
        flash(f"修改上游失败：{exc}", "error")
    return redirect(url_for("region_detail", group_id=group_id) + "#region-upstreams")


@app.route("/region/<int:group_id>/upstreams/<profile_key>/delete", methods=["POST"])
def region_upstream_delete(group_id, profile_key):
    data = get_region_detail(group_id)
    if data is None:
        abort(404)
    try:
        if profile_key == f"default-{group_id}":
            raise ValueError("默认上游1不能删除；可以修改它使用的原始节点")
        conn = open_writable_db()
        try:
            old = conn.execute("""
                SELECT profile_key, group_id, name, node_id, enabled, created_at, updated_at
                FROM upstream_profiles WHERE profile_key=? AND group_id=?
            """, (profile_key, group_id)).fetchone()
            if old is None:
                abort(404)
            if ACCOUNT_DB_PATH.exists():
                gw = _load_gateway_module()
                gw.init_db(ACCOUNT_DB_PATH)
                with sqlite3.connect(str(ACCOUNT_DB_PATH)) as account_conn:
                    bound = account_conn.execute("""
                        SELECT COUNT(*) FROM accounts
                        WHERE region_code=? AND upstream_profile_key=?
                    """, (data["region"]["region_code"], profile_key)).fetchone()[0]
                if bound:
                    raise ValueError(f"该上游仍绑定 {bound} 个账号，请先为这些账号更换上游")
            conn.execute("DELETE FROM upstream_profiles WHERE profile_key=? AND group_id=?", (profile_key, group_id))
            conn.commit()
        finally:
            conn.close()
        ok, message = _refresh_after_profile_change(data["region"]["region_code"])
        if not ok:
            with open_writable_db() as rollback:
                rollback.execute("""
                    INSERT INTO upstream_profiles
                        (profile_key, group_id, name, node_id, enabled, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, tuple(old))
                rollback.commit()
            _refresh_after_profile_change(data["region"]["region_code"])
            raise RuntimeError(f"原上游配置已恢复；刷新失败：{message}")
        flash(f"上游方案已删除。{message}", "success")
    except Exception as exc:
        flash(f"删除上游失败：{exc}", "error")
    return redirect(url_for("region_detail", group_id=group_id) + "#region-upstreams")


# ============================================================
# 删除单条节点 / 批量清理检测失败节点
# ============================================================

@app.route(
    "/region/<int:group_id>/delete/<int:node_id>",
    methods=["POST"],
)
def delete_region_node(group_id, node_id):
    data = get_region_detail(group_id)
    if data is None:
        abort(404)

    node = next(
        (item for item in data["nodes"] if item["id"] == node_id),
        None,
    )
    if node is None:
        flash("该节点不属于当前地区分类，未执行删除。", "error")
        return redirect(url_for("region_detail", group_id=group_id))

    conn = open_writable_db()
    try:
        profile_refs = conn.execute(
            "SELECT COUNT(*) FROM upstream_profiles WHERE node_id=?",
            (node_id,),
        ).fetchone()[0]
        if profile_refs:
            flash(
                f"节点 #{node_id} 正被 {profile_refs} 个上游方案使用。请先修改这些上游方案所选节点，再删除原始节点。",
                "error",
            )
            return redirect(url_for("region_detail", group_id=group_id))

        selected = conn.execute(
            "SELECT 1 FROM region_selections WHERE node_id=? LIMIT 1",
            (node_id,),
        ).fetchone()
        if selected:
            flash(
                f"节点 #{node_id} 仍是某个地区当前使用的出口。请先到对应地区详情页取消选择，再删除。",
                "error",
            )
            return redirect(url_for("region_detail", group_id=group_id))

        cursor = conn.execute("DELETE FROM nodes WHERE id=?", (node_id,))
        if cursor.rowcount != 1:
            conn.rollback()
            flash(f"节点 #{node_id} 不存在，未删除。", "error")
            return redirect(url_for("region_detail", group_id=group_id))
        conn.commit()
    except Exception:
        conn.rollback()
        app.logger.exception("删除单条节点失败：node=%s group=%s", node_id, group_id)
        flash(f"删除节点 #{node_id} 失败，请查看管理后台日志。", "error")
        return redirect(url_for("region_detail", group_id=group_id))
    finally:
        conn.close()

    app.logger.warning("Web 从 nodes.db 永久删除节点：node=%s group=%s", node_id, group_id)
    flash(f"节点 #{node_id} 已从 nodes.db 永久删除。", "success")
    return redirect(url_for("region_detail", group_id=group_id))


@app.route("/nodes/failed", defaults={"status": "failed"}, methods=["GET", "POST"])
@app.route("/nodes/<status>", methods=["GET", "POST"])
def failed_nodes_page(status):
    if status not in ("active", "failed"):
        abort(404)

    status_label = "有效节点" if status == "active" else "检测失败节点"

    if request.method == "POST":
        if request.form.get("confirm_delete") != "yes":
            flash("未确认批量删除，数据库没有变化。", "error")
            return redirect(url_for("failed_nodes_page", status=status))

        conn = open_writable_db()
        try:
            total_nodes = conn.execute(
                "SELECT COUNT(*) FROM nodes WHERE status=?",
                (status,),
            ).fetchone()[0]
            protected = conn.execute(
                """
                SELECT COUNT(*)
                FROM nodes n
                WHERE n.status=?
                  AND EXISTS (
                      SELECT 1 FROM region_selections cs
                      WHERE cs.node_id=n.id
                  )
                """,
                (status,),
            ).fetchone()[0]
            cursor = conn.execute(
                """
                DELETE FROM nodes
                WHERE status=?
                  AND NOT EXISTS (
                      SELECT 1 FROM region_selections cs
                      WHERE cs.node_id=nodes.id
                  )
                """,
                (status,),
            )
            deleted = cursor.rowcount
            conn.commit()
        except Exception:
            conn.rollback()
            app.logger.exception("批量清理%s时发生错误", status_label)
            flash("批量删除失败，数据库事务已回滚。", "error")
            return redirect(url_for("failed_nodes_page", status=status))
        finally:
            conn.close()

        app.logger.warning(
            "Web 批量清理节点：status=%s deleted=%s protected=%s total=%s",
            status, deleted, protected, total_nodes,
        )
        message = f"已从 nodes.db 永久删除 {deleted} 条{status_label}。"
        if protected:
            message += f"另有 {protected} 条仍被地区当前出口选择引用，已保留；请先取消选择再处理。"
        flash(message, "success" if deleted or not protected else "error")
        return redirect(url_for("failed_nodes_page", status=status))

    conn = open_readonly_db()
    try:
        rows = conn.execute(
            """
            SELECT n.id, n.name, n.protocol, n.server, n.server_port,
                   n.exit_ip, n.region_code, n.region_name, n.checked_at,
                   n.enabled,
                   EXISTS (
                       SELECT 1 FROM region_selections cs
                       WHERE cs.node_id=n.id
                   ) AS is_selected,
                   g.name AS group_name, g.region_code AS group_code
            FROM nodes n
            LEFT JOIN region_groups g ON g.id=n.group_id
            WHERE n.status=?
            ORDER BY n.checked_at DESC, n.id DESC
            """,
            (status,),
        ).fetchall()
        selected_count = conn.execute(
            """
            SELECT COUNT(*)
            FROM nodes n
            WHERE n.status=?
              AND EXISTS (
                  SELECT 1 FROM region_selections cs
                  WHERE cs.node_id=n.id
              )
            """,
            (status,),
        ).fetchone()[0]
    finally:
        conn.close()

    return render_template_string(
        FAILED_NODES_HTML,
        nodes=[dict(row) for row in rows],
        selected_count=selected_count,
        status=status,
        status_label=status_label,
        csrf_token=get_csrf_token(),
    )


@app.route("/nodes/<status>/delete/<int:node_id>", methods=["POST"])
def delete_status_node(status, node_id):
    if status not in ("active", "failed"):
        abort(404)
    status_label = "有效节点" if status == "active" else "检测失败节点"
    conn = open_writable_db()
    try:
        node = conn.execute(
            "SELECT id FROM nodes WHERE id=? AND status=?",
            (node_id, status),
        ).fetchone()
        if node is None:
            flash("节点不存在或状态已变化，未执行删除。", "error")
            return redirect(url_for("failed_nodes_page", status=status))

        selected = conn.execute(
            "SELECT 1 FROM region_selections WHERE node_id=? LIMIT 1",
            (node_id,),
        ).fetchone()
        if selected:
            flash(
                f"节点 #{node_id} 仍被地区当前出口选择引用，请先取消选择再删除。",
                "error",
            )
            return redirect(url_for("failed_nodes_page", status=status))

        conn.execute("DELETE FROM nodes WHERE id=? AND status=?", (node_id, status))
        conn.commit()
    except Exception:
        conn.rollback()
        app.logger.exception("删除%s失败：node=%s", status_label, node_id)
        flash(f"删除节点 #{node_id} 失败，请查看管理后台日志。", "error")
        return redirect(url_for("failed_nodes_page", status=status))
    finally:
        conn.close()

    app.logger.warning("Web 单条删除节点：status=%s node=%s", status, node_id)
    flash(f"节点 #{node_id} 已从 nodes.db 永久删除。", "success")
    return redirect(url_for("failed_nodes_page", status=status))


# ============================================================
# 选择当前节点
# ============================================================

@app.route(
    "/region/<int:group_id>/select/<int:node_id>",
    methods=["POST"],
)
def select_region_node(group_id, node_id):

    data = get_region_detail(group_id)

    if data is None:
        abort(404)

    node = next(
        (item for item in data["nodes"] if item["id"] == node_id),
        None,
    )

    if node is None:
        flash("该节点不属于当前地区分类。", "error")
        return redirect(url_for("region_detail", group_id=group_id))

    if not node["selectable"]:
        flash(
            "该节点不符合选择条件：必须可用、已启用、具有出口 IP，且出口地区匹配。",
            "error",
        )
        return redirect(url_for("region_detail", group_id=group_id))

    success, message = run_node_command(
        "node",
        "select",
        "--id",
        node_id,
    )

    if success:
        refresh_ok, refresh_message = refresh_all_region_gateways()
        if refresh_ok:
            flash(f"节点 #{node_id} 已设为当前使用节点。全局代理配置已自动刷新。", "success")
        else:
            flash(f"节点已选择，但自动刷新代理配置失败：{refresh_message}", "error")
        app.logger.info("Web 选择节点：group=%s node=%s refresh=%s", group_id, node_id, refresh_ok)
    else:
        flash(f"选择失败：{message}", "error")
        app.logger.error("Web 选择节点失败：%s", message)

    return redirect(url_for("region_detail", group_id=group_id))


# ============================================================
# 手动检测单个节点
# ============================================================

@app.route(
    "/region/<int:group_id>/check/<int:node_id>",
    methods=["POST"],
)
def check_region_node(group_id, node_id):

    data = get_region_detail(group_id)

    if data is None:
        abort(404)

    node = next(
        (item for item in data["nodes"] if item["id"] == node_id),
        None,
    )

    if node is None:
        flash("该节点不属于当前地区分类。", "error")
        return redirect(url_for("region_detail", group_id=group_id))

    success, message = run_node_command(
        "node",
        "check",
        "--id",
        node_id,
        "--timeout",
        30,
        timeout=90,
    )

    if success:
        flash(
            f"节点 #{node_id} 手动检测完成。{message}",
            "success",
        )
        app.logger.info(
            "Web 手动检测节点：group=%s node=%s",
            group_id,
            node_id,
        )
    else:
        flash(
            f"节点 #{node_id} 检测未成功。{message}",
            "error",
        )
        app.logger.warning(
            "Web 手动检测节点未成功：group=%s node=%s message=%s",
            group_id,
            node_id,
            message,
        )

    return redirect(url_for("region_detail", group_id=group_id))


# ============================================================
# 移动节点到实际出口地区分类
# ============================================================

@app.route(
    "/region/<int:group_id>/move/<int:node_id>",
    methods=["POST"],
)
def move_region_node(group_id, node_id):

    data = get_region_detail(group_id)

    if data is None:
        abort(404)

    node = next(
        (item for item in data["nodes"] if item["id"] == node_id),
        None,
    )

    if node is None:
        flash("该节点不属于当前地区分类。", "error")
        return redirect(url_for("region_detail", group_id=group_id))

    if node["status"] != "active":
        flash("节点尚未成功检测，不能移动分类。请先手动检测。", "error")
        return redirect(url_for("region_detail", group_id=group_id))

    actual_code = (node.get("region_code") or "").upper()

    if not actual_code:
        flash("节点没有可识别的实际出口地区，不能移动。", "error")
        return redirect(url_for("region_detail", group_id=group_id))

    try:
        target_group_id = int(request.form.get("target_group_id", ""))
    except (TypeError, ValueError):
        flash("目标地区分类无效。", "error")
        return redirect(url_for("region_detail", group_id=group_id))

    target = next(
        (
            item for item in data["region_groups"]
            if item["id"] == target_group_id
        ),
        None,
    )

    if target is None:
        flash("找不到指定的目标地区分类。", "error")
        return redirect(url_for("region_detail", group_id=group_id))

    if target["id"] == group_id:
        flash("目标分类就是当前分类，无需移动。", "error")
        return redirect(url_for("region_detail", group_id=group_id))

    if (target["region_code"] or "").upper() != actual_code:
        flash("目标分类地区代码与节点实际出口地区不一致，拒绝移动。", "error")
        return redirect(url_for("region_detail", group_id=group_id))

    success, message = run_node_command(
        "node",
        "move",
        "--id",
        node_id,
        "--group-id",
        target_group_id,
    )

    if success:
        flash(
            f"节点 #{node_id} 已移动到 {target['name']} ({actual_code})。"
            "不会自动选择该节点。",
            "success",
        )
        app.logger.info(
            "Web 移动节点：node=%s old_group=%s new_group=%s",
            node_id,
            group_id,
            target_group_id,
        )
    else:
        flash(f"移动节点失败：{message}", "error")
        app.logger.error(
            "Web 移动节点失败：node=%s message=%s",
            node_id,
            message,
        )

    return redirect(url_for("region_detail", group_id=group_id))

# ============================================================
# 取消当前节点
# ============================================================

@app.route(
    "/region/<int:group_id>/unselect",
    methods=["POST"],
)
def unselect_region_node(group_id):

    data = get_region_detail(group_id)

    if data is None:
        abort(404)

    selected_node_id = data["selected_node_id"]

    if selected_node_id is None:
        flash("该地区目前没有选择节点。", "error")
        return redirect(url_for("region_detail", group_id=group_id))

    success, message = run_node_command(
        "node",
        "unselect",
        "--group-id",
        group_id,
    )

    if success:
        flash(f"已取消节点 #{selected_node_id} 的当前选择。", "success")
        app.logger.info("Web 取消选择节点：group=%s", group_id)
    else:
        flash(f"取消选择失败：{message}", "error")
        app.logger.error("Web 取消选择失败：%s", message)

    return redirect(url_for("region_detail", group_id=group_id))


# ============================================================
# 地区分类管理
# ============================================================

@app.route("/group/add", methods=["POST"])
def web_add_region_group():
    code = request.form.get("code", "").strip().upper()

    # 必须是 ISO 地区库中真实存在的两位代码。
    region = pycountry.countries.get(alpha_2=code)

    if not region:
        flash("请选择有效的地区，不能手动输入无效地区代码。", "error")
        return redirect(url_for("dashboard"))

    # 名称由地区代码自动生成，不接受前端提交的地区名称。
    name = REGION_NAMES_ZH.get(code) or region.name

    # 检查是否已经存在相同地区代码的分类。
    conn = open_readonly_db()

    try:
        existing = conn.execute(
            """
            SELECT id, name
            FROM region_groups
            WHERE UPPER(region_code) = ?
            LIMIT 1
            """,
            (code,),
        ).fetchone()
    finally:
        conn.close()

    if existing:
        flash(
            f"{name} ({code}) 分类已经存在，无需重复创建。",
            "error",
        )
        return redirect(url_for("dashboard"))

    success, message = run_node_command(
        "group",
        "add",
        "--name",
        name,
        "--code",
        code,
    )

    if success:
        endpoint_ok, endpoint_message = run_node_command("endpoint", "init")
        if endpoint_ok:
            flash(f"地区分类 {name} ({code}) 创建成功，SOCKS5/HTTP 入口记录也已初始化。", "success")
        else:
            flash(f"地区分类已创建，但入口初始化失败：{endpoint_message}", "error")
        app.logger.info(
            "Web 新增地区分类：%s (%s)",
            name,
            code,
        )
    else:
        flash(f"创建地区分类失败：{message}", "error")

    return redirect(url_for("dashboard"))

# ============================================================
# 从未分类节点创建地区分类并归入
# ============================================================

@app.route(
    "/unclassified/<int:node_id>/create-group",
    methods=["POST"],
)
def create_group_from_unclassified(node_id):

    conn = open_readonly_db()

    try:
        node = conn.execute(
            """
            SELECT
                id,
                name,
                exit_ip,
                region_code,
                region_name,
                status,
                group_id
            FROM nodes
            WHERE id = ?
            """,
            (node_id,),
        ).fetchone()

        if node is None:
            abort(404)

        if node["group_id"] is not None:
            flash("该节点已经属于某个地区分类。", "error")
            return redirect(url_for("dashboard"))

        if node["status"] != "active":
            flash("节点尚未成功检测，不能创建地区分类。", "error")
            return redirect(url_for("dashboard"))

        code = (node["region_code"] or "").strip().upper()

        if not re.fullmatch(r"[A-Z]{2}", code):
            flash("节点没有有效的实际出口地区代码，不能创建分类。", "error")
            return redirect(url_for("dashboard"))

        if not node["exit_ip"]:
            flash("节点没有实际出口 IP，不能创建分类。", "error")
            return redirect(url_for("dashboard"))

        region_name = (
            node["region_name"] or code
        ).strip()

        # 优先查找已有的同地区分类，避免重复创建。
        existing_group = conn.execute(
            """
            SELECT id, name, region_code
            FROM region_groups
            WHERE UPPER(region_code) = ?
            LIMIT 1
            """,
            (code,),
        ).fetchone()

    finally:
        conn.close()

    # 已有分类：直接归入，不创建重复分类。
    if existing_group:
        target_group_id = existing_group["id"]
        run_node_command("endpoint", "init")

        success, message = run_node_command(
            "node",
            "move",
            "--id",
            node_id,
            "--group-id",
            target_group_id,
        )

        if success:
            flash(
                f"节点 #{node_id} 已归入现有分类 "
                f"{existing_group['name']} ({code})。"
                "节点尚未设为当前使用节点。",
                "success",
            )
        else:
            flash(f"移动节点失败：{message}", "error")

        return redirect(url_for("dashboard"))

    # 不存在分类：先创建地区分类。
    success, message = run_node_command(
        "group",
        "add",
        "--name",
        region_name,
        "--code",
        code,
    )

    if not success:
        flash(f"创建地区分类失败：{message}", "error")
        return redirect(url_for("dashboard"))

    endpoint_ok, endpoint_message = run_node_command("endpoint", "init")
    if not endpoint_ok:
        app.logger.error("初始化地区代理入口失败：%s", endpoint_message)

    # 创建成功后重新查询分类 ID。
    conn = open_readonly_db()

    try:
        new_group = conn.execute(
            """
            SELECT id, name, region_code
            FROM region_groups
            WHERE UPPER(region_code) = ?
            LIMIT 1
            """,
            (code,),
        ).fetchone()

    finally:
        conn.close()

    if new_group is None:
        flash(
            f"{region_name} ({code}) 分类创建成功，"
            "但没有查到分类 ID，节点暂时仍未归类。",
            "error",
        )
        return redirect(url_for("dashboard"))

    # 将节点移动到刚创建的分类。
    success, message = run_node_command(
        "node",
        "move",
        "--id",
        node_id,
        "--group-id",
        new_group["id"],
    )

    if success:
        flash(
            f"已创建 {region_name} ({code}) 分类，"
            f"并成功归入节点 #{node_id}。"
            "节点尚未设为当前使用节点。",
            "success",
        )

        app.logger.info(
            "从未分类节点创建地区分类：node=%s region=%s group=%s",
            node_id,
            code,
            new_group["id"],
        )

    else:
        flash(
            f"地区分类已创建，但节点移动失败：{message}",
            "error",
        )

    return redirect(url_for("dashboard"))

@app.route("/group/<int:group_id>/delete", methods=["POST"])
def web_delete_region_group(group_id):
    if request.form.get("confirm_delete") != "yes":
        flash("未确认删除操作。", "error")
        return redirect(url_for("dashboard"))

    conn = open_readonly_db()

    try:
        group = conn.execute(
            """
            SELECT id, name, region_code
            FROM region_groups
            WHERE id = ?
            """,
            (group_id,),
        ).fetchone()

        if group is None:
            abort(404)

        node_count = conn.execute(
            "SELECT COUNT(*) FROM nodes WHERE group_id = ?",
            (group_id,),
        ).fetchone()[0]

        endpoint_count = conn.execute(
            "SELECT COUNT(*) FROM proxy_endpoints WHERE group_id = ?",
            (group_id,),
        ).fetchone()[0]
        profile_count = conn.execute(
            "SELECT COUNT(*) FROM upstream_profiles WHERE group_id = ?",
            (group_id,),
        ).fetchone()[0]

    finally:
        conn.close()

    if ACCOUNT_DB_PATH.exists():
        gw = _load_gateway_module()
        gw.init_db(ACCOUNT_DB_PATH)
        with sqlite3.connect(str(ACCOUNT_DB_PATH)) as account_conn:
            account_count = account_conn.execute(
                "SELECT COUNT(*) FROM accounts WHERE region_code=?",
                (group["region_code"],),
            ).fetchone()[0]
        if account_count:
            flash(
                f"该地区仍有 {account_count} 个代理账号，不能删除分类。请先迁移或删除这些账号。",
                "error",
            )
            return redirect(url_for("dashboard"))

    success, message = run_node_command(
        "group",
        "delete",
        "--id",
        group_id,
        "--yes",
    )

    if success:
        flash(
            f"分类 {group['name']} ({group['region_code']}) 已删除。"
            f"原有 {node_count} 个节点已保留并恢复为未分类，"
            f"{endpoint_count} 个代理入口记录、{profile_count} 个上游方案已删除。",
            "success",
        )
        app.logger.warning(
            "Web 删除地区分类：id=%s code=%s nodes=%s endpoints=%s",
            group_id,
            group["region_code"],
            node_count,
            endpoint_count,
        )
    else:
        flash(f"删除地区分类失败：{message}", "error")

    return redirect(url_for("dashboard"))


# ============================================================
# 代理入口初始化与配置生成
# ============================================================

@app.route("/region/<int:group_id>/proxy/activate", methods=["POST"])
def activate_region_proxy(group_id):
    data = get_region_detail(group_id)
    if data is None:
        abort(404)
    code = data["region"]["region_code"]
    blockers = region_activation_blockers(data)
    if blockers:
        flash(
            "暂时不能启动：请按本页“启动前自动检查”列出的步骤完成前置配置，然后再次点击启动。",
            "error",
        )
        app.logger.warning("地区代理启动前置条件未满足：region=%s blockers=%s", code, blockers)
        return redirect(url_for("region_detail", group_id=group_id) + "#region-proxy-activation")

    success, message = activate_region_gateway(code)
    if success:
        flash(f"{code} 地区代理已启动。{message}", "success")
        app.logger.info("一键启动地区代理：group=%s region=%s", group_id, code)
    else:
        flash(f"{code} 地区代理启动失败：{message}", "error")
        app.logger.error("一键启动地区代理失败：%s", message)
    return redirect(url_for("region_detail", group_id=group_id) + "#region-proxy-activation")


@app.route("/region/<int:group_id>/endpoint/init", methods=["POST"])
def web_init_region_endpoints(group_id):
    data = get_region_detail(group_id)
    if data is None:
        abort(404)
    success, message = run_node_command("endpoint", "init")
    if success:
        flash("各地区 SOCKS5/HTTP 入口记录已初始化；缺失端口会自动分配。", "success")
    else:
        flash(f"入口初始化失败：{message}", "error")
    return redirect(url_for("region_detail", group_id=group_id))


@app.route("/config/generate", methods=["POST"])
def web_generate_proxy_configs():
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    output = CONFIG_DIR / "sing-box-region-entrypoints.json"
    report = CONFIG_DIR / "entrypoints-report.json"
    credentials = SECRETS_DIR / "singbox-internal-credentials.txt"
    gateway_config = CONFIG_DIR / "gateway-endpoints.json"
    access_mode = _read_access_mode()
    try:
        gateway_listen = "0.0.0.0" if access_mode == "public" else _internal_proxy_host()
    except RuntimeError as exc:
        flash(f"无法确定 Docker 内部网桥地址：{exc}", "error")
        return redirect(request.referrer or "/")
    tracked_files = (output, gateway_config, credentials, report)
    previous_files = {
        path: path.read_bytes() if path.exists() else None
        for path in tracked_files
    }

    def restore_generated_files():
        for path, content in previous_files.items():
            if content is None:
                path.unlink(missing_ok=True)
            else:
                path.write_bytes(content)

    success, message = run_node_command(
        "entrypoints",
        "--output", output,
        "--report", report,
        "--credentials", credentials,
        "--gateway-config", gateway_config,
        "--internal-port-start", "24000",
        "--api-port", "29090",
        "--listen", gateway_listen,
    )
    if success:
        for protected_file in (credentials, gateway_config):
            try:
                os.chmod(protected_file, 0o600)
            except OSError:
                pass

        # Configuration generation is deliberately separate from privileged service
        # control. The admin unit keeps NoNewPrivileges=true, so sudo cannot elevate
        # from this process. The operator starts/reconciles services in the next step.
        enabled_count = 0
        try:
            payload = json.loads(gateway_config.read_text(encoding="utf-8"))
            entries = payload.get("endpoints", []) if isinstance(payload, dict) else payload
            # The generator writes only enabled listener endpoints into this array.
            enabled_count = len(entries) if isinstance(entries, list) else 0
        except (OSError, ValueError, AttributeError):
            enabled_count = 0

        next_steps = (
            "配置已生成并保存。请进入对应地区详情页，在“地区代理服务”中点击“检查配置并一键启动”；"
            "系统会先检查上游节点，再自动生成/校验配置并启动所需服务。"
        )
        if enabled_count == 0:
            next_steps = (
                "配置已生成并保存，但目前没有已启用的 SOCKS5/HTTP 入口。"
                "请进入地区详情页检查上游线路；启动时系统会自动初始化入口端口。"
            )
        flash("代理配置生成成功。" + next_steps, "success")
        app.logger.info("Web 生成代理配置：%s enabled_endpoints=%s", output, enabled_count)
    else:
        restore_generated_files()
        flash(f"代理配置生成失败：{message}", "error")
    return redirect(url_for("dashboard"))


# ============================================================
# 代理入口管理
# ============================================================

@app.route(
    "/region/<int:group_id>/endpoint/<protocol>/<mode>/port",
    methods=["POST"],
)
def web_set_endpoint_port(group_id, protocol, mode):
    protocol = protocol.lower()
    mode = mode.lower()
    if mode not in ("internal", "public"):
        abort(404)

    if protocol not in ("socks5", "http"):
        abort(404)

    data = get_region_detail(group_id)

    if data is None:
        abort(404)

    try:
        port = int(request.form.get("port", ""))
    except (TypeError, ValueError):
        flash("端口必须是整数。", "error")
        return redirect(url_for("region_detail", group_id=group_id))

    if not 1 <= port <= 65535:
        flash("端口范围必须是 1–65535。", "error")
        return redirect(url_for("region_detail", group_id=group_id))

    endpoint = next(
        (item for item in data["endpoints"]
         if item["protocol"] == protocol),
        None,
    )

    if endpoint is None:
        flash(
            f"{data['region']['name']} 尚未初始化 {protocol} 入口。",
            "error",
        )
        return redirect(url_for("region_detail", group_id=group_id))

    success, message = run_endpoint_transaction(
        "endpoint-set",
        data["region"]["region_code"],
        protocol,
        mode,
        port,
    )

    if success:
        flash(f"{protocol.upper()} 入口端口已设置为 {port}。{message}", "success")
        app.logger.info(
            "Web 修改代理入口端口：region=%s protocol=%s port=%s",
            data["region"]["region_code"],
            protocol,
            port,
        )
    else:
        flash(f"入口端口更新失败：{message}", "error")

    return redirect(url_for("region_detail", group_id=group_id))


@app.route(
    "/region/<int:group_id>/endpoint/<protocol>/<mode>/<action>",
    methods=["POST"],
)
def web_change_endpoint_state(group_id, protocol, mode, action):
    protocol = protocol.lower()
    mode = mode.lower()
    action = action.lower()
    if mode not in ("internal", "public"):
        abort(404)

    if protocol not in ("socks5", "http"):
        abort(404)

    if action not in ("enable", "disable"):
        abort(404)

    data = get_region_detail(group_id)

    if data is None:
        abort(404)

    endpoint = next(
        (item for item in data["endpoints"]
         if item["protocol"] == protocol),
        None,
    )

    if endpoint is None:
        flash(
            f"{data['region']['name']} 尚未初始化 {protocol} 入口。",
            "error",
        )
        return redirect(url_for("region_detail", group_id=group_id))

    success, message = run_endpoint_transaction(
        "endpoint-state",
        data["region"]["region_code"],
        protocol,
        mode,
        action,
    )

    if success:
        state_text = "启用" if action == "enable" else "停用"
        flash(f"{protocol.upper()} 入口已{state_text}。{message}", "success")
        app.logger.info(
            "Web 修改代理入口状态：region=%s protocol=%s action=%s",
            data["region"]["region_code"],
            protocol,
            action,
        )
    else:
        flash(f"入口状态更新失败：{message}", "error")

    return redirect(url_for("region_detail", group_id=group_id))

# ============================================================
# 页面公共样式
# ============================================================

STYLE = """
<style>
* {
    box-sizing: border-box;
}

body {
    margin: 0;
    background: #f4f6fa;
    color: #202938;
    font-family: "Microsoft YaHei", "Segoe UI", Arial, sans-serif;
}

header {
    background: #182235;
    color: white;
    padding: 22px 30px;
}

header h1 {
    margin: 0;
    font-size: 22px;
    font-weight: 600;
}

header p {
    margin: 7px 0 0;
    color: #b8c4d8;
    font-size: 13px;
}

header p.brand-subtitle {
    margin-top: 5px;
    color: #e0e9f5;
    font-size: 12px;
    font-weight: 600;
    letter-spacing: 1.1px;
}

main {
    max-width: 1450px;
    margin: 25px auto;
    padding: 0 22px 40px;
}

.section {
    margin-top: 25px;
}

.section h2 {
    font-size: 17px;
    margin: 0 0 14px;
}

.cards {
    display: grid;
    grid-template-columns: repeat(4, minmax(150px, 1fr));
    gap: 15px;
}

.card {
    background: white;
    border: 1px solid #e6eaf0;
    border-radius: 10px;
    padding: 20px;
    min-width: 0;
}

.card .label {
    color: #748094;
    font-size: 13px;
}

.card .number {
    margin-top: 10px;
    font-size: 30px;
    font-weight: 650;
}

.panel {
    background: white;
    border: 1px solid #e6eaf0;
    border-radius: 10px;
    overflow: hidden;
}

.table-wrap {
    overflow-x: auto;
}

table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
}

th, td {
    padding: 13px 15px;
    text-align: left;
    border-bottom: 1px solid #edf0f4;
    white-space: nowrap;
}

th {
    color: #647187;
    background: #fafbfd;
    font-weight: 600;
}

tr:last-child td {
    border-bottom: none;
}

.status {
    display: inline-block;
    padding: 4px 9px;
    border-radius: 5px;
    font-size: 12px;
    background: #edf0f4;
    color: #596579;
}

.status.good {
    background: #e5f5eb;
    color: #187744;
}

.status.off {
    background: #f0f1f4;
    color: #727b89;
}

.status.warn {
    background: #fff3dc;
    color: #946000;
}

.empty {
    padding: 24px;
    color: #8792a3;
    text-align: center;
}

.two-columns {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 18px;
}

a {
    color: #2864c5;
    text-decoration: none;
}

a:hover {
    text-decoration: underline;
}

.region-link {
    font-weight: 600;
}

.back-link {
    display: inline-block;
    margin-bottom: 18px;
    font-size: 14px;
}

.selected-row {
    background: #f0f8f3;
}

footer {
    margin-top: 28px;
    color: #8792a3;
    font-size: 12px;
    text-align: center;
}

@media (max-width: 900px) {
    .cards {
        grid-template-columns: repeat(2, 1fr);
    }

    .two-columns {
        grid-template-columns: 1fr;
    }
}

@media (max-width: 500px) {
    header {
        padding: 18px;
    }

    main {
        padding: 0 12px 30px;
    }

    .cards {
        gap: 9px;
    }

    .card {
        padding: 14px;
    }

    .card .number {
        font-size: 24px;
    }

    th, td {
        padding: 11px 12px;
    }
}

button {
    border: 1px solid #d6deea;
    background: #ffffff;
    color: #2864c5;
    padding: 6px 12px;
    border-radius: 5px;
    font-size: 12px;
    cursor: pointer;
    white-space: nowrap;
}

button:hover {
    background: #edf4ff;
}


form {
    margin: 0;
}

.form-panel {
    background: white;
    border: 1px solid #e6eaf0;
    border-radius: 10px;
    padding: 18px;
}

.form-row {
    display: flex;
    flex-wrap: wrap;
    align-items: end;
    gap: 12px;
}

.form-field {
    display: flex;
    flex-direction: column;
    gap: 6px;
    min-width: 130px;
}

.form-field label {
    color: #647187;
    font-size: 12px;
}

input[type="text"],
input[type="number"] {
    width: 100%;
    min-width: 100px;
    padding: 8px 10px;
    border: 1px solid #d6deea;
    border-radius: 5px;
    font-size: 13px;
}

.form-actions {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 7px;
}

button.danger {
    color: #b42318;
    border-color: #e5b9b5;
}

button.danger:hover {
    background: #fff0ef;
}

.endpoint-management {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 10px;
}

.endpoint-management form {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 7px;
}

.endpoint-management input[type="number"] {
    width: 105px;
}

.management-note {
    color: #748094;
    font-size: 12px;
    margin-top: 10px;
}


/* 通用表格排序 */
table thead th:not(.no-sort) {
    cursor: pointer;
    user-select: none;
}
table thead th:not(.no-sort):hover {
    color: #2864c5;
    background: #f0f5ff;
}
table thead th.sort-asc::after {
    content: " ▲";
    color: #2864c5;
    font-size: 10px;
}
table thead th.sort-desc::after {
    content: " ▼";
    color: #2864c5;
    font-size: 10px;
}

</style>

<script>
(() => {
  const actionHeaders = /^(操作|处理|详情|手动检测|动作)$/;
  const collator = new Intl.Collator('zh-CN', {numeric:true, sensitivity:'base'});
  const parseValue = (raw) => {
    const value = String(raw || '').trim().replace(/^#/, '').replace(/,/g, '');
    if (!value || value === '-') return {kind:'empty', value:''};
    const unit = value.match(/^(-?\\d+(?:\\.\\d+)?)\\s*(B|KB|MB|GB|TB)(?:\\/s)?$/i);
    if (unit) {
      const power = {B:0,KB:1,MB:2,GB:3,TB:4}[unit[2].toUpperCase()];
      return {kind:'number', value:Number(unit[1]) * Math.pow(1024,power)};
    }
    if (/^-?\\d+(?:\\.\\d+)?%?$/.test(value)) {
      return {kind:'number', value:parseFloat(value)};
    }
    if (/^\\d{4}[-/]\\d{1,2}[-/]\\d{1,2}/.test(value)) {
      const timestamp=Date.parse(value.replace(/年|月/g,'-').replace('日',''));
      if (Number.isFinite(timestamp)) return {kind:'date',value:timestamp};
    }
    return {kind:'text',value};
  };
  const sortableHeader = (th) => !actionHeaders.test((th.textContent || '').trim());
  function sortTable(table, column, direction) {
    const body = table.tBodies[0];
    if (!body) return;
    const allRows = Array.from(body.rows);
    const rows = allRows.filter(row => !row.querySelector('td.empty') && !row.querySelector('td[colspan]'));
    const fixedRows = allRows.filter(row => !rows.includes(row));
    const values = rows.map((row,index) => ({
      row,index,
      parsed:parseValue(row.cells[column]?.innerText || row.cells[column]?.textContent || '')
    }));
    values.sort((a,b) => {
      let result=0;
      if (a.parsed.kind === 'empty' || b.parsed.kind === 'empty') {
        result = a.parsed.kind === b.parsed.kind ? 0 : (a.parsed.kind === 'empty' ? 1 : -1);
      } else if (a.parsed.kind === b.parsed.kind && (a.parsed.kind === 'number' || a.parsed.kind === 'date')) {
        result = a.parsed.value - b.parsed.value;
      } else {
        result = collator.compare(String(a.parsed.value),String(b.parsed.value));
      }
      return (direction === 'desc' ? -result : result) || a.index-b.index;
    });
    values.forEach(item => body.appendChild(item.row));
    fixedRows.forEach(row => body.appendChild(row));
    table.querySelectorAll('thead th').forEach((th,index) => {
      th.classList.remove('sort-asc','sort-desc');
      th.removeAttribute('aria-sort');
      if (index === column) {
        th.classList.add(direction === 'asc' ? 'sort-asc' : 'sort-desc');
        th.setAttribute('aria-sort', direction === 'asc' ? 'ascending' : 'descending');
      }
    });
    table.dataset.sortColumn=String(column);
    table.dataset.sortDirection=direction;
    const stableContainer=table.closest('[id]');
    if (stableContainer) {
      stableContainer.dataset.tableSortColumn=String(column);
      stableContainer.dataset.tableSortDirection=direction;
    }
  }
  function decorateTables(root=document) {
    if (root.matches?.('table')) decorateOneTable(root);
    root.querySelectorAll?.('table').forEach(decorateOneTable);
  }
  function decorateOneTable(table) {
    table.querySelectorAll('thead th').forEach(th => {
      if (sortableHeader(th)) th.title='点击按此列排序（再次点击切换升序/降序）';
      else th.classList.add('no-sort');
    });
    if (table.dataset.sortColumn === undefined) {
      const stableContainer=table.closest('[id]');
      if (stableContainer && stableContainer.dataset.tableSortColumn !== undefined) {
        table.dataset.sortColumn=stableContainer.dataset.tableSortColumn;
        table.dataset.sortDirection=stableContainer.dataset.tableSortDirection || 'asc';
      }
    }
    if (table.dataset.sortColumn !== undefined) {
      sortTable(table,Number(table.dataset.sortColumn),table.dataset.sortDirection || 'asc');
    }
  }
  document.addEventListener('click', event => {
    const th=event.target.closest?.('table thead th');
    if (!th || !sortableHeader(th)) return;
    const table=th.closest('table');
    const column=Array.from(th.parentElement.children).indexOf(th);
    const direction=table.dataset.sortColumn === String(column) && table.dataset.sortDirection === 'asc' ? 'desc' : 'asc';
    sortTable(table,column,direction);
  });
  document.addEventListener('DOMContentLoaded',() => {
    decorateTables();
    const observer=new MutationObserver(records => {
      for (const record of records) {
        for (const node of record.addedNodes) {
          if (node.nodeType === 1) decorateTables(node);
        }
      }
    });
    observer.observe(document.body,{childList:true,subtree:true});
  });
})();
</script>

"""


# ============================================================
# 仪表盘 HTML
# ============================================================

ADD_NODES_HTML = r"""
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>添加节点 | ProxyBridge Hub</title>
<style>
body {
    font-family: Arial, "Microsoft YaHei", sans-serif;
    background: #f5f6f8;
    color: #222;
    margin: 0;
}
header {
    background: #202938;
    color: white;
    padding: 22px 30px;
}
main {
    max-width: 1000px;
    margin: 25px auto;
    padding: 0 20px;
}
.panel {
    background: white;
    border-radius: 10px;
    padding: 24px;
    margin-bottom: 20px;
}
textarea {
    width: 100%;
    min-height: 260px;
    box-sizing: border-box;
    padding: 12px;
    border: 1px solid #ccc;
    border-radius: 6px;
    font-family: Consolas, monospace;
    font-size: 14px;
    resize: vertical;
}
button {
    background: #2563eb;
    color: white;
    border: 0;
    padding: 11px 22px;
    border-radius: 6px;
    cursor: pointer;
    font-size: 14px;
}
button:hover {
    background: #1d4ed8;
}
a {
    color: #2563eb;
    text-decoration: none;
}
.notice {
    background: #f0f5ff;
    padding: 14px;
    border-radius: 6px;
    line-height: 1.8;
    margin-bottom: 18px;
}
.flash {
    padding: 12px;
    margin-bottom: 12px;
    border-radius: 6px;
    background: #fff4e5;
    white-space: pre-wrap;
}
.actions {
    margin-top: 16px;
    display: flex;
    gap: 18px;
    align-items: center;
}
</style>
</head>
<body>
<header>
    <h2>添加节点</h2>
    <div>多格式节点导入 · 自动解析、检测出口并分配地区分类</div>
</header>

<main>
    <div class="panel">
        <p><a href="{{ url_for('dashboard') }}">← 返回仪表盘</a></p>

        {% with messages = get_flashed_messages() %}
            {% for message in messages %}
                <div class="flash">{{ message }}</div>
            {% endfor %}
        {% endwith %}

        <div class="notice">
            分享链接支持：VLESS、VMess、Hysteria 2、Trojan、Shadowsocks、HTTP、SOCKS、TUIC、AnyTLS。<br>
            也可上传 sing-box 原生 JSON 配置文件（支持完整配置中的 outbounds，或单独的 outbound 数组）。<br>
            JSON 导入仅保留上述九种代理 outbound；direct、block、selector、urltest 等功能型 outbound 会单独跳过。<br>
            新节点会逐个检测出口 IP，并根据实际出口地区自动归类。<br>
            如果相同节点已存在，数据库不会重复新增；已有节点若检测失败或未识别地区，会自动重新检测。
        </div>

        <div class="notice">
            支持自动识别协议分享链接、Clash YAML（proxies）、Base64 订阅文本、sing-box JSON。<br>
            支持 VMess、VLESS、Trojan、Shadowsocks、Hysteria2、AnyTLS、TUIC、SOCKS5、HTTP 等协议。<br>
            可粘贴内容、填写 HTTPS 订阅 URL，或上传 .yaml / .yml / .json / .txt 文件。<br>
            导入内容上限 2 MiB；订阅 URL 不跟随跳转，并拒绝解析到非公网地址的域名。<br>
            解析后仍沿用现有节点去重、逐个检测出口 IP 和地区自动归类流程。
        </div>

        <h3>方式一：粘贴节点或订阅内容</h3>
        <form method="post" onsubmit="return confirm('确认解析并导入粘贴的内容？导入后会逐个检测节点。');">
            <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
            <textarea name="links" placeholder="可粘贴 vmess://、vless:// 等链接；也可粘贴完整 Clash YAML、Base64 订阅或 sing-box JSON……"></textarea>
            <div class="actions">
                <button type="submit">识别格式并导入检测</button>
            </div>
        </form>

        <h3 style="margin-top:26px;">方式二：通过 HTTPS 订阅地址导入</h3>
        <form method="post" onsubmit="return confirm('确认由服务器获取此 HTTPS 订阅并导入节点？');">
            <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
            <input type="url" name="subscription_url" required placeholder="https://example.com/subscribe?token=..." style="width:100%;box-sizing:border-box;padding:12px;border:1px solid #ccc;border-radius:6px;">
            <div class="actions">
                <button type="submit">获取订阅并导入检测</button>
            </div>
        </form>

        <h3 style="margin-top:26px;">方式三：上传配置文件</h3>
        <form method="post" enctype="multipart/form-data" onsubmit="return confirm('确认解析并导入上传的配置文件？');">
            <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
            <input type="file" name="node_file" accept=".yaml,.yml,.json,.txt,.conf,.list" required>
            <div class="actions">
                <button type="submit">上传并导入检测</button>
                <a href="{{ url_for('dashboard') }}">取消</a>
            </div>
        </form>
    </div>

    <div class="panel">
        <h3>检测任务与过程记录</h3>
        <p class="notice">这里保留导入检测、失败节点重测和全部节点重测的输出。清空这里只会清理过程记录，不会删除 nodes.db 中的节点。</p>
        <div class="actions" style="flex-wrap:wrap;margin-bottom:12px;">
            <form method="post" action="{{ url_for('check_pending_nodes_web') }}" onsubmit="return confirm('重新检测所有 pending / failed 或缺少出口地区信息的节点？');">
                <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
                <button type="submit">重新检测未成功节点</button>
            </form>
            <form method="post" action="{{ url_for('check_all_nodes_web') }}" onsubmit="return confirm('重新检测数据库中的全部节点？这会逐条检测，耗时可能较长。');">
                <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
                <button type="submit">重新检测全部节点</button>
            </form>
            <form method="post" action="{{ url_for('stop_node_check_job') }}" onsubmit="return confirm('确定停止当前检测任务？正在检测的节点会被中止，本批次剩余节点不再检测；已完成结果和节点数据库保留。');">
                <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
                <button id="stop-check-task-button" type="submit" disabled style="background:#b42318">停止当前检测任务</button>
            </form>
            <form method="post" action="{{ url_for('clear_node_check_history') }}" onsubmit="return confirm('只清空检测过程记录，不删除节点数据库，确定继续？');">
                <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
                <button type="submit" style="background:#64748b">清空检测记录</button>
            </form>
            <form method="post" action="{{ url_for('auto_group_nodes_web') }}" onsubmit="return confirm('将所有检测成功且尚未归类的节点，按实际出口地区自动创建分组并归类？');">
                <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
                <input type="hidden" name="return_to" value="add_nodes">
                <button type="submit">一键归类成功节点</button>
            </form>
        </div>
        <div id="check-task-status" class="notice" role="status" aria-live="polite" style="margin-bottom:10px;">正在读取检测任务状态……</div>
        <textarea id="check-history-output" readonly aria-label="检测过程记录" style="min-height:260px;white-space:pre;overflow:auto;">{{ check_history or '暂时没有检测记录。导入或重新检测节点后，过程会显示在这里。' }}</textarea>
    </div>
</main>
<script>
(() => {
    const output = document.getElementById("check-history-output");
    const status = document.getElementById("check-task-status");
    const stopButton = document.getElementById("stop-check-task-button");
    const historyUrl = {{ url_for('node_check_history_api')|tojson }};
    const emptyText = "暂时没有检测记录。导入或重新检测节点后，过程会显示在这里。";
    let previousHistory = null;

    async function refreshCheckHistory() {
        try {
            const response = await fetch(historyUrl, {
                cache: "no-store",
                credentials: "same-origin",
                headers: { "Accept": "application/json" }
            });
            if (!response.ok) throw new Error("HTTP " + response.status);
            const data = await response.json();
            const nextHistory = data.history || "";

            if (nextHistory !== previousHistory) {
                output.value = nextHistory || emptyText;
                output.scrollTop = output.scrollHeight;
                previousHistory = nextHistory;
            }

            status.textContent = data.running
                ? "检测任务正在运行（PID " + data.pid + "），记录每秒自动更新并滚动到最新输出。"
                : (nextHistory ? "检测任务当前未运行，已显示最新过程记录。" : "当前没有检测任务，也没有检测记录。");
            if (stopButton) stopButton.disabled = !data.running;
        } catch (error) {
            status.textContent = "暂时无法读取检测状态，将自动重试：" + error.message;
        }
    }

    output.scrollTop = output.scrollHeight;
    refreshCheckHistory();
    window.setInterval(refreshCheckHistory, 1200);
})();
</script>
</body>
</html>
"""

DASHBOARD_HTML = """
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ProxyBridge Hub — Multi-Protocol Proxy Gateway</title>
""" + STYLE + """
</head>
<body>

<main>
{% with messages = get_flashed_messages(with_categories=true) %}
    {% for category, message in messages %}
    <div class="panel" style="padding:14px 18px;margin-bottom:12px">
        {% if category == 'success' %}
            <span class="status good">{{ message }}</span>
        {% else %}
            <span class="status warn">{{ message }}</span>
        {% endif %}
    </div>
    {% endfor %}
{% endwith %}

    <section class="section">
        <h2>使用流程（请按顺序操作）</h2>
        <div class="panel" style="padding:18px 22px;line-height:1.9;">
            <ol style="padding-left:22px;margin:0;">
                <li><strong>导入节点：</strong>进入“添加节点”，粘贴分享链接并提交。相同节点不会重复写入数据库；失败的旧节点会重新进入检测。</li>
                <li><strong>检测节点：</strong>等待检测任务完成。检测结果和过程记录在“添加节点”页；可重测失败节点或全部节点。</li>
                <li><strong>建立地区分类：</strong>按检测到的出口地区批量创建分类并归类；无法识别出口地区的节点保留待处理，可稍后重测或手动归类。</li>
                <li><strong>选择地区出口：</strong>进入地区详情页，为每个地区选择一个可用节点，并设置 SOCKS5 / HTTP 端口及是否启用。</li>
                <li><strong>启动地区代理：</strong>进入地区详情页点击“一键启动此地区代理”，系统自动分配入口端口、生成全局配置并启动服务；新增地区或切换出口节点时自动同步。</li>
            </ol>
            <p class="management-note" style="margin:10px 0 0;">可选访问方式：默认仅 VPS/Docker 内部访问；只有确实需要公网设备连接时，才切换为“允许外部设备连接”，并在云安全组/UFW 放行对应 TCP 端口。填写公网 IP/域名只是生成连接地址，不会自动开放公网监听。</p>
            <div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:14px;">
                
            </div>
        </div>
    </section>

    <section class="cards">
        <div class="card">
            <div class="label">节点总数</div>
            <div class="number">{{ data.total_nodes }}</div>
        </div>

        <div class="card">
            <div class="label">已启用节点</div>
            <div class="number">{{ data.enabled_nodes }}</div>
        </div>

        <div class="card">
            <div class="label">地区分类</div>
            <div class="number">{{ data.regions|length }}</div>
        </div>

        
    </section>

    <section class="section">
        <h2>实时连接监控</h2>
        <div class="panel" id="gateway-monitor" style="padding:18px 20px;">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:12px;">
                <div><strong>当前代理连接</strong> <span id="gateway-connection-count" class="muted">正在读取…</span></div>
                <div class="muted">仅此窗口每 5 秒更新 · 离线账号保留 15 秒 · <span id="gateway-monitor-updated">--</span></div>
            </div>
            <div id="gateway-monitor-content" class="empty">正在读取网关连接数据…</div>
        </div>
    </section>

    <section class="section" id="node-management">
        <h2>节点管理</h2>
        <div class="panel" style="padding:18px 20px;">
            <p style="margin:0 0 14px;color:var(--muted);">
                添加新的代理节点，系统会自动检测出口 IP，并根据实际出口地区分配分类。
            </p>
            <div style="display:flex;gap:10px;flex-wrap:wrap;">
                <a href="{{ url_for('add_nodes_page') }}" class="btn">+ 添加节点</a>
            </div>
        </div>
    </section>

    <section class="section">
        <h2>节点检测状态</h2>
        <div class="panel table-wrap">
            {% if data.status_counts %}
            <table>
                <thead>
                    <tr>
                        <th>检测状态</th>
                        <th>节点数量</th>
                        <th>操作</th>
                    </tr>
                </thead>
                <tbody>
                    {% for item in data.status_counts %}
                    <tr>
                        <td>
                            {% if item.status == 'active' %}
                                有效节点
                            {% elif item.status == 'failed' %}
                                检测失败节点
                            {% else %}
                                {{ item.status }}
                            {% endif %}
                        </td>
                        <td>{{ item.count }}</td>
                        <td>
                            {% if item.status in ('active', 'failed') %}
                                <a class="btn" href="{{ url_for('failed_nodes_page', status=item.status) }}">详情</a>
                            {% else %}
                                -
                            {% endif %}
                        </td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
            {% else %}
            <div class="empty">暂无节点数据</div>
            {% endif %}
        </div>
    </section>



    <section class="section">
        <h2>未分类节点</h2>

        <div class="panel table-wrap">
            {% if data.unclassified_nodes %}
            <table>
                <thead>
                    <tr>
                        <th>节点 ID</th>
                        <th>节点名称</th>
                        <th>协议</th>
                        <th>实际出口地区</th>
                        <th>出口 IP</th>
                        <th>检测状态</th>
                        <th>处理</th>
                    </tr>
                </thead>

                <tbody>
                    {% for item in data.unclassified_nodes %}
                    <tr>
                        <td>#{{ item.id }}</td>

                        <td>{{ item.name }}</td>

                        <td>{{ item.protocol }}</td>

                        <td>
                            {% if item.region_code %}
                                {{ item.region_name or item.region_code }}
                                ({{ item.region_code }})
                            {% else %}
                                -
                            {% endif %}
                        </td>

                        <td>{{ item.exit_ip or '-' }}</td>

                        <td>
                            {% if item.status == 'active' and item.exit_ip and item.region_code %}
                                <span class="status good">检测成功</span>
                            {% else %}
                                <span class="status warn">
                                    {{ item.status or '未知' }}
                                </span>
                            {% endif %}
                        </td>

                        <td>
                            {% if item.status == 'active'
                                  and item.exit_ip
                                  and item.region_code %}

                                <form
                                    method="POST"
                                    action="{{ url_for(
                                        'create_group_from_unclassified',
                                        node_id=item.id
                                    ) }}"
                                    onsubmit="return confirm(
                                        '确定将节点 #{{ item.id }} 归入 {{ item.region_name or item.region_code }} 分类吗？'
                                    );"
                                >
                                    <input
                                        type="hidden"
                                        name="csrf_token"
                                        value="{{ csrf_token() }}"
                                    >

                                    {% if item.matching_group_id %}
                                        <button type="submit">
                                            归入现有分类
                                        </button>
                                    {% else %}
                                        <button type="submit">
                                            创建分类并归入
                                        </button>
                                    {% endif %}
                                </form>

                            {% else %}
                                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                                    <span class="status warn">出口地区未识别</span>
                                    <form method="POST" action="{{ url_for('manually_assign_unclassified_node', node_id=item.id) }}" style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
                                        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                                        <select name="group_id" required>
                                            <option value="">手动选择地区分类</option>
                                            {% for group in data.regions %}
                                            <option value="{{ group.id }}">{{ group.name }} ({{ group.region_code }})</option>
                                            {% endfor %}
                                        </select>
                                        <button type="submit">手动归类</button>
                                    </form>
                                    <form method="POST"
                                          action="{{ url_for('check_unclassified_node', node_id=item.id) }}"
                                          onsubmit="return confirm('确定重新检测节点 #{{ item.id }} 吗？');">
                                        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                                        <button type="submit">重新检测</button>
                                    </form>
                                </div>
                            {% endif %}
                        </td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>

            {% else %}
            <div class="empty">
                暂无未分类节点
            </div>
            {% endif %}
        </div>
    </section>

    <section class="section">
        <h2>当前使用节点</h2>
        <div class="panel table-wrap">
            {% if data.selected_nodes %}
            <table>
                <thead>
                    <tr>
                        <th>地区</th>
                        <th>节点 ID</th>
                        <th>节点名称</th>
                        <th>协议</th>
                        <th>出口 IP</th>
                        <th>状态</th>
                    </tr>
                </thead>
                <tbody>
                    {% for item in data.selected_nodes %}
                    <tr>
                        <td>{{ item.region_code }} / {{ item.region_name }}</td>
                        <td>#{{ item.node_id }}</td>
                        <td>{{ item.node_name }}</td>
                        <td>{{ item.protocol }}</td>
                        <td>{{ item.exit_ip or '-' }}</td>
                        <td>
                            {% if item.status == 'active' and item.enabled %}
                                <span class="status good">可用</span>
                            {% else %}
                                <span class="status warn">{{ item.status or '未知' }}</span>
                            {% endif %}
                        </td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
            {% else %}
            <div class="empty">当前没有选择节点</div>
            {% endif %}
        </div>
    </section>


    <section class="section" id="region-management">
        <h2>地区分类管理与节点分布</h2>
        <div style="margin:0 0 12px;">
            <form method="POST" action="{{ url_for('auto_group_nodes_web') }}" onsubmit="return confirm('按节点实际出口地区，将所有检测成功且尚未归类的节点批量归入对应地区分类？不存在的地区分类会自动创建。');">
                <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                <button type="submit">批量创建地区分类并归类成功节点</button>
            </form>
        </div>

        <div class="form-panel">
            <h3 style="margin-top:0">新增地区分类</h3>

            <form
                method="POST"
                action="{{ url_for('web_add_region_group') }}"
                id="add-region-form"
            >
                <input
                    type="hidden"
                    name="csrf_token"
                    value="{{ csrf_token() }}"
                >

                <div class="form-row">
                    <div class="form-field" style="position:relative;flex:1;min-width:260px">
                        <label for="region-search">搜索地区或 ISO 代码</label>

                        <input
                            type="text"
                            id="region-search"
                            placeholder="输入中文、英文或代码，例如：吉、Kyrgyzstan、KG"
                            autocomplete="off"
                            required
                        >

                        <input
                            type="hidden"
                            name="code"
                            id="region-code"
                        >

                        <div
                            id="region-suggestions"
                            style="
                                display:none;
                                position:absolute;
                                left:0;
                                right:0;
                                top:100%;
                                z-index:1000;
                                max-height:280px;
                                overflow-y:auto;
                                background:var(--panel-bg, #fff);
                                border:1px solid var(--border, #ccc);
                                border-radius:8px;
                                box-shadow:0 4px 12px rgba(0,0,0,.12);
                            "
                        ></div>

                        <div
                            id="region-selected"
                            class="management-note"
                            style="margin-top:6px"
                        >
                            尚未选择地区
                        </div>

                        <datalist id="region-options">
                            {% for item in region_options %}
                            <option
                                value="{{ item.zh }}"
                                data-code="{{ item.code }}"
                                data-en="{{ item.en }}"
                            ></option>
                            {% endfor %}
                        </datalist>
                    </div>

                    <button type="submit">创建分类</button>
                </div>
            </form>

            <script>
            (function () {
                const input = document.getElementById("region-search");
                const codeInput = document.getElementById("region-code");
                const suggestions = document.getElementById("region-suggestions");
                const selected = document.getElementById("region-selected");
                const form = document.getElementById("add-region-form");

                if (!input || !codeInput || !suggestions || !form) {
                    return;
                }

                const options = Array.from(
                    document.querySelectorAll("#region-options option")
                ).map(option => ({
                    zh: option.value,
                    code: option.dataset.code,
                    en: option.dataset.en
                }));

                function hideSuggestions() {
                    suggestions.style.display = "none";
                    suggestions.innerHTML = "";
                }

                function selectRegion(region) {
                    input.value = region.zh + " (" + region.code + ")";
                    codeInput.value = region.code;

                    selected.textContent =
                        "已选择：" + region.zh +
                        " · " + region.code +
                        " · " + region.en;
                        selected.style.color = "";
                        selected.style.fontWeight = "";
                        input.style.borderColor = "";

                    hideSuggestions();
                }

                function showSuggestions() {
                    const keyword = input.value.trim().toLowerCase();

                    codeInput.value = "";
                    selected.textContent = "尚未选择地区";

                    suggestions.innerHTML = "";

                    if (!keyword) {
                        hideSuggestions();
                        return;
                    }

                    const matched = options.filter(region => {
                        return (
                            region.zh.toLowerCase().includes(keyword) ||
                            region.en.toLowerCase().includes(keyword) ||
                            region.code.toLowerCase().includes(keyword)
                        );
                    }).slice(0, 15);

                    if (matched.length === 0) {
                        const empty = document.createElement("div");
                        empty.textContent = "没有找到匹配的地区";
                        empty.style.padding = "10px";
                        suggestions.appendChild(empty);
                        suggestions.style.display = "block";
                        return;
                    }

                    matched.forEach(region => {
                        const button = document.createElement("button");

                        button.type = "button";
                        button.textContent =
                            region.zh + " (" + region.code + ") · " + region.en;

                        button.dataset.code = region.code;

                        button.style.cssText = [
                            "display:block",
                            "width:100%",
                            "padding:10px 12px",
                            "border:0",
                            "border-bottom:1px solid var(--border, #eee)",
                            "background:transparent",
                            "color:inherit",
                            "text-align:left",
                            "cursor:pointer",
                            "border-radius:0"
                        ].join(";");

                        suggestions.appendChild(button);
                    });

                    suggestions.style.display = "block";
                }

                input.addEventListener("input", showSuggestions);

                suggestions.addEventListener("mousedown", function (event) {
                    const button = event.target.closest("button[data-code]");

                    if (!button) {
                        return;
                    }

                    event.preventDefault();

                    const region = options.find(
                        item => item.code === button.dataset.code
                    );

                    if (region) {
                        selectRegion(region);
                    }
                });

                input.addEventListener("keydown", function (event) {
                    if (event.key === "Escape") {
                        hideSuggestions();
                    }
                });

                document.addEventListener("click", function (event) {
                    if (
                        !input.contains(event.target) &&
                        !suggestions.contains(event.target)
                    ) {
                        hideSuggestions();
                    }
                });

                form.addEventListener("submit", function (event) {
                    if (!codeInput.value) {
                        event.preventDefault();

                        selected.textContent = "⚠ 请先从下拉列表中选择一个有效地区，再创建分类。";
                        selected.style.color = "#dc2626";
                        selected.style.fontWeight = "bold";

                        input.focus();
                        input.style.borderColor = "#dc2626";

                        return;
                    }
                });
            })();
            </script>

            <p class="management-note">
                地区代码使用两个英文字母，例如 TH、JP、US。
                新建分类不会自动导入或移动节点。
            </p>
        </div>

        <div class="panel table-wrap">
            <table>
                <thead>
                    <tr>
                        <th>地区代码</th>
                        <th>地区名称</th>
                        <th>节点总数</th>
                        <th>可用节点</th>
                        <th>详情</th>
                        <th>操作</th>
                    </tr>
                </thead>
                <tbody>
                    {% for item in data.regions %}
                    <tr>
                        <td>{{ item.region_code }}</td>
                        <td>
                            <a class="region-link"
                               href="{{ url_for('region_detail_by_code', region_code=item.region_code|lower) }}">
                                {{ item.name }}
                            </a>
                        </td>
                        <td>{{ item.node_count }}</td>
                        <td>{{ item.active_count or 0 }}</td>
                        <td>
                            <a href="{{ url_for('region_detail_by_code', region_code=item.region_code|lower) }}">
                                查看节点
                            </a>
                        </td>
                        <td>
                            <form method="POST"
                                  action="{{ url_for('web_delete_region_group', group_id=item.id) }}"
                                  onsubmit="return confirm('确定删除 {{ item.name }} ({{ item.region_code }})？分类下的节点会保留并恢复为未分类，但当前选择记录和代理入口记录会删除。');">
                                <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                                <input type="hidden" name="confirm_delete" value="yes">
                                <button class="danger" type="submit">删除分类</button>
                            </form>
                        </td>
                    </tr>
                {% else %}
                    <tr><td colspan="6" class="empty">尚未创建地区分类</td></tr>
                {% endfor %}
                </tbody>
            </table>
        </div>
    </section>

    <section class="section">
        <h2>代理入口概况</h2>

        <div class="cards">
            <div class="card">
                <div class="label">入口总数</div>
                <div class="number">{{ data.endpoint_total }}</div>
            </div>

            <div class="card">
                <div class="label">已启用入口</div>
                <div class="number">{{ data.endpoint_enabled }}</div>
            </div>

            <div class="card">
                <div class="label">已停用入口</div>
                <div class="number">{{ data.endpoint_disabled }}</div>
            </div>

            <div class="card">
                <div class="label">当前选择节点</div>
                <div class="number">{{ data.selected_nodes|length }}</div>
            </div>
        </div>

        <div class="panel table-wrap" style="margin-top:15px">
            {% if data.endpoints %}
            <table>
                <thead>
                    <tr>
                        <th>地区</th>
                        <th>协议</th>
                        <th>状态</th>
                        <th>监听地址</th>
                        <th>快速入口</th>
                    </tr>
                </thead>
                <tbody>
                    {% for item in data.endpoints %}
                    <tr>
                        <td>{{ item.region_code }} / {{ item.region_name }}</td>
                        <td>{{ item.protocol }}</td>
                        <td>
                            {% if item.enabled %}
                                <span class="status good">启用</span>
                            {% else %}
                                <span class="status off">停用</span>
                            {% endif %}
                        </td>
                        <td>
                            {% if item.listen_port %}
                                {{ item.listen_host }}:{{ item.listen_port }}
                            {% else %}
                                未分配端口
                            {% endif %}
                        </td>
                        <td>
                            <a href="{{ url_for('region_detail', group_id=item.group_id) }}">节点详情</a>
                        </td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
            {% else %}
            <div class="empty">尚未配置代理入口</div>
            {% endif %}
        </div>
    </section>

    <section class="section" id="admin-password">
        <h2>系统设置</h2>
        <div class="panel" id="admin-password" style="padding:18px;margin-top:15px">
            <h3>修改管理员密码</h3>
            <p class="muted">修改后将使所有已登录的管理员会话失效，需要使用新密码重新登录。</p>
            <form method="POST" action="{{ url_for('change_admin_password') }}" style="display:grid;gap:10px;max-width:480px">
                <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                <label>当前密码
                    <input type="password" name="current_password" required autocomplete="current-password">
                </label>
                <label>新密码（至少 12 位）
                    <input type="password" name="new_password" required minlength="12" autocomplete="new-password">
                </label>
                <label>确认新密码
                    <input type="password" name="confirm_password" required minlength="12" autocomplete="new-password">
                </label>
                <button type="submit">修改管理员密码</button>
            </form>
        </div>
    </section>

    <footer>
        本页面管理节点与入口 · 实时连接监控仅更新监控窗口，不刷新整个页面
    </footer>

</main>
<script>
(() => {
  const box = document.getElementById('gateway-monitor-content');
  const count = document.getElementById('gateway-connection-count');
  const updated = document.getElementById('gateway-monitor-updated');
  if (!box || !count || !updated) return;
  const fmt = (n) => {
    n = Number(n || 0);
    const units = ['B','KB','MB','GB','TB'];
    let i = 0; while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
    return (i === 0 ? n.toFixed(0) : n.toFixed(2)) + ' ' + units[i];
  };
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const RETAIN_MISSING_MS = 15000;
  const accountCache = new Map();
  let monitorTimer = null;
  let monitorBusy = false;

  async function refreshMonitor() {
    if (monitorBusy) return;
    monitorBusy = true;
    try {
      const r = await fetch('/api/gateway/sessions', {
        cache: 'no-store',
        headers: {'Accept':'application/json'}
      });
      if (!r.ok) throw new Error('HTTP ' + r.status);
      const data = await r.json();
      if (!Array.isArray(data.accounts)) {
        throw new Error('API 返回格式异常：缺少 accounts 数组');
      }

      const now = Date.now();
      const liveRows = data.accounts;
      const liveKeys = new Set();
      let liveConnections = 0;

      for (const row of liveRows) {
        const key = String(row.account_id ?? [row.region_code, row.username, row.protocol].join('|'));
        liveKeys.add(key);
        liveConnections += Number(row.active_connections || 0);
        accountCache.set(key, {row: {...row}, lastSeen: now});
      }

      for (const [key, cached] of accountCache) {
        if (!liveKeys.has(key) && now - cached.lastSeen >= RETAIN_MISSING_MS) {
          accountCache.delete(key);
        }
      }

      const displayRows = [];
      for (const [key, cached] of accountCache) {
        if (liveKeys.has(key)) {
          displayRows.push(cached.row);
        } else {
          displayRows.push({
            ...cached.row,
            active_connections: 0,
            upload_rate: 0,
            download_rate: 0
          });
        }
      }
      displayRows.sort((a, b) =>
        String(a.region_code).localeCompare(String(b.region_code)) ||
        String(a.username).localeCompare(String(b.username))
      );

      if (!displayRows.length) {
        box.innerHTML = '<div class="empty">当前没有在线账号</div>';
        count.textContent = '（0 个账号 · 0 条连接）';
        box.dataset.hasData = '';
        updated.textContent = '当前没有在线连接 · ' + new Date().toLocaleTimeString();
      } else {
        const table = box.querySelector('table');
        if (!table) {
          box.innerHTML = '<div style="overflow-x:auto"><table style="width:100%;border-collapse:collapse;min-width:1050px"><thead><tr><th>地区</th><th>账号</th><th>协议</th><th>在线连接</th><th>上传速度</th><th>下载速度</th><th>累计上传</th><th>累计下载</th><th>最早连接开始</th></tr></thead><tbody></tbody></table></div>';
        }
        const tbody = box.querySelector('tbody');
        tbody.innerHTML = displayRows.map(x =>
          '<tr><td>' + esc(x.region_code) +
          '</td><td>' + esc(x.username) +
          '</td><td>' + esc(x.protocol) +
          '</td><td>' + Number(x.active_connections || 0) +
          '</td><td>' + fmt(x.upload_rate) + '/s' +
          '</td><td>' + fmt(x.download_rate) + '/s' +
          '</td><td>' + fmt(x.bytes_up) +
          '</td><td>' + fmt(x.bytes_down) +
          '</td><td>' + esc(x.started_at || '-') + '</td></tr>'
        ).join('');
        count.textContent = '（' + displayRows.length + ' 个账号 · ' + liveConnections + ' 条连接）';
        box.dataset.hasData = '1';
        updated.textContent = '更新于 ' + new Date().toLocaleTimeString() +
          (displayRows.length > liveRows.length ? ' · 暂时保留离线账号' : '');
      }
    } catch (e) {
      updated.textContent = '刷新失败，保留上次数据：' + e.message;
    } finally {
      monitorBusy = false;
      if (new URLSearchParams(window.location.search).get('view') === 'monitor') {
        monitorTimer = window.setTimeout(refreshMonitor, 5000);
      }
    }
  }

  const monitorView = new URLSearchParams(window.location.search).get('view') === 'monitor';
  if (monitorView) refreshMonitor();
})();
</script>
</body>
</html>
"""


# ============================================================
# 检测失败节点管理 HTML
# ============================================================

FAILED_NODES_HTML = """
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ status_label }}管理 | ProxyBridge Hub</title>
""" + STYLE + """
</head>
<body>
<header>
    <h1>{{ status_label }}管理</h1>
    <p>查看、单独删除或批量清理当前状态的节点</p>
</header>
<main>
    <p><a class="back-link" href="{{ url_for('dashboard') }}">← 返回仪表盘</a></p>
    <p>
        <a href="{{ url_for('failed_nodes_page', status='active') }}">有效节点</a>
        ·
        <a href="{{ url_for('failed_nodes_page', status='failed') }}">检测失败节点</a>
    </p>
    {% with messages = get_flashed_messages(with_categories=true) %}
        {% for category, message in messages %}
        <div class="panel" style="padding:14px 18px;margin-bottom:12px">
            {% if category == 'success' %}
                <span class="status good">{{ message }}</span>
            {% else %}
                <span class="status warn">{{ message }}</span>
            {% endif %}
        </div>
        {% endfor %}
    {% endwith %}
    <section class="section">
        <div class="panel" style="padding:18px">
            <h2>清理说明</h2>
            <p>当前{{ status_label }}：<strong>{{ nodes|length }}</strong> 条。</p>
            <p>批量删除只处理状态为 <code>{{ status }}</code> 的节点，不会删除其他状态节点、地区分类、代理入口或检测日志。</p>
            <p>仍被地区当前出口选择引用的节点会自动跳过（当前：{{ selected_count }} 条），需要先取消对应地区的当前节点选择。</p>
            {% if nodes|length > selected_count %}
            <form method="POST" action="{{ url_for('failed_nodes_page', status=status) }}"
                  onsubmit="return confirm('确定从 nodes.db 永久删除全部 {{ nodes|length - selected_count }} 条未被当前出口选择引用的{{ status_label }}吗？此操作无法撤销。');">
                <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
                <input type="hidden" name="confirm_delete" value="yes">
                <button type="submit" class="danger">一键清除全部{{ status_label }}</button>
            </form>
            {% endif %}
        </div>
    </section>
    <section class="section">
        <h2>{{ status_label }}列表</h2>
        <div class="panel table-wrap">
            {% if nodes %}
            <table>
                <thead>
                    <tr>
                        <th>节点 ID</th><th>名称</th><th>协议</th>
                        <th>服务器</th><th>出口 IP</th><th>分类</th>
                        <th>最近检测</th><th>操作</th>
                    </tr>
                </thead>
                <tbody>
                {% for item in nodes %}
                    <tr>
                        <td>#{{ item.id }}</td>
                        <td>{{ item.name or '-' }}</td>
                        <td>{{ item.protocol or '-' }}</td>
                        <td>{{ item.server or '-' }}:{{ item.server_port or '-' }}</td>
                        <td>{{ item.exit_ip or '-' }}</td>
                        <td>{{ item.group_name or '未分类' }}{% if item.group_code %} ({{ item.group_code }}){% endif %}</td>
                        <td>{{ item.checked_at or '-' }}</td>
                        <td>
                            {% if item.is_selected %}
                                <span class="status warn">当前出口，受保护</span>
                            {% else %}
                                <form method="POST" action="{{ url_for('delete_status_node', status=status, node_id=item.id) }}"
                                      onsubmit="return confirm('确定永久删除节点 #{{ item.id }}？此操作无法撤销。');">
                                    <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
                                    <button type="submit" class="danger">永久删除</button>
                                </form>
                            {% endif %}
                        </td>
                    </tr>
                {% endfor %}
                </tbody>
            </table>
            {% else %}
            <div class="empty">目前没有{{ status_label }}。</div>
            {% endif %}
        </div>
    </section>
</main>
</body>
</html>
"""


# ============================================================
# 地区详情 HTML
# ============================================================

REGION_HTML = """
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ data.region.name }} - 地区节点详情 | ProxyBridge Hub</title>
""" + STYLE + """
</head>
<body>

<header>
    <h1>{{ data.region.name }} 节点详情</h1>
    <p>地区代码：{{ data.region.region_code }} · 节点与入口管理</p>
    <p>该页面的账号仅属于 {{ data.region.region_code }} 地区入口</p>
</header>

<main>

    <a class="back-link" href="{{ url_for('dashboard') }}">
        ← 返回仪表盘
    </a>

    {% with messages = get_flashed_messages(with_categories=true) %}
        {% if messages %}
        <script>
        window.addEventListener("DOMContentLoaded", function () {
            {% for category, message in messages %}
            window.alert({{ message|tojson }});
            {% endfor %}
        });
        </script>
        {% endif %}
    {% endwith %}

    <section class="cards">
        <div class="card">
            <div class="label">节点总数</div>
            <div class="number">{{ data.node_count }}</div>
        </div>

        <div class="card">
            <div class="label">出口地区匹配</div>
            <div class="number">{{ data.matched_count }}</div>
        </div>

        <div class="card">
            <div class="label">出口地区不匹配</div>
            <div class="number">{{ data.mismatched_count }}</div>
        </div>

    </section>

    <section class="section">
        <h2>节点列表</h2>

        <div class="panel table-wrap">
            {% if data.nodes %}
            <table>
                <thead>
                    <tr>
                        <th>节点 ID</th>
                        <th>节点名称</th>
                        <th>协议</th>
                        <th>出口 IP</th>
                        <th>实际出口地区</th>
                        <th>地区匹配</th>
                        <th>检测状态</th>
                        <th>最近检测</th>
                        <th>启用状态</th>
                        <th>手动检测</th>
                        <th>操作</th>
                    </tr>
                </thead>

                <tbody>
                    {% for item in data.nodes %}
                    <tr>
                        <td>#{{ item.id }}</td>
                        <td>{{ item.name or '-' }}</td>
                        <td>{{ item.protocol or '-' }}</td>
                        <td>{{ item.exit_ip or '-' }}</td>
                        <td>
                            {% if item.region_code %}
                                {{ item.region_code }}
                                {% if item.region_name %}
                                    / {{ item.region_name }}
                                {% endif %}
                            {% else %}
                                未知
                            {% endif %}
                        </td>

                        <td>
                            {% if item.region_matched %}
                                <span class="status good">匹配</span>
                            {% else %}
                                <span class="status warn">不匹配</span>
                            {% endif %}
                        </td>

                        <td>
                            {% if item.status == 'active' %}
                                <span class="status good">可用</span>
                            {% else %}
                                <span class="status warn">{{ item.status or '未知' }}</span>
                            {% endif %}
                        </td>

                        <td>{{ item.checked_at or '-' }}</td>

                        <td>
                            {% if item.enabled %}
                                <span class="status good">启用</span>
                            {% else %}
                                <span class="status off">停用</span>
                            {% endif %}
                        </td>

                        <td>
                            <form
                                method="POST"
                                action="{{ url_for('check_region_node', group_id=data.region.id, node_id=item.id) }}"
                                onsubmit="return confirm('确定手动检测节点 #{{ item.id }} 吗？本次只检测这一条节点。');"
                            >
                                <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                                <button type="submit">手动检测</button>
                            </form>
                        </td>

                        <td>
                            <div style="display:flex;flex-direction:column;gap:7px;min-width:120px;">
                                {% if item.status == 'active'
                                      and item.region_code
                                      and item.region_code != data.region.region_code %}
                                    {% if item.move_targets %}
                                    <form
                                        method="POST"
                                        action="{{ url_for('move_region_node', group_id=data.region.id, node_id=item.id) }}"
                                        onsubmit="return confirm('确定将节点 #{{ item.id }} 移动到所选地区分类吗？');"
                                    >
                                        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                                        <select name="target_group_id" required>
                                            {% for target in item.move_targets %}
                                            <option value="{{ target.id }}">{{ target.name }} ({{ target.region_code }})</option>
                                            {% endfor %}
                                        </select>
                                        <button type="submit">移动分类</button>
                                    </form>
                                    {% else %}
                                    <span class="status off">尚无对应地区分类</span>
                                    {% endif %}
                                {% endif %}

                                <form
                                    method="POST"
                                    action="{{ url_for('delete_region_node', group_id=data.region.id, node_id=item.id) }}"
                                    onsubmit="return confirm('确定永久删除节点 #{{ item.id }} 吗？此操作会从 nodes.db 删除该节点记录，无法撤销。');"
                                >
                                    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                                    <button type="submit" class="danger">永久删除</button>
                                </form>
                            </div>
                        </td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
            {% else %}
            <div class="empty">该地区分类下暂无节点</div>
            {% endif %}
        </div>
    </section>

    
    <section class="section" id="region-upstreams">
        <h2>上游线路管理</h2>
        <p class="management-note">首页仍只显示一个地区。每个上游方案独立选择一条检测成功且出口地区匹配的原始节点；不同上游可以选择同一条原始节点。</p>
        <div class="upstream-tabs" style="display:flex;gap:8px;flex-wrap:wrap;margin:12px 0;">
            {% for profile in data.upstream_profiles %}
            <button type="button" class="upstream-tab" data-upstream-tab="{{ profile.profile_key }}" onclick="showUpstreamPanel('{{ profile.profile_key }}')">{{ profile.name }}</button>
            {% endfor %}
            <button type="button" class="upstream-tab" data-upstream-tab="add" onclick="showUpstreamPanel('add')">＋ 添加上游</button>
        </div>
        {% for profile in data.upstream_profiles %}
        <div class="form-panel upstream-panel" data-upstream-panel="{{ profile.profile_key }}" {% if not loop.first %}hidden{% endif %}>
            <div style="display:flex;justify-content:space-between;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:10px;">
                <strong>{{ profile.name }}</strong>
                <span class="status {{ 'good' if profile.selectable else 'off' }}">{{ '检测成功，可用' if profile.selectable else '节点异常或地区不匹配' }}</span>
            </div>
            <form method="POST" action="{{ url_for('region_upstream_update', group_id=data.region.id, profile_key=profile.profile_key) }}" style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
                <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                <input name="name" value="{{ profile.name }}" maxlength="64" required>
                <select name="node_id" required>
                    {% for node in data.profile_nodes %}
                    <option value="{{ node.id }}" {% if node.id == profile.node_id %}selected{% endif %}>#{{ node.id }} {{ node.name }} · {{ node.protocol|upper }} · {{ node.exit_ip }}</option>
                    {% endfor %}
                </select>
                <button type="submit" {% if not data.profile_nodes %}disabled{% endif %}>保存上游</button>
            </form>
            <p class="management-note">当前原始节点：#{{ profile.node_id }} {{ profile.node_name }} · {{ profile.node_protocol|upper }} · {{ profile.exit_ip }}</p>
            <p class="management-note">绑定账号：{{ profile.account_count }} · 在线连接：{{ profile.active_connections }} · 累计上传：{{ profile.bytes_up|filesizeformat }} · 累计下载：{{ profile.bytes_down|filesizeformat }}</p>
            {% if not profile.profile_key.startswith('default-') %}
            <form method="POST" action="{{ url_for('region_upstream_delete', group_id=data.region.id, profile_key=profile.profile_key) }}" style="margin-top:8px;" onsubmit="return confirm('确定删除 {{ profile.name }}？绑定账号必须先迁移到其他上游。');">
                <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                <button class="danger" type="submit">删除此上游</button>
            </form>
            {% else %}
            <p class="management-note">这是默认上游1，旧账号会自动使用它，因此不能删除；可以修改它的节点。</p>
            {% endif %}
        </div>
        {% endfor %}
        <div class="form-panel upstream-panel" data-upstream-panel="add" {% if data.upstream_profiles %}hidden{% endif %}>
            <h3>添加上游方案</h3>
            <form method="POST" action="{{ url_for('region_upstream_add', group_id=data.region.id) }}" style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
                <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                <input name="name" placeholder="上游名称，例如上游4" maxlength="64">
                <select name="node_id" required>
                    <option value="">选择检测成功的节点</option>
                    {% for node in data.profile_nodes %}
                    <option value="{{ node.id }}">#{{ node.id }} {{ node.name }} · {{ node.protocol|upper }} · {{ node.exit_ip }}</option>
                    {% endfor %}
                </select>
                <button type="submit" {% if not data.profile_nodes %}disabled{% endif %}>添加上游</button>
            </form>
            {% if not data.profile_nodes %}<p class="management-note">当前没有符合条件的可用节点，请先检测节点并归入本地区。</p>{% endif %}
        </div>
        <script>
        function showUpstreamPanel(key) {
            document.querySelectorAll('[data-upstream-panel]').forEach(function (panel) {
                panel.hidden = panel.getAttribute('data-upstream-panel') !== key;
            });
            document.querySelectorAll('[data-upstream-tab]').forEach(function (tab) {
                tab.classList.toggle('active', tab.getAttribute('data-upstream-tab') === key);
            });
        }
        </script>
    </section>

    <section class="section" id="region-proxy-activation">
        <h2>地区代理服务</h2>
        <div class="form-panel">
            <h3>启动前自动检查</h3>
            {% if data.activation_blockers %}
                <div class="management-note" style="border-left:4px solid #d97706;padding:10px 14px;margin:10px 0;">
                    <strong>当前还不能启动，请先完成以下步骤：</strong>
                    <ol style="margin:8px 0 0;padding-left:22px;">
                    {% for item in data.activation_blockers %}
                        <li style="margin:6px 0;">{{ item }}</li>
                    {% endfor %}
                    </ol>
                    <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:12px;">
                        {% if not data.node_count or not data.profile_nodes %}
                        <a class="btn" href="{{ url_for('add_nodes_page') }}">前往导入 / 检测节点</a>
                        {% endif %}
                        <a class="btn" href="#region-upstreams">前往上游线路管理</a>
                    </div>
                </div>
            {% else %}
                <p class="status good">前置条件检查通过：至少有一条启用的上游线路，其绑定节点检测成功且出口地区匹配。</p>
            {% endif %}
            <p class="management-note">入口端口会在启动时自动初始化和分配，不需要提前手动生成 sing-box 配置。账号创建与上游绑定不是启动代理核心的前置条件，可以在服务启动后完成。</p>
            <form method="POST" action="{{ url_for('activate_region_proxy', group_id=data.region.id) }}"
                  onsubmit="return confirm('系统将再次检查上游节点和地区配置。条件满足后，自动初始化入口、生成并校验 sing-box 配置，启用共享 sing-box，并同步全部地区网关；符合条件且已启用入口的地区实例会启动或更新。共享 sing-box 重启时，其他已运行地区可能短暂断连。首次迁移旧版统一网关时也可能出现短暂中断。继续？');">
                <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                <button type="submit">{% if data.activation_blockers %}检查配置并显示下一步{% else %}检查配置并一键启动此地区代理{% endif %}</button>
            </form>
        </div>
    </section>

    <section class="section" id="region-endpoints">
        <h2>代理入口管理</h2>
        <p class="management-note">内部和外部入口使用完全独立的端口段，可以分别启用、停用；两边也可以同时运行。内部默认绑定 Docker 网桥地址，外部绑定 0.0.0.0。</p>
        {% if data.endpoints %}
            {% for item in data.endpoints %}
            <div class="form-panel" style="margin-bottom:14px">
                <h3 style="margin:0 0 12px">{{ item.protocol|upper }}</h3>
                <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px">
                    {% for mode,label,enabled,port in [
                        ('internal','内部入口',item.internal_enabled,item.internal_port),
                        ('public','外部入口',item.external_enabled,item.external_port)
                    ] %}
                    <div style="border:1px solid var(--border,#d0d5dd);border-radius:9px;padding:12px">
                        <div style="display:flex;justify-content:space-between;gap:8px;align-items:center">
                            <strong>{{ label }}</strong>
                            {% if enabled %}<span class="status good">已启用</span>{% else %}<span class="status off">已停用</span>{% endif %}
                        </div>
                        <p class="management-note">端口：{{ port or '未分配' }}</p>
                        <div class="endpoint-management">
                            <form method="POST" action="{{ url_for('web_set_endpoint_port', group_id=data.region.id, protocol=item.protocol, mode=mode) }}">
                                <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                                <input type="number" name="port" min="1024" max="65535" value="{{ port or '' }}" placeholder="端口" required>
                                <button type="submit">修改端口</button>
                            </form>
                            {% if enabled %}
                            <form method="POST" action="{{ url_for('web_change_endpoint_state', group_id=data.region.id, protocol=item.protocol, mode=mode, action='disable') }}" onsubmit="return confirm('确定停用{{ label }}吗？');">
                                <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                                <button class="danger" type="submit">停用</button>
                            </form>
                            {% else %}
                            <form method="POST" action="{{ url_for('web_change_endpoint_state', group_id=data.region.id, protocol=item.protocol, mode=mode, action='enable') }}" onsubmit="return confirm('确定启用{{ label }}吗？');">
                                <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                                <button type="submit">启用</button>
                            </form>
                            {% endif %}
                        </div>
                    </div>
                    {% endfor %}
                </div>
            </div>
            {% endfor %}
        {% else %}
            <div class="panel empty">
                该地区尚未初始化代理入口。
                <form method="POST" action="{{ url_for('web_init_region_endpoints', group_id=data.region.id) }}" style="margin-top:12px;">
                    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                    <button type="submit">初始化内部 / 外部 SOCKS5 / HTTP 入口</button>
                </form>
            </div>
        {% endif %}
    </section>


    <section class="section" id="region-accounts">
        <h2>{{ data.region.name }} 代理账号</h2>
        <div class="panel" style="padding:18px 20px;margin-top:12px;">
            <h3>创建账号</h3>
            <p style="color:var(--muted);font-size:13px;">地区已固定为 {{ data.region.region_code }}。创建成功后会一次性显示密码和代理复制地址。</p>
            <form method="POST" action="{{ url_for('region_account_add', group_id=data.region.id) }}" style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
                <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                <select name="protocol"><option value="socks5">SOCKS5</option><option value="http">HTTP</option></select>
                <input name="username" placeholder="用户名" maxlength="255" required>
                <input name="password" type="password" placeholder="密码" maxlength="255" required autocomplete="new-password">
                <input name="note" placeholder="备注" maxlength="500">
                <select name="upstream_profile_key" required>
                    {% for profile in data.valid_upstream_profiles %}
                    <option value="{{ profile.profile_key }}">{{ profile.name }} · {{ profile.node_name }}</option>
                    {% endfor %}
                </select>
                <button type="submit" {% if not data.valid_upstream_profiles %}disabled{% endif %}>创建账号</button>
            </form>
        </div>
        <div class="panel" style="padding:18px 20px;overflow-x:auto;margin-top:12px;">
            <div id="proxy-connection-examples" class="pbh-connection-examples" data-api="{{ proxy_examples_api }}" style="padding:14px 16px;margin-bottom:16px;border:1px solid #33465f;border-radius:9px;background:#101b2d;color:#e7eef8;">
                <h3 style="margin:0 0 8px;">连接地址示例 <span id="proxy-example-mode" class="status">内外入口（独立开关）</span></h3>
                <p id="proxy-example-description" class="management-note">{{ proxy_examples.description }}</p>
                <div id="proxy-example-list">
                    {% for item in proxy_examples.examples %}
                    <div style="margin:8px 0;">
                        <strong>{{ item.label }} {{ item.protocol|upper }}</strong>
                        {% if item.uri %}
                        <code style="display:block;overflow-wrap:anywhere;margin-top:4px;padding:9px 11px;border-radius:7px;background:#1b2940;color:#d8b4fe;border:1px solid #3b4263;">{{ item.uri }}</code>
                        {% else %}
                        <span class="status off">未配置公网连接地址</span>
                        {% endif %}
                    </div>
                    {% else %}
                    <div class="empty">当前没有已启用且配置端口的 SOCKS5 / HTTP 入口。</div>
                    {% endfor %}
                </div>
                <p class="management-note" style="margin-bottom:0;">使用时将示例中的“账号”和“密码”替换为下方账号列表中的实际凭据。示例只显示已启用的入口，端口取自本地区当前配置。</p>
            </div>
            <h3>账号列表</h3>
            {% if data.account_rows %}
            <table style="width:100%;border-collapse:collapse;min-width:1100px;">
                <thead><tr><th>ID</th><th>协议</th><th>用户名</th><th>上游方案</th><th>状态</th><th>在线连接</th><th>上传速度</th><th>下载速度</th><th>累计上传</th><th>累计下载</th><th>备注</th><th>操作</th></tr></thead>
                <tbody>{% for a in data.account_rows %}<tr>
                    <td>{{ a.id }}</td><td>{{ a.protocol|upper }}</td><td>{{ a.username }}</td>
                    <td>
                        <form class="inline" method="POST" action="{{ url_for('region_account_action', group_id=data.region.id, account_id=a.id, action='upstream') }}">
                            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                            <select name="upstream_profile_key">
                                {% for profile in data.valid_upstream_profiles %}
                                <option value="{{ profile.profile_key }}" {% if profile.profile_key == (a.upstream_profile_key or 'default-' ~ data.region.id|string) %}selected{% endif %}>{{ profile.name }}</option>
                                {% endfor %}
                            </select>
                            <button type="submit">切换</button>
                        </form>
                    </td>
                    <td>{{ '启用' if a.enabled else '停用' }}</td><td>{{ a.active_connections }}</td>
                    <td>{{ a.upload_rate|filesizeformat }}/s</td><td>{{ a.download_rate|filesizeformat }}/s</td>
                    <td>{{ a.bytes_up|filesizeformat }}</td><td>{{ a.bytes_down|filesizeformat }}</td><td>{{ a.note }}</td>
                    <td style="white-space:nowrap;">
                        <form class="inline" method="POST" action="{{ url_for('region_account_action', group_id=data.region.id, account_id=a.id, action='disable' if a.enabled else 'enable') }}"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><button type="submit">{{ '停用' if a.enabled else '启用' }}</button></form>
                        <form class="inline" method="POST" action="{{ url_for('region_account_action', group_id=data.region.id, account_id=a.id, action='note') }}"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><input name="note" placeholder="新备注" size="8" maxlength="500"><button type="submit">备注</button></form>
                        <form class="inline" method="POST" action="{{ url_for('region_account_action', group_id=data.region.id, account_id=a.id, action='password') }}"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><input name="password" type="password" placeholder="设置新密码" size="10" required autocomplete="new-password"><button type="submit">改密并显示</button></form>
                        <form class="inline" method="POST" action="{{ url_for('region_account_action', group_id=data.region.id, account_id=a.id, action='reset_password') }}"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><button type="submit">随机重置并显示</button></form>
                        <form class="inline" method="POST" action="{{ url_for('region_account_action', group_id=data.region.id, account_id=a.id, action='delete') }}" onsubmit="return confirm('确定删除账号 {{ a.id }}？');"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><button class="danger" type="submit">删除</button></form>
                    </td>
                </tr>{% endfor %}</tbody>
            </table>
            {% else %}<div class="empty">该地区暂时没有代理账号。</div>{% endif %}
            <p class="management-note">已有账号的密码无法从哈希中恢复。如需查看，请使用“改密并显示”或“随机重置并显示”。密码只显示一次，不会保存在账号列表中。</p>
        </div>
    </section>

    <footer>
        本页面可以管理节点分类、代理入口和本国账号 · 地区代理由一键启动与自动同步维护
    </footer>

</main>
<script>
(() => {
  const root = document.getElementById('proxy-connection-examples');
  if (!root) return;
  const description = document.getElementById('proxy-example-description');
  const modeLabel = document.getElementById('proxy-example-mode');
  const list = document.getElementById('proxy-example-list');
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  async function refreshExamples() {
    try {
      const response = await fetch(root.dataset.api, {cache:'no-store', headers:{'Accept':'application/json'}});
      if (!response.ok) throw new Error('HTTP ' + response.status);
      const data = await response.json();
      description.textContent = data.description || '';
      modeLabel.textContent = '内外入口（独立开关）';
      list.innerHTML = (data.examples || []).length
        ? data.examples.map(item => '<div style="margin:8px 0"><strong>' + esc(item.label || (item.access_mode === 'public' ? '外部' : '内部')) + ' ' + esc(item.protocol.toUpperCase()) + '</strong><code style="display:block;overflow-wrap:anywhere;margin-top:4px">' + esc(item.uri || '尚未设置公网连接地址') + '</code></div>').join('')
        : '<div class="empty">当前没有已启用且配置端口的 SOCKS5 / HTTP 入口。</div>';
    } catch (error) {
      // Keep the last server-rendered content and retry on the next poll.
    }
  }
  refreshExamples();
  window.setInterval(refreshExamples, 2000);
})();
</script>
</body>
</html>
"""


# ============================================================
# 路由
# ============================================================
def run_import_detection_job(temp_path: Path, previous_max_id: int, valid_count: int, rejected: list[str], import_kind: str = "import") -> None:
    """Run import/detection asynchronously and stream every CLI line to the live log."""
    job_dir = DATA_DIR / "jobs"
    job_dir.mkdir(parents=True, exist_ok=True)
    pid_path = job_dir / "node-check.pid"
    log_path = node_check_history_path()
    command = [
        sys.executable, str(MAIN_SCRIPT),
        "--db", str(DB_PATH),
        import_kind, "--input", str(temp_path),
        "--timeout", "20",
    ]
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUNBUFFERED"] = "1"
    try:
        with log_path.open("a", encoding="utf-8") as log_file:
            log_file.write(
                f"\n===== {time.strftime('%Y-%m-%d %H:%M:%S')} =====\n"
                f"开始导入并检测：提交内容约 {valid_count} 行，导入类型：{'sing-box JSON' if import_kind == 'import-json' else '自动识别多格式' if import_kind == 'import-mixed' else '分享链接'}。\n"
            )
            log_file.flush()
            process = subprocess.Popen(
                command,
                cwd=str(SCRIPT_DIR),
                stdout=log_file,
                stderr=subprocess.STDOUT,
                env=env,
                start_new_session=True,
                close_fds=True,
            )
            pid_path.write_text(str(process.pid), encoding="ascii")
            os.chmod(pid_path, 0o600)
            os.chmod(log_path, 0o600)
            return_code = process.wait()

        if return_code != 0:
            if return_code < 0:
                append_node_check_history(
                    f"检测任务已停止（收到信号 {-return_code}），未继续处理剩余节点。"
                )
            else:
                append_node_check_history(
                    f"导入检测程序执行失败，退出代码：{return_code}。"
                )
            return

        with sqlite3.connect(str(DB_PATH), timeout=30) as conn:
            conn.row_factory = sqlite3.Row
            new_nodes = conn.execute(
                """
                SELECT id, name, protocol, exit_ip, region_code,
                       region_name, status, group_id
                FROM nodes
                WHERE id > ?
                ORDER BY id
                """,
                (previous_max_id,),
            ).fetchall()
            groups = conn.execute(
                "SELECT id, region_code, name FROM region_groups"
            ).fetchall()
            group_map = {
                row["region_code"].upper(): row["id"]
                for row in groups
            }
            assigned = unclassified = failed = 0
            for node in new_nodes:
                if node["status"] != "active":
                    if node["status"] == "failed":
                        failed += 1
                    else:
                        unclassified += 1
                    continue
                code = (node["region_code"] or "").upper()
                group_id = group_map.get(code)
                if not group_id:
                    unclassified += 1
                    continue
                conn.execute(
                    "UPDATE nodes SET group_id=? WHERE id=?",
                    (group_id, node["id"]),
                )
                assigned += 1
            conn.commit()

        summary = (
            "导入检测完成：\n"
            f"输入非空行：{valid_count} 行（YAML / Base64 等格式的节点数量以解析日志为准）\n"
            f"新增节点：{len(new_nodes)} 条\n"
            f"自动分配地区分类：{assigned} 条\n"
            f"检测失败：{failed} 条\n"
            f"暂未归类：{unclassified} 条"
        )
        if rejected:
            summary += "\n不支持的格式已忽略：" + ", ".join(rejected)
        append_node_check_history(summary)
    except Exception as exc:
        app.logger.exception("后台导入检测任务失败")
        append_node_check_history(f"后台导入检测任务异常：{exc}")
    finally:
        temp_path.unlink(missing_ok=True)
        # 旧任务退出时只能清理自己的 PID，不能误删随后启动的新任务状态。
        try:
            if pid_path.exists() and pid_path.read_text(encoding="ascii").strip() == str(process.pid):
                pid_path.unlink(missing_ok=True)
        except (OSError, UnboundLocalError):
            pass


def _fetch_subscription_content(url):
    """Fetch a bounded HTTPS subscription using a DNS-validated, pinned public IP."""
    parsed = urlsplit((url or "").strip())
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValueError("订阅地址必须使用 HTTPS，并包含有效域名。")
    if parsed.username or parsed.password:
        raise ValueError("订阅 URL 不允许在地址中嵌入用户名或密码。")
    if parsed.port not in (None, 443):
        raise ValueError("订阅地址仅允许 HTTPS 默认端口 443。")
    try:
        addresses = socket.getaddrinfo(parsed.hostname, 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"无法解析订阅域名：{exc}") from exc
    public_ips = []
    for item in addresses:
        address = ipaddress.ip_address(item[4][0].split("%", 1)[0])
        if not address.is_global:
            raise ValueError("订阅域名解析到了非公网地址，已拒绝访问。")
        if str(address) not in public_ips:
            public_ips.append(str(address))
    if not public_ips:
        raise ValueError("订阅域名没有可用的公网 DNS 地址。")
    pinned_ip = public_ips[0]

    class _PinnedHTTPSConnection(http.client.HTTPSConnection):
        def __init__(self, host, **kwargs):
            super().__init__(host, **kwargs)

        def connect(self):
            sock = socket.create_connection(
                (pinned_ip, self.port), self.timeout, self.source_address
            )
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)

    class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
        def https_open(self, req):
            return self.do_open(_PinnedHTTPSConnection, req)

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    request_obj = urllib.request.Request(
        url.strip(),
        headers={
            "User-Agent": "ProxyBridge-Hub/1.0",
            "Accept": "text/plain, application/yaml, application/json, */*",
        },
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _PinnedHTTPSHandler, _NoRedirect)
    try:
        with opener.open(request_obj, timeout=15) as response:
            if response.getcode() != 200:
                raise ValueError(f"订阅服务器返回 HTTP {response.getcode()}。")
            data = response.read(2 * 1024 * 1024 + 1)
    except urllib.error.HTTPError as exc:
        if 300 <= exc.code < 400:
            raise ValueError("订阅地址返回了跳转。为避免不安全的跨站跳转，请使用最终 HTTPS 订阅地址。") from exc
        raise ValueError(f"获取订阅失败：HTTP {exc.code}") from exc
    except Exception as exc:
        raise ValueError(f"获取订阅失败：{exc}") from exc
    if len(data) > 2 * 1024 * 1024:
        raise ValueError("订阅内容超过 2 MiB 限制。")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError("订阅内容不是有效的 UTF-8 文本。") from exc


@app.route("/nodes/add", methods=["GET", "POST"])
def add_nodes_page():
    if request.method == "GET":
        history_path = node_check_history_path()
        check_history = ""
        if history_path.exists():
            try:
                check_history = history_path.read_text(encoding="utf-8", errors="replace")[-30000:]
            except OSError:
                check_history = "读取检测记录失败。"
        return render_template_string(
            ADD_NODES_HTML,
            csrf_token=get_csrf_token(),
            check_history=check_history,
        )

    raw_text = request.form.get("links", "").strip()
    subscription_url = request.form.get("subscription_url", "").strip()
    upload = request.files.get("node_file") or request.files.get("singbox_json")
    has_upload = bool(upload and upload.filename)
    supplied = sum(bool(x) for x in (raw_text, subscription_url, has_upload))
    if supplied != 1:
        flash("请只选择一种导入方式：粘贴内容、订阅 URL 或上传文件。", "error")
        return redirect(url_for("add_nodes_page"))

    try:
        if subscription_url:
            source_text = _fetch_subscription_content(subscription_url)
            source_label = "订阅 URL"
        elif has_upload:
            suffix = Path(upload.filename).suffix.lower()
            if suffix not in {".yaml", ".yml", ".json", ".txt", ".conf", ".list"}:
                flash("文件格式不支持，请上传 YAML、JSON 或文本文件。", "error")
                return redirect(url_for("add_nodes_page"))
            data = upload.read(2 * 1024 * 1024 + 1)
            if not data:
                flash("上传文件为空。", "error")
                return redirect(url_for("add_nodes_page"))
            if len(data) > 2 * 1024 * 1024:
                flash("上传文件超过 2 MiB 限制。", "error")
                return redirect(url_for("add_nodes_page"))
            source_text = data.decode("utf-8-sig")
            source_label = f"上传文件：{upload.filename}"
        else:
            source_text = raw_text
            source_label = "粘贴内容"
    except (UnicodeDecodeError, ValueError) as exc:
        flash(f"无法读取导入内容：{exc}", "error")
        return redirect(url_for("add_nodes_page"))

    if not source_text.strip():
        flash("导入内容为空。", "error")
        return redirect(url_for("add_nodes_page"))
    if len(source_text.encode("utf-8")) > 2 * 1024 * 1024:
        flash("导入内容超过 2 MiB 限制。", "error")
        return redirect(url_for("add_nodes_page"))

    job_dir = DATA_DIR / "jobs"
    job_dir.mkdir(parents=True, exist_ok=True)
    pid_path = job_dir / "node-check.pid"
    if pid_path.exists():
        try:
            old_pid = int(pid_path.read_text(encoding="ascii").strip())
            os.kill(old_pid, 0)
            flash(f"已有检测任务正在运行（PID {old_pid}），请等待完成。", "error")
            return redirect(url_for("add_nodes_page"))
        except (ValueError, ProcessLookupError, PermissionError, OSError):
            pid_path.unlink(missing_ok=True)

    temp_path = None
    try:
        with sqlite3.connect(str(DB_PATH), timeout=30) as conn:
            previous_max_id = conn.execute(
                "SELECT COALESCE(MAX(id), 0) FROM nodes"
            ).fetchone()[0]

        import_dir = DATA_DIR / "tmp"
        import_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", suffix=".txt",
            prefix="web-multiformat-import-", dir=str(import_dir), delete=False,
        ) as handle:
            handle.write(source_text)
            temp_path = Path(handle.name)
        os.chmod(temp_path, 0o600)

        nonempty_lines = sum(1 for line in source_text.splitlines() if line.strip())
        append_node_check_history(
            f"收到导入任务：来源：{source_label}；内容 {len(source_text.encode('utf-8'))} 字节，"
            f"{nonempty_lines} 个非空文本行。正在自动识别格式并准备逐条检测。"
        )
        worker = threading.Thread(
            target=run_import_detection_job,
            args=(temp_path, previous_max_id, nonempty_lines, [], "import-mixed"),
            daemon=True,
            name="node-import-detection",
        )
        worker.start()
        flash(
            "导入任务已提交，系统将自动识别协议链接、Base64、Clash YAML 或 sing-box JSON，"
            "解析后逐个检测出口并自动归类。详情见下方过程记录。",
            "success",
        )
    except Exception as exc:
        if temp_path and temp_path.exists():
            temp_path.unlink(missing_ok=True)
        app.logger.exception("创建多格式节点导入任务失败")
        flash(f"添加节点时发生错误：{exc}", "error")

    return redirect(url_for("add_nodes_page"))

@app.route("/healthz")
def admin_healthz():
    """Unauthenticated local readiness endpoint for systemd and reverse-proxy health checks."""
    return {"status": "ok"}, 200


@app.route("/admin")
@app.route("/admin/")
def admin_path_compat():
    """兼容旧安装说明中的 /admin/ 地址；仪表盘实际挂载在根路径。"""
    return redirect(url_for("dashboard"))


@app.route("/")
def dashboard():
    try:
        data = get_dashboard_data()
        access_mode = _read_access_mode()
        try:
            actual_bind = "0.0.0.0" if access_mode == "public" else _internal_proxy_host()
        except RuntimeError:
            actual_bind = "未检测到 Docker 网桥"
        for endpoint in data.get("endpoints", []):
            if endpoint.get("listen_port"):
                endpoint["listen_host"] = actual_bind
        return render_template_string(
            DASHBOARD_HTML,
            data=data,
            csrf_token=get_csrf_token,
            access_mode=access_mode,
            public_proxy_host=_public_proxy_host(),
        )
    except Exception:
        app.logger.exception("读取仪表盘数据失败")
        abort(500)


def _read_access_mode():
    """读取代理入口访问模式；缺省始终为仅 VPS/Docker 内部使用。"""
    try:
        value = json.loads(ACCESS_MODE_PATH.read_text(encoding="utf-8")).get("mode", "internal")
    except (OSError, ValueError, AttributeError):
        value = "internal"
    return value if value in ("internal", "public") else "internal"


def _detect_public_ip():
    """通过 HTTPS 服务自动检测本机公网 IP，并缓存结果，避免频繁请求。"""
    now = time.time()
    if _PUBLIC_IP_CACHE["expires"] > now:
        return _PUBLIC_IP_CACHE["value"]

    detected = ""
    for url in ("https://api.ipify.org", "https://checkip.amazonaws.com"):
        try:
            request_obj = urllib.request.Request(
                url,
                headers={"User-Agent": "ProxyBridge-Hub/1.0"},
            )
            with urllib.request.urlopen(request_obj, timeout=2) as response:
                candidate = response.read(64).decode("ascii", errors="ignore").strip()
            address = ipaddress.ip_address(candidate)
            if address.is_global:
                detected = str(address)
                break
        except Exception:
            continue

    _PUBLIC_IP_CACHE["value"] = detected
    _PUBLIC_IP_CACHE["expires"] = now + (600 if detected else 60)
    return detected


def _public_proxy_host():
    """优先使用管理员保留的域名/地址配置；未配置时自动检测服务器公网 IP。"""
    value = ""
    if PUBLIC_PROXY_HOST_PATH.exists():
        try:
            value = PUBLIC_PROXY_HOST_PATH.read_text(encoding="utf-8").strip()
        except OSError:
            value = ""
    if not value:
        value = os.environ.get("PROXY_PUBLIC_HOST", "").strip()
    value = value.removeprefix("http://").removeprefix("https://").strip().strip("/")
    if value in ("0.0.0.0", "127.0.0.1", "localhost", "::"):
        value = ""
    return value or _detect_public_ip()


def _store_one_time_credentials(payload):
    now = time.time()
    for key in list(_pending_credentials):
        if _pending_credentials[key]["expires"] < now:
            _pending_credentials.pop(key, None)
    token = secrets.token_urlsafe(32)
    _pending_credentials[token] = {"payload": payload, "expires": now + 300}
    return token


CREDENTIAL_RESULT_HTML = r"""<!doctype html>
<html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>代理凭据 | ProxyBridge Hub</title>
<style>
body{font-family:system-ui,-apple-system,sans-serif;background:#f4f6f8;margin:0;padding:24px;color:#17202a}
.wrap{max-width:760px;margin:30px auto;background:#fff;padding:24px;border-radius:12px;box-shadow:0 4px 24px #0001}
.warn{background:#fff4d6;padding:12px;border-radius:8px;color:#754c00}
.row{margin:14px 0}.value{display:flex;gap:8px;flex-wrap:wrap}.value input{flex:1;min-width:220px;padding:10px;border:1px solid #ccd2d8;border-radius:7px}
button,a.btn{padding:10px 14px;border:0;border-radius:7px;background:#2457a7;color:white;text-decoration:none;cursor:pointer}
small{color:#667085}.uri{font-family:ui-monospace,monospace;font-size:13px}
</style><div class="wrap">
<h2>代理凭据已生成</h2>
<p class="warn">请立即复制并妥善保存。出于安全考虑，密码只在本页面显示一次；离开或刷新后无法再次查看，只能重置密码。</p>
<div class="row"><b>地区：</b>{{ region_name }} ({{ region_code }})</div>
<div class="row"><b>协议：</b>{{ protocol|upper }}</div>
<div class="row"><b>用户名：</b><div class="value"><input id="username" readonly value="{{ username }}"><button onclick="copyValue('username')">复制用户名</button></div></div>
<div class="row"><b>密码：</b><div class="value"><input id="password" readonly value="{{ password }}"><button onclick="copyValue('password')">复制密码</button></div></div>
{% if proxy_uris.internal %}<div class="row"><b>内部代理地址：</b><div class="value"><input id="proxyuri-internal" class="uri" readonly value="{{ proxy_uris.internal }}"><button onclick="copyValue('proxyuri-internal')">复制内部地址</button></div></div>{% endif %}{% if proxy_uris.external %}<div class="row"><b>外部代理地址：</b><div class="value"><input id="proxyuri-external" class="uri" readonly value="{{ proxy_uris.external }}"><button onclick="copyValue('proxyuri-external')">复制外部地址</button></div></div>{% endif %}{% if not proxy_uris.internal and not proxy_uris.external %}<p class="warn">当前账号所属地区的 SOCKS5/HTTP 入口都未启用，或尚未配置外部连接地址。请到地区详情页启用入口并配置端口后，再重置密码生成地址。</p>{% endif %}
<p><a class="btn" href="{{ back_url }}">返回地区详情</a></p>
</div><script>async function copyValue(id){const e=document.getElementById(id);try{await navigator.clipboard.writeText(e.value);alert('已复制');}catch(err){e.focus();e.select();e.setSelectionRange(0,99999);const ok=document.execCommand('copy');alert(ok?'已复制':'复制失败，请手动复制');}}</script></html>"""


@app.route("/credentials/<token>")
def credential_result(token):
    item = _pending_credentials.pop(token, None)
    if item is None or item["expires"] < time.time():
        return "凭据显示链接已失效。为安全起见，请重新重置密码。", 410
    payload = item["payload"]
    response = app.make_response(render_template_string(CREDENTIAL_RESULT_HTML, **payload))
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.route("/admin-password", methods=["POST"])
def change_admin_password():
    current_password = request.form.get("current_password", "")
    new_password = request.form.get("new_password", "")
    confirm_password = request.form.get("confirm_password", "")

    if not _check_admin_password(current_password):
        flash("当前管理员密码不正确。", "error")
        return redirect(url_for("dashboard") + "#admin-password")
    if len(new_password) < 12:
        flash("新密码至少需要 12 位。", "error")
        return redirect(url_for("dashboard") + "#admin-password")
    if not hmac.compare_digest(new_password, confirm_password):
        flash("两次输入的新密码不一致。", "error")
        return redirect(url_for("dashboard") + "#admin-password")
    if hmac.compare_digest(current_password, new_password):
        flash("新密码不能与当前密码相同。", "error")
        return redirect(url_for("dashboard") + "#admin-password")

    old_record = _admin_auth_record()
    if not old_record:
        abort(503)
    rounds = int(old_record.get("rounds", ADMIN_HASH_ROUNDS))
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", new_password.encode("utf-8"), salt, rounds)
    updated_record = {
        "version": int(old_record.get("version", 1)),
        "salt": salt.hex(),
        "password_hash": digest.hex(),
        "rounds": rounds,
    }
    old_auth_content = ADMIN_AUTH_PATH.read_text(encoding="utf-8")
    try:
        _atomic_write_private_file(
            ADMIN_AUTH_PATH,
            json.dumps(updated_record, indent=2),
        )
        _rotate_session_signing_key()
    except Exception:
        # If session-key rotation fails, restore the previous credential record.
        _atomic_write_private_file(ADMIN_AUTH_PATH, old_auth_content)
        app.logger.exception("管理员密码修改失败")
        flash("密码修改未完成，请稍后重试。", "error")
        return redirect(url_for("dashboard") + "#admin-password")

    session.clear()
    return redirect(url_for("admin_login", changed="1"))


@app.route("/proxy-public-host", methods=["POST"])
def set_proxy_public_host():
    value = request.form.get("public_host", "").strip()
    value = value.removeprefix("http://").removeprefix("https://").strip().strip("/")
    if len(value) > 253 or any(ch.isspace() for ch in value) or "/" in value:
        flash("公网地址格式不正确，请填写 IP 或域名，不要带协议和路径。", "error")
    else:
        PUBLIC_PROXY_HOST_PATH.write_text(value, encoding="utf-8")
        try:
            os.chmod(PUBLIC_PROXY_HOST_PATH, 0o600)
        except OSError:
            pass
        flash("代理公网地址已保存。", "success")
    return redirect(request.referrer or url_for("dashboard"))


@app.route("/region/<string:region_code>")
def region_detail_by_code(region_code):
    region_code = (region_code or "").strip().upper()
    if not re.fullmatch(r"[A-Z]{2}", region_code):
        abort(404)

    conn = open_readonly_db()
    try:
        row = conn.execute(
            "SELECT id FROM region_groups WHERE region_code = ?",
            (region_code,),
        ).fetchone()
    finally:
        conn.close()

    if row is None:
        abort(404)

    # 详情页内部的表单/API 暂时继续使用数据库 ID，保持现有操作路由兼容。
    return region_detail(row["id"])


@app.route("/region/<int:group_id>")
def region_detail(group_id):
    try:
        data = get_region_detail(group_id)

        if data is None:
            abort(404)

        data["activation_blockers"] = region_activation_blockers(data)
        try:
            actual_bind = "0.0.0.0" if _read_access_mode() == "public" else _internal_proxy_host()
        except RuntimeError:
            actual_bind = "未检测到 Docker 网桥"
        for endpoint in data.get("endpoints", []):
            if endpoint.get("listen_port"):
                endpoint["listen_host"] = actual_bind

        profile_names = {p["profile_key"]: p["name"] for p in data["upstream_profiles"]}
        default_profile_key = f"default-{data['region']['id']}"
        fallback_profile = next(
            (p for p in data["valid_upstream_profiles"] if p["profile_key"] == default_profile_key),
            data["valid_upstream_profiles"][0] if data["valid_upstream_profiles"] else None,
        )
        fallback_profile_key = fallback_profile["profile_key"] if fallback_profile else default_profile_key
        for profile in data["upstream_profiles"]:
            profile.update({
                "account_count": 0, "active_connections": 0,
                "bytes_up": 0, "bytes_down": 0,
            })
        profile_stats = {p["profile_key"]: p for p in data["upstream_profiles"]}
        data["account_rows"] = []
        if ACCOUNT_DB_PATH.exists():
            gw = _load_gateway_module()
            gw.init_db(ACCOUNT_DB_PATH)
            data["account_rows"] = [
                dict(row) for row in gw.list_accounts(ACCOUNT_DB_PATH)
                if row["region_code"] == data["region"]["region_code"]
            ]
            for account in data["account_rows"]:
                key = account.get("upstream_profile_key") or fallback_profile_key
                account["upstream_profile_name"] = profile_names.get(key, "上游不可用")
                profile = profile_stats.get(key)
                if profile is not None:
                    profile["account_count"] += 1
                    profile["active_connections"] += int(account.get("active_connections") or 0)
                    profile["bytes_up"] += int(account.get("bytes_up") or 0)
                    profile["bytes_down"] += int(account.get("bytes_down") or 0)

        access_mode = _read_access_mode()
        proxy_examples = _get_region_proxy_examples(data["region"]["region_code"], data.get("endpoints", []), access_mode)
        return render_template_string(
            REGION_HTML,
            data=data,
            csrf_token=get_csrf_token,
            public_proxy_host=_public_proxy_host(),
            access_mode=access_mode,
            proxy_examples=proxy_examples,
            proxy_examples_api=url_for("region_proxy_examples_api", group_id=group_id),
        )

    except Exception:
        app.logger.exception("读取地区详情失败")
        abort(500)


PROXYBRIDGE_FAVICON_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
<rect width="64" height="64" rx="14" fill="#09172a"/>
<circle cx="32" cy="32" r="27" fill="none" stroke="#126cae" stroke-width="2" stroke-dasharray="42 14 18 10"/>
<path d="M32 9 51 20v24L32 55 13 44V20z" fill="none" stroke="#12b9f2" stroke-width="4" stroke-linejoin="round"/>
<path d="m32 22 9 5v10l-9 5-9-5V27z" fill="#16bce9" stroke="#b8fbff" stroke-width="1.5"/>
<g fill="#8af5ff"><circle cx="32" cy="9" r="3.5"/><circle cx="51" cy="20" r="3.5"/><circle cx="51" cy="44" r="3.5"/><circle cx="32" cy="55" r="3.5"/><circle cx="13" cy="44" r="3.5"/><circle cx="13" cy="20" r="3.5"/></g>
</svg>"""


@app.route("/favicon.svg")
def favicon_svg():
    return PROXYBRIDGE_FAVICON_SVG, 200, {"Content-Type": "image/svg+xml; charset=utf-8", "Cache-Control": "public, max-age=86400"}


@app.route("/favicon.ico")
def favicon():
    return redirect(url_for("favicon_svg"))


@app.errorhandler(404)
def not_found(error):
    return (
        "<h2>页面不存在</h2>"
        '<p><a href="/">返回仪表盘</a></p>',
        404,
    )


@app.errorhandler(500)
def internal_error(error):
    return (
        "<h2>读取数据失败</h2>"
        "<p>请检查终端中的错误信息和数据库结构。</p>"
        '<p><a href="/">返回仪表盘</a></p>',
        500,
    )


# ============================================================
# 管理员登录与地区账号管理
# ============================================================

ADMIN_LOGIN_HTML = """<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>管理员登录 | ProxyBridge Hub</title><style>body{font-family:system-ui;background:#f4f6f8;display:grid;place-items:center;min-height:100vh;margin:0}.box{background:white;padding:28px;border-radius:12px;width:min(360px,calc(100% - 48px));box-shadow:0 4px 24px #0001}input{box-sizing:border-box;width:100%;padding:11px;margin:10px 0;border:1px solid #ccd2d8;border-radius:7px}button{padding:10px 18px;border:0;border-radius:7px;background:#2457a7;color:white;width:100%}.err{color:#b42318}.ok{color:#16734a;background:#e9f8ef;padding:9px;border-radius:7px}</style><div class="box"><h2>ProxyBridge Hub</h2><p>多协议代理桥接与流量中转管理平台</p>{% if success %}<p class="ok">{{ success }}</p>{% endif %}{% if error %}<p class="err">{{ error }}</p>{% endif %}<form method="post"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><input type="password" name="password" placeholder="管理员密码" required autofocus autocomplete="current-password"><button>登录</button></form></div></html>"""


@app.route("/login", methods=["GET", "POST"])
def admin_login():
    if not ADMIN_AUTH_PATH.exists():
        return "管理员密码尚未初始化。请在本机命令行运行：python web_admin_multiregion.py --init-admin", 503
    error = None
    success = "管理员密码已修改，请使用新密码重新登录。" if request.args.get("changed") == "1" else None
    if request.method == "POST":
        now = time.time()
        key = request.remote_addr or "local"
        failures, until = _login_failures.get(key, (0, 0))
        if now < until:
            error = "尝试次数过多，请稍后再试。"
        elif _check_admin_password(request.form.get("password", "")):
            _login_failures.pop(key, None)
            session.clear()
            session["admin_authenticated"] = True
            session.permanent = True
            next_path = request.args.get("next", "")
            if not next_path.startswith("/") or next_path.startswith("//"):
                next_path = url_for("dashboard")
            return redirect(next_path)
        else:
            failures += 1
            _login_failures[key] = (0, now + 300) if failures >= 5 else (failures, 0)
            error = "管理员密码错误。"
    return render_template_string(ADMIN_LOGIN_HTML, error=error, success=success, csrf_token=get_csrf_token)

@app.route("/logout", methods=["POST"])
def admin_logout():
    session.clear()
    return redirect(url_for("admin_login"))

@app.route("/accounts")
def accounts_page():
    # 旧入口保留兼容，但账号管理统一放在地区详情页。
    return redirect(url_for("dashboard"))

@app.route("/api/gateway/sessions")
def gateway_sessions_api():
    accounts = []
    connection_count = 0
    if ACCOUNT_DB_PATH.exists():
        import sqlite3 as _sqlite3
        conn = _sqlite3.connect(str(ACCOUNT_DB_PATH))
        conn.row_factory = _sqlite3.Row
        try:
            tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if {"accounts", "gateway_sessions"}.issubset(tables):
                rows = conn.execute("""
                    SELECT a.id AS account_id,
                           a.region_code,
                           a.username,
                           a.protocol,
                           a.bytes_up,
                           a.bytes_down,
                           COUNT(s.session_id) AS active_connections,
                           COALESCE(SUM(s.upload_rate), 0) AS upload_rate,
                           COALESCE(SUM(s.download_rate), 0) AS download_rate,
                           MIN(s.started_at) AS started_at
                    FROM accounts a
                    JOIN gateway_sessions s ON s.account_id=a.id
                    WHERE a.enabled=1
                    GROUP BY a.id
                    HAVING COUNT(s.session_id) > 0
                    ORDER BY a.region_code, a.username, a.protocol, a.id
                """).fetchall()
                accounts = [dict(row) for row in rows]
                connection_count = sum(int(row["active_connections"] or 0) for row in rows)
        finally:
            conn.close()
    response = jsonify({
        "accounts": accounts,
        "count": len(accounts),
        "connection_count": connection_count,
        "updated_at": time.time(),
    })
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    return response

def _get_region_proxy_examples(region_code, endpoints=None, access_mode=None):
    """Build connection examples for both independent listener modes."""
    rows = endpoints
    if rows is None:
        conn = open_readonly_db()
        try:
            rows = conn.execute("""
                SELECT e.protocol, e.enabled, e.listen_port,
                       e.internal_enabled, e.internal_port,
                       e.external_enabled, e.external_port
                FROM proxy_endpoints e
                JOIN region_groups g ON g.id=e.group_id
                WHERE UPPER(g.region_code)=UPPER(?)
                ORDER BY CASE e.protocol WHEN 'socks5' THEN 1 ELSE 2 END
            """, (region_code,)).fetchall()
            rows = [dict(row) for row in rows]
        finally:
            conn.close()
    public_host = _public_proxy_host()
    try:
        internal_host = _internal_proxy_host()
    except RuntimeError:
        internal_host = ""
    examples = []
    for endpoint in rows:
        protocol = str(endpoint.get("protocol", "")).lower()
        if protocol not in ("socks5", "http"):
            continue
        listeners = []
        if endpoint.get("internal_enabled") and endpoint.get("internal_port"):
            listeners.append(("internal", "内部", internal_host, endpoint["internal_port"]))
        if endpoint.get("external_enabled") and endpoint.get("external_port"):
            listeners.append(("public", "外部", public_host, endpoint["external_port"]))
        if "internal_enabled" not in endpoint and endpoint.get("enabled") and endpoint.get("listen_port"):
            mode = access_mode or _read_access_mode()
            host = internal_host if mode == "internal" else public_host
            listeners.append((mode, "内部" if mode == "internal" else "外部", host, endpoint["listen_port"]))
        for mode, label, host, port in listeners:
            examples.append({
                "protocol": protocol,
                "access_mode": mode,
                "label": label,
                "port": int(port),
                "uri": f"{protocol}://账号:密码@{host}:{int(port)}" if host else "",
            })
    description = "内部和外部入口可以独立运行。内部地址供 VPS/Docker 网桥内的服务使用；外部地址供远程设备使用，请只开放需要的 TCP 端口。"
    if not public_host:
        description += " 无法自动检测服务器公网 IP；请检查 VPS 的出站 HTTPS 网络是否可用。"
    if not internal_host:
        description += " 无法自动识别 Docker 内部网桥；请检查 Docker bridge 网络，或配置 /etc/multiregion-proxy/internal-listen-host。"
    return {"mode": "dual", "host": public_host or "", "description": description, "examples": examples}


@app.route("/api/region/<int:group_id>/proxy-examples")
def region_proxy_examples_api(group_id):
    conn = open_readonly_db()
    try:
        row = conn.execute("SELECT region_code FROM region_groups WHERE id=?", (group_id,)).fetchone()
        if row is None:
            abort(404)
        examples = _get_region_proxy_examples(row["region_code"])
    finally:
        conn.close()
    response = jsonify(examples)
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    return response


@app.route("/region/<int:group_id>/accounts/add", methods=["POST"])
def region_account_add(group_id):
    conn = open_readonly_db()
    try:
        region = conn.execute("SELECT id, name, region_code FROM region_groups WHERE id=?", (group_id,)).fetchone()
    finally:
        conn.close()
    if region is None: abort(404)
    protocol = request.form.get("protocol", "").lower()
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    note = request.form.get("note", "")
    try:
        gw = _load_gateway_module()
        gw.init_db(ACCOUNT_DB_PATH)
        profile_key = request.form.get("upstream_profile_key", "").strip()
        if not profile_key:
            profile_key = f"default-{region['id']}"
        profile_conn = open_readonly_db()
        try:
            profile_ok = profile_conn.execute("""
                SELECT 1
                FROM upstream_profiles p
                JOIN nodes n ON n.id=p.node_id
                JOIN region_groups g ON g.id=p.group_id
                WHERE p.profile_key=? AND p.group_id=? AND p.enabled=1
                  AND n.status='active' AND n.enabled=1
                  AND n.exit_ip IS NOT NULL AND n.exit_ip!=''
                  AND UPPER(n.region_code)=UPPER(g.region_code)
                  AND n.group_id=g.id
            """, (profile_key, region["id"])).fetchone()
        finally:
            profile_conn.close()
        if profile_ok is None:
            raise ValueError("请选择本地区已启用的上游方案")
        gw.add_account(
            ACCOUNT_DB_PATH, region["region_code"], protocol, username, password, note,
            upstream_profile_key=profile_key,
        )
        token = _store_one_time_credentials({
            "region_name": region["name"], "region_code": region["region_code"],
            "protocol": protocol, "username": username, "password": password,
            "proxy_uri": _build_proxy_uri(region["region_code"], protocol, username, password),
            "proxy_uris": _build_proxy_uris(region["region_code"], protocol, username, password),
            "back_url": url_for("region_detail", group_id=group_id) + "#region-accounts",
        })
        return redirect(url_for("credential_result", token=token))
    except Exception as exc:
        flash(f"创建失败：{exc}", "error")
        return redirect(url_for("region_detail", group_id=group_id) + "#region-accounts")


def _build_proxy_uris(region_code, protocol, username, password):
    conn = open_readonly_db()
    try:
        row = conn.execute("""
            SELECT internal_enabled, internal_port, external_enabled, external_port
            FROM proxy_endpoints e
            JOIN region_groups g ON g.id=e.group_id
            WHERE UPPER(g.region_code)=UPPER(?) AND e.protocol=?
            LIMIT 1
        """, (region_code, protocol)).fetchone()
    finally:
        conn.close()
    if row is None:
        return {"internal": "", "external": ""}
    safe_user = quote(username, safe="")
    safe_password = quote(password, safe="")
    result = {"internal": "", "external": ""}
    if row["internal_enabled"] and row["internal_port"]:
        try:
            internal_host = _internal_proxy_host()
        except RuntimeError:
            internal_host = ""
        if internal_host:
            result["internal"] = (
                f"{protocol}://{safe_user}:{safe_password}@{internal_host}:{int(row['internal_port'])}"
            )
    public_host = _public_proxy_host()
    if row["external_enabled"] and row["external_port"] and public_host:
        result["external"] = (
            f"{protocol}://{safe_user}:{safe_password}@{public_host}:{int(row['external_port'])}"
        )
    return result


def _build_proxy_uri(region_code, protocol, username, password):
    mode = _read_access_mode()
    return _build_proxy_uris(region_code, protocol, username, password).get(mode, "")


@app.route("/region/<int:group_id>/accounts/<int:account_id>/<action>", methods=["POST"])
def region_account_action(group_id, account_id, action):
    conn = open_readonly_db()
    try:
        region = conn.execute("SELECT id, name, region_code FROM region_groups WHERE id=?", (group_id,)).fetchone()
    finally:
        conn.close()
    if region is None: abort(404)
    gw = _load_gateway_module()
    if not ACCOUNT_DB_PATH.exists(): abort(404)
    gw.init_db(ACCOUNT_DB_PATH)
    accounts = gw.list_accounts(ACCOUNT_DB_PATH)
    account = next((a for a in accounts if a["id"] == account_id), None)
    if account is None or account["region_code"] != region["region_code"]: abort(404)
    try:
        generated_password = None
        if action == "enable":
            ok = gw.set_account_enabled(ACCOUNT_DB_PATH, account_id, True)
        elif action == "disable":
            ok = gw.set_account_enabled(ACCOUNT_DB_PATH, account_id, False)
        elif action == "password":
            generated_password = request.form.get("password", "")
            ok = gw.update_account_password(ACCOUNT_DB_PATH, account_id, generated_password)
        elif action == "reset_password":
            generated_password = secrets.token_urlsafe(18)
            ok = gw.update_account_password(ACCOUNT_DB_PATH, account_id, generated_password)
        elif action == "note":
            ok = gw.update_account_note(ACCOUNT_DB_PATH, account_id, request.form.get("note", ""))
        elif action == "upstream":
            profile_key = request.form.get("upstream_profile_key", "").strip()
            profile_conn = open_readonly_db()
            try:
                valid_profile = profile_conn.execute("""
                    SELECT 1
                    FROM upstream_profiles p
                    JOIN nodes n ON n.id=p.node_id
                    JOIN region_groups g ON g.id=p.group_id
                    WHERE p.profile_key=? AND p.group_id=? AND p.enabled=1
                      AND n.status='active' AND n.enabled=1
                      AND n.exit_ip IS NOT NULL AND n.exit_ip!=''
                      AND UPPER(n.region_code)=UPPER(g.region_code)
                      AND n.group_id=g.id
                """, (profile_key, region["id"])).fetchone()
            finally:
                profile_conn.close()
            if valid_profile is None:
                raise ValueError("请选择本地区已启用的上游方案")
            ok = gw.set_account_upstream_profile(ACCOUNT_DB_PATH, account_id, profile_key)
        elif action == "delete":
            ok = gw.delete_account(ACCOUNT_DB_PATH, account_id)
        else:
            abort(404)
        if not ok:
            flash("账号不存在或操作未生效。", "error")
        elif generated_password is not None:
            token = _store_one_time_credentials({
                "region_name": region["name"], "region_code": region["region_code"],
                "protocol": account["protocol"], "username": account["username"],
                "password": generated_password,
                "proxy_uri": _build_proxy_uri(region["region_code"], account["protocol"], account["username"], generated_password),
                "proxy_uris": _build_proxy_uris(region["region_code"], account["protocol"], account["username"], generated_password),
                "back_url": url_for("region_detail", group_id=group_id) + "#region-accounts",
            })
            return redirect(url_for("credential_result", token=token))
        else:
            flash("操作成功。", "success")
    except Exception as exc:
        flash(f"操作失败：{exc}", "error")
    return redirect(url_for("region_detail", group_id=group_id) + "#region-accounts")

# ============================================================
# 启动
# ============================================================

if __name__ == "__main__":
    if "--init-admin" in sys.argv:
        initialize_admin_password()
        raise SystemExit(0)
    print("=" * 55)
    print("sing-box 节点管理后台（管理员登录保护）")
    print(f"数据库：{DB_PATH}")
    print(f"数据目录：{DATA_DIR}")
    print(f"访问地址：http://{HOST}:{PORT}（仅本机；Apache 外部路径 /admin/）")
    print("当前模式：本地管理，需管理员登录")
    print("节点选择、检测和移动操作会更新数据库")
    print("手动检测时会启动临时 sing-box 进程")
    print("不会修改或重启长期运行的代理服务")
    print("=" * 55)

    app.run(
        host=HOST,
        port=PORT,
        debug=False,
        use_reloader=False,
    )
