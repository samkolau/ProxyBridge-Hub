#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Transactional setup for the Web admin's four independent access modes.

The helper only creates its own uniquely named configuration files. Existing
Apache/Nginx/Caddy site files are never overwritten. ACME uses HTTP-01 on port
80 for Apache/Nginx; Caddy manages its own ACME lifecycle.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys

ACME_ROOT = Path("/var/lib/multiregion-proxy-acme")
ACME_MARKER = ACME_ROOT / ".managed-by-multiregion-proxy"
ACME_ROOT_CREATED = False
CREATED_DIRS = []
RESULT_KEYS = ("mode", "bind", "https", "trust_proxy", "public_url",
               "proxy_server", "proxy_port", "host", "email", "cert", "key", "renewal_mode")
CREATED_PATHS = []
BACKUPS = {}
ENABLED_MODULES = []
ENABLED_CONFS = []
RELOAD_SERVICES = set()
TIMER_WAS_ENABLED = None
TIMER_STATES_BEFORE = {}
CERTBOT_BINARY = None
CERTBOT_TIMER = None


def run(args, check=True):
    return subprocess.run(args, text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, check=check)


def ask(prompt, default=""):
    suffix = " [{}]".format(default) if default else ""
    value = input(prompt + suffix + ": ").strip()
    return value or default


def valid_host(value, want_ip):
    try:
        address = ipaddress.ip_address(value)
        return str(address) if want_ip else None
    except ValueError:
        if want_ip:
            return None
    try:
        value = value.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    if len(value) > 253 or not value or len(value.split(".")) < 2 or any(
        not part or len(part) > 63 or part.startswith("-") or part.endswith("-")
        or not all(ch.isalnum() or ch == "-" for ch in part)
        for part in value.split(".")
    ):
        return None
    return value


def certificate_matches(cert, key, host, is_ip):
    if not cert.is_file() or not key.is_file():
        return False
    try:
        dates = run(["openssl", "x509", "-in", str(cert), "-noout", "-checkend", "86400"], check=False)
        if dates.returncode:
            return False
        flag = "-checkip" if is_ip else "-checkhost"
        match = run(["openssl", "x509", "-in", str(cert), "-noout", flag, host], check=False)
        if match.returncode or "does match certificate" not in match.stdout.lower():
            return False
        cert_pub = run(["openssl", "x509", "-in", str(cert), "-pubkey", "-noout"]).stdout
        key_pub = run(["openssl", "pkey", "-passin", "pass:", "-in", str(key), "-pubout"]).stdout
        return cert_pub.strip() == key_pub.strip()
    except (OSError, subprocess.CalledProcessError):
        return False


def find_existing_certificate(host, is_ip, server):
    import re
    pairs = []
    letsencrypt = Path("/etc/letsencrypt/live")
    if letsencrypt.is_dir():
        for cert in letsencrypt.glob("*/fullchain.pem"):
            pairs.append((cert, cert.with_name("privkey.pem")))

    # Reuse certificates already referenced by installed web-server configs.
    config_roots = {
        "apache": (Path("/etc/apache2"),),
        "nginx": (Path("/etc/nginx"),),
        "caddy": (Path("/etc/caddy"),),
    }[server]
    cert_patterns = (
        re.compile(r"^\s*SSLCertificateFile\s+[\"']?([^\"'\s;]+)", re.I | re.M),
        re.compile(r"^\s*ssl_certificate\s+([^;\s]+)", re.I | re.M),
    )
    key_patterns = (
        re.compile(r"^\s*SSLCertificateKeyFile\s+[\"']?([^\"'\s;]+)", re.I | re.M),
        re.compile(r"^\s*ssl_certificate_key\s+([^;\s]+)", re.I | re.M),
    )
    tls_pattern = re.compile(r"^\s*tls\s+(\S+)\s+(\S+)\s*$", re.I | re.M)
    for root in config_roots:
        if not root.is_dir():
            continue
        for config in root.rglob("*"):
            if not config.is_file() or config.is_symlink():
                continue
            try:
                text = config.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            certs = [match.group(1) for pattern in cert_patterns for match in pattern.finditer(text)]
            keys = [match.group(1) for pattern in key_patterns for match in pattern.finditer(text)]
            for cert, key in zip(certs, keys):
                pairs.append((Path(cert), Path(key)))
            for match in tls_pattern.finditer(text):
                pairs.append((Path(match.group(1)), Path(match.group(2))))

    seen = set()
    for cert, key in pairs:
        pair = (str(cert), str(key))
        if pair in seen:
            continue
        seen.add(pair)
        if certificate_matches(cert, key, host, is_ip):
            return cert, key
    return None


def certbot_renewal_config(cert):
    renewal = Path("/etc/letsencrypt/renewal") / (cert.parent.name + ".conf")
    if not renewal.is_file():
        return ""
    try:
        return renewal.read_text(encoding="utf-8", errors="ignore").lower()
    except OSError:
        return ""


def certbot_lineage_renewable(cert):
    content = certbot_renewal_config(cert)
    if "authenticator = manual" in content and "manual_auth_hook" not in content:
        return False
    if "authenticator = standalone" in content and ("pre_hook" not in content or "post_hook" not in content):
        return False
    return "authenticator =" in content


def certbot_authenticator(cert):
    content = certbot_renewal_config(cert)
    for line in content.splitlines():
        if line.strip().startswith("authenticator ="):
            return line.split("=", 1)[1].strip()
    return ""


def certbot_uses_http01(cert):
    return certbot_authenticator(cert) in {"webroot", "nginx", "apache", "standalone"}


def ensure_certbot_authenticator(cert):
    authenticator = certbot_authenticator(cert)
    if authenticator in {"webroot", "standalone", "manual"}:
        return
    plugins = run([CERTBOT_BINARY, "plugins", "--text"], check=False).stdout.lower()
    if authenticator in plugins:
        return
    package = {
        "nginx": "python3-certbot-nginx",
        "apache": "python3-certbot-apache",
    }.get(authenticator)
    if package and not CERTBOT_BINARY.startswith("/snap/"):
        install = run(["apt-get", "install", "-y", package], check=False)
        if install.returncode:
            raise RuntimeError("安装 Certbot {} 插件失败：{}".format(authenticator, install.stdout))
        plugins = run([CERTBOT_BINARY, "plugins", "--text"], check=False).stdout.lower()
        if authenticator in plugins:
            return
    raise RuntimeError("已有证书的 Certbot 验证器 {} 当前不可用，无法保证自动续期。".format(authenticator))


def ensure_acme_webroot():
    global ACME_ROOT_CREATED
    if ACME_ROOT.is_symlink():
        raise RuntimeError("ACME 验证目录是符号链接，拒绝使用。")
    if ACME_ROOT.exists():
        if not ACME_MARKER.is_file():
            raise RuntimeError("ACME 验证目录已存在且不是本项目创建的目录，拒绝复用：{}".format(ACME_ROOT))
    else:
        ACME_ROOT.mkdir(mode=0o755)
        ACME_ROOT_CREATED = True
        ACME_MARKER.write_text("Managed by Multi-region Proxy Manager.\n", encoding="utf-8")
        os.chmod(ACME_MARKER, 0o644)
    challenge = ACME_ROOT / ".well-known" / "acme-challenge"
    challenge.mkdir(parents=True, exist_ok=True)
    os.chmod(ACME_ROOT, 0o755)
    return ACME_ROOT


def listener_process(port):
    if not shutil.which("ss"):
        raise RuntimeError("缺少 ss 命令（iproute2），无法安全判断端口归属。")
    output = run(["ss", "-lntp"], check=False).stdout
    matches = []
    for line in output.splitlines():
        if f":{port} " in line or line.rstrip().endswith(f":{port}"):
            if "users:((" in line:
                matches.append(line)
    return "\n".join(matches) if matches else None


def port_available_for_server(port, server):
    listeners = listener_process(port)
    if not listeners:
        with socket.socket() as sock:
            try:
                sock.bind(("0.0.0.0", port))
                return True
            except OSError:
                return False
    process = {"apache": "apache2", "nginx": "nginx", "caddy": "caddy"}[server]
    if f'("{process}"' in listeners:
        return True
    raise RuntimeError("HTTPS 端口 {} 已被其他程序占用：{}。请选择其他端口。".format(port, listeners))


def config_host(host):
    return "[" + host + "]" if ":" in host else host


def existing_vhost_uses(server, host, port):
    import re
    host = config_host(host)
    root = {"apache": Path("/etc/apache2"), "nginx": Path("/etc/nginx"),
            "caddy": Path("/etc/caddy")}[server]
    if not root.is_dir():
        return False
    for config in root.rglob("*"):
        if not config.is_file() or config.is_symlink():
            continue
        try:
            source = config.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if server == "apache":
            for match in re.finditer(r"<VirtualHost\s+([^>]+)>(.*?)</VirtualHost>", source, re.I | re.S):
                if re.search(r":{}(?:\s|$)".format(port), match.group(1)) and re.search(
                    r"^\s*ServerName\s+{}\s*$".format(re.escape(host)), match.group(2), re.I | re.M
                ):
                    return True
        elif server == "caddy":
            pattern = r"^\s*(?:https?://)?{}:{}\s*\{{".format(re.escape(host), port)
            if re.search(pattern, source, re.I | re.M):
                return True
            if port == 443 and re.search(r"^\s*(?:https?://)?{}\s*\{{".format(re.escape(host)), source, re.I | re.M):
                return True
        else:
            clean = re.sub(r"(?m)#.*$", "", source)
            for match in re.finditer(r"\bserver\s*\{", clean):
                depth = 1
                end = match.end()
                while end < len(clean) and depth:
                    if clean[end] == "{":
                        depth += 1
                    elif clean[end] == "}":
                        depth -= 1
                    end += 1
                block = clean[match.end():end]
                if re.search(r"^\s*listen\s+[^;]*\b{}\b".format(port), block, re.I | re.M) and re.search(
                    r"^\s*server_name\s+[^;]*\b{}\b".format(re.escape(host)), block, re.I | re.M
                ):
                    return True
    return False

def detect_servers():
    found = []
    checks = [
        ("apache", "apache2", "/etc/apache2"),
        ("nginx", "nginx", "/etc/nginx"),
        ("caddy", "caddy", "/etc/caddy"),
    ]
    for name, binary, config in checks:
        if shutil.which(binary) and Path(config).is_dir():
            active = run(["systemctl", "is-active", binary], check=False).stdout.strip()
            found.append((name, active == "active"))
    return found


def write_new(path, content):
    path = Path(path)
    if path.exists() or path.is_symlink():
        raise RuntimeError("拒绝覆盖已有配置文件：{}".format(path))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    os.chmod(path, 0o644)
    CREATED_PATHS.append(path)
    return path


def enable_apache_module(module):
    was_enabled = run(["a2query", "-m", module], check=False).returncode == 0 if shutil.which("a2query") else False
    result = run(["a2enmod", module], check=False)
    if result.returncode:
        raise RuntimeError("启用 Apache 模块 {} 失败：{}".format(module, result.stdout))
    if not was_enabled:
        ENABLED_MODULES.append(module)


def enable_apache_conf(name):
    was_enabled = run(["a2query", "-c", name], check=False).returncode == 0 if shutil.which("a2query") else False
    result = run(["a2enconf", name], check=False)
    if result.returncode:
        raise RuntimeError("启用 Apache 配置 {} 失败：{}".format(name, result.stdout))
    if not was_enabled:
        ENABLED_CONFS.append(name)


def rollback():
    if TIMER_WAS_ENABLED is False and CERTBOT_TIMER:
        run(["systemctl", "disable", "--now", CERTBOT_TIMER], check=False)
    if "apache2" in RELOAD_SERVICES:
        for name in reversed(ENABLED_CONFS):
            run(["a2disconf", name], check=False)
        for module in reversed(ENABLED_MODULES):
            run(["a2dismod", module], check=False)
    for path, snapshot in BACKUPS.items():
        path.write_text(snapshot, encoding="utf-8")
    for path in reversed(CREATED_PATHS):
        try:
            path.unlink()
        except FileNotFoundError:
            pass
    if ACME_ROOT_CREATED and ACME_ROOT.exists():
        shutil.rmtree(ACME_ROOT)
    for directory in reversed(CREATED_DIRS):
        try:
            directory.rmdir()
        except OSError:
            pass
    for service in sorted(RELOAD_SERVICES):
        run(["systemctl", "reload", service], check=False)


def apache_has_listen(port):
    import re
    listeners = listener_process(port)
    if listeners and '("apache2"' in listeners:
        return True
    root = Path("/etc/apache2")
    configs = [root / "ports.conf"]
    for subdir in ("conf-enabled", "sites-enabled"):
        directory = root / subdir
        if directory.is_dir():
            configs.extend(path for path in directory.rglob("*.conf") if path.is_file())
    pattern = re.compile(r"^\s*Listen\s+(?:(?:\[[^\]]+\]|[^:\s]+):)?"+str(port)+r"(?:\s|$)", re.I | re.M)
    for config in configs:
        if not config.is_file():
            continue
        try:
            if pattern.search(config.read_text(encoding="utf-8", errors="ignore")):
                return True
        except OSError:
            pass
    return False

def apache_setup(host, port, cert, key, webroot):
    host = config_host(host)
    conf = Path("/etc/apache2/conf-available/multiregion-proxy-admin.conf")
    if shutil.which("a2enmod") is None or shutil.which("a2enconf") is None:
        raise RuntimeError("Apache 缺少 a2enmod/a2enconf，无法安全配置。")
    content = "# Managed by Multi-region Proxy Manager. Do not edit by hand.\n"
    if webroot:
        content += """Alias /.well-known/acme-challenge/ "{webroot}/.well-known/acme-challenge/"
<Directory "{webroot}/.well-known/acme-challenge/">
    Options None
    AllowOverride None
    Require all granted
</Directory>
""".format(webroot=webroot)
    if not apache_has_listen(port):
        content += "Listen {}\n".format(port)
    content += """
<VirtualHost *:{port}>
    ServerName {host}
    SSLEngine on
    SSLCertificateFile "{cert}"
    SSLCertificateKeyFile "{key}"
    ProxyRequests Off
    ProxyPreserveHost On
    RequestHeader set X-Forwarded-Proto "https"
    RequestHeader set X-Forwarded-Host "{host}"
    ProxyPass / http://127.0.0.1:{backend}/
    ProxyPassReverse / http://127.0.0.1:{backend}/
</VirtualHost>
""".format(port=port, host=host, cert=cert, key=key, backend=ADMIN_PORT)
    write_new(conf, content)
    RELOAD_SERVICES.add("apache2")
    for module in ("ssl", "proxy", "proxy_http", "headers"):
        enable_apache_module(module)
    enable_apache_conf("multiregion-proxy-admin")
    RELOAD_SERVICES.add("apache2")
    test = run(["apache2ctl", "configtest"], check=False)
    if test.returncode:
        raise RuntimeError("Apache 配置检查失败：{}".format(test.stdout))
    run(["systemctl", "reload", "apache2"])
    return conf


def nginx_setup(host, port, cert, key, webroot):
    host = config_host(host)
    conf = Path("/etc/nginx/conf.d/multiregion-proxy-admin.conf")
    content = "# Managed by Multi-region Proxy Manager. Do not edit by hand.\\n"
    if webroot:
        content += """server {{
    listen 80;
    server_name {host};
    location ^~ /.well-known/acme-challenge/ {{
        root {webroot};
        default_type text/plain;
        try_files $uri =404;
    }}
}}
""".format(host=host, webroot=webroot)
    content += """server {{
    listen {port} ssl;
    server_name {host};
    ssl_certificate {cert};
    ssl_certificate_key {key};
    location / {{
        proxy_pass http://127.0.0.1:{backend};
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-Host {host};
    }}
}}
""".format(host=host, port=port, cert=cert, key=key, backend=ADMIN_PORT)
    write_new(conf, content)
    test = run(["nginx", "-t"], check=False)
    if test.returncode:
        raise RuntimeError("Nginx 配置检查失败：{}".format(test.stdout))
    RELOAD_SERVICES.add("nginx")
    run(["systemctl", "reload", "nginx"])
    return conf


def caddy_setup(host, port, email, cert_pair):
    main = Path("/etc/caddy/Caddyfile")
    include_dir = Path("/etc/caddy/sites-enabled")
    conf = include_dir / "multiregion-proxy-admin.caddy"
    if main.is_symlink():
        raise RuntimeError("Caddyfile 是符号链接，拒绝直接修改其目标文件。")
    if not main.is_file():
        raise RuntimeError("没有找到现有 /etc/caddy/Caddyfile；拒绝猜测 Caddy 主配置。")
    if include_dir.is_symlink():
        raise RuntimeError("Caddy sites-enabled 是符号链接，拒绝写入。")
    existing = main.read_text(encoding="utf-8")
    import_line = "import sites-enabled/*.caddy"
    if import_line not in existing:
        BACKUPS[main] = existing
        main.write_text(existing.rstrip() + "\n\n" + import_line + "\n", encoding="utf-8")
    if not include_dir.exists():
        include_dir.mkdir(parents=True, exist_ok=True)
        CREATED_DIRS.append(include_dir)
    if cert_pair:
        tls = "tls {} {}".format(cert_pair[0], cert_pair[1])
    else:
        tls = "tls {}".format(email)
    address_host = config_host(host)
    address = address_host if port == 443 else "{}:{}".format(address_host, port)
    body = """# Managed by Multi-region Proxy Manager.
{address} {{
    {tls}
    reverse_proxy 127.0.0.1:{backend} {{
        header_up X-Forwarded-Host {host}
    }}
}}
""".format(address=address, tls=tls, backend=ADMIN_PORT, host=config_host(host))
    write_new(conf, body)
    test = run(["caddy", "validate", "--config", str(main)], check=False)
    if test.returncode:
        raise RuntimeError("Caddy 配置检查失败：{}".format(test.stdout))
    RELOAD_SERVICES.add("caddy")
    run(["systemctl", "reload", "caddy"])
    return conf


def ensure_certbot(is_ip):
    global CERTBOT_BINARY, CERTBOT_TIMER
    binary = shutil.which("certbot")
    if not binary:
        if not shutil.which("apt-get"):
            raise RuntimeError("未检测到 Certbot，且当前系统没有 apt-get。请先安装 Certbot。")
        update = run(["apt-get", "update"], check=False)
        if update.returncode:
            raise RuntimeError("apt-get update 失败，无法安全安装 Certbot：{}".format(update.stdout))
        install = run(["apt-get", "install", "-y", "certbot"], check=False)
        if install.returncode:
            raise RuntimeError("安装 Certbot 失败：{}".format(install.stdout))
        binary = shutil.which("certbot")
    version_text = run([binary, "--version"], check=False).stdout
    import re
    found = re.search(r"(\d+)\.(\d+)\.(\d+)", version_text)
    version = tuple(map(int, found.groups())) if found else (0, 0, 0)
    if is_ip and version < (5, 4, 0):
        if not shutil.which("snap"):
            update = run(["apt-get", "update"], check=False)
            if update.returncode:
                raise RuntimeError("无法更新软件源以安装新版 Certbot/Snap。")
            install = run(["apt-get", "install", "-y", "snapd"], check=False)
            if install.returncode:
                raise RuntimeError("安装 snapd 失败，无法获取支持 IP 证书的 Certbot 5.4+。")
        snap_install = run(["snap", "install", "--classic", "certbot"], check=False)
        if snap_install.returncode and not Path("/snap/bin/certbot").exists():
            raise RuntimeError("安装 Certbot Snap 版失败：{}".format(snap_install.stdout))
        binary = "/snap/bin/certbot"
        version_text = run([binary, "--version"], check=False).stdout
        found = re.search(r"(\d+)\.(\d+)\.(\d+)", version_text)
        version = tuple(map(int, found.groups())) if found else (0, 0, 0)
        if version < (5, 4, 0):
            raise RuntimeError("IP 证书需要 Certbot 5.4.0 或更新版本。当前版本：{}".format(version_text.strip()))
        CERTBOT_TIMER = "snap.certbot.renew.timer"
    else:
        CERTBOT_TIMER = "certbot.timer"
    CERTBOT_BINARY = binary
    return binary


def ensure_certbot_nginx_plugin():
    if not CERTBOT_BINARY:
        raise RuntimeError("Certbot 尚未初始化。")
    plugins = run([CERTBOT_BINARY, "plugins", "--text"], check=False).stdout.lower()
    if "nginx" in plugins:
        return
    if CERTBOT_BINARY.startswith("/snap/"):
        raise RuntimeError("当前 Certbot Snap 版没有检测到 Nginx 插件，无法安全使用已有 Nginx 虚拟主机完成验证。")
    install = run(["apt-get", "install", "-y", "python3-certbot-nginx"], check=False)
    if install.returncode:
        raise RuntimeError("安装 Certbot Nginx 插件失败：{}".format(install.stdout))
    plugins = run([CERTBOT_BINARY, "plugins", "--text"], check=False).stdout.lower()
    if "nginx" not in plugins:
        raise RuntimeError("Certbot Nginx 插件安装后仍不可用。")


def request_cert(host, email, is_ip, webroot, server, challenge_method="webroot"):
    binary = ensure_certbot(is_ip)
    version_text = run([binary, "--version"], check=False).stdout
    version = version_text
    if is_ip:
        import re
        found = re.search(r"(\d+)\.(\d+)\.(\d+)", version)
        if not found or tuple(map(int, found.groups())) < (5, 4, 0):
            raise RuntimeError("IP 证书需要 Certbot 5.4.0 或更新版本（支持 webroot + --ip-address）。当前版本：{}".format(version.strip()))
        args = [binary, "certonly", "--non-interactive", "--agree-tos",
                "--email", email, "--no-eff-email", "--webroot", "-w", str(webroot),
                "--preferred-profile", "shortlived", "--ip-address", host]
    elif challenge_method == "nginx":
        ensure_certbot_nginx_plugin()
        args = [binary, "certonly", "--non-interactive", "--agree-tos",
                "--email", email, "--no-eff-email", "--nginx", "-d", host]
    else:
        args = [binary, "certonly", "--non-interactive", "--agree-tos",
                "--email", email, "--no-eff-email", "--webroot", "-w", str(webroot), "-d", host]
    result = run(args, check=False)
    if result.returncode:
        raise RuntimeError("证书自动申请失败：\n{}\n请确认域名/IP 指向本机，公网 TCP 80 可访问，且云安全组已放行。".format(result.stdout))
    pair = find_existing_certificate(host, is_ip, server)
    if not pair:
        raise RuntimeError("Certbot 显示申请完成，但没有找到匹配域名/IP 且私钥配对的有效证书。")
    return pair


def rollback_from_result(path):
    data = json.loads(path.read_text(encoding="utf-8"))
    for name in reversed(data.get("enabled_confs", [])):
        run(["a2disconf", name], check=False)
    for name in reversed(data.get("enabled_modules", [])):
        run(["a2dismod", name], check=False)
    for target, old_content in data.get("backups", {}).items():
        Path(target).write_text(old_content, encoding="utf-8")
    for target in reversed(data.get("created_paths", [])):
        try:
            Path(target).unlink()
        except FileNotFoundError:
            pass
    if data.get("acme_root_created"):
        shutil.rmtree(ACME_ROOT, ignore_errors=True)
    for directory in reversed(data.get("created_dirs", [])):
        try:
            Path(directory).rmdir()
        except OSError:
            pass
    if data.get("certbot_timer_was_enabled") is False:
        timer = data.get("certbot_timer_unit") or "certbot.timer"
        run(["systemctl", "disable", "--now", timer], check=False)
    for service in data.get("reload_services", []):
        run(["systemctl", "reload", service], check=False)


def main():
    global TIMER_WAS_ENABLED, TIMER_STATES_BEFORE
    parser = argparse.ArgumentParser()
    parser.add_argument("--admin-port", type=int)
    parser.add_argument("--proxy-start-port", type=int)
    parser.add_argument("--external-proxy-start-port", type=int)
    parser.add_argument("--result-file")
    parser.add_argument("--rollback-result")
    args = parser.parse_args()
    if args.rollback_result:
        rollback_from_result(Path(args.rollback_result))
        return
    if not args.admin_port or not args.proxy_start_port or not args.external_proxy_start_port or not args.result_file:
        parser.error("--admin-port, proxy start ports and --result-file are required")
    global ADMIN_PORT
    TIMER_STATES_BEFORE = {
        "certbot.timer": run(["systemctl", "is-enabled", "certbot.timer"], check=False).returncode == 0,
        "snap.certbot.renew.timer": run(["systemctl", "is-enabled", "snap.certbot.renew.timer"], check=False).returncode == 0,
    }
    ADMIN_PORT = args.admin_port
    RESERVED_PROXY_RANGES = (range(args.proxy_start_port, args.proxy_start_port + 18),
                             range(args.external_proxy_start_port, args.external_proxy_start_port + 18))

    print("\nWeb 管理后台访问方式：")
    print("  1) 公网 HTTP 直连（密码认证，但登录密码和 Cookie 会以明文传输）")
    print("  2) 域名 HTTPS 反向代理（自动检测/复用现有 Web 服务）")
    print("  3) 公网 IP HTTPS 反向代理（需要公网可路由 IP 和有效 IP 证书）")
    print("  4) 仅本机访问（SSH 隧道或本机浏览器）")
    mode = ask("请选择 1-4", "4")
    if mode not in {"1", "2", "3", "4"}:
        raise RuntimeError("访问方式输入无效。")

    result = {"mode": mode, "bind": "127.0.0.1", "https": "0",
              "trust_proxy": "0", "public_url": "http://127.0.0.1:{}/".format(ADMIN_PORT),
              "proxy_server": "", "proxy_port": "", "host": "", "email": "",
              "cert": "", "key": "", "renewal_mode": ""}
    if mode == "1":
        print("\n严重安全提示：公网 HTTP 不加密。管理员密码、会话 Cookie 和后台数据")
        print("可能被链路上的网络运营者或攻击者窃听、篡改。仅建议临时或可信网络使用。")
        confirm = ask("如仍要启用公网 HTTP，请输入 YES", "")
        if confirm.strip().upper() != "YES":
            raise RuntimeError("未确认明文 HTTP 风险，安装已取消。")
        result["bind"] = "0.0.0.0"
        host = ask("用于访问后台的公网 IP 或域名（仅用于显示 URL，可留空）", "")
        if ":" in host and not host.startswith("["):
            host = "[" + host + "]"
        result["public_url"] = "http://{}:{}/".format(host, ADMIN_PORT) if host else "http://<VPS-IP>:{}".format(ADMIN_PORT)
    elif mode in {"2", "3"}:
        is_ip = mode == "3"
        host = valid_host(ask("请输入要用于 HTTPS 访问的公网 IP" if is_ip else "请输入已解析到本 VPS 的域名", ""), is_ip)
        if not host:
            raise RuntimeError("输入的 IP/域名格式无效。")
        if is_ip and not ipaddress.ip_address(host).is_global:
            raise RuntimeError("不能为私有、保留或非公网 IP 申请公开 HTTPS 证书。")
        email = ask("证书联系邮箱（用于 ACME 账户联系及证书服务商的重要通知；填写能联系到域名/IP 所有者的有效邮箱，不是后台登录账号。注意：Let's Encrypt 已停止发送到期提醒邮件；自动续期由服务器任务负责，如需邮件告警还需配置 SMTP/监控）", "")
        import re
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            raise RuntimeError("邮箱格式无效，请填写能正常收信的完整邮箱地址。")
        port_text = ask("HTTPS 对外监听端口（默认 443；可自定义）", "443")
        if not port_text.isdigit() or not 1 <= int(port_text) <= 65535 or int(port_text) == 80:
            raise RuntimeError("HTTPS 端口必须是 1-65535 的整数，且不能使用 HTTP-01 验证专用的 80 端口。")
        port = int(port_text)
        if port == ADMIN_PORT or any(port in reserved for reserved in RESERVED_PROXY_RANGES):
            raise RuntimeError("HTTPS 对外端口不能与管理后台后端端口或内部/外部代理入口端口段重叠。")
        servers = detect_servers()
        active = [name for name, is_active in servers if is_active]
        installed = [name for name, _ in servers]
        if installed:
            print("检测到 Web 服务：" + "、".join("{}{}".format(n, "（运行中）" if n in active else "（已安装）") for n in installed))
        default_server = active[0] if active else (installed[0] if installed else "caddy")
        server = ask("选择反向代理：1 Apache / 2 Nginx / 3 Caddy", {"apache":"1","nginx":"2","caddy":"3"}.get(default_server, "3"))
        server = {"1":"apache", "2":"nginx", "3":"caddy"}.get(server)
        if not server:
            raise RuntimeError("反向代理选择无效。")
        if server not in installed:
            if server != "caddy":
                raise RuntimeError("所选 {} 未安装。为避免擅自安装或改变系统 Web 服务，请先安装后重试。".format(server))
            raise RuntimeError("Caddy 尚未安装。请先安装 Caddy 后重新运行安装器；不会擅自添加软件源或更改系统服务。")
        if server not in active:
            raise RuntimeError("所选 {} 服务当前未运行。为避免擅自启动现有 Web 服务，请先启动它后重新运行安装器，或选择正在运行的反向代理。".format(server))
        if not shutil.which("openssl"):
            raise RuntimeError("缺少 openssl，无法安全检查现有证书及私钥。")
        pair = find_existing_certificate(host, is_ip, server)
        if existing_vhost_uses(server, host, port):
            raise RuntimeError("所选 Web 服务已经有 {}:{} 的虚拟主机。为避免覆盖或抢占现有网站，请选择另一个 HTTPS 端口。".format(host, port))
        if pair and not str(pair[0]).startswith("/etc/letsencrypt/"):
            print("已找到匹配证书并将直接复用。该证书不在 Certbot 管理目录，原签发工具的续期任务会保留；请确认它本身已启用自动续期。")
        if not port_available_for_server(port, server):
            raise RuntimeError("HTTPS 端口 {} 已被占用或无法绑定。".format(port))
        print("证书自动申请提示：域名/IP 必须指向本 VPS；HTTP-01 验证始终需要公网 TCP 80 可访问。")
        print("即使 HTTPS 对外端口选择 8443/18443，证书验证仍使用 80 端口。")
        if server in {"apache", "nginx"} and (
            not pair or (str(pair[0]).startswith("/etc/letsencrypt/") and certbot_uses_http01(pair[0]))
        ):
            port80 = listener_process(80)
            expected_http_process = "apache2" if server == "apache" else "nginx"
            if port80 and f'("{expected_http_process}"' not in port80:
                raise RuntimeError("公网 TCP 80 当前由其他服务占用，所选 {} 无法完成 HTTP-01 验证/续期：{}".format(server, port80))
        if server == "caddy" and not pair:
            owner80 = listener_process(80)
            owner443 = listener_process(443)
            can_http01 = not owner80 or '("caddy"' in owner80
            can_tlsalpn = not owner443 or '("caddy"' in owner443
            if not can_http01 and not can_tlsalpn:
                raise RuntimeError("Caddy 自动申请证书需要 TCP 80 或 443 的 ACME 验证入口，但两个端口都被其他服务占用。")
        if server in {"apache", "nginx"} and (not pair or str(pair[0]).startswith("/etc/letsencrypt/")):
            ensure_certbot(is_ip if not pair else False)
            TIMER_WAS_ENABLED = TIMER_STATES_BEFORE.get(CERTBOT_TIMER, False)
        webroot = None
        if server == "caddy":
            # Caddy's native ACME client renews DNS-name certificates automatically.
            if pair:
                cert, key = pair
                if str(cert).startswith("/etc/letsencrypt/"):
                    if not certbot_lineage_renewable(cert):
                        raise RuntimeError("找到的 Let's Encrypt 证书没有可确认的自动续期配置；请先为原证书配置自动续期，或选择其他证书。")
                    ensure_certbot(False)
                    ensure_certbot_authenticator(cert)
                    TIMER_WAS_ENABLED = run(["systemctl", "is-enabled", CERTBOT_TIMER], check=False).returncode == 0
                    hook = Path("/etc/letsencrypt/renewal-hooks/deploy/50-multiregion-proxy-admin")
                    if hook.exists():
                        raise RuntimeError("Certbot deploy hook 已存在，拒绝覆盖：{}".format(hook))
                    hook.parent.mkdir(parents=True, exist_ok=True)
                    write_new(hook, "#!/bin/sh\nset -eu\nsystemctl reload caddy\n")
                    os.chmod(hook, 0o755)
                    RELOAD_SERVICES.add("caddy")
                    timer_result = run(["systemctl", "enable", "--now", CERTBOT_TIMER], check=False)
                    if timer_result.returncode:
                        raise RuntimeError("Certbot 自动续期定时器启用失败：{}".format(timer_result.stdout))
            else:
                if is_ip:
                    raise RuntimeError("当前不自动假设 Caddy 支持 Let's Encrypt IP 短效证书。请为 IP 证书选择 Apache/Nginx + Certbot 5.4+，或提供已有有效 IP 证书。")
                cert, key = "", ""
        else:
            if pair:
                cert, key = map(str, pair)
                if str(cert).startswith("/etc/letsencrypt/"):
                    if not certbot_lineage_renewable(Path(cert)):
                        raise RuntimeError("Let's Encrypt 证书缺少可确认的自动续期配置，拒绝将其标记为自动续期。")
                    ensure_certbot_authenticator(Path(cert))
            else:
                nginx_plugin_challenge = server == "nginx" and not is_ip and existing_vhost_uses("nginx", host, 80)
                if nginx_plugin_challenge:
                    ensure_certbot_nginx_plugin()
                    pair = request_cert(host, email, is_ip, None, server, "nginx")
                    cert, key = map(str, pair)
                    if not certbot_lineage_renewable(Path(cert)):
                        raise RuntimeError("新申请的 Let's Encrypt 证书没有生成可确认的自动续期配置。")
                else:
                    if server == "nginx" and is_ip and existing_vhost_uses("nginx", host, 80):
                        raise RuntimeError("该 IP 已有 Nginx HTTP 虚拟主机，安装器不会改写现有站点以插入 IP 证书验证路径。请先准备匹配 IP 的有效证书，或调整现有站点配置后重试。")
                    webroot = ensure_acme_webroot()
                    # Add a dedicated HTTP-01 challenge route before requesting a new certificate.
                    if server == "apache":
                        challenge_conf = Path("/etc/apache2/conf-available/multiregion-proxy-admin-acme.conf")
                        challenge_content = ""
                        if not apache_has_listen(80):
                            challenge_content += "Listen 80\n"
                            challenge_content += """<VirtualHost *:80>
    ServerName {host}
    DocumentRoot /var/empty
    <Directory /var/empty>
        Require all denied
    </Directory>
    Alias /.well-known/acme-challenge/ "{webroot}/.well-known/acme-challenge/"
    <Directory "{webroot}/.well-known/acme-challenge/">
        Options None
        AllowOverride None
        Require all granted
    </Directory>
</VirtualHost>
""".format(host=config_host(host), webroot=webroot)
                        else:
                            challenge_content += """Alias /.well-known/acme-challenge/ "{}/.well-known/acme-challenge/"
<Directory "{}/.well-known/acme-challenge/">
    Options None
    AllowOverride None
    Require all granted
</Directory>
""".format(webroot, webroot)
                        write_new(challenge_conf, challenge_content)
                        RELOAD_SERVICES.add("apache2")
                        enable_apache_conf("multiregion-proxy-admin-acme")
                        check = run(["apache2ctl", "configtest"], check=False)
                        if check.returncode:
                            raise RuntimeError("Apache ACME challenge 配置检查失败：{}".format(check.stdout))
                        run(["systemctl", "reload", "apache2"])
                    else:
                        challenge_conf = Path("/etc/nginx/conf.d/multiregion-proxy-admin-acme.conf")
                        write_new(challenge_conf, """server {{
    listen 80;
    server_name {host};
    location ^~ /.well-known/acme-challenge/ {{
        root {root};
        default_type text/plain;
        try_files $uri =404;
    }}
    location / {{
        return 404;
    }}
}}
""".format(host=config_host(host), root=webroot))
                        check = run(["nginx", "-t"], check=False)
                        if check.returncode:
                            raise RuntimeError("Nginx ACME challenge 配置检查失败：{}".format(check.stdout))
                        RELOAD_SERVICES.add("nginx")
                        run(["systemctl", "reload", "nginx"])
                    pair = request_cert(host, email, is_ip, webroot, server)
                    cert, key = map(str, pair)
                    if not certbot_lineage_renewable(Path(cert)):
                        raise RuntimeError("新申请的 Let's Encrypt 证书没有生成可确认的自动续期配置。")
            if str(cert).startswith("/etc/letsencrypt/"):
                hook = Path("/etc/letsencrypt/renewal-hooks/deploy/50-multiregion-proxy-admin")
                if hook.exists():
                    raise RuntimeError("Certbot deploy hook 已存在，拒绝覆盖：{}".format(hook))
                service = "apache2" if server == "apache" else "nginx"
                hook.parent.mkdir(parents=True, exist_ok=True)
                write_new(hook, "#!/bin/sh\nset -eu\nsystemctl reload {}\n".format(service))
                os.chmod(hook, 0o755)
        if server == "apache":
            config = apache_setup(host, port, cert, key, webroot)
            if CERTBOT_TIMER and str(cert).startswith("/etc/letsencrypt/"):
                timer_result = run(["systemctl", "enable", "--now", CERTBOT_TIMER], check=False)
                if timer_result.returncode:
                    raise RuntimeError("Certbot 自动续期定时器启用失败：{}".format(timer_result.stdout))
        elif server == "nginx":
            config = nginx_setup(host, port, cert, key, webroot)
            if CERTBOT_TIMER and str(cert).startswith("/etc/letsencrypt/"):
                timer_result = run(["systemctl", "enable", "--now", CERTBOT_TIMER], check=False)
                if timer_result.returncode:
                    raise RuntimeError("Certbot 自动续期定时器启用失败：{}".format(timer_result.stdout))
        else:
            config = caddy_setup(host, port, email, pair)
        url_host = "[" + host + "]" if ":" in host else host
        renewal_mode = "caddy" if server == "caddy" and not pair else ("certbot" if str(cert).startswith("/etc/letsencrypt/") else "external")
        result.update({"bind":"127.0.0.1", "https":"1", "trust_proxy":"1",
                       "public_url":"https://{}{}{}".format(url_host, "" if port == 443 else ":" + str(port), "/"),
                       "proxy_server":server, "proxy_port":str(port), "host":host,
                       "email":email, "cert":str(cert), "key":str(key), "renewal_mode":renewal_mode})
    payload = {key: result[key] for key in RESULT_KEYS}
    payload.update({
        "created_paths": [str(path) for path in CREATED_PATHS],
        "created_dirs": [str(path) for path in CREATED_DIRS],
        "acme_root_created": ACME_ROOT_CREATED,
        "backups": {str(path): snapshot for path, snapshot in BACKUPS.items()},
        "enabled_modules": ENABLED_MODULES,
        "enabled_confs": ENABLED_CONFS,
        "reload_services": sorted(RELOAD_SERVICES),
        "certbot_timer_was_enabled": TIMER_WAS_ENABLED,
        "certbot_timer_unit": CERTBOT_TIMER,
    })
    target = Path(args.result_file)
    target.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    os.chmod(target, 0o600)
    print("\n管理后台访问模式配置完成：{}".format(result["public_url"]))


def handle_signal(signum, frame):
    raise KeyboardInterrupt("收到中断信号，开始回滚管理后台访问配置。")


if __name__ == "__main__":
    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)
    try:
        main()
    except BaseException as exc:
        try:
            rollback()
        except Exception as rollback_exc:
            print("配置回滚发生错误：{}".format(rollback_exc), file=sys.stderr)
        print("管理后台访问配置失败：{}".format(exc), file=sys.stderr)
        raise SystemExit(1)
