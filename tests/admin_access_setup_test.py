#!/usr/bin/env python3
"""Static regression checks for Web admin access and certificate provisioning."""
from pathlib import Path
import unittest
import sys

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "bin" / "admin_access_setup.py"
sys.path.insert(0, str(ROOT / "bin"))
from admin_access_setup import valid_host


class AdminAccessSetupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = HELPER.read_text(encoding="utf-8")

    def test_host_input_validation_distinguishes_domain_and_ip(self):
        self.assertEqual(valid_host("admin.example.com", False), "admin.example.com")
        self.assertEqual(valid_host("ADMIN.EXAMPLE.COM.", False), "admin.example.com")
        self.assertIsNone(valid_host("192.0.2.10", False))
        self.assertEqual(valid_host("203.0.113.10", True), "203.0.113.10")
        self.assertIsNone(valid_host("admin.example.com", True))
        self.assertIsNone(valid_host("bad host.example", False))

    def test_four_independent_access_modes_are_offered(self):
        for label in (
            "公网 HTTP 直连",
            "域名 HTTPS 反向代理",
            "公网 IP HTTPS 反向代理",
            "仅本机访问",
        ):
            self.assertIn(label, self.source)
        self.assertIn('result["bind"] = "0.0.0.0"', self.source)
        self.assertIn('"bind": "127.0.0.1"', self.source)

    def test_http_mode_requires_explicit_plaintext_risk_confirmation(self):
        self.assertIn("管理员密码、会话 Cookie 和后台数据", self.source)
        self.assertIn('ask("如仍要启用公网 HTTP，请输入 YES", "")', self.source)
        self.assertIn('if confirm.strip().upper() != "YES":', self.source)
        installer = (ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertIn('if [[ "${PUBLIC_CONFIRM^^}" != "YES" ]]; then', installer)

    def test_certificate_reuse_checks_name_expiry_and_private_key_pair(self):
        self.assertIn('"-checkend", "86400"', self.source)
        self.assertIn('"-checkip" if is_ip else "-checkhost"', self.source)
        self.assertIn('["openssl", "pkey", "-passin", "pass:", "-in", str(key), "-pubout"]', self.source)
        self.assertIn('Path("/etc/letsencrypt/live")', self.source)

    def test_domain_and_ip_certificate_issuance_use_http01_webroot(self):
        self.assertIn('"--webroot", "-w", str(webroot)', self.source)
        self.assertIn('"--preferred-profile", "shortlived", "--ip-address", host', self.source)
        self.assertIn('"--email", email', self.source)
        self.assertIn("IP 证书需要 Certbot 5.4.0 或更新版本", self.source)

    def test_email_is_described_as_acme_contact_not_guaranteed_expiry_mail(self):
        self.assertIn("ACME 账户联系及证书服务商的重要通知", self.source)
        self.assertIn("Let's Encrypt 已停止发送到期提醒邮件", self.source)
        self.assertIn("不是后台登录账号", self.source)
        self.assertIn('re.fullmatch(r"[^@\\s]+@[^@\\s]+\\.[^@\\s]+", email)', self.source)
        self.assertIn('encode("idna").decode("ascii")', self.source)

    def test_existing_nginx_vhost_can_use_certbot_nginx_plugin(self):
        self.assertIn("def ensure_certbot_nginx_plugin():", self.source)
        self.assertIn('challenge_method == "nginx"', self.source)
        self.assertIn('"--nginx", "-d", host', self.source)
        self.assertIn('existing_vhost_uses("nginx", host, 80)', self.source)

    def test_certificate_renewal_reload_hook_and_timer_are_configured(self):
        self.assertIn('"/etc/letsencrypt/renewal-hooks/deploy/50-multiregion-proxy-admin"', self.source)
        self.assertIn('systemctl reload {}', self.source)
        self.assertIn('systemctl", "enable", "--now", CERTBOT_TIMER', self.source)
        self.assertIn('CERTBOT_TIMER = "certbot.timer"', self.source)
        self.assertIn('def request_cert(host, email, is_ip, webroot, server, challenge_method="webroot"):', self.source)
        self.assertIn('signal.signal(signal.SIGTERM, handle_signal)', self.source)
        self.assertIn("Caddy's native ACME client renews DNS-name certificates automatically", self.source)
        self.assertIn('"renewal_mode":renewal_mode', self.source)
        installer = (ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertIn('case "$ADMIN_RENEWAL_MODE" in', installer)
        self.assertIn("若证书使用 HTTP-01 验证/续期，还必须放行公网 TCP 80", installer)

    def test_existing_web_server_configuration_is_not_overwritten(self):
        self.assertIn("拒绝覆盖已有配置文件", self.source)
        self.assertIn("multiregion-proxy-admin.conf", self.source)
        self.assertIn('include_dir / "multiregion-proxy-admin.caddy"', self.source)
        self.assertIn('Path("/etc/caddy/sites-enabled")', self.source)
        self.assertIn("apache2ctl", self.source)
        self.assertIn('["nginx", "-t"]', self.source)
        self.assertIn('["caddy", "validate"', self.source)

    def test_rollback_journal_covers_created_files_and_existing_caddyfile(self):
        self.assertIn("CREATED_PATHS.append(path)", self.source)
        self.assertIn("BACKUPS[main] = existing", self.source)
        self.assertIn("def rollback_from_result(path):", self.source)
        self.assertIn("def existing_vhost_uses(server, host, port):", self.source)
        self.assertIn("RESERVED_PROXY_RANGES", self.source)
        self.assertIn("port == ADMIN_PORT or any(port in reserved for reserved in RESERVED_PROXY_RANGES)", self.source)
        installer = (ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertIn('--proxy-start-port "$PROXY_START_PORT"', installer)
        self.assertIn('--external-proxy-start-port "$EXTERNAL_PROXY_START_PORT"', installer)
        self.assertIn("def certbot_lineage_renewable(cert):", self.source)
        self.assertIn('"snap.certbot.renew.timer": run(["systemctl", "is-enabled", "snap.certbot.renew.timer"]', self.source)
        self.assertIn('TIMER_WAS_ENABLED = TIMER_STATES_BEFORE.get(CERTBOT_TIMER, False)', self.source)
        self.assertIn('ACME_ROOT = Path("/var/lib/multiregion-proxy-acme")', self.source)
        self.assertIn('os.chmod(ACME_ROOT, 0o755)', self.source)
        self.assertIn('"acme_root_created": ACME_ROOT_CREATED', self.source)
        self.assertIn('"created_paths": [str(path) for path in CREATED_PATHS]', self.source)


if __name__ == "__main__":
    unittest.main(verbosity=2)
