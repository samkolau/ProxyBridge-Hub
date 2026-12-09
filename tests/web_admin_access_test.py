#!/usr/bin/env python3
"""Static regression guards for Web admin routes and HTTP/HTTPS session cookies."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app" / "web_admin_multiregion_v3_credentials.py"


class WebAdminAccessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = APP.read_text(encoding="utf-8")

    def test_admin_compatibility_path_redirects_to_dashboard(self):
        self.assertIn('@app.route("/admin")', self.source)
        self.assertIn('@app.route("/admin/")', self.source)
        self.assertIn('return redirect(url_for("dashboard"))', self.source)

    def test_http_ssh_tunnel_can_use_session_cookie(self):
        self.assertIn('SESSION_COOKIE_SECURE=_admin_https', self.source)
        self.assertIn('SESSION_COOKIE_PATH="/"', self.source)
        self.assertIn('MULTIREGION_ADMIN_HTTPS', self.source)

    def test_health_endpoint_is_public_for_readiness_probe(self):
        self.assertIn('@app.route("/healthz")', self.source)
        self.assertIn('def admin_healthz():', self.source)
        self.assertIn('"admin_healthz"', self.source)

    def test_forwarded_headers_are_trusted_only_when_explicitly_enabled(self):
        self.assertIn('MULTIREGION_TRUST_PROXY_HEADERS', self.source)
        self.assertIn('if _trust_proxy_headers:', self.source)
        self.assertIn('ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=0)', self.source)

    def test_node_import_creates_job_directory_before_pid_file_use(self):
        self.assertGreaterEqual(
            self.source.count('job_dir.mkdir(parents=True, exist_ok=True)'),
            2,
        )
        self.assertIn('pid_path = job_dir / "node-check.pid"', self.source)

    def test_region_activation_preflight_explains_missing_steps_before_start(self):
        self.assertIn("def region_activation_blockers(data):", self.source)
        self.assertIn("尚未添加上游线路", self.source)
        self.assertIn("检测成功", self.source)
        self.assertIn("启动前自动检查", self.source)
        self.assertIn("检查配置并一键启动此地区代理", self.source)
        self.assertIn("前往导入 / 检测节点", self.source)
        self.assertIn("前往上游线路管理", self.source)
        self.assertLess(
            self.source.index("blockers = region_activation_blockers(data)"),
            self.source.index("success, message = activate_region_gateway(code)"),
        )

    def test_config_generation_no_longer_instructs_manual_service_start(self):
        self.assertIn("进入对应地区详情页", self.source)
        self.assertNotIn("sudo systemctl enable --now multiregion-singbox.service", self.source)


if __name__ == "__main__":
    unittest.main(verbosity=2)
