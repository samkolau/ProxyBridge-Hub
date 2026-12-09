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


    def test_batch_proxy_access_mode_and_set_current_action_are_removed(self):
        self.assertNotIn("批量代理入口模式", self.source)
        self.assertNotIn("def set_proxy_access_mode():", self.source)
        self.assertNotIn(">设为当前</button>", self.source)
        self.assertNotIn('id="proxy-public-address"', self.source)
        self.assertNotIn("保存公网连接地址", self.source)
        self.assertIn('id="admin-password"', self.source)

    def test_region_node_detection_and_delete_have_separate_columns(self):
        region_html = self.source.split('REGION_HTML =', 1)[1]
        table = region_html.split("</table>", 1)[0]
        self.assertIn("<th>手动检测</th>", table)
        self.assertIn("<th>操作</th>", table)
        self.assertLess(table.index("<th>手动检测</th>"), table.index("<th>操作</th>"))
        self.assertIn("url_for('check_region_node'", table)
        self.assertIn("url_for('delete_region_node'", table)

    def test_region_delete_feedback_uses_popup_and_explains_upstream_protection(self):
        region_html = self.source.split('REGION_HTML =', 1)[1]
        self.assertIn("window.alert({{ message|tojson }})", region_html)
        self.assertIn("正被 {profile_refs} 个上游方案使用", self.source)
        self.assertIn("已从 nodes.db 永久删除。", self.source)

    def test_authenticated_pages_use_shared_grouped_sidebar_shell(self):
        self.assertIn("@app.after_request", self.source)
        self.assertIn("def inject_admin_shell(response):", self.source)
        self.assertIn('not session.get("admin_authenticated")', self.source)
        self.assertIn('data-nav="dashboard"', self.source)
        self.assertIn('data-nav="regions"', self.source)
        self.assertIn('data-nav="nodes"', self.source)
        self.assertIn('data-nav="monitor"', self.source)
        self.assertIn('data-nav="settings"', self.source)
        self.assertIn("credential_result", self.source)
        self.assertIn("@media (max-width: 980px)", self.source)
        self.assertIn("pbh-menu-toggle", self.source)


    def test_admin_password_change_requires_current_password_and_rotates_sessions(self):
        self.assertIn('@app.route("/admin-password", methods=["POST"])', self.source)
        self.assertIn('def change_admin_password():', self.source)
        self.assertIn('_check_admin_password(current_password)', self.source)
        self.assertIn('len(new_password) < 12', self.source)
        self.assertIn('hmac.compare_digest(new_password, confirm_password)', self.source)
        self.assertIn('_rotate_session_signing_key()', self.source)
        self.assertIn('session.clear()', self.source)
        self.assertIn('name="current_password"', self.source)
        self.assertIn('name="new_password"', self.source)
        self.assertIn('name="confirm_password"', self.source)
        self.assertIn('action="{{ url_for(\'change_admin_password\') }}"', self.source)
        self.assertIn('管理员密码已修改，请使用新密码重新登录。', self.source)



    def test_public_proxy_host_falls_back_to_cached_server_ip_detection(self):
        self.assertIn('def _detect_public_ip():', self.source)
        self.assertIn('urllib.request.urlopen(request_obj, timeout=2)', self.source)
        self.assertIn('ipaddress.ip_address(candidate)', self.source)
        self.assertIn('_PUBLIC_IP_CACHE["expires"]', self.source)
        self.assertIn('return value or _detect_public_ip()', self.source)
        self.assertIn('无法自动检测服务器公网 IP', self.source)

    def test_dashboard_sections_are_split_into_independent_views(self):
        self.assertIn('dashboard: ["使用流程（请按顺序操作）", "代理入口概况"]', self.source)
        self.assertIn('monitor: ["实时连接监控"]', self.source)
        self.assertIn('nodes: ["节点检测状态"]', self.source)
        self.assertIn('regions: ["未分类节点", "地区分类管理与节点分布"]', self.source)
        self.assertIn('settings: ["系统设置"]', self.source)
        self.assertIn('panel.insertBefore(form,panel.firstChild)', self.source)
        self.assertIn('section.querySelector("h2")', self.source)

    def test_add_nodes_link_is_first_item_inside_node_management_group(self):
        nav = self.source.split('<details class="pbh-nav-group" id="pbh-node-group">', 1)[1].split("</details>", 1)[0]
        self.assertIn('data-nav="add-nodes"', nav)
        self.assertIn(">添加节点</a>", nav)
        self.assertLess(nav.index('data-nav="add-nodes"'), nav.index('data-nav="nodes"'))
        self.assertLess(nav.index('data-nav="nodes"'), nav.index('data-nav="active-nodes"'))
        self.assertIn('["add-nodes","nodes","active-nodes","failed-nodes"]', self.source)

    def test_region_overview_hides_obsolete_current_selected_node_column(self):
        table_start = self.source.index("<th>地区代码</th>")
        table_end = self.source.index("</table>", table_start)
        table = self.source[table_start:table_end]
        self.assertNotIn("<th>当前选择节点</th>", table)
        self.assertNotIn("item.selected_node_id", table)
        self.assertIn('<td colspan="6"', table)

        region_query = self.source.split("region_rows = conn.execute", 1)[1].split('""").fetchall()', 1)[0]
        self.assertNotIn("region_selections", region_query)
        self.assertNotIn("selected_node_id", region_query)

    def test_region_detail_hides_legacy_current_selection_column(self):
        region_html = self.source.split("REGION_HTML =", 1)[1].split(
            "# ============================================================\n# 地区详情数据", 1
        )[0]
        self.assertNotIn("<th>当前选择</th>", region_html)
        self.assertNotIn("当前选择节点", region_html)
        self.assertNotIn("item.selected", region_html)
        self.assertNotIn("unselect_region_node", region_html)

        detail_loader = self.source.split("def get_region_detail(group_id):", 1)[1].split(
            "# ============================================================\n# 地区多上游方案管理", 1
        )[0]
        self.assertNotIn("region_selections", detail_loader)
        self.assertNotIn("selected_node_id", detail_loader)

    def test_sidebar_links_target_existing_dashboard_sections(self):
        self.assertIn('href="/?view=regions"', self.source)
        self.assertIn('href="/?view=nodes"', self.source)
        self.assertIn('href="/?view=monitor"', self.source)
        self.assertIn('href="/?view=settings"', self.source)
        self.assertIn('id="region-management"', self.source)
        self.assertIn('id="node-management"', self.source)
        self.assertIn('多协议代理桥接与流量中转管理平台', self.source)
        self.assertIn('多协议上游 · 统一代理入口 · 智能路由与流量管理', self.source)
        self.assertIn('pbh-connection-examples', self.source)
        self.assertIn('color:#d8b4fe', self.source)
        self.assertIn('=== "当前选择节点") card.remove();', self.source)
        self.assertIn('if (!keep.includes(name)) section.remove();', self.source)
        self.assertIn('form[action*="auto-group"]', self.source)

if __name__ == "__main__":
    unittest.main(verbosity=2)
