#!/usr/bin/env python3
"""Static guard tests for the first-install-only installer safety contract."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "install.sh"


class InstallerSafetyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = INSTALLER.read_text(encoding="utf-8")

    def test_installer_refuses_existing_application_and_system_targets(self):
        self.assertIn('if [[ -e "$PREFIX" || -L "$PREFIX" ]]; then', self.source)
        self.assertIn('if [[ -e "$target" || -L "$target" ]]; then', self.source)

    def test_venv_and_decimal_port_preflight_happen_before_install_changes(self):
        self.assertIn('python3 -m venv "$VENV_PREFLIGHT_DIR/check"', self.source)
        self.assertIn('PROXY_START_PORT=$((10#$PROXY_START_PORT))', self.source)
        self.assertIn('ADMIN_PORT=$((10#$ADMIN_PORT))', self.source)
        self.assertIn('python3 - "$PROXY_START_PORT" "$EXTERNAL_PROXY_START_PORT" "$ADMIN_PORT" "$PORT_RANGE_SIZE" <<\'PY\'', self.source)
        self.assertIn("PORT_RANGE_SIZE=600", self.source)
        self.assertIn("PROXY_START_PORT > 64936", self.source)
        self.assertIn("内部代理入口起始端口必须在 1024-64936", self.source)
        self.assertIn("EXTERNAL_PROXY_START_PORT > 64936", self.source)
        self.assertIn("range(start, start + range_size)", self.source)
        self.assertIn("不能重叠", self.source)
        self.assertNotIn("PORT_GAP < 5000", self.source)
        self.assertIn('-e "s/__ADMIN_PORT__/$ADMIN_PORT/g"', self.source)
        self.assertIn('-e "s/__ADMIN_BIND__/$ADMIN_BIND/g"', self.source)
        self.assertIn('-e "s/__ADMIN_HTTPS__/$ADMIN_HTTPS/g"', self.source)
        self.assertIn('-e "s/__TRUST_PROXY_HEADERS__/$ADMIN_TRUST_PROXY/g"', self.source)
        self.assertLess(
            self.source.index('python3 -m venv "$VENV_PREFLIGHT_DIR/check"'),
            self.source.index("trap rollback EXIT"),
        )
        self.assertLess(
            self.source.index("trap rollback EXIT"),
            self.source.index("groupadd --system multiregion"),
        )

    def test_admin_port_and_bind_address_are_installation_configurable(self):
        service = (ROOT / "systemd" / "proxy-admin.service").read_text(encoding="utf-8")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        readme_en = (ROOT / "README.en.md").read_text(encoding="utf-8")
        self.assertIn("__ADMIN_PORT__", service)
        self.assertIn("__ADMIN_BIND__", service)
        self.assertNotIn("127.0.0.1:5000", service)
        self.assertIn("默认值：30400", self.source)
        self.assertIn("默认值：内部起始端口 + 601", self.source)
        self.assertIn("默认值：50100", self.source)
        self.assertIn('sock.bind(("0.0.0.0", admin_port))', self.source)
        self.assertIn("不能与内部或外部代理入口端口范围重叠", self.source)
        self.assertIn("安装时可以修改", readme)
        self.assertIn("installation-selected bind address and port", readme_en)
        self.assertNotIn("ssh -L 5000:127.0.0.1:5000", readme)
        self.assertNotIn("ssh -L 5000:127.0.0.1:5000", readme_en)
        self.assertIn("admin_access_setup.py", self.source)

    def test_failure_and_signals_enter_rollback(self):
        self.assertIn("trap rollback EXIT", self.source)
        self.assertIn("trap 'exit 130' INT", self.source)
        self.assertIn("trap 'exit 143' TERM", self.source)
        self.assertIn("trap - EXIT", self.source)
        self.assertIn("trap '' INT TERM", self.source)
        self.assertIn("trap - EXIT INT TERM", self.source)
        self.assertIn('if [[ -e "$file" || -L "$file" ]]; then rollback_failed=1; fi', self.source)
        self.assertIn('if id multiregion >/dev/null 2>&1; then rollback_failed=1; fi', self.source)
        self.assertIn('if getent group multiregion >/dev/null 2>&1; then rollback_failed=1; fi', self.source)

    def test_installer_only_starts_its_own_admin_service(self):
        forbidden = ("a2dissite", "apache2 restart", "nginx restart", "caddy restart")
        for token in forbidden:
            self.assertNotIn(token, self.source)
        service_commands = re.findall(
            r"(?m)^\s*systemctl\s+(enable(?:\s+--now)?|start|stop|restart|disable(?:\s+--now)?)\s+([^\s]+)",
            self.source,
        )
        self.assertTrue(service_commands)
        self.assertTrue(all(unit == "multiregion-proxy-admin.service" for _, unit in service_commands))

    def test_geoip_prefers_latest_release_and_validates_bundled_fallback(self):
        self.assertIn("releases/latest/download/GeoLite2-Country.mmdb", self.source)
        self.assertIn("raw.githubusercontent.com/P3TERX/GeoLite.mmdb/download/GeoLite2-Country.mmdb", self.source)
        self.assertIn('GEOIP_BUNDLED="$ROOT/data/GeoLite2-Country.mmdb"', self.source)
        self.assertIn("maxminddb.open_database(sys.argv[1])", self.source)
        self.assertIn('install -o multiregion -g multiregion -m 0640 "$GEOIP_STAGE_FILE" "$GEOIP_TARGET"', self.source)
        self.assertLess(self.source.index("releases/latest/download/GeoLite2-Country.mmdb"), self.source.index('if [[ -z "$GEOIP_SOURCE" ]]'))

    def test_singbox_is_installed_and_validated_during_first_setup(self):
        self.assertIn("https://api.github.com/repos/SagerNet/sing-box/releases/latest", self.source)
        self.assertIn('SINGBOX_ARCHIVE="sing-box-${SINGBOX_VERSION}-linux-${SINGBOX_ARCH}.tar.gz"', self.source)
        self.assertIn('install -o root -g multiregion -m 0755 "$SINGBOX_STAGE/extracted/sing-box" "$PREFIX/bin/sing-box"', self.source)
        self.assertIn('runuser -u multiregion -- "$PREFIX/bin/sing-box" version', self.source)
        self.assertIn('SINGBOX_STAGE=""', self.source)

    def test_region_gateway_is_ordered_after_singbox_without_stop_propagation(self):
        service = (ROOT / "systemd" / "multiregion-gateway@.service").read_text(encoding="utf-8")
        self.assertIn("Wants=network-online.target multiregion-singbox.service", service)
        self.assertNotIn("Requisite=multiregion-singbox.service", service)
        self.assertIn("After=network-online.target multiregion-singbox.service docker.service", service)
        self.assertIn("firewall-sync-region %i", service)
        self.assertIn("firewall-remove-region %i", service)
        self.assertNotIn("Requires=multiregion-singbox.service", service)
        self.assertNotIn("BindsTo=multiregion-singbox.service", service)

    def test_admin_sudo_policy_is_narrow_and_helpers_are_root_owned(self):
        service = (ROOT / "systemd" / "proxy-admin.service").read_text(encoding="utf-8")
        self.assertIn("NoNewPrivileges=false", service)
        self.assertIn("sudoers permits only fixed, root-owned control helpers", service)
        self.assertIn('install -o root -g root -m 0755 "$ROOT/bin/set_proxy_access_mode.py" "$HELPER"', self.source)
        self.assertIn('install -o root -g root -m 0755 "$ROOT/bin/manage_region_gateway.py" "$GATEWAY_HELPER"', self.source)
        self.assertIn('chmod 0440 "$SUDOERS_FILE"', self.source)
        self.assertIn('visudo -cf "$SUDOERS_FILE" >/dev/null', self.source)
        policy_lines = [line for line in self.source.splitlines() if line.startswith("multiregion ALL=(root) NOPASSWD:")]
        self.assertEqual(len(policy_lines), 2)
        self.assertIn("multiregion ALL=(root) NOPASSWD: $HELPER internal, $HELPER public", policy_lines)
        self.assertIn("multiregion ALL=(root) NOPASSWD: $GATEWAY_HELPER", policy_lines)
        self.assertFalse(any("*" in line for line in policy_lines))
        self.assertEqual(len(policy_lines), len(set(policy_lines)))

    def test_admin_service_is_started_after_access_configuration(self):
        self.assertIn('systemctl enable --now multiregion-proxy-admin.service', self.source)
        self.assertLess(self.source.index('python3 "$ROOT/bin/admin_access_setup.py"'), self.source.index('systemctl enable --now multiregion-proxy-admin.service'))
        self.assertIn('ADMIN_SERVICE_STARTED=1', self.source)

    def test_admin_unit_waits_for_http_readiness(self):
        service = (ROOT / "systemd" / "proxy-admin.service").read_text(encoding="utf-8")
        self.assertIn("ExecStartPost=", service)
        self.assertIn("/healthz", service)
        self.assertIn('echo "然后打开：http://127.0.0.1:$ADMIN_PORT/"', self.source)
        self.assertIn('ssh -N -L $ADMIN_PORT:127.0.0.1:$ADMIN_PORT', self.source)

    def test_systemd_reload_and_admin_start_are_explicit(self):
        commands = re.findall(r"(?m)^\s*systemctl\s+([^\n;&|]+)", self.source)
        self.assertIn("daemon-reload", [command.strip() for command in commands])
        self.assertIn("enable --now multiregion-proxy-admin.service", [command.strip() for command in commands])


class RegionGatewayUpgradeScriptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = (ROOT / "scripts" / "upgrade_region_gateway.sh").read_text(encoding="utf-8")

    def test_upgrade_fetches_from_this_repository_main(self):
        self.assertIn('REPO="samkolau/ProxyBridge-Hub"', self.source)
        self.assertIn('BRANCH="main"', self.source)
        self.assertNotIn("samkolau/multiregion-proxy-source", self.source)
        self.assertNotIn('BRANCH="solution-b"', self.source)

    def test_upgrade_installs_bridge_module_with_admin_owned_permissions(self):
        self.assertIn('"app/docker_bridge.py"', self.source)
        self.assertIn('"$PREFIX/app/docker_bridge.py"', self.source)
        self.assertIn('MODES=("0640" "0640" "0640" "0755" "0644")', self.source)
        self.assertIn('"$REGION_GATEWAY_UNIT"', self.source)
        self.assertIn('for name in ("0.new", "1.new", "2.new", "3.new"):', self.source)

    def test_upgrade_rolls_back_a_newly_created_module(self):
        self.assertIn('if [[ -f "$BACKUP/${i}.bak" ]]; then', self.source)
        self.assertIn('rm -f "${DESTS[$i]}"', self.source)

    def test_upgrade_does_not_assume_a_fixed_admin_port_or_restart_other_services(self):
        self.assertNotIn("18443/healthz", self.source)
        self.assertIn('systemctl restart "$ADMIN_SERVICE"', self.source)
        self.assertNotRegex(self.source, r"(?m)^\s*systemctl\s+(?:start|stop|restart)\s+multiregion-singbox\.service")
        self.assertIn("systemctl daemon-reload", self.source)
        self.assertNotIn("apache2", self.source)


class NodeCheckLiveLogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app_source = (ROOT / "app" / "web_admin_multiregion_v3_credentials.py").read_text(encoding="utf-8")

    def test_check_history_api_reports_log_and_running_task_without_cache(self):
        self.assertIn('@app.route("/api/nodes/check-history")', self.app_source)
        self.assertIn('"history": history', self.app_source)
        self.assertIn('"running": running', self.app_source)
        self.assertIn('"pid": pid if running else None', self.app_source)
        self.assertIn('response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"', self.app_source)

    def test_add_nodes_page_polls_and_auto_scrolls_live_check_output(self):
        self.assertIn('id="check-history-output"', self.app_source)
        self.assertIn('id="check-task-status"', self.app_source)
        self.assertIn('fetch(historyUrl', self.app_source)
        self.assertIn('window.setInterval(refreshCheckHistory, 1200)', self.app_source)
        self.assertIn('output.scrollTop = output.scrollHeight', self.app_source)
        self.assertIn("url_for('node_check_history_api')|tojson", self.app_source)



class NodeAutoGroupingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.parser_source = (ROOT / "app" / "singbox_link_parser_multiregion.py").read_text(encoding="utf-8")
        cls.app_source = (ROOT / "app" / "web_admin_multiregion_v3_credentials.py").read_text(encoding="utf-8")

    def test_batch_rechecks_run_auto_group_after_detection(self):
        pending = self.parser_source.split("def check_pending_nodes(args):", 1)[1].split("def check_all_nodes(args):", 1)[0]
        all_nodes = self.parser_source.split("def check_all_nodes(args):", 1)[1].split("def move_node(args):", 1)[0]
        self.assertIn('auto_group_nodes(argparse.Namespace(db=args.db))', pending)
        self.assertIn('auto_group_nodes(argparse.Namespace(db=args.db))', all_nodes)
        self.assertIn("检测后自动归类", pending)
        self.assertIn("检测后自动归类", all_nodes)

    def test_auto_group_creates_groups_and_corrects_wrong_existing_group(self):
        self.assertIn("INSERT OR IGNORE INTO region_groups", self.parser_source)
        self.assertIn("n.group_id IS NULL OR n.group_id != g.id", self.parser_source)
        self.assertIn("group_id != ?", self.parser_source)

    def test_add_nodes_page_has_one_click_auto_group_button(self):
        self.assertIn('action="{{ url_for(\'auto_group_nodes_web\') }}"', self.app_source)
        self.assertIn('name="return_to" value="add_nodes"', self.app_source)
        self.assertIn("一键归类成功节点", self.app_source)
        self.assertIn('request.form.get("return_to") == "add_nodes"', self.app_source)


class ProxyConnectionExamplesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app_source = (ROOT / "app" / "web_admin_multiregion_v3_credentials.py").read_text(encoding="utf-8")

    def test_examples_show_independent_internal_and_external_ports(self):
        self.assertIn('endpoint.get("internal_enabled")', self.app_source)
        self.assertIn('endpoint.get("external_enabled")', self.app_source)
        self.assertIn('_internal_proxy_host()', self.app_source)
        self.assertIn('_public_proxy_host()', self.app_source)
        self.assertIn('内部和外部入口可以独立运行', self.app_source)

    def test_region_account_examples_poll_for_access_mode_changes(self):
        self.assertIn('@app.route("/api/region/<int:group_id>/proxy-examples")', self.app_source)
        self.assertIn('id="proxy-connection-examples"', self.app_source)
        self.assertIn('window.setInterval(refreshExamples, 2000)', self.app_source)
        self.assertIn('proxy_examples_api=url_for("region_proxy_examples_api"', self.app_source)

    def test_newly_shown_credentials_use_the_current_access_mode_host(self):
        uri_builder = self.app_source.split("def _build_proxy_uris(", 1)[1].split("def _build_proxy_uri(", 1)[0]
        self.assertIn('@{internal_host}:', uri_builder)
        self.assertIn('internal_host = _internal_proxy_host()', uri_builder)
        self.assertIn('_public_proxy_host()', uri_builder)
        legacy_builder = self.app_source.split("def _build_proxy_uri(", 1)[1].split("@app.route", 1)[0]
        self.assertIn('mode = _read_access_mode()', legacy_builder)


class RegionGroupingDashboardLayoutTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app_source = (ROOT / "app" / "web_admin_multiregion_v3_credentials.py").read_text(encoding="utf-8")

    def test_region_distribution_and_management_share_one_section(self):
        self.assertEqual(self.app_source.count('<h2>地区分类管理与节点分布</h2>'), 1)
        self.assertNotIn('<h2>地区/分类与节点分布</h2>', self.app_source)
        self.assertNotIn('<h2>地区分类管理</h2>', self.app_source)

    def test_merged_region_table_keeps_distribution_details_and_delete_action(self):
        self.assertIn("<th>节点总数</th>", self.app_source)
        self.assertIn("<th>可用节点</th>", self.app_source)
        self.assertNotIn("<th>当前选择节点</th>", self.app_source)
        self.assertIn("url_for('web_delete_region_group', group_id=item.id)", self.app_source)
        self.assertIn("批量创建地区分类并归类成功节点", self.app_source)
        self.assertIn("id=\"add-region-form\"", self.app_source)


class PortRangeAndProtocolDocumentationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.parser_source = (ROOT / "app" / "singbox_link_parser_multiregion.py").read_text(encoding="utf-8")
        cls.readme = (ROOT / "README.md").read_text(encoding="utf-8")
        cls.readme_en = (ROOT / "README.en.md").read_text(encoding="utf-8")

    def test_default_ranges_reserve_600_non_overlapping_ports(self):
        self.assertIn("DEFAULT_INTERNAL_START_PORT = 30400", self.parser_source)
        self.assertIn("DEFAULT_EXTERNAL_START_PORT = 31001", self.parser_source)
        self.assertIn("PORT_RANGE_SIZE = 600", self.parser_source)
        self.assertIn("internal_start + PORT_RANGE_SIZE + 1", self.parser_source)
        self.assertIn("internal_end < external_start or external_end < internal_start", self.parser_source)
        self.assertIn("while internal_next <= internal_start + PORT_RANGE_SIZE - 1", self.parser_source)
        self.assertIn("while external_next <= external_start + PORT_RANGE_SIZE - 1", self.parser_source)

    def test_readmes_document_supported_import_schemes(self):
        for protocol in ("VLESS", "VMess", "Trojan", "Shadowsocks", "Hysteria 2", "HTTP/HTTPS", "SOCKS/SOCKS5", "TUIC", "AnyTLS"):
            self.assertIn(protocol, self.readme)
            self.assertIn(protocol, self.readme_en)
        for port_text in ("30400", "30999", "31001", "31600", "600"):
            self.assertIn(port_text, self.readme)
            self.assertIn(port_text, self.readme_en)


if __name__ == "__main__":
    unittest.main(verbosity=2)
