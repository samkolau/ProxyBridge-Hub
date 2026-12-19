#!/usr/bin/env python3
"""Offline end-to-end smoke test using reserved example domains/IP addresses only."""
from __future__ import annotations
import importlib.util
import json
import os
from pathlib import Path
from types import SimpleNamespace
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app"


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def run(args, env):
    result = subprocess.run(args, cwd=APP, env=env, text=True, capture_output=True, timeout=30)
    if result.returncode:
        raise RuntimeError(f"Command failed: {args}\n{result.stdout}\n{result.stderr}")
    return result.stdout.strip()


def main():
    with tempfile.TemporaryDirectory(prefix="multiregion-smoke-") as tmp:
        root = Path(tmp)
        data, config = root / "data", root / "config"
        data.mkdir(); config.mkdir()
        db = data / "nodes.db"
        account_db = data / "account-gateway.db"
        nodes_file = data / "nodes.txt"
        (config / "endpoint-port-settings.json").write_text(json.dumps({"start_port": 32000}), encoding="utf-8")
        nodes_file.write_text(
            "# Synthetic only; reserved example.invalid domain\n"
            "vless://11111111-1111-4111-8111-111111111111@example.invalid:443?encryption=none&security=tls&sni=example.invalid&type=tcp#TEST-TH-VLESS\n"
            "vmess://eyJhZGQiOiJleGFtcGxlLmludmFsaWQiLCJwb3J0IjoiNDQzIiwiaWQiOiIyMjIyMjIyMi0yMjIyLTQyMjItODIyMi0yMjIyMjIyMjIyMjIiLCJhaWQiOiIwIiwibmV0Ijoid3MiLCJ0eXBlIjoibm9uZSIsImhvc3QiOiJleGFtcGxlLmludmFsaWQiLCJwYXRoIjoiL3Rlc3QiLCJ0bHMiOiJ0bHMifQ==#TEST-TW-VMESS\n"
            "hy2://fake-password@example.invalid:443?sni=example.invalid#TEST-JP-HY2\n",
            encoding="utf-8",
        )
        env = os.environ.copy()
        env["MULTIREGION_DATA_DIR"] = str(data)
        env["MULTIREGION_CONFIG_DIR"] = str(config)
        parser = APP / "singbox_link_parser_multiregion.py"

        # Regression: parser default generated artifacts must live in writable config/,
        # never in the read-only application source directory.
        parser_source = parser.read_text(encoding="utf-8")
        assert 'default=CONFIG_DIR / "sing-box-region-entrypoints.json"' in parser_source
        assert 'default=CONFIG_DIR / "gateway-endpoints.json"' in parser_source
        web_source = (APP / "web_admin_multiregion_v3_credentials.py").read_text(encoding="utf-8")
        assert 'import_dir = DATA_DIR / "tmp"' in web_source
        assert 'dir=str(import_dir)' in web_source
        assert 'dir=str(SCRIPT_DIR)' not in web_source

        out = run([sys.executable, str(parser), "--db", str(db), "import", "--input", str(nodes_file), "--no-detect"], env)
        assert "新增 3 条" in out, out

        # Re-importing an identical failed node must keep its database ID and
        # enqueue it for recheck instead of silently treating it as a no-op.
        with sqlite3.connect(db) as conn:
            conn.execute("UPDATE nodes SET status='failed',exit_ip=NULL,region_code=NULL,region_name=NULL WHERE id=1")
            conn.execute("UPDATE nodes SET status='active',exit_ip='198.51.100.20',region_code='TW',region_name='Taiwan' WHERE id=2")
            conn.execute("UPDATE nodes SET status='active',exit_ip='192.0.2.30',region_code='JP',region_name='Japan' WHERE id=3")
            conn.commit()
        duplicate_out = run([
            sys.executable, str(parser), "--db", str(db), "import",
            "--input", str(nodes_file), "--no-detect"
        ], env)
        assert "新增 0 条" in duplicate_out, duplicate_out
        assert "已存在/重复 3 条" in duplicate_out, duplicate_out
        assert "需要重新检测 1 条" in duplicate_out, duplicate_out
        with sqlite3.connect(db) as conn:
            assert conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0] == 3

        # New share-link schemes: HTTP, SOCKS5, TUIC and AnyTLS.
        extra_links = data / "extra-nodes.txt"
        extra_links.write_text(
            "http://web-user:web-pass@example.invalid:8080#TEST-HTTP\n"
            "socks5://socks-user:socks-pass@example.invalid:1080#TEST-SOCKS\n"
            "tuic://33333333-3333-4333-8333-333333333333:tuic-pass@example.invalid:443?sni=example.invalid#TEST-TUIC\n"
            "anytls://anytls-pass@example.invalid:443?sni=example.invalid#TEST-ANYTLS\n",
            encoding="utf-8",
        )
        share_out = run([
            sys.executable, str(parser), "--db", str(db), "import",
            "--input", str(extra_links), "--no-detect"
        ], env)
        assert "新增 4 条" in share_out, share_out
        with sqlite3.connect(db) as conn:
            share_types = {
                row[0] for row in conn.execute(
                    "SELECT protocol FROM nodes WHERE id BETWEEN 4 AND 7"
                )
            }
        assert share_types == {"http", "socks", "tuic", "anytls"}, share_types

        # Native sing-box JSON: import the nine supported proxy outbounds,
        # preserve protocol-specific fields, and skip functional outbounds individually.
        native_json = data / "sing-box-native.json"
        native_json.write_text(json.dumps({
            "log": {"level": "warn"},
            "outbounds": [
                {"type": "vless", "tag": "native-vless", "server": "vless.example.invalid", "server_port": 443, "uuid": "11111111-1111-4111-8111-111111111111", "tls": {"enabled": True, "server_name": "vless.example.invalid", "reality": {"enabled": True, "public_key": "test-public-key", "short_id": "abcd"}}},
                {"type": "vmess", "tag": "native-vmess", "server": "vmess.example.invalid", "server_port": 443, "uuid": "22222222-2222-4222-8222-222222222222", "security": "auto", "alter_id": 0},
                {"type": "trojan", "tag": "native-trojan", "server": "trojan.example.invalid", "server_port": 443, "password": "trojan-pass", "tls": {"enabled": True, "server_name": "trojan.example.invalid"}},
                {"type": "shadowsocks", "tag": "native-ss", "server": "ss.example.invalid", "server_port": 8388, "method": "2022-blake3-aes-128-gcm", "password": "ss-pass"},
                {"type": "hysteria2", "tag": "native-hy2", "server": "hy2.example.invalid", "server_port": 443, "password": "hy2-pass", "tls": {"enabled": True}},
                {"type": "http", "tag": "native-http", "server": "http.example.invalid", "server_port": 8080, "username": "user", "password": "pass", "tls": {"enabled": True, "server_name": "http.example.invalid"}},
                {"type": "socks", "tag": "native-socks", "server": "socks.example.invalid", "server_port": 1080, "version": "5", "username": "user", "password": "pass"},
                {"type": "tuic", "tag": "native-tuic", "server": "tuic.example.invalid", "server_port": 443, "uuid": "33333333-3333-4333-8333-333333333333", "password": "tuic-pass", "tls": {"enabled": True, "alpn": ["h3"]}, "congestion_control": "bbr", "udp_relay_mode": "native"},
                {"type": "anytls", "tag": "native-anytls", "server": "anytls.example.invalid", "server_port": 443, "password": "anytls-pass", "tls": {"enabled": True, "server_name": "anytls.example.invalid"}},
                {"type": "direct", "tag": "native-direct"}
            ]
        }, ensure_ascii=False), encoding="utf-8")
        native_out = run([
            sys.executable, str(parser), "--db", str(db), "import-json",
            "--input", str(native_json), "--no-detect"
        ], env)
        assert "新增 9 条" in native_out, native_out
        assert "不导入此 outbound 类型：direct" in native_out, native_out
        with sqlite3.connect(db) as conn:
            assert conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0] == 16
            saved_vless = json.loads(conn.execute(
                "SELECT outbound_json FROM nodes WHERE name='native-vless'"
            ).fetchone()[0])
            saved_tuic = json.loads(conn.execute(
                "SELECT outbound_json FROM nodes WHERE name='native-tuic'"
            ).fetchone()[0])
            saved_anytls = json.loads(conn.execute(
                "SELECT outbound_json FROM nodes WHERE name='native-anytls'"
            ).fetchone()[0])
        assert saved_vless["tls"]["reality"]["public_key"] == "test-public-key"
        assert saved_tuic["congestion_control"] == "bbr"
        assert saved_tuic["tls"]["alpn"] == ["h3"]
        assert saved_anytls["tls"]["server_name"] == "anytls.example.invalid"

        with sqlite3.connect(db) as conn:
            conn.execute("INSERT INTO region_groups(name,region_code,created_at) VALUES('Synthetic Thailand','TH',datetime('now'))")
            conn.execute("INSERT INTO region_groups(name,region_code,created_at) VALUES('Synthetic USA','US',datetime('now'))")
            conn.execute("INSERT INTO region_groups(name,region_code,created_at) VALUES('Synthetic Taiwan','TW',datetime('now'))")
            conn.execute("INSERT INTO region_groups(name,region_code,created_at) VALUES('Synthetic Japan','JP',datetime('now'))")
            gids = {
                row[1]: row[0]
                for row in conn.execute("SELECT id,region_code FROM region_groups")
            }
            conn.execute("UPDATE nodes SET exit_ip='203.0.113.10',region_code='TH',region_name='Thailand',status='active',group_id=? WHERE id=1", (gids["TH"],))
            conn.execute("UPDATE nodes SET exit_ip='198.51.100.20',region_code='TW',region_name='Taiwan',status='active',group_id=? WHERE id=2", (gids["TW"],))
            conn.execute("UPDATE nodes SET exit_ip='192.0.2.30',region_code='JP',region_name='Japan',status='active',group_id=? WHERE id=3", (gids["JP"],))
            conn.commit()

        run([sys.executable, str(parser), "--db", str(db), "node", "select", "--id", "1"], env)
        run([sys.executable, str(parser), "--db", str(db), "node", "select", "--id", "2"], env)
        run([sys.executable, str(parser), "--db", str(db), "node", "select", "--id", "3"], env)
        # Two independent upstream profiles may intentionally select the same source node.
        with sqlite3.connect(db) as conn:
            jp_group = conn.execute(
                "SELECT id FROM region_groups WHERE region_code='JP'"
            ).fetchone()[0]
            conn.execute("""
                INSERT INTO upstream_profiles
                    (profile_key,group_id,name,node_id,enabled,created_at,updated_at)
                VALUES ('jp-upstream-2',?,'上游2',3,1,datetime('now'),datetime('now'))
            """, (jp_group,))
            conn.commit()

        run([sys.executable, str(parser), "--db", str(db), "endpoint", "init"], env)
        for region in ("JP", "TW"):
            for protocol in ("socks5", "http"):
                run([sys.executable, str(parser), "--db", str(db), "endpoint", "disable",
                     "--region", region, "--protocol", protocol], env)
        with sqlite3.connect(db) as conn:
            us_ports = conn.execute("SELECT protocol, listen_port FROM proxy_endpoints WHERE group_id=(SELECT id FROM region_groups WHERE region_code='US') ORDER BY protocol").fetchall()
            th_ports = conn.execute("SELECT protocol, listen_port FROM proxy_endpoints WHERE group_id=(SELECT id FROM region_groups WHERE region_code='TH') ORDER BY protocol").fetchall()
        assert {int(row[1]) for row in us_ports} == {32000, 32001}, us_ports
        # Regions outside the built-in port map must receive two unique
        # ports automatically; no manual port entry is needed in the UI.
        assert len(th_ports) == 2 and all(row[1] for row in th_ports), th_ports
        assert len({int(row[1]) for row in th_ports}) == 2, th_ports
        socks_port, http_port = free_port(), free_port()
        run([sys.executable, str(parser), "--db", str(db), "endpoint", "set", "--region", "TH", "--protocol", "socks5", "--port", str(socks_port)], env)
        run([sys.executable, str(parser), "--db", str(db), "endpoint", "set", "--region", "TH", "--protocol", "http", "--port", str(http_port)], env)
        run([sys.executable, str(parser), "--db", str(db), "endpoint", "enable", "--region", "TH", "--protocol", "socks5"], env)
        run([sys.executable, str(parser), "--db", str(db), "endpoint", "enable", "--region", "TH", "--protocol", "http"], env)
        run([sys.executable, str(parser), "--db", str(db), "endpoint", "enable", "--region", "TH", "--protocol", "socks5", "--mode", "public"], env)

        # The root gateway helper delegates all nodes.db reads/writes to this
        # application-owned CLI; verify its snapshot/rollback contract.
        endpoint_rows = json.loads(run([
            sys.executable, str(parser), "--db", str(db), "gateway-db", "list-endpoints"
        ], env))
        assert any(row["region_code"] == "TH" for row in endpoint_rows)
        with sqlite3.connect(db) as conn:
            old_internal_port = conn.execute("""
                SELECT internal_port FROM proxy_endpoints
                WHERE group_id=(SELECT id FROM region_groups WHERE region_code='TH')
                  AND protocol='socks5'
            """).fetchone()[0]
        changed_port = free_port()
        snapshot_text = run([
            sys.executable, str(parser), "--db", str(db), "gateway-db",
            "endpoint-apply", "TH", "socks5", "internal", "set", str(changed_port)
        ], env)
        snapshot = json.loads(snapshot_text)
        with sqlite3.connect(db) as conn:
            assert conn.execute("""
                SELECT internal_port FROM proxy_endpoints
                WHERE group_id=(SELECT id FROM region_groups WHERE region_code='TH')
                  AND protocol='socks5'
            """).fetchone()[0] == changed_port
        run([
            sys.executable, str(parser), "--db", str(db), "gateway-db",
            "endpoint-rollback", json.dumps(snapshot, separators=(",", ":"))
        ], env)
        with sqlite3.connect(db) as conn:
            assert conn.execute("""
                SELECT internal_port FROM proxy_endpoints
                WHERE group_id=(SELECT id FROM region_groups WHERE region_code='TH')
                  AND protocol='socks5'
            """).fetchone()[0] == old_internal_port
        with sqlite3.connect(db) as conn:
            us_ranges = conn.execute("""
                SELECT internal_port, external_port
                FROM proxy_endpoints
                WHERE group_id=(SELECT id FROM region_groups WHERE region_code='US')
                ORDER BY protocol
            """).fetchall()
            th_listener_state = conn.execute("""
                SELECT internal_enabled, external_enabled
                FROM proxy_endpoints
                WHERE group_id=(SELECT id FROM region_groups WHERE region_code='TH')
                  AND protocol='socks5'
            """).fetchone()
        assert all(int(external) - int(internal) == 601 for internal, external in us_ranges), us_ranges
        assert all(32000 <= int(internal) <= 32599 for internal, _ in us_ranges), us_ranges
        assert all(32601 <= int(external) <= 33200 for _, external in us_ranges), us_ranges
        assert th_listener_state == (1, 1), th_listener_state

        region_codes = json.loads(run([
            sys.executable, str(parser), "--db", str(db), "gateway-db", "list-regions"
        ], env))
        assert {"TH", "US", "TW", "JP"}.issubset(set(region_codes))
        with sqlite3.connect(db) as conn:
            original_mode_rows = conn.execute("""
                SELECT id, enabled, internal_enabled, external_enabled, listen_host
                FROM proxy_endpoints ORDER BY id
            """).fetchall()
        mode_snapshot = json.loads(run([
            sys.executable, str(parser), "--db", str(db), "gateway-db",
            "access-mode-apply", "public"
        ], env))
        with sqlite3.connect(db) as conn:
            public_rows = conn.execute("""
                SELECT id, enabled, internal_enabled, external_enabled
                FROM proxy_endpoints ORDER BY id
            """).fetchall()
        assert all(row[2] == 0 for row in public_rows)
        run([
            sys.executable, str(parser), "--db", str(db), "gateway-db",
            "access-mode-rollback", json.dumps(mode_snapshot, separators=(",", ":"))
        ], env)
        with sqlite3.connect(db) as conn:
            restored_mode_rows = conn.execute("""
                SELECT id, enabled, internal_enabled, external_enabled, listen_host
                FROM proxy_endpoints ORDER BY id
            """).fetchall()
        assert restored_mode_rows == original_mode_rows

        singbox_config = config / "sing-box-region-entrypoints.json"
        gateway_config = config / "gateway-endpoints.json"
        run([sys.executable, str(parser), "--db", str(db), "entrypoints",
             "--output", str(singbox_config), "--report", str(config / "report.json"),
             "--credentials", str(root / "secrets.txt"), "--gateway-config", str(gateway_config),
             "--internal-port-start", "24000", "--api-port", "29090", "--listen", "127.0.0.1"], env)
        sb = json.loads(singbox_config.read_text(encoding="utf-8"))
        gwc = json.loads(gateway_config.read_text(encoding="utf-8"))
        assert sb["inbounds"][0]["listen"] == "127.0.0.1"
        assert len(gwc["endpoints"]) == 3
        th_socks_modes = {
            ep["access_mode"]: ep for ep in gwc["endpoints"]
            if ep["region_code"] == "TH" and ep["protocol"] == "socks5"
        }
        assert set(th_socks_modes) == {"internal", "public"}, th_socks_modes
        assert th_socks_modes["internal"]["listen_host"] == "127.0.0.1"
        assert th_socks_modes["public"]["listen_host"] == "127.0.0.1"
        assert set(gwc["upstreams"]) == {"TH", "TW", "JP"}
        assert len(sb["inbounds"]) == 4
        jp_profiles = gwc["upstreams"]["JP"]["profiles"]
        assert len(jp_profiles) == 2, jp_profiles
        assert {item["node_id"] for item in jp_profiles.values()} == {3}
        assert len({item["port"] for item in jp_profiles.values()}) == 2
        first_internal_ports = {
            item["tag"]: item["listen_port"] for item in sb["inbounds"]
        }
        first_upstreams = gwc["upstreams"]
        run([sys.executable, str(parser), "--db", str(db), "entrypoints",
             "--output", str(singbox_config), "--report", str(config / "report.json"),
             "--credentials", str(root / "secrets.txt"), "--gateway-config", str(gateway_config),
             "--internal-port-start", "24000", "--api-port", "29090", "--listen", "127.0.0.1"], env)
        sb_again = json.loads(singbox_config.read_text(encoding="utf-8"))
        gwc_again = json.loads(gateway_config.read_text(encoding="utf-8"))
        assert gwc_again["upstreams"] == first_upstreams
        assert {item["tag"]: item["listen_port"] for item in sb_again["inbounds"]} == first_internal_ports

        spec = importlib.util.spec_from_file_location("gateway_module", APP / "account_gateway_multiregion.py")
        gateway_module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gateway_module)
        gateway_module.init_db(account_db)
        gateway_module.add_account(account_db, "TH", "socks5", "smoke-user", "fake-password-123", "synthetic test")
        gateway_module.add_account(
            account_db, "JP", "socks5", "jp-profile-user", "fake-password-456",
            "synthetic profile test", upstream_profile_key="jp-upstream-2",
        )
        assert gateway_module.verify_account(account_db, "TH", "socks5", "smoke-user", "fake-password-123")
        jp_account = gateway_module.verify_account(account_db, "JP", "socks5", "jp-profile-user", "fake-password-456")
        assert jp_account and jp_account["upstream_profile_key"] == "jp-upstream-2"
        resolver = gateway_module.Gateway(SimpleNamespace(
            region="JP", db=str(account_db), config=str(gateway_config)
        ))
        selected_upstream = resolver.upstream_for(jp_account)
        assert selected_upstream["profile_name"] == "上游2"
        assert selected_upstream["node_id"] == 3
        assert not gateway_module.verify_account(account_db, "TH", "socks5", "smoke-user", "wrong-password")

        # Run the actual gateway listener using a second temporary config with loopback binds.
        runtime_config = json.loads(gateway_config.read_text(encoding="utf-8"))
        runtime_config["endpoints"] = [
            {**ep, "listen_host": "127.0.0.1"} for ep in runtime_config["endpoints"]
        ]
        runtime_config["endpoints"] = [
            ep for ep in runtime_config["endpoints"]
            if ep["region_code"] == "TH" and ep.get("access_mode") == "internal"
        ]
        runtime_config["upstreams"] = {"TH": runtime_config["upstreams"]["TH"]}
        runtime_gateway = config / "gateway-loopback.json"
        runtime_gateway.write_text(json.dumps(runtime_config), encoding="utf-8")
        proc = subprocess.Popen([sys.executable, str(APP / "account_gateway_multiregion.py"),
                                 "--db", str(account_db), "serve", "--region", "TH", "--config", str(runtime_gateway)],
                                cwd=APP, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            ready = set()
            for _ in range(50):
                if proc.poll() is not None:
                    raise RuntimeError("gateway process exited before listeners were ready")
                for port in (socks_port, http_port):
                    if port not in ready:
                        try:
                            with socket.create_connection(("127.0.0.1", port), timeout=.15):
                                ready.add(port)
                        except OSError:
                            pass
                if len(ready) == 2:
                    break
                time.sleep(.1)
            assert ready == {socks_port, http_port}, f"gateway listeners not ready: {ready}"
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill(); proc.wait()

        print("PASS: share-link import supports seven proxy protocols (no live network probe)")
        print("PASS: native sing-box JSON imports nine proxy outbounds, preserves protocol fields and skips functional outbounds")
        print("PASS: re-importing an identical failed node queues the existing row without creating a duplicate")
        print("PASS: Web upload temp files and generated config defaults target writable data/config directories")
        print("PASS: synthetic region classification and manual node selection")
        print("PASS: SOCKS5/HTTP endpoint initialization, independent port ranges and simultaneous internal/public listeners")
        print("PASS: sing-box and gateway config generation; private sing-box bind")
        print("PASS: multiple upstream profiles can share one original node while receiving distinct private inbounds")
        print("PASS: account-level upstream binding selects the requested profile")
        print("PASS: account DB, password hash verification and wrong-password rejection")
        print("PASS: gateway process starts and binds both local test ports")

        # Pure-function tests for the new per-region gateway controller.
        manager_path = ROOT / "bin" / "manage_region_gateway.py"
        manager_source = manager_path.read_text(encoding="utf-8")
        access_helper_source = (ROOT / "bin" / "set_proxy_access_mode.py").read_text(encoding="utf-8")
        gateway_unit_source = (ROOT / "systemd" / "multiregion-gateway@.service").read_text(encoding="utf-8")
        installer_source = (ROOT / "install.sh").read_text(encoding="utf-8")
        assert "sqlite3" not in manager_source, "root helper must not import or access SQLite"
        assert "def refresh_region(region: str)" in manager_source, "targeted region refresh command missing"
        assert 'refresh.add_argument("region")' in manager_source, "targeted refresh CLI argument missing"
        assert 'elif args.command == "refresh-region":' in manager_source, "targeted refresh CLI dispatch missing"
        assert "sync_region(code)" in manager_source, "targeted refresh must sync only the changed region"
        upgrade_source = (ROOT / "scripts" / "upgrade_region_gateway.sh").read_text(encoding="utf-8")
        assert '$HELPER refresh-region [A-Z][A-Z]' in upgrade_source, "upgrade must authorize targeted refresh command"
        assert 'refresh-region [A-Z][A-Z]' in upgrade_source, "targeted refresh sudoers rule missing"
        assert "sqlite3" not in access_helper_source, "access-mode helper must not import or access SQLite"
        assert 'GATEWAY_DIR = Path("/var/lib/multiregion-proxy/gateways")' in manager_source
        assert "ReadWritePaths=/opt/multiregion-proxy/data /opt/multiregion-proxy/logs" in gateway_unit_source
        assert "ReadOnlyPaths=/var/lib/multiregion-proxy/gateways" in gateway_unit_source
        assert "/var/lib/multiregion-proxy/gateways/%i.json" in gateway_unit_source
        assert "runuser -u multiregion -- env" in installer_source
        assert 'install -d -o root -g multiregion -m 0750 "$PREFIX/bin"' in installer_source
        assert "chown -R multiregion:multiregion \\\n  \"$PREFIX/app\" \"$PREFIX/data\" \"$PREFIX/config\" \"$PREFIX/secrets\" \"$PREFIX/logs\"" in installer_source
        bridge_helper_spec = importlib.util.spec_from_file_location("docker_bridge_helper", APP / "docker_bridge.py")
        bridge_helper = importlib.util.module_from_spec(bridge_helper_spec)
        bridge_helper_spec.loader.exec_module(bridge_helper)
        assert bridge_helper.select_bridge_address(
            [{"ifname": "br-test", "addr_info": [{"family": "inet", "local": "172.18.0.1"}]}],
            {"br-test": 1},
        ) == "172.18.0.1"
        try:
            bridge_helper.select_bridge_address(
                [
                    {"ifname": "br-a", "addr_info": [{"family": "inet", "local": "172.18.0.1"}]},
                    {"ifname": "br-b", "addr_info": [{"family": "inet", "local": "172.19.0.1"}]},
                ],
                {"br-a": 2, "br-b": 1},
            )
        except RuntimeError:
            pass
        else:
            raise AssertionError("ambiguous active Docker bridges were not rejected")

        manager_spec = importlib.util.spec_from_file_location("region_gateway_manager", manager_path)
        manager = importlib.util.module_from_spec(manager_spec)
        manager_spec.loader.exec_module(manager)
        manager.detect_internal_host = lambda: "172.18.0.1"
        assert "172.17.0.1" not in manager_source
        assert manager.hosts_overlap("0.0.0.0", "172.17.0.1")
        assert manager.hosts_overlap("127.0.0.1", "127.0.0.1")
        assert not manager.hosts_overlap("127.0.0.1", "172.17.0.1")
        region_cfg = manager.build_region_config(
            "JP",
            {"upstreams": {"JP": {"host": "127.0.0.1", "port": 24002, "username": "u", "password": "p"}}},
            [{"region_code": "JP", "protocol": "socks5", "enabled": 0, "listen_port": 21003}],
            "internal",
        )
        assert region_cfg["endpoints"] == []
        assert set(region_cfg["upstreams"]) == {"JP"}
        dual_region_cfg = manager.build_region_config(
            "JP",
            {"upstreams": {"JP": {"host": "127.0.0.1", "port": 24002, "username": "u", "password": "p"}}},
            [{
                "region_code": "JP", "protocol": "socks5",
                "internal_enabled": 1, "internal_port": 51003,
                "external_enabled": 1, "external_port": 57003,
            }],
            "internal",
        )
        assert {ep["access_mode"] for ep in dual_region_cfg["endpoints"]} == {"internal", "public"}
        assert {ep["listen_host"] for ep in dual_region_cfg["endpoints"]} == {"172.18.0.1", "0.0.0.0"}
        try:
            manager.validate_endpoint_conflicts([{
                "region_code": "JP", "protocol": "socks5",
                "internal_enabled": 1, "internal_port": 51003,
                "external_enabled": 1, "external_port": 51003,
            }])
        except ValueError:
            pass
        else:
            raise AssertionError("internal/public wildcard port collision was not detected")
        try:
            manager.validate_endpoint_conflicts([
                {"region_code": "JP", "protocol": "socks5", "enabled": 1, "listen_port": 23000},
                {"region_code": "TH", "protocol": "http", "enabled": 1, "listen_port": 23000},
            ], "0.0.0.0")
        except ValueError:
            pass
        else:
            raise AssertionError("wildcard TCP port conflict was not detected")
        assert all(x["listen"] == "127.0.0.1" for x in sb["inbounds"])
        print("PASS: each selected region receives a private sing-box upstream even when its external endpoints are disabled")
        print("PASS: region gateway configs isolate one region's endpoints and upstream")
        print("PASS: wildcard/identical TCP bind conflicts are detected; disjoint addresses are allowed")
        print("NOTE: Web UI runtime is separately dependent on Flask/Gunicorn packages.")


if __name__ == "__main__":
    main()
