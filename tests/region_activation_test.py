#!/usr/bin/env python3
"""Offline tests for one-click region proxy activation orchestration."""
import importlib.util
import json
import os
import subprocess
import sys
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "bin" / "manage_region_gateway.py"
SPEC = importlib.util.spec_from_file_location("manage_region_gateway_test", SOURCE)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class RegionActivationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = self.root / "nodes.db"
        self.config = self.root / "config"
        self.config.mkdir()
        self.gateway_dir = self.root / "gateways"
        self.gateway_dir.mkdir()
        self.secrets = self.root / "secrets"
        self.secrets.mkdir()
        self._old_constants = (MODULE.DB_PATH, MODULE.GATEWAY_DIR, MODULE.CONFIG_DIR, MODULE.DATA_DIR, MODULE.SECRETS_DIR)
        MODULE.DB_PATH = self.db
        MODULE.GATEWAY_DIR = self.gateway_dir
        MODULE.CONFIG_DIR = self.config
        MODULE.DATA_DIR = self.root
        MODULE.SECRETS_DIR = self.secrets

        def local_run_as_app(*args, timeout=180):
            env = os.environ.copy()
            env["MULTIREGION_DATA_DIR"] = str(self.root)
            env["MULTIREGION_CONFIG_DIR"] = str(self.config)
            env["MULTIREGION_SECRETS_DIR"] = str(self.secrets)
            script = Path(__file__).resolve().parents[1] / "app" / "singbox_link_parser_multiregion.py"
            return subprocess.run([sys.executable, str(script), "--db", str(self.db), *map(str, args)],
                                  text=True, capture_output=True, timeout=timeout, env=env, check=False)

        def read_app_json(path, *, missing_ok=False):
            try:
                return json.loads(Path(path).read_text(encoding="utf-8"))
            except FileNotFoundError:
                if missing_ok:
                    return None
                raise

        self.app_patch = patch.object(MODULE, "run_as_app", side_effect=local_run_as_app)
        self.app_patch.start()
        self.reader_patch = patch.object(MODULE, "read_app_json", side_effect=read_app_json)
        self.reader_patch.start()
        with sqlite3.connect(self.db) as conn:
            conn.executescript("""
                CREATE TABLE region_groups(id INTEGER PRIMARY KEY, name TEXT, region_code TEXT, created_at TEXT);
                CREATE TABLE nodes(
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
                    enabled INTEGER NOT NULL DEFAULT 1,
                    group_id INTEGER,
                    checked_at TEXT,
                    last_success_at TEXT,
                    created_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL
                );
                CREATE TABLE region_selections(group_id INTEGER, node_id INTEGER, selected_at TEXT);
                CREATE TABLE proxy_endpoints(
                    id INTEGER PRIMARY KEY, group_id INTEGER, protocol TEXT,
                    listen_host TEXT NOT NULL DEFAULT '127.0.0.1',
                    listen_port INTEGER, enabled INTEGER, internal_enabled INTEGER,
                    internal_port INTEGER, external_enabled INTEGER, external_port INTEGER,
                    updated_at TEXT
                );
                INSERT INTO region_groups VALUES(1, 'Testland', 'AA', datetime('now'));
                INSERT INTO nodes (
                    id, fingerprint, name, protocol, server, server_port, outbound_json,
                    exit_ip, region_code, region_name, status, enabled, group_id,
                    checked_at, last_success_at, created_at, last_seen_at
                ) VALUES (
                    7, 'test-node-7', 'Test node', 'vmess', 'node.example', 443,
                    '{"type":"vmess","server":"node.example","server_port":443}',
                    '203.0.113.7', 'AA', 'Testland', 'active', 1, 1,
                    datetime('now'), datetime('now'), datetime('now'), datetime('now')
                );
                INSERT INTO region_selections VALUES(1, 7, datetime('now'));
                INSERT INTO proxy_endpoints(id,group_id,protocol,listen_port,enabled,internal_enabled,internal_port,external_enabled,external_port,updated_at) VALUES(1, 1, 'socks5', 32100, 1, 1, 32100, 0, 38100, '');
                INSERT INTO proxy_endpoints(id,group_id,protocol,listen_port,enabled,internal_enabled,internal_port,external_enabled,external_port,updated_at) VALUES(2, 1, 'http', 32101, 1, 1, 32101, 0, 38101, '');
            """)

    def tearDown(self):
        self.reader_patch.stop()
        self.app_patch.stop()
        (MODULE.DB_PATH, MODULE.GATEWAY_DIR, MODULE.CONFIG_DIR, MODULE.DATA_DIR, MODULE.SECRETS_DIR) = self._old_constants
        self.temp.cleanup()

    def test_activate_preserves_independent_listener_states_and_starts_shared_core(self):
        calls = []

        def fake_systemctl(*args):
            calls.append(args)
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        def fake_sync_all():
            config = {
                "region_code": "AA",
                "endpoints": [
                    {"listen_host": "172.17.0.1", "listen_port": 32100},
                    {"listen_host": "172.17.0.1", "listen_port": 32101},
                ],
            }
            (self.gateway_dir / "AA.json").write_text(
                json.dumps(config), encoding="utf-8"
            )

        with patch.multiple(
            MODULE,
            migrate_legacy_gateway=lambda: calls.append(("migrate-legacy",)),
            generate_global_config=lambda: calls.append(("generate-config",)),
            run_systemctl=fake_systemctl,
            sync_all=fake_sync_all,
            verify_region_listeners=lambda *args: calls.append(("verify",)),
            firewall_sync_region=lambda region: calls.append(("firewall-sync", region)),
        ):
            MODULE.activate_region("aa")

        with sqlite3.connect(self.db) as conn:
            states = {
                row[0]: (row[1], row[2], row[3])
                for row in conn.execute("""
                    SELECT protocol, internal_enabled, external_enabled, enabled
                    FROM proxy_endpoints
                """)
            }
        self.assertEqual(states, {"socks5": (1, 0, 1), "http": (1, 0, 1)})
        self.assertIn(("migrate-legacy",), calls)
        self.assertIn(("generate-config",), calls)
        self.assertIn(("restart", "multiregion-singbox.service"), calls)
        self.assertIn(("verify",), calls)
        self.assertIn(("firewall-sync", "AA"), calls)

    def test_missing_selected_node_does_not_start_or_migrate_services(self):
        with sqlite3.connect(self.db) as conn:
            conn.execute("DELETE FROM region_selections")
        with patch.object(MODULE, "migrate_legacy_gateway") as migrate:
            with self.assertRaisesRegex(RuntimeError, "尚未添加上游线路"):
                MODULE.activate_region("AA")
            migrate.assert_not_called()

    def test_missing_upstream_profile_has_actionable_error_before_migration(self):
        with sqlite3.connect(self.db) as conn:
            conn.execute("""
                CREATE TABLE upstream_profiles (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    profile_key TEXT NOT NULL UNIQUE,
                    group_id INTEGER NOT NULL,
                    name TEXT NOT NULL,
                    node_id INTEGER NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(group_id, name),
                    FOREIGN KEY(group_id) REFERENCES region_groups(id) ON DELETE CASCADE,
                    FOREIGN KEY(node_id) REFERENCES nodes(id) ON DELETE CASCADE
                )
            """)
            conn.execute("DELETE FROM region_selections")
        with patch.object(MODULE, "migrate_legacy_gateway") as migrate:
            with self.assertRaisesRegex(RuntimeError, "尚未添加上游线路"):
                MODULE.activate_region("AA")
            migrate.assert_not_called()

    def test_disabled_upstream_profiles_are_reported_before_migration(self):
        with sqlite3.connect(self.db) as conn:
            conn.execute("""
                CREATE TABLE upstream_profiles (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    profile_key TEXT NOT NULL UNIQUE,
                    group_id INTEGER NOT NULL,
                    name TEXT NOT NULL,
                    node_id INTEGER NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(group_id, name),
                    FOREIGN KEY(group_id) REFERENCES region_groups(id) ON DELETE CASCADE,
                    FOREIGN KEY(node_id) REFERENCES nodes(id) ON DELETE CASCADE
                )
            """)
            conn.execute("DELETE FROM region_selections")
            conn.execute(
                "INSERT INTO upstream_profiles (id, profile_key, group_id, name, node_id, enabled, created_at, updated_at) VALUES(1, 'up-1', 1, '上游1', 7, 0, datetime('now'), datetime('now'))"
            )
        with patch.object(MODULE, "migrate_legacy_gateway") as migrate:
            with self.assertRaisesRegex(RuntimeError, "没有启用的上游"):
                MODULE.activate_region("AA")
            migrate.assert_not_called()


if __name__ == "__main__":
    unittest.main()
