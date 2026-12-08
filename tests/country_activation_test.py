#!/usr/bin/env python3
"""Offline tests for one-click country proxy activation orchestration."""
import importlib.util
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "bin" / "manage_country_gateway.py"
SPEC = importlib.util.spec_from_file_location("manage_country_gateway_test", SOURCE)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class CountryActivationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = self.root / "nodes.db"
        self.gateway_dir = self.root / "gateways"
        self.gateway_dir.mkdir()
        with sqlite3.connect(self.db) as conn:
            conn.executescript("""
                CREATE TABLE country_groups(id INTEGER PRIMARY KEY, name TEXT, country_code TEXT);
                CREATE TABLE nodes(id INTEGER PRIMARY KEY, status TEXT, enabled INTEGER,
                                   exit_ip TEXT, country_code TEXT);
                CREATE TABLE country_selections(group_id INTEGER, node_id INTEGER);
                CREATE TABLE proxy_endpoints(
                    id INTEGER PRIMARY KEY, group_id INTEGER, protocol TEXT,
                    listen_port INTEGER, enabled INTEGER, internal_enabled INTEGER,
                    internal_port INTEGER, external_enabled INTEGER, external_port INTEGER,
                    updated_at TEXT
                );
                INSERT INTO country_groups VALUES(1, 'Testland', 'AA');
                INSERT INTO nodes VALUES(7, 'active', 1, '203.0.113.7', 'AA');
                INSERT INTO country_selections VALUES(1, 7);
                INSERT INTO proxy_endpoints VALUES(1, 1, 'socks5', 32100, 1, 1, 32100, 0, 38100, '');
                INSERT INTO proxy_endpoints VALUES(2, 1, 'http', 32101, 1, 1, 32101, 0, 38101, '');
            """)

    def tearDown(self):
        self.temp.cleanup()

    def test_activate_preserves_independent_listener_states_and_starts_shared_core(self):
        calls = []

        def fake_systemctl(*args):
            calls.append(args)
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        def fake_sync_all():
            config = {
                "country_code": "AA",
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
            DB_PATH=self.db,
            GATEWAY_DIR=self.gateway_dir,
            migrate_legacy_gateway=lambda: calls.append(("migrate-legacy",)),
            checked_app=lambda *args, **kwargs: "endpoint init OK",
            generate_global_config=lambda: calls.append(("generate-config",)),
            run_systemctl=fake_systemctl,
            sync_all=fake_sync_all,
            verify_country_listeners=lambda *args: calls.append(("verify",)),
        ):
            MODULE.activate_country("aa")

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
        self.assertIn(("restart", "multicountry-singbox.service"), calls)
        self.assertIn(("verify",), calls)

    def test_missing_selected_node_does_not_start_or_migrate_services(self):
        with sqlite3.connect(self.db) as conn:
            conn.execute("DELETE FROM country_selections")
        with patch.multiple(MODULE, DB_PATH=self.db), patch.object(
            MODULE, "migrate_legacy_gateway"
        ) as migrate:
            with self.assertRaisesRegex(RuntimeError, "尚未选择"):
                MODULE.activate_country("AA")
            migrate.assert_not_called()


if __name__ == "__main__":
    unittest.main()
