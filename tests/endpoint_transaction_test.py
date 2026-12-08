#!/usr/bin/env python3
"""Focused offline tests for country endpoint transaction and compensation."""
from __future__ import annotations

import json
import os
import subprocess
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import socket
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
import manage_country_gateway as manager


class EndpointTransactionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="country-endpoint-tx-")
        self.root = Path(self.tmp.name)
        self.db = self.root / "nodes.db"
        self.config = self.root / "config"
        self.gateways = self.config / "gateways"
        self.mode_file = self.root / "access-mode.json"
        self.config.mkdir()
        self.gateways.mkdir()
        self.mode_file.write_text('{"mode":"public"}', encoding="utf-8")
        self.used_ports = set()
        self.old_port = self.free_port()
        self.new_port = self.free_port()
        self._old_constants = (
            manager.DB_PATH, manager.AGGREGATE_CONFIG, manager.GATEWAY_DIR,
            manager.MODE_FILE, manager.CONFIG_DIR, manager.DATA_DIR, manager.SECRETS_DIR,
        )
        manager.DB_PATH = self.db
        manager.AGGREGATE_CONFIG = self.config / "gateway-endpoints.json"
        manager.GATEWAY_DIR = self.gateways
        manager.MODE_FILE = self.mode_file
        manager.CONFIG_DIR = self.config
        manager.DATA_DIR = self.root
        manager.SECRETS_DIR = self.root / "secrets"
        manager.SECRETS_DIR.mkdir()

        def local_run_as_app(*args, timeout=180):
            env = os.environ.copy()
            env["MULTICOUNTRY_DATA_DIR"] = str(self.root)
            env["MULTICOUNTRY_CONFIG_DIR"] = str(self.config)
            env["MULTICOUNTRY_SECRETS_DIR"] = str(manager.SECRETS_DIR)
            return subprocess.run(
                [sys.executable, str(ROOT / "app" / "singbox_link_parser_multicountry.py"),
                 "--db", str(self.db), *map(str, args)],
                text=True, capture_output=True, timeout=timeout, env=env, check=False,
            )

        def read_app_json(path, *, missing_ok=False):
            try:
                return json.loads(Path(path).read_text(encoding="utf-8"))
            except FileNotFoundError:
                if missing_ok:
                    return None
                raise

        self.app_patch = patch.object(manager, "run_as_app", side_effect=local_run_as_app)
        self.app_patch.start()
        self.reader_patch = patch.object(manager, "read_app_json", side_effect=read_app_json)
        self.reader_patch.start()

        with sqlite3.connect(self.db) as conn:
            conn.executescript("""
                CREATE TABLE country_groups (
                    id INTEGER PRIMARY KEY,
                    country_code TEXT NOT NULL
                );
                CREATE TABLE proxy_endpoints (
                    id INTEGER PRIMARY KEY,
                    group_id INTEGER NOT NULL,
                    protocol TEXT NOT NULL,
                    enabled INTEGER NOT NULL,
                    listen_host TEXT NOT NULL,
                    listen_port INTEGER,
                    internal_enabled INTEGER NOT NULL DEFAULT 0,
                    internal_port INTEGER,
                    external_enabled INTEGER NOT NULL DEFAULT 0,
                    external_port INTEGER,
                    updated_at TEXT
                );
                INSERT INTO country_groups(id,country_code) VALUES
                    (1,'JP'), (2,'TH');
            """)
            conn.executemany("""
                INSERT INTO proxy_endpoints
                    (id,group_id,protocol,enabled,listen_host,listen_port,
                     internal_enabled,internal_port,external_enabled,external_port,updated_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP)
            """, [
                (1, 1, "socks5", 1, "172.17.0.1", self.old_port, 1, self.old_port, 0, self.free_port()),
                (2, 1, "http", 0, "172.17.0.1", self.free_port(), 0, self.free_port(), 0, self.free_port()),
                (3, 2, "socks5", 0, "172.17.0.1", self.free_port(), 0, self.free_port(), 0, self.free_port()),
            ])

        self.aggregate = {
            "upstreams": {
                "JP": {"host": "127.0.0.1", "port": 24001, "username": "u", "password": "p"},
                "TH": {"host": "127.0.0.1", "port": 24002, "username": "u", "password": "p"},
            }
        }
        manager.AGGREGATE_CONFIG.write_text(
            json.dumps(self.aggregate), encoding="utf-8"
        )
        old_rows = manager.load_endpoint_rows()
        old_config = manager.build_country_config("JP", self.aggregate, old_rows, "public")
        self.country_file = self.gateways / "JP.json"
        self.country_file.write_text(
            json.dumps(old_config, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

        self.states = {"JP_active": True, "JP_enabled": True, "singbox": True}
        self.systemctl_calls = []
        self.fail_first_restart = False
        self.fail_all_restarts = False
        self.restart_count = 0

        def fake_systemctl(*args):
            self.systemctl_calls.append(args)
            op = args[0]
            unit = args[-1]
            if op == "is-active":
                if unit == "multicountry-account-gateway.service":
                    return SimpleNamespace(returncode=3, stdout="", stderr="")
                if unit == "multicountry-singbox.service":
                    return SimpleNamespace(returncode=0 if self.states["singbox"] else 3, stdout="", stderr="")
                if unit == "multicountry-gateway@JP.service":
                    return SimpleNamespace(returncode=0 if self.states["JP_active"] else 3, stdout="", stderr="")
                return SimpleNamespace(returncode=3, stdout="", stderr="")
            if op == "is-enabled":
                if unit == "multicountry-gateway@JP.service":
                    return SimpleNamespace(returncode=0 if self.states["JP_enabled"] else 1, stdout="", stderr="")
                return SimpleNamespace(returncode=1, stdout="", stderr="")
            if op == "restart":
                if self.fail_all_restarts:
                    self.restart_count += 1
                    return SimpleNamespace(returncode=1, stdout="", stderr="simulated persistent restart failure")
                if self.fail_first_restart and self.restart_count == 0:
                    self.restart_count += 1
                    return SimpleNamespace(returncode=1, stdout="", stderr="simulated restart failure")
                self.restart_count += 1
                self.states["JP_active"] = True
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            if op == "start":
                self.states["JP_active"] = True
            elif op == "stop":
                self.states["JP_active"] = False
            elif op == "enable":
                self.states["JP_enabled"] = True
            elif op == "disable":
                self.states["JP_enabled"] = False
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        self.systemctl_patch = patch.object(manager, "run_systemctl", side_effect=fake_systemctl)
        self.systemctl_patch.start()
        self.atomic_patch = patch.object(
            manager, "atomic_json",
            side_effect=lambda path, value: Path(path).write_text(
                json.dumps(value, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            ),
        )
        self.atomic_patch.start()
        self.verify_patch = patch.object(manager, "verify_country_listeners", return_value=None)
        self.verify_patch.start()

    def tearDown(self):
        self.verify_patch.stop()
        self.atomic_patch.stop()
        self.systemctl_patch.stop()
        self.reader_patch.stop()
        self.app_patch.stop()
        (manager.DB_PATH, manager.AGGREGATE_CONFIG, manager.GATEWAY_DIR,
         manager.MODE_FILE, manager.CONFIG_DIR, manager.DATA_DIR, manager.SECRETS_DIR) = self._old_constants
        self.tmp.cleanup()

    def free_port(self):
        for _ in range(20):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            if port not in self.used_ports:
                self.used_ports.add(port)
                return port
        raise RuntimeError("unable to allocate a unique local test port")

    def endpoint(self):
        with sqlite3.connect(self.db) as conn:
            return conn.execute(
                "SELECT enabled,listen_port FROM proxy_endpoints WHERE id=1"
            ).fetchone()

    def test_success_updates_database_and_only_restarts_target_country(self):
        manager.apply_endpoint_transaction("JP", "socks5", "set", self.new_port)
        self.assertEqual(self.endpoint(), (1, self.new_port))
        self.assertEqual(
            sum(1 for call in self.systemctl_calls
                if call[:2] == ("restart", "multicountry-gateway@JP.service")),
            1,
        )
        self.assertFalse(any(
            "multicountry-singbox.service" in call and call[0] in ("restart", "stop", "start")
            for call in self.systemctl_calls
        ))
        self.assertFalse(any(
            "multicountry-gateway@TH.service" in call
            for call in self.systemctl_calls
        ))

    def test_disabling_last_endpoint_stops_only_country_gateway(self):
        manager.apply_endpoint_transaction("JP", "socks5", "disable")
        self.assertEqual(self.endpoint(), (0, self.old_port))
        self.assertFalse(self.states["JP_active"])
        self.assertFalse(self.states["JP_enabled"])
        country_config = json.loads(self.country_file.read_text(encoding="utf-8"))
        self.assertEqual(country_config["endpoints"], [])
        self.assertIn("JP", country_config["upstreams"])
        self.assertFalse(any(
            "multicountry-singbox.service" in call and call[0] in ("restart", "stop", "start")
            for call in self.systemctl_calls
        ))

    def test_restart_failure_restores_database_and_country_config(self):
        original_config = self.country_file.read_bytes()
        self.fail_first_restart = True
        with self.assertRaisesRegex(RuntimeError, "数据库、国家配置和该国服务状态已恢复"):
            manager.apply_endpoint_transaction("JP", "socks5", "set", self.new_port)
        self.assertEqual(self.endpoint(), (1, self.old_port))
        self.assertEqual(self.country_file.read_bytes(), original_config)
        self.assertTrue(self.states["JP_active"])

    def test_failed_compensation_is_reported_as_unconfirmed(self):
        original_config = self.country_file.read_bytes()
        self.fail_all_restarts = True
        with self.assertRaisesRegex(RuntimeError, "回滚未能完全确认"):
            manager.apply_endpoint_transaction("JP", "socks5", "set", self.new_port)
        self.assertEqual(self.endpoint(), (1, self.old_port))
        self.assertEqual(self.country_file.read_bytes(), original_config)

    def test_wildcard_port_conflict_is_rejected_before_database_commit(self):
        with sqlite3.connect(self.db) as conn:
            conn.execute(
                "UPDATE proxy_endpoints SET enabled=1,internal_enabled=1,internal_port=?,listen_port=? WHERE id=3",
                (self.new_port, self.new_port),
            )
        with self.assertRaisesRegex(RuntimeError, "端口冲突"):
            manager.apply_endpoint_transaction("JP", "socks5", "set", self.new_port)
        self.assertEqual(self.endpoint(), (1, self.old_port))

    def test_existing_port_is_probed_when_gateway_is_stopped(self):
        self.states["JP_active"] = False
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as occupied:
            occupied.bind(("0.0.0.0", self.old_port))
            occupied.listen(1)
            with self.assertRaisesRegex(RuntimeError, "无法绑定"):
                manager.apply_endpoint_transaction("JP", "socks5", "set", self.old_port)
        self.assertEqual(self.endpoint(), (1, self.old_port))


    def test_os_listener_conflict_is_rejected_before_database_commit(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as occupied:
            occupied.bind(("0.0.0.0", self.new_port))
            occupied.listen(1)
            with self.assertRaisesRegex(RuntimeError, "无法绑定"):
                manager.apply_endpoint_transaction("JP", "socks5", "set", self.new_port)
        self.assertEqual(self.endpoint(), (1, self.old_port))


if __name__ == "__main__":
    unittest.main(verbosity=2)
