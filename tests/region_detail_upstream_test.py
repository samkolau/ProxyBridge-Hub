#!/usr/bin/env python3
"""Regression tests for upstream profile data in the region detail view."""
from __future__ import annotations

import importlib.util
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP_DIR = ROOT / "app"
sys.path.insert(0, str(APP_DIR))

_TEMP_ROOT = tempfile.TemporaryDirectory(prefix="proxybridge-region-detail-")
_DATA_DIR = Path(_TEMP_ROOT.name) / "data"
_CONFIG_DIR = Path(_TEMP_ROOT.name) / "config"
_SECRETS_DIR = Path(_TEMP_ROOT.name) / "secrets"
for directory in (_DATA_DIR, _CONFIG_DIR, _SECRETS_DIR):
    directory.mkdir(parents=True, exist_ok=True)

_ENV_KEYS = (
    "MULTIREGION_DATA_DIR",
    "MULTIREGION_CONFIG_DIR",
    "MULTIREGION_SECRETS_DIR",
)
_OLD_ENV = {key: os.environ.get(key) for key in _ENV_KEYS}
os.environ["MULTIREGION_DATA_DIR"] = str(_DATA_DIR)
os.environ["MULTIREGION_CONFIG_DIR"] = str(_CONFIG_DIR)
os.environ["MULTIREGION_SECRETS_DIR"] = str(_SECRETS_DIR)

_SPEC = importlib.util.spec_from_file_location(
    "proxybridge_region_detail_test_app",
    APP_DIR / "web_admin_multiregion_v3_credentials.py",
)
_APP = importlib.util.module_from_spec(_SPEC)
assert _SPEC is not None and _SPEC.loader is not None
_SPEC.loader.exec_module(_APP)

for _key, _value in _OLD_ENV.items():
    if _value is None:
        os.environ.pop(_key, None)
    else:
        os.environ[_key] = _value


class RegionDetailUpstreamProfileTests(unittest.TestCase):
    def setUp(self):
        self.db = Path(_TEMP_ROOT.name) / f"region-detail-{self._testMethodName}.db"
        _APP.DB_PATH = self.db
        from initialize_database import initialize_nodes_db
        initialize_nodes_db(self.db)

        with sqlite3.connect(self.db) as conn:
            conn.execute(
                "INSERT INTO region_groups(name, region_code, created_at) "
                "VALUES('Taiwan Test', 'TW', datetime('now'))"
            )
            self.group_id = conn.execute(
                "SELECT id FROM region_groups WHERE region_code='TW'"
            ).fetchone()[0]
            conn.execute(
                """
                INSERT INTO nodes (
                    fingerprint, name, protocol, server, server_port,
                    outbound_json, exit_ip, region_code, region_name,
                    status, enabled, group_id, created_at, last_seen_at
                ) VALUES (
                    'synthetic-tw-node', 'Synthetic TW node', 'vless',
                    'example.invalid', 443, '{}', '192.0.2.10', 'TW',
                    'Taiwan', 'active', 1, ?, datetime('now'), datetime('now')
                )
                """,
                (self.group_id,),
            )
            self.node_id = conn.execute(
                "SELECT id FROM nodes WHERE fingerprint='synthetic-tw-node'"
            ).fetchone()[0]
            conn.execute(
                """
                INSERT INTO upstream_profiles (
                    profile_key, group_id, name, node_id, enabled,
                    created_at, updated_at
                ) VALUES (
                    'tw-default-test', ?, 'Taiwan upstream', ?, 1,
                    datetime('now'), datetime('now')
                )
                """,
                (self.group_id, self.node_id),
            )

    def test_region_detail_includes_group_id_and_marks_matching_profile_selectable(self):
        detail = _APP.get_region_detail(self.group_id)

        self.assertIsNotNone(detail)
        self.assertEqual(len(detail["upstream_profiles"]), 1)
        profile = detail["upstream_profiles"][0]
        self.assertEqual(profile["group_id"], self.group_id)
        self.assertEqual(profile["node_group_id"], self.group_id)
        self.assertTrue(profile["selectable"])
        self.assertEqual(len(detail["valid_upstream_profiles"]), 1)

    def test_profile_is_not_selectable_when_node_is_not_in_the_region_group(self):
        with sqlite3.connect(self.db) as conn:
            conn.execute(
                "UPDATE nodes SET group_id=NULL WHERE id=?",
                (self.node_id,),
            )

        detail = _APP.get_region_detail(self.group_id)

        self.assertIsNotNone(detail)
        self.assertEqual(len(detail["upstream_profiles"]), 1)
        self.assertFalse(detail["upstream_profiles"][0]["selectable"])
        self.assertEqual(detail["valid_upstream_profiles"], [])


if __name__ == "__main__":
    unittest.main()
