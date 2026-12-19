#!/usr/bin/env python3
"""Offline tests for automatic, per-entry iptables firewall management."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
import manage_region_gateway as manager


class FirewallManagerTests(unittest.TestCase):
    def test_detects_quoted_and_unquoted_project_comments(self):
        self.assertTrue(manager.is_project_iptables_rule(
            '-A MULTIREGION-PROXY -p tcp -m comment --comment "MRP:CA:http:internal:30415" -j ACCEPT'
        ))
        self.assertTrue(manager.is_project_iptables_rule(
            '-A MULTIREGION-PROXY -p tcp -m comment --comment MRP:US:socks5:internal:30400 -j ACCEPT'
        ))
        self.assertFalse(manager.is_project_iptables_rule(
            '-A MULTIREGION-PROXY -p tcp --dport 22 -j ACCEPT'
        ))
        self.assertFalse(manager.is_project_iptables_rule(
            '-A MULTIREGION-PROXY -p tcp -m comment --comment "OTHER:rule" -j ACCEPT'
        ))

    def setUp(self):
        self.rows = [
            {"region_code": "JP", "protocol": "socks5", "internal_enabled": 1,
             "internal_port": 30414, "external_enabled": 1, "external_port": 31015},
            {"region_code": "JP", "protocol": "http", "internal_enabled": 1,
             "internal_port": 30415, "external_enabled": 0, "external_port": 31016},
            {"region_code": "TH", "protocol": "socks5", "internal_enabled": 0,
             "internal_port": 30416, "external_enabled": 1, "external_port": 31017},
        ]
        self.network = {
            "interface": "br-ff96605548c3",
            "address": "172.18.0.1",
            "network": "172.18.0.0/16",
        }

    def test_builds_separate_internal_and_external_rules(self):
        with patch.object(manager, "detect_internal_network", return_value=self.network):
            rules = manager.build_firewall_rules(self.rows, {"JP"})
        self.assertEqual(len(rules), 3)
        internal = rules[0]
        self.assertEqual(internal[internal.index("-i") + 1], "br-ff96605548c3")
        self.assertEqual(internal[internal.index("-s") + 1], "172.18.0.0/16")
        self.assertEqual(internal[internal.index("-d") + 1], "172.18.0.1")
        self.assertEqual(internal[internal.index("--dport") + 1], "30414")
        external = next(rule for rule in rules if "MRP:JP:socks5:external:31015" in rule)
        self.assertNotIn("-i", external)
        self.assertNotIn("-s", external)
        self.assertEqual(external[external.index("--dport") + 1], "31015")
        self.assertIn("MRP:JP:socks5:external:31015", external)

    def test_inactive_region_has_no_rules(self):
        with patch.object(manager, "detect_internal_network") as detect:
            self.assertEqual(manager.build_firewall_rules(self.rows, set()), [])
            detect.assert_not_called()

    def test_internal_disabled_does_not_open_internal_port(self):
        rows = [dict(self.rows[0], internal_enabled=0)]
        rules = manager.build_firewall_rules(rows, {"JP"})
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0][rules[0].index("--dport") + 1], "31015")

    def test_sync_creates_private_chain_and_only_active_regions(self):
        chain = set()
        input_jump = False
        calls = []

        def fake_iptables(*args):
            nonlocal input_jump, chain
            calls.append(args)
            if args[:2] == ("-N", manager.FIREWALL_CHAIN):
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            if args[:2] == ("-S", manager.FIREWALL_CHAIN):
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            if args[:2] == ("-C", "INPUT"):
                return SimpleNamespace(returncode=0 if input_jump else 1, stdout="", stderr="")
            if args[:2] == ("-D", "INPUT"):
                input_jump = False
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            if args[:3] == ("-I", "INPUT", "1"):
                input_jump = True
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            if args[:2] == ("-F", manager.FIREWALL_CHAIN):
                chain.clear()
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            if args[:2] == ("-A", manager.FIREWALL_CHAIN):
                chain.add(tuple(args[2:]))
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            if args[:2] == ("-C", manager.FIREWALL_CHAIN):
                return SimpleNamespace(returncode=0 if tuple(args[2:]) in chain else 1, stdout="", stderr="")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        def fake_systemctl(*args):
            code = args[-1].split("@")[-1].split(".")[0]
            return SimpleNamespace(returncode=0 if code == "JP" else 3, stdout="", stderr="")

        with patch.object(manager, "_ufw_checked", return_value=SimpleNamespace(returncode=0, stdout="Status: inactive", stderr="")), \
             patch.object(manager, "load_endpoint_rows", return_value=self.rows), \
             patch.object(manager, "run_systemctl", side_effect=fake_systemctl), \
             patch.object(manager, "run_iptables", side_effect=fake_iptables), \
             patch.object(manager, "detect_internal_network", return_value=self.network):
            manager.sync_firewall()

        self.assertTrue(input_jump)
        self.assertEqual(len(chain), 3)
        self.assertTrue(any("--dport" in rule and rule[rule.index("--dport") + 1] == "30414" for rule in chain))
        self.assertFalse(any("--dport" in rule and rule[rule.index("--dport") + 1] == "31017" for rule in chain))
        self.assertIn(("-I", "INPUT", "1", "-j", manager.FIREWALL_CHAIN), calls)

    def test_remove_region_preserves_other_active_regions(self):
        # The exclusion is applied before service-state checks; the helper can
        # therefore clean a stopping region without touching other regions.
        rows = self.rows
        added = []
        def fake_iptables(*args):
            if args[:2] == ("-C", "INPUT"):
                return SimpleNamespace(returncode=1, stdout="", stderr="")
            if args[:2] == ("-A", manager.FIREWALL_CHAIN):
                added.append(args[2:])
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        with patch.object(manager, "_ufw_checked", return_value=SimpleNamespace(returncode=0, stdout="Status: inactive", stderr="")), \
             patch.object(manager, "load_endpoint_rows", return_value=rows), \
             patch.object(manager, "run_systemctl", return_value=SimpleNamespace(returncode=0, stdout="", stderr="")), \
             patch.object(manager, "run_iptables", side_effect=fake_iptables), \
             patch.object(manager, "detect_internal_network", return_value=self.network):
            manager.firewall_remove_region("JP")
        self.assertFalse(any(
            "MRP:JP:" in " ".join(rule) for rule in added
        ))
        self.assertTrue(any(
            "MRP:TH:" in " ".join(rule) for rule in added
        ))

    def test_ufw_rules_are_reconciled_only_by_project_comment(self):
        calls = []
        def fake(*args):
            calls.append(args)
            if args == ("status", "numbered"):
                return SimpleNamespace(returncode=0, stdout=(
                    "Status: active\n[ 1] 22/tcp ALLOW IN Anywhere\n"
                    "[ 2] 30414/tcp ALLOW IN Anywhere # MRP:JP:socks5:internal:30414\n"
                    "[ 3] 80/tcp ALLOW IN Anywhere\n"
                ), stderr="")
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        rule = ["-i", "br-test", "-s", "172.18.0.0/16", "-d", "172.18.0.1",
                "-p", "tcp", "--dport", "30414", "-m", "comment",
                "--comment", "MRP:JP:socks5:internal:30414", "-j", "ACCEPT"]
        with patch.object(manager, "_ufw_checked", side_effect=fake):
            manager._sync_ufw_rules([rule])
        self.assertIn(("--force", "delete", "2"), calls)
        self.assertTrue(any(call[:3] == ("allow", "in", "on") for call in calls))
        self.assertFalse(any(call == ("--force", "delete", "1") for call in calls))

    def test_firewall_config_validates_independent_backends(self):
        with patch.object(manager, "FIREWALL_CONFIG") as path:
            path.exists.return_value = True
            path.lstat.return_value = SimpleNamespace(st_mode=0o100640, st_uid=0)
            path.read_text.return_value = '{"internal":"none","external":"manual"}'
            self.assertEqual(manager.load_firewall_config(),
                             {"internal": "none", "external": "manual"})

    def test_unknown_backend_fails_closed(self):
        with patch.object(manager, "FIREWALL_CONFIG") as path:
            path.exists.return_value = True
            path.lstat.return_value = SimpleNamespace(st_mode=0o100640, st_uid=0)
            path.read_text.return_value = '{"internal":"automatic","external":"manual"}'
            with self.assertRaises(RuntimeError):
                manager.load_firewall_config()


if __name__ == "__main__":
    unittest.main(verbosity=2)
