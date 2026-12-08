#!/usr/bin/env python3
"""Regression guards for retrying existing nodes after sing-box becomes available."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PARSER = ROOT / "app" / "singbox_link_parser_multicountry.py"
WEB = ROOT / "app" / "web_admin_multicountry_v3_credentials.py"


class NodeRecheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.parser = PARSER.read_text(encoding="utf-8")
        cls.web = WEB.read_text(encoding="utf-8")

    def test_cli_supports_bulk_retry_of_existing_nodes(self):
        self.assertIn('node_sub.add_parser(\n        "check-pending"', self.parser)
        self.assertIn("def check_pending_nodes(args):", self.parser)
        self.assertIn("WHERE status != 'active'", self.parser)

    def test_failed_detection_keeps_node_record(self):
        self.assertIn("已保留节点", self.parser)
        self.assertNotIn('"DELETE FROM nodes WHERE id=?"', self.parser)

    def test_dashboard_has_bulk_retry_action(self):
        self.assertIn('url_for(\'check_pending_nodes_web\')', self.web)
        self.assertIn("def check_pending_nodes_web():", self.web)
        self.assertIn("start_pending_node_check_job()", self.web)

    def test_unclassified_rows_have_single_retry_action(self):
        self.assertIn("def check_unclassified_node(node_id):", self.web)
        self.assertIn("url_for('check_unclassified_node', node_id=item.id)", self.web)


if __name__ == "__main__":
    unittest.main(verbosity=2)
