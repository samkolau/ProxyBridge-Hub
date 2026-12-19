#!/usr/bin/env python3
"""Static regression tests for shared sing-box / per-region gateway dependencies."""
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class RegionGatewaySystemdDependencyTest(unittest.TestCase):
    def test_gateway_starts_after_singbox_without_stop_propagation(self):
        unit = (ROOT / "systemd" / "multiregion-gateway@.service").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            "Wants=network-online.target multiregion-singbox.service", unit
        )
        self.assertNotIn("Requisite=multiregion-singbox.service", unit)
        self.assertIn(
            "After=network-online.target multiregion-singbox.service", unit
        )
        self.assertNotIn("Requires=multiregion-singbox.service", unit)
        self.assertNotIn("BindsTo=multiregion-singbox.service", unit)

    def test_upgrade_reloads_unit_without_restarting_proxy_services(self):
        script = (ROOT / "scripts" / "upgrade_region_gateway.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            '"systemd/multiregion-gateway@.service"', script
        )
        self.assertIn(
            'REGION_GATEWAY_UNIT="/etc/systemd/system/multiregion-gateway@.service"',
            script,
        )
        self.assertIn("systemctl daemon-reload", script)
        self.assertIn('systemctl restart "$ADMIN_SERVICE"', script)
        self.assertNotIn('systemctl restart "multiregion-gateway@', script)
        self.assertNotIn('systemctl restart multiregion-singbox.service', script)


if __name__ == "__main__":
    unittest.main()
