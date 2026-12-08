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
        self.assertLess(
            self.source.index('python3 -m venv "$VENV_PREFLIGHT_DIR/check"'),
            self.source.index('trap rollback ERR INT TERM'),
        )

    def test_failure_and_signals_enter_rollback(self):
        self.assertIn("trap rollback ERR INT TERM", self.source)
        self.assertIn('if [[ -e "$file" || -L "$file" ]]; then rollback_failed=1; fi', self.source)
        self.assertIn('if id multicountry >/dev/null 2>&1; then rollback_failed=1; fi', self.source)
        self.assertIn('if getent group multicountry >/dev/null 2>&1; then rollback_failed=1; fi', self.source)

    def test_no_apache_or_production_service_management(self):
        forbidden = (
            "a2enmod", "a2ensite", "a2dissite", "apache2ctl",
            "certbot", "apache2 reload", "apache2 restart",
        )
        for token in forbidden:
            self.assertNotIn(token, self.source)
        self.assertIsNone(re.search(
            r"(?m)^\s*(?:sudo\s+)?systemctl\s+(?:enable|start|stop|restart|disable)\b",
            self.source,
        ))

    def test_systemd_is_only_reloaded_to_register_units(self):
        commands = re.findall(r"(?m)^\s*systemctl\s+([^\n;&|]+)", self.source)
        self.assertTrue(commands)
        self.assertTrue(all(command.strip() == "daemon-reload" for command in commands))


if __name__ == "__main__":
    unittest.main(verbosity=2)
