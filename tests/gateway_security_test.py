#!/usr/bin/env python3
"""Offline security and resource-limit tests for the account gateway."""
import asyncio
import importlib.util
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "app" / "account_gateway_multiregion.py"
SPEC = importlib.util.spec_from_file_location("account_gateway_security_test", SOURCE)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class DummyWriter:
    def __init__(self, ip="192.0.2.10"):
        self.ip = ip
        self.data = bytearray()
        self.closed = False

    def get_extra_info(self, name):
        return (self.ip, 12345) if name == "peername" else None

    def write(self, data):
        self.data.extend(data)

    async def drain(self):
        return None

    def close(self):
        self.closed = True

    async def wait_closed(self):
        return None

    def is_closing(self):
        return self.closed


class StallingReader:
    def __init__(self):
        self.parts = [b"\x05\x01", b"\x02", b"\x01"]
        self.never = asyncio.Event()

    async def readexactly(self, size):
        if self.parts:
            value = self.parts.pop(0)
            assert len(value) == size
            return value
        await self.never.wait()
        return b""


class GatewaySecurityTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.gateway = MODULE.Gateway(SimpleNamespace(
            region="JP",
            db=str(Path(self.temp.name) / "accounts.db"),
            config=None,
        ))

    def tearDown(self):
        self.temp.cleanup()

    async def test_socks_authentication_has_a_total_timeout(self):
        reader = StallingReader()
        writer = DummyWriter()
        with patch.object(MODULE, "SOCKS_AUTH_TIMEOUT", 0.02):
            with self.assertRaises(asyncio.TimeoutError):
                await self.gateway.authenticate_socks(reader, writer, "JP")

    async def test_password_hashing_runs_in_a_worker_thread(self):
        main_thread = threading.get_ident()
        with patch.object(
            MODULE, "verify_account",
            side_effect=lambda *args: {"id": 7} if threading.get_ident() != main_thread else None,
        ):
            account = await self.gateway.verify_client_account(
                DummyWriter(), "JP", "socks5", "user", "password"
            )
        self.assertEqual(account["id"], 7)

    async def test_failed_authentication_is_rate_limited_per_ip(self):
        writer = DummyWriter("198.51.100.25")
        with patch.object(MODULE, "verify_account", return_value=None) as verify:
            for _ in range(MODULE.AUTH_FAILURE_LIMIT):
                self.assertIsNone(await self.gateway.verify_client_account(
                    writer, "JP", "socks5", "bad-user", "bad-password"
                ))
            self.assertEqual(verify.call_count, MODULE.AUTH_FAILURE_LIMIT)
            self.assertIsNone(await self.gateway.verify_client_account(
                writer, "JP", "socks5", "bad-user", "bad-password"
            ))
            self.assertEqual(verify.call_count, MODULE.AUTH_FAILURE_LIMIT)
        self.assertTrue(self.gateway.auth_rate_limited("198.51.100.25"))

    async def test_queued_authentication_hashes_stop_after_rate_limit(self):
        writer = DummyWriter("198.51.100.26")

        def slow_failure(*args):
            time.sleep(0.003)
            return None

        with patch.object(MODULE, "verify_account", side_effect=slow_failure) as verify:
            await asyncio.gather(*(
                self.gateway.verify_client_account(
                    writer, "JP", "socks5", "bad-user", "bad-password"
                )
                for _ in range(60)
            ))
        # A few already-running worker threads may finish after the threshold,
        # but queued requests must re-check the limiter before starting a hash.
        self.assertLessEqual(
            verify.call_count,
            MODULE.AUTH_FAILURE_LIMIT + MODULE.AUTH_HASH_CONCURRENCY,
        )

    async def test_successful_authentication_clears_failure_history(self):
        writer = DummyWriter("203.0.113.8")
        self.gateway.record_auth_failure("203.0.113.8")
        with patch.object(MODULE, "verify_account", return_value={"id": 9}):
            account = await self.gateway.verify_client_account(
                writer, "JP", "http", "valid-user", "valid-password"
            )
        self.assertEqual(account["id"], 9)
        self.assertNotIn("203.0.113.8", self.gateway.auth_failures)

    def test_global_and_per_account_connection_limits(self):
        with patch.object(MODULE, "MAX_CONNECTIONS", 1):
            self.assertTrue(self.gateway.admit_connection())
            self.assertFalse(self.gateway.admit_connection())
            self.gateway.release_connection()
            self.assertTrue(self.gateway.admit_connection())
            self.gateway.release_connection()

        account = {"id": 42}
        self.gateway.active[42] = {object(), object()}
        with patch.object(MODULE, "MAX_ACCOUNT_CONNECTIONS", 2):
            self.assertTrue(self.gateway.account_connection_limit_reached(account))
        with patch.object(MODULE, "MAX_ACCOUNT_CONNECTIONS", 3):
            self.assertFalse(self.gateway.account_connection_limit_reached(account))


if __name__ == "__main__":
    unittest.main()
