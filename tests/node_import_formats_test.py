import base64
import json
import sys
import unittest
from pathlib import Path

APP_DIR = Path(__file__).resolve().parents[1] / "app"
sys.path.insert(0, str(APP_DIR))

from node_import_formats import parse_import_content


def fake_parse_link(link, index):
    if not link.startswith(("vless://", "vmess://")):
        raise ValueError("unsupported")
    return f"link-{index}", {"type": link.split(":", 1)[0], "server": "example.com", "server_port": 443}


def fake_read_json(path):
    raise AssertionError("JSON text path should use the in-memory JSON parser")


class MultiFormatImportTests(unittest.TestCase):
    def test_clash_hysteria2_yaml(self):
        source = """proxies:
  - name: 日本 JP-HY2
    type: hysteria2
    server: hy2.example.com
    port: 1443
    password: secret
    sni: jp.example.com
    up: 300
    down: 500
    skip-cert-verify: true
"""
        parsed, errors, detected = parse_import_content(source, fake_parse_link, fake_read_json)
        self.assertEqual(detected, "Clash YAML")
        self.assertEqual(errors, [])
        self.assertEqual(len(parsed), 1)
        name, outbound = parsed[0]
        self.assertEqual(name, "日本 JP-HY2")
        self.assertEqual(outbound["type"], "hysteria2")
        self.assertEqual(outbound["server_port"], 1443)
        self.assertEqual(outbound["tls"]["server_name"], "jp.example.com")
        self.assertTrue(outbound["tls"]["insecure"])
        self.assertEqual(outbound["up_mbps"], 300)
        self.assertEqual(outbound["down_mbps"], 500)

    def test_clash_anytls_yaml(self):
        source = """proxies:
  - name: 日本 JP-A
    type: anytls
    server: any.example.com
    port: 1663
    password: secret
    client-fingerprint: chrome
    udp: true
    alpn: [h2, http/1.1]
    sni: any.example.com
    skip-cert-verify: true
"""
        parsed, errors, _ = parse_import_content(source, fake_parse_link, fake_read_json)
        self.assertEqual(errors, [])
        outbound = parsed[0][1]
        self.assertEqual(outbound["type"], "anytls")
        self.assertEqual(outbound["tls"]["utls"]["fingerprint"], "chrome")
        self.assertEqual(outbound["tls"]["alpn"], ["h2", "http/1.1"])

    def test_clash_anytls_session_options_yaml(self):
        source = """proxies:
  - name: 台湾 01
    type: anytls
    server: any.example.com
    port: 37231
    password: secret
    client-fingerprint: chrome
    udp: true
    idle-session-check-interval: 30
    idle-session-timeout: 30
    min-idle-session: 5
    sni: storage.bunnycdn.com
    skip-cert-verify: true
"""
        parsed, errors, detected = parse_import_content(source, fake_parse_link, fake_read_json)
        self.assertEqual(detected, "Clash YAML")
        self.assertEqual(errors, [])
        outbound = parsed[0][1]
        self.assertEqual(outbound["server"], "any.example.com")
        self.assertEqual(outbound["server_port"], 37231)
        self.assertEqual(outbound["password"], "secret")
        self.assertEqual(outbound["tls"]["server_name"], "storage.bunnycdn.com")
        self.assertTrue(outbound["tls"]["insecure"])
        self.assertEqual(outbound["tls"]["utls"]["fingerprint"], "chrome")
        self.assertEqual(outbound["idle_session_check_interval"], "30s")
        self.assertEqual(outbound["idle_session_timeout"], "30s")
        self.assertEqual(outbound["min_idle_session"], 5)
        self.assertNotIn("udp", outbound)

    def test_vmess_ws_clash_yaml(self):
        source = """proxies:
  - name: 日本优化
    type: vmess
    server: vmess.example.com
    port: 16617
    uuid: 00000000-0000-0000-0000-000000000000
    alterId: 0
    cipher: auto
    network: ws
    ws-opts:
      path: /
      headers:
        Host: cdn.example.com
"""
        parsed, errors, _ = parse_import_content(source, fake_parse_link, fake_read_json)
        self.assertEqual(errors, [])
        outbound = parsed[0][1]
        self.assertEqual(outbound["type"], "vmess")
        self.assertEqual(outbound["transport"]["type"], "ws")
        self.assertEqual(outbound["transport"]["headers"]["Host"], "cdn.example.com")

    def test_clash_shadowsocks_obfs_plugin(self):
        source = """proxies:
  - name: 香港 01
    type: ss
    server: ss.example.com
    port: 12022
    cipher: aes-128-gcm
    password: secret
    plugin: obfs
    plugin-opts:
      mode: http
      host: cdn.example.com
    udp: true
  - name: 香港 02
    type: ss
    server: ss.example.com
    port: 12023
    cipher: aes-128-gcm
    password: secret
    plugin: obfs
    plugin-opts:
      mode: tls
      host: tls.example.com
"""
        parsed, errors, detected = parse_import_content(source, fake_parse_link, fake_read_json)
        self.assertEqual(detected, "Clash YAML")
        self.assertEqual(errors, [])
        self.assertEqual(len(parsed), 2)
        first = parsed[0][1]
        self.assertEqual(first["type"], "shadowsocks")
        self.assertEqual(first["plugin"], "obfs-local")
        self.assertEqual(first["plugin_opts"], "obfs=http;obfs-host=cdn.example.com")
        self.assertNotIn("network", first)
        self.assertEqual(parsed[1][1]["plugin_opts"], "obfs=tls;obfs-host=tls.example.com")

    def test_clash_shadowsocks_rejects_unknown_plugin(self):
        source = """proxies:
  - name: unsupported
    type: ss
    server: ss.example.com
    port: 12022
    cipher: aes-128-gcm
    password: secret
    plugin: v2ray-plugin
"""
        parsed, errors, _ = parse_import_content(source, fake_parse_link, fake_read_json)
        self.assertEqual(parsed, [])
        self.assertIn("暂不支持 Clash Shadowsocks 插件", errors[0][1])

    def test_base64_subscription(self):
        raw = "vless://00000000-0000-0000-0000-000000000000@example.com:443#test"
        source = base64.b64encode(raw.encode()).decode()
        parsed, errors, detected = parse_import_content(source, fake_parse_link, fake_read_json)
        self.assertEqual(detected, "Base64 订阅")
        self.assertEqual(errors, [])
        self.assertEqual(len(parsed), 1)

    def test_singbox_json_text(self):
        source = json.dumps({"outbounds": [{
            "type": "anytls", "tag": "jp", "server": "example.com",
            "server_port": 443, "password": "secret", "tls": {"enabled": True}
        }]})
        parsed, errors, detected = parse_import_content(source, fake_parse_link, fake_read_json)
        self.assertEqual(detected, "sing-box JSON")
        self.assertEqual(errors, [])
        self.assertEqual(parsed[0][1]["type"], "anytls")


if __name__ == "__main__":
    unittest.main()
