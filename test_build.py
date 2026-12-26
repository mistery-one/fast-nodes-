import gzip
import json
import os
import socket
import tempfile
import time
import unittest
from unittest import mock

import build


class StateLoadingTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.original_state_file = build.STATE_FILE
        build.STATE_FILE = os.path.join(self.tmpdir.name, "sources_state.json")

    def tearDown(self):
        build.STATE_FILE = self.original_state_file
        self.tmpdir.cleanup()

    def write_state(self, state):
        with open(build.STATE_FILE, "w", encoding="utf-8") as handle:
            json.dump(state, handle)

    def test_malformed_state_fields_use_safe_defaults(self):
        self.write_state(
            {
                "last_discover": "not-a-number",
                "active_sources": "not-a-list",
                "probation_sources": {"https://example.com": "bad"},
                "retired_sources": {"https://example.com": "bad"},
                "source_stats": {
                    "https://example.com": {
                        "runs": "bad",
                        "ok_runs": None,
                        "fail_streak": "2",
                        "total_ok_nodes": "bad",
                        "last_ratio": "bad",
                        "score": "bad",
                        "last_seen": "bad",
                    },
                    "ignored": "bad",
                },
            }
        )

        state = build.load_state()

        self.assertEqual(state["last_discover"], 0.0)
        self.assertEqual(state["active_sources"], [])
        self.assertNotIn("https://example.com", state["probation_sources"])
        self.assertNotIn("https://example.com", state["retired_sources"])
        self.assertEqual(state["source_stats"]["https://example.com"]["runs"], 0)
        self.assertEqual(state["source_stats"]["https://example.com"]["fail_streak"], 0)
        self.assertNotIn("ignored", state["source_stats"])

    def test_legacy_retired_source_list_is_supported(self):
        self.write_state({"retired_sources": ["https://example.com"]})

        state = build.load_state()

        self.assertIn("https://example.com", state["retired_sources"])
        self.assertGreater(state["retired_sources"]["https://example.com"], 0)

    def test_out_of_range_state_values_are_sanitized(self):
        self.write_state(
            {
                "last_discover": -1,
                "last_healthy_sources": -5,
                "probation_sources": {
                    "expired": 0,
                    "too_far": time.time() + build.PROBATION_TTL + 1,
                },
                "retired_sources": {"too_far": time.time() + build.RETIRED_TTL + 1},
                "source_stats": {
                    "https://example.com": {
                        "runs": 3,
                        "ok_runs": 99,
                        "fail_streak": -1,
                        "total_ok_nodes": -10,
                        "last_ratio": 50,
                        "score": -200,
                        "last_seen": time.time() + build.DISCOVER_EVERY + 1,
                    }
                },
            }
        )

        state = build.load_state()

        self.assertEqual(state["last_discover"], 0.0)
        self.assertEqual(state["last_healthy_sources"], 0)
        self.assertEqual(state["probation_sources"], {})
        self.assertEqual(state["retired_sources"], {})
        stats = state["source_stats"]["https://example.com"]
        self.assertEqual(stats["runs"], 3)
        self.assertEqual(stats["ok_runs"], 3)
        self.assertEqual(stats["fail_streak"], 0)
        self.assertEqual(stats["total_ok_nodes"], 0)
        self.assertEqual(stats["last_ratio"], 1.0)
        self.assertEqual(stats["score"], 0.0)
        self.assertEqual(stats["last_seen"], 0.0)


class ConnectionIdentityTests(unittest.TestCase):
    def test_hysteria2_realm_ports_conflict_is_removed(self):
        node = build.normalize_node(
            {
                "type": "hysteria2",
                "name": "realm-node",
                "server": "example.com",
                "port": 443,
                "password": "secret",
                "ports": "1000,2000-3000",
                "hop-interval": 15,
                "realm-opts": {"enable": True, "server-url": "https://realm.example.com"},
            }
        )

        self.assertIsNotNone(node)
        self.assertNotIn("ports", node)
        self.assertNotIn("hop-interval", node)
        self.assertIn("realm-opts", node)

    def test_port_reservations_are_distinct_and_held(self):
        api_socket, mixed_socket = build._reserve_distinct_ports()
        api_port = api_socket.getsockname()[1]
        mixed_port = mixed_socket.getsockname()[1]

        try:
            self.assertNotEqual(api_port, mixed_port)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as contender:
                with self.assertRaises(OSError):
                    contender.bind(("127.0.0.1", api_port))
        finally:
            api_socket.close()
            mixed_socket.close()

    def test_pick_two_free_ports_are_distinct(self):
        api_port, mixed_port = build._pick_two_free_ports()

        self.assertGreater(api_port, 0)
        self.assertGreater(mixed_port, 0)
        self.assertNotEqual(api_port, mixed_port)

    def test_fingerprint_includes_transport_options(self):
        base = {
            "type": "vmess",
            "server": "example.com",
            "port": 443,
            "uuid": "1234",
            "tls": True,
            "network": "ws",
            "ws-opts": {"path": "/one"},
        }
        other = dict(base)
        other["ws-opts"] = {"path": "/two"}

        self.assertNotEqual(build.node_fingerprint(base), build.node_fingerprint(other))

    def test_fingerprint_ignores_display_name(self):
        first = {"type": "trojan", "server": "example.com", "port": 443, "password": "secret", "name": "A"}
        second = {"type": "trojan", "server": "EXAMPLE.COM", "port": 443, "password": "secret", "name": "B"}

        self.assertEqual(build.node_fingerprint(first), build.node_fingerprint(second))

    def test_fingerprint_ignores_runtime_selection_fields(self):
        base = {"type": "trojan", "server": "example.com", "port": 443, "password": "secret"}
        configured = dict(base, udp=True, tfo=True, **{"dialer-proxy": "proxy-chain"})

        self.assertEqual(build.node_fingerprint(base), build.node_fingerprint(configured))


class FetchTests(unittest.TestCase):
    def mock_response(self, payload):
        response = mock.MagicMock()
        response.__enter__.return_value = response
        response.read.return_value = payload
        response.headers.get.return_value = "gzip"
        return response

    def test_gzip_expansion_is_bounded(self):
        payload = gzip.compress(b"x" * 1000)
        with mock.patch.object(build, "MAX_FETCH_BYTES", 100), mock.patch.object(
            build.urllib.request, "urlopen", return_value=self.mock_response(payload)
        ):
            with self.assertRaisesRegex(ValueError, "解压后的响应超过上限"):
                build.fetch("https://example.com/subscription")

    def test_corrupt_gzip_is_rejected(self):
        with mock.patch.object(build.urllib.request, "urlopen", return_value=self.mock_response(b"\x1f\x8bbroken")):
            with self.assertRaisesRegex(ValueError, "无效或损坏的 gzip"):
                build.fetch("https://example.com/subscription")


class NodeSelectionTests(unittest.TestCase):
    def test_node_score_combines_speed_and_delay(self):
        fast_low_delay = build._compute_node_score(100, 1000, 1000)
        slow_low_delay = build._compute_node_score(100, 500, 1000)

        self.assertGreater(fast_low_delay, slow_low_delay)
        self.assertGreaterEqual(fast_low_delay, 0.0)
        self.assertLessEqual(fast_low_delay, 100.0)

    def test_only_speed_verified_nodes_are_selected(self):
        passing = (5, {"name": "passing"})
        slow = (10, {"name": "slow"})
        untested = (20, {"name": "untested"})
        candidates = [passing, slow, untested]
        measured_speeds = {"passing": build.MIN_SPEED_KBPS, "slow": 0.0}

        selected = build._select_speed_test_pairs(candidates, measured_speeds)

        self.assertEqual(selected, [passing])

    def test_source_cap_is_not_bypassed_for_protocol_fill(self):
        original_pairs = build.probe_pairs
        original_sources = build.NODE_SRC.copy()
        nodes = [
            {"name": f"node-{index}", "type": "trojan"}
            for index in range(5)
        ]
        build.probe_pairs = [(index, node) for index, node in enumerate(nodes)]
        build.NODE_SRC.clear()
        build.NODE_SRC.update({node["name"]: "same-source" for node in nodes})
        try:
            with mock.patch.object(build, "MAX_PER_SOURCE_SOFT", 2):
                selected = build.select_final_nodes()
        finally:
            build.probe_pairs = original_pairs
            build.NODE_SRC.clear()
            build.NODE_SRC.update(original_sources)

        self.assertEqual(len(selected), 2)

    def test_region_detection_is_name_based_and_deterministic(self):
        self.assertEqual(build.region_name("🇺🇸 United States [1]"), "美国")
        self.assertEqual(build.region_name("香港-HK-01"), "香港")
        self.assertEqual(build.region_name("日本 | JP"), "日本")
        self.assertEqual(build.region_name("generic-node"), "")


class VergeProfileTests(unittest.TestCase):
    def test_write_creates_valid_verge_profile_and_preserves_traits(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            original_out = build.OUT
            build.OUT = os.path.join(tmpdir, "fast.yaml")
            nodes = [
                {
                    "name": "美国-US-01",
                    "type": "trojan",
                    "server": "us.example.com",
                    "port": 443,
                    "password": "secret",
                },
                {
                    "name": "日本-JP-01",
                    "type": "hysteria2",
                    "server": "jp.example.com",
                    "port": 443,
                    "password": "secret",
                },
            ]
            try:
                build.write(nodes)
                with open(build.OUT, "r", encoding="utf-8") as handle:
                    cfg = build.yaml.safe_load(handle)
            finally:
                build.OUT = original_out

        self.assertEqual(cfg["external-controller"], "127.0.0.1:9090")
        self.assertTrue(cfg["unified-delay"])
        group_names = {group["name"] for group in cfg["proxy-groups"]}
        self.assertIn("自动选择", group_names)
        self.assertIn("故障转移", group_names)
        self.assertIn("DNS解析", group_names)
        self.assertIn("手动", group_names)
        self.assertIn("地区-美国", group_names)
        self.assertIn("地区-日本", group_names)
        self.assertIn("PROCESS-NAME,com.openai.chatgpt,手动", cfg["rules"])
        self.assertIn("MATCH,手动", cfg["rules"])

    def test_all_proxy_groups_follow_final_nodes_and_refresh_eagerly(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            original_out = build.OUT
            build.OUT = os.path.join(tmpdir, "fast.yaml")
            types = ["hysteria2", "anytls", "trojan", "hysteria", "tuic"]
            regions = ["美国", "日本", "香港", "德国"]
            nodes = [
                {
                    "name": f"{regions[index % len(regions)]}-Node-{index:02d}",
                    "type": types[index % len(types)],
                    "server": f"node-{index}.example.com",
                    "port": 443,
                    "password": "secret",
                }
                for index in range(18)
            ]
            try:
                build.write(nodes)
                with open(build.OUT, "r", encoding="utf-8") as handle:
                    cfg = build.yaml.safe_load(handle)
            finally:
                build.OUT = original_out

        all_names = [node["name"] for node in nodes]
        groups = {group["name"]: group for group in cfg["proxy-groups"]}

        # Every non-manual group must keep its fastest-node health checks current
        # without waiting for the user to select that group.
        for name, group in groups.items():
            if name != "手动":
                self.assertFalse(group.get("lazy", False), name)

        # The overall fastest group must consider every final node, not a fixed prefix.
        self.assertEqual(groups["自动-综合最快"]["proxies"], all_names)
        self.assertEqual(groups["自动-综合最快"]["interval"], 60)
        self.assertEqual(groups["自动选择"]["proxies"], all_names)
        self.assertEqual(groups["故障转移"]["proxies"], all_names)
        self.assertEqual(groups["DNS解析"]["proxies"], all_names[:5] + ["故障转移"])
        for name in all_names:
            self.assertIn(name, groups["手动"]["proxies"])

        for node_type in set(types):
            expected = [node["name"] for node in nodes if node["type"] == node_type]
            self.assertEqual(groups[f"自动-{node_type}"]["proxies"], expected)

        for region in set(regions):
            expected = [node["name"] for node in nodes if node["name"].startswith(region)]
            self.assertEqual(groups[f"地区-{region}"]["proxies"], expected)


if __name__ == "__main__":
    unittest.main()
