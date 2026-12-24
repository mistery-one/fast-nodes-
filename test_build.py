import json
import os
import tempfile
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
        self.assertEqual(state["probation_sources"]["https://example.com"], 0.0)
        self.assertEqual(state["retired_sources"]["https://example.com"], 0.0)
        self.assertEqual(state["source_stats"]["https://example.com"]["runs"], 0)
        self.assertEqual(state["source_stats"]["https://example.com"]["fail_streak"], 2)
        self.assertNotIn("ignored", state["source_stats"])

    def test_legacy_retired_source_list_is_supported(self):
        self.write_state({"retired_sources": ["https://example.com"]})

        state = build.load_state()

        self.assertIn("https://example.com", state["retired_sources"])
        self.assertGreater(state["retired_sources"]["https://example.com"], 0)


class ConnectionIdentityTests(unittest.TestCase):
    def test_distinct_free_ports_are_required(self):
        with mock.patch.object(build, "_pick_free_port", side_effect=[43123, 43123, 43124]):
            api_port, mixed_port = build._pick_distinct_free_ports()

        self.assertEqual(api_port, 43123)
        self.assertEqual(mixed_port, 43124)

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


if __name__ == "__main__":
    unittest.main()
