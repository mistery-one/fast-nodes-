import json
import os
import tempfile
import unittest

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


if __name__ == "__main__":
    unittest.main()
