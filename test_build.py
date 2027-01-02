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

    def test_normalize_node_strips_unknown_fields_and_normalizes_alpn(self):
        node = build.normalize_node(
            {
                "type": "hysteria2",
                "name": "normalized",
                "server": "example.com",
                "port": "443",
                "password": "secret",
                "alpn": "h2, http/1.1",
                "sni": "example.com",
                "unsupported-field": {"nested": True},
                "x-toolall-mihomo": "drop-me",
            }
        )

        self.assertIsNotNone(node)
        self.assertEqual(node["alpn"], ["h2", "http/1.1"])
        self.assertEqual(node["sni"], "example.com")
        self.assertNotIn("unsupported-field", node)
        self.assertNotIn("x-toolall-mihomo", node)

    def test_normalize_node_rejects_nested_known_scalar_fields(self):
        base = {
            "type": "hysteria2",
            "name": "nested-known",
            "server": "example.com",
            "port": 443,
            "password": "secret",
        }
        for field, value in (
            ("sni", {"bad": "type"}),
            ("obfs", True),
            ("udp", {"bad": True}),
            ("tfo", ["bad"]),
            ("skip-cert-verify", {"bad": True}),
            ("up", {"bad": 1}),
            ("hop-interval", {"bad": 1}),
            ("ws-opts", "not-a-dict"),
            ("alpn", {"bad": "type"}),
            ("network", {"bad": "ws"}),
            ("network", True),
            ("ip-version", ["bad"]),
            ("ip-version", 123),
            ("pinSHA256", {"bad": "hash"}),
            ("ports", [{"bad": 443}]),
            ("ports", [443.5]),
            ("interface-name", True),
            ("dialer-proxy", True),
            ("ca", True),
            ("ca-str", {"bad": "ca"}),
            ("routing-mark", True),
            ("routing-mark", 10**400),
            ("routing-mark", 4294967296),
            ("routing-mark", -1),
            ("hop-interval", 10**400),
            ("hop-interval", 1e308),
            ("hop-interval", 1.5),
            ("hop-interval", -1),
            ("hop-interval", "4294967295.0000000000000001"),
            ("hop-interval", "1e3"),
            ("hop-interval", "9" * 5000),
        ):
            with self.subTest(field=field):
                candidate = dict(base, **{field: value})
                if field == "ws-opts":
                    candidate["type"] = "trojan"
                    candidate.pop("password", None)
                    candidate["password"] = "secret"
                self.assertIsNone(build.normalize_node(candidate))

    def test_normalize_node_rejects_nested_tuic_fields(self):
        base = {
            "type": "tuic",
            "name": "tuic-nested",
            "server": "example.com",
            "port": 443,
            "uuid": "uuid",
            "password": "secret",
        }
        for field, value in (
            ("udp-relay-mode", {"bad": "native"}),
            ("congestion-controller", ["bbr"]),
            ("alpn", [{"bad": "h3"}]),
        ):
            with self.subTest(field=field):
                self.assertIsNone(build.normalize_node(dict(base, **{field: value})))

    def test_normalize_node_rejects_boolean_or_fractional_port(self):
        base = {
            "type": "hysteria2",
            "name": "port-check",
            "server": "example.com",
            "password": "secret",
        }
        self.assertIsNone(build.normalize_node(dict(base, port=True)))
        self.assertIsNone(build.normalize_node(dict(base, port=443.5)))
        self.assertIsNone(build.normalize_node(dict(base, port=float("inf"))))
        self.assertIsNone(build.normalize_node(dict(base, port=float("nan"))))
        self.assertIsNone(build.normalize_node(dict(base, port=10**400)))
        self.assertIsNone(build.normalize_node(dict(base, port="４４３")))
        self.assertIsNone(build.normalize_node(dict(base, port="٤٤٣")))
        self.assertIsNone(build.normalize_node(dict(base, port="443.0")))

    def test_normalize_node_rejects_nested_server_and_credentials(self):
        base = {
            "type": "hysteria2",
            "name": "nested-check",
            "server": "example.com",
            "port": 443,
            "password": "secret",
        }
        self.assertIsNone(build.normalize_node(dict(base, password={"nested": True})))
        self.assertIsNone(build.normalize_node(dict(base, password=True)))
        self.assertIsNone(build.normalize_node(dict(base, server={"host": "example.com"})))
        self.assertIsNone(build.normalize_node(dict(base, server=["example.com"])))

    def test_normalize_node_keeps_known_transport_fields(self):
        node = build.normalize_node(
            {
                "type": "trojan",
                "name": "transport",
                "server": "example.com",
                "port": 443,
                "password": "secret",
                "network": "ws",
                "ws-opts": {"path": "/ws"},
                "skip-cert-verify": True,
                "udp": True,
            }
        )

        self.assertIsNotNone(node)
        self.assertEqual(node["ws-opts"], {"path": "/ws"})
        self.assertTrue(node["skip-cert-verify"])
        self.assertTrue(node["udp"])

    def test_normalize_hysteria_keeps_obfs_password(self):
        node = build.normalize_node(
            {
                "type": "hysteria",
                "name": "hy1",
                "server": "example.com",
                "port": 443,
                "auth-str": "secret",
                "up": "10 Mbps",
                "down": "50 Mbps",
                "obfs": "xplus",
                "obfs-password": "obfs-secret",
            }
        )
        self.assertIsNotNone(node)
        self.assertEqual(node["obfs"], "xplus")
        self.assertEqual(node["obfs-password"], "obfs-secret")

    def test_normalize_hysteria_requires_bandwidth_fields(self):
        base = {
            "type": "hysteria",
            "name": "hy-bandwidth",
            "server": "example.com",
            "port": 443,
            "auth-str": "secret",
        }
        self.assertIsNone(build.normalize_node(base))
        for missing in ("up", "down"):
            candidate = dict(base, up="10 Mbps", down="50 Mbps")
            candidate.pop(missing)
            self.assertIsNone(build.normalize_node(candidate))
        self.assertIsNone(build.normalize_node(dict(base, up=" ", down="50 Mbps")))
        self.assertIsNotNone(build.normalize_node(dict(base, up="10 Mbps", down="50 Mbps")))
        self.assertIsNotNone(build.normalize_node(dict(base, up=10, down=50)))

    def test_normalize_rejects_cyclic_nested_values(self):
        base = {
            "type": "hysteria2",
            "name": "cyclic",
            "server": "example.com",
            "port": 443,
            "password": "secret",
        }
        loop = {}
        loop["self"] = loop
        self.assertIsNone(build.normalize_node(dict(base, **{"ech-opts": loop})))
        loop_list = []
        loop_list.append(loop_list)
        self.assertIsNone(build.normalize_node(dict(base, **{"ech-opts": {"nested": loop_list}})))

    def test_normalize_validates_ports_spec(self):
        base = {
            "type": "hysteria2",
            "name": "ports-spec",
            "server": "example.com",
            "port": 443,
            "password": "secret",
        }
        for bad in (
            -1, 0, 65536, 10**400, [70000], [10**400], [-1], "70000", "0-10", "10-5",
            "off", [], "443-", "４４３", "٤٤٣",
        ):
            with self.subTest(bad=bad):
                self.assertIsNone(build.normalize_node(dict(base, ports=bad)))
        cyclic_ports = []
        cyclic_ports.append(cyclic_ports)
        self.assertIsNone(build.normalize_node(dict(base, ports=cyclic_ports)))
        for good in (443, "443", "1000-2000", "443,1000-2000", [443, "2000-3000"]):
            with self.subTest(good=good):
                self.assertIsNotNone(build.normalize_node(dict(base, ports=good)))

    def test_normalize_drops_yaml_ambiguous_sni_tokens(self):
        base = {
            "type": "hysteria2",
            "name": "sni-ambiguous",
            "server": "example.com",
            "port": 443,
            "password": "secret",
        }
        for bad in (
            "off",
            "Off",
            "no",
            "yes",
            "true",
            "false",
            "null",
            "~",
            "NaN",
            "Infinity",
            ".inf",
            float("nan"),
            float("inf"),
            True,
            False,
            None,
        ):
            with self.subTest(bad=bad):
                node = build.normalize_node(dict(base, sni=bad, servername=bad))
                self.assertIsNotNone(node)
                self.assertNotIn("sni", node)
                self.assertNotIn("servername", node)

    def test_normalize_rejects_ambiguous_non_sni_text_fields(self):
        base = {
            "type": "hysteria2",
            "name": "ambiguous-text",
            "server": "example.com",
            "port": 443,
            "password": "secret",
        }
        for field, value in (
            ("password", "off"),
            ("obfs", "on"),
            ("client-fingerprint", "no"),
            ("name", "off"),
            ("server", "yes"),
            ("network", "no"),
        ):
            with self.subTest(field=field):
                self.assertIsNone(build.normalize_node(dict(base, **{field: value})))
        for field, value in (
            ("alpn", ["off"]),
            ("alpn", ["nan"]),
            ("alpn", ["h3", None]),
            ("alpn", ["h3", ""]),
            ("ech-opts", {"server-name": "yes"}),
            ("ech-opts", {"server-name": float("nan")}),
            ("ech-opts", {True: "x"}),
            ("ech-opts", {None: "x"}),
            ("ech-opts", {float("nan"): "x"}),
            ("ech-opts", {"server-name": None}),
            ("realm-opts", {"enable": True, "server-url": "https://example.com", "note": "off"}),
            ("realm-opts", {"enable": True, "server-url": "https://example.com", "note": float("inf")}),
        ):
            with self.subTest(field=field):
                self.assertIsNone(build.normalize_node(dict(base, **{field: value})))

    def test_normalize_rejects_non_finite_bandwidth_fields(self):
        for ptype, auth in (
            ("hysteria", {"auth-str": "secret"}),
            ("hysteria2", {"password": "secret"}),
        ):
            base = {
                "type": ptype,
                "name": f"{ptype}-finite",
                "server": "example.com",
                "port": 443,
                **auth,
            }
            for bad in (
                float("nan"),
                float("inf"),
                float("-inf"),
                "NaN",
                "Infinity",
                " inf Mbps",
                "InfinityMbps",
                "-InfinityMbps",
                "1e309 Mbps",
                "１０ Mbps",
                "٤٤٣ Mbps",
                10**400,
                -1,
            ):
                with self.subTest(ptype=ptype, bad=bad):
                    self.assertIsNone(build.normalize_node(dict(base, up=bad, down="50 Mbps")))
                    self.assertIsNone(build.normalize_node(dict(base, up="10 Mbps", down=bad)))
            for good in (10, 0, "10", "10 Mbps", "10mbps", "1 Gbps", "500 kbps"):
                with self.subTest(ptype=ptype, good=good):
                    self.assertIsNotNone(build.normalize_node(dict(base, up=good, down="50 Mbps")))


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

    def test_fetch_rejects_non_http_scheme(self):
        with self.assertRaises(ValueError):
            build.fetch("file:///etc/passwd")

    def test_local_urlopen_bypasses_environment_proxies(self):
        with mock.patch.object(build.urllib.request, "build_opener") as build_opener:
            build_opener.return_value.open.return_value = "response"
            result = build._local_urlopen("http://127.0.0.1:9090/version", 2)
        self.assertEqual(result, "response")
        proxy_handler = build_opener.call_args.args[0]
        self.assertEqual(proxy_handler.proxies, {})

    def test_gh_json_only_sends_token_to_github_api_host(self):
        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *exc_info):
                return False

            def read(self):
                return b"{}"

        captured = []

        def fake_urlopen(req, timeout):
            captured.append(req.headers.get("Authorization"))
            return FakeResponse()

        with mock.patch.object(build, "get_gh_token", return_value="secret-token"), mock.patch.object(
            build.urllib.request, "urlopen", side_effect=fake_urlopen
        ):
            build._gh_json("https://api.github.com/repos/o/r")
            build._gh_json("https://data.jsdelivr.net/v1/packages/gh/o/api.github.com@main")
            build._gh_json("http://api.github.com/repos/o/r")

        self.assertEqual(captured, ["Bearer secret-token", None, None])

    def test_jsd_files_uses_data_api_host_and_walks_nested_tree(self):
        payload = {
            "files": [
                {
                    "type": "directory",
                    "name": "sub",
                    "files": [
                        {"type": "file", "name": "clash.yaml", "size": 1200},
                    ],
                },
                {"type": "file", "name": "README.md", "size": 10},
            ]
        }
        with mock.patch.object(build, "_gh_json", return_value=payload) as gh_json:
            files = build._jsd_files("o/r")

        self.assertEqual(files, [("main", "sub/clash.yaml", 1200)])
        self.assertEqual(gh_json.call_args.args[0], "https://data.jsdelivr.com/v1/packages/gh/o/r@main")


class MihomoReleaseTests(unittest.TestCase):
    def test_fetch_mihomo_release_extracts_asset_sha256(self):
        digest = "a" * 64
        payload = {
            "tag_name": "v9.9.9",
            "assets": [
                {
                    "name": "mihomo-linux-amd64-v9.9.9.gz",
                    "digest": f"sha256:{digest}",
                }
            ],
        }
        with mock.patch.object(build, "_gh_json", return_value=payload):
            version, checksum = build._fetch_mihomo_release("latest", "amd64")
        self.assertEqual(version, "v9.9.9")
        self.assertEqual(checksum, digest)

    def test_fetch_mihomo_release_requires_valid_digest(self):
        payload = {
            "tag_name": "v9.9.9",
            "assets": [{"name": "mihomo-linux-amd64-v9.9.9.gz", "digest": ""}],
        }
        with mock.patch.object(build, "_gh_json", return_value=payload):
            with self.assertRaisesRegex(ValueError, "SHA-256 digest"):
                build._fetch_mihomo_release("latest", "amd64")

    def test_resolve_mihomo_release_falls_back_when_latest_fails(self):
        with mock.patch.object(
            build,
            "_fetch_mihomo_release",
            side_effect=[RuntimeError("latest unavailable"), ("v1.19.34", "b" * 64)],
        ) as fetch:
            version, checksum = build._resolve_mihomo_release("amd64")
        self.assertEqual((version, checksum), ("v1.19.34", "b" * 64))
        self.assertEqual(
            fetch.call_args_list,
            [mock.call("latest", "amd64"), mock.call(build.MIHOMO_FALLBACK_VER, "amd64")],
        )

    def test_ensure_mihomo_system_binary_requires_explicit_opt_in(self):
        with mock.patch.dict(
            build.os.environ, {"FAST_NODES_USE_SYSTEM_MIHOMO": "1"}, clear=False
        ), mock.patch.object(build.shutil, "which", return_value="/usr/bin/mihomo"):
            self.assertEqual(build.ensure_mihomo(), "/usr/bin/mihomo")

    def test_ensure_mihomo_rejects_checksum_mismatch(self):
        class FakeResponse:
            def __init__(self, data):
                self.data = data
                self.pos = 0

            def __enter__(self):
                return self

            def __exit__(self, *exc_info):
                return False

            def read(self, size=-1):
                if self.pos >= len(self.data):
                    return b""
                if size < 0:
                    chunk = self.data[self.pos :]
                    self.pos = len(self.data)
                    return chunk
                chunk = self.data[self.pos : self.pos + size]
                self.pos += len(chunk)
                return chunk

        payload = gzip.compress(b"fake-mihomo-binary")
        with tempfile.TemporaryDirectory() as tmpdir:
            original_cwd = os.getcwd()
            os.chdir(tmpdir)
            try:
                with mock.patch.object(build.shutil, "which", return_value=None), mock.patch.object(
                    build, "_resolve_mihomo_release", return_value=("v-test", "0" * 64)
                ), mock.patch.object(
                    build.urllib.request, "urlopen", return_value=FakeResponse(payload)
                ):
                    with self.assertRaisesRegex(ValueError, "SHA-256 校验失败"):
                        build.ensure_mihomo()
                self.assertFalse(os.path.exists(os.path.join(tmpdir, "mihomo")))
                leftovers = [name for name in os.listdir(tmpdir) if name.startswith(".mihomo_")]
                self.assertEqual(leftovers, [])
            finally:
                os.chdir(original_cwd)

    def test_ensure_mihomo_reuses_only_stamped_cached_binary(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            original_cwd = os.getcwd()
            os.chdir(tmpdir)
            try:
                with open("mihomo", "wb") as handle:
                    handle.write(b"cached-binary")
                binary_sha = build._sha256_file("mihomo")
                with open("mihomo.sha256", "w", encoding="utf-8") as handle:
                    handle.write(f"v-test:{'0' * 64}:{binary_sha}\n")
                with mock.patch.object(build.os, "access", return_value=True), mock.patch.object(
                    build, "_resolve_mihomo_release", return_value=("v-test", "0" * 64)
                ), mock.patch.object(build.urllib.request, "urlopen") as urlopen:
                    path = build.ensure_mihomo()
                self.assertTrue(path.endswith("mihomo"))
                urlopen.assert_not_called()
            finally:
                os.chdir(original_cwd)

    def test_ensure_mihomo_rechecks_corrupted_cached_binary(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            original_cwd = os.getcwd()
            os.chdir(tmpdir)
            try:
                with open("mihomo", "wb") as handle:
                    handle.write(b"original-binary")
                binary_sha = build._sha256_file("mihomo")
                with open("mihomo.sha256", "w", encoding="utf-8") as handle:
                    handle.write(f"v-test:{'0' * 64}:{binary_sha}\n")
                with open("mihomo", "wb") as handle:
                    handle.write(b"tampered-binary")
                with mock.patch.object(build.os, "access", return_value=True), mock.patch.object(
                    build, "_resolve_mihomo_release", return_value=("v-test", "0" * 64)
                ), mock.patch.object(
                    build.urllib.request, "urlopen", side_effect=AssertionError("must redownload")
                ):
                    with self.assertRaises(AssertionError):
                        build.ensure_mihomo()
            finally:
                os.chdir(original_cwd)

    def test_ensure_mihomo_rechecks_unstamped_cached_binary(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            original_cwd = os.getcwd()
            os.chdir(tmpdir)
            try:
                with open("mihomo", "wb") as handle:
                    handle.write(b"stale-binary")
                with mock.patch.object(build.os, "access", return_value=True), mock.patch.object(
                    build, "_resolve_mihomo_release", return_value=("v-test", "0" * 64)
                ), mock.patch.object(
                    build.urllib.request, "urlopen", side_effect=AssertionError("must download")
                ):
                    with self.assertRaises(AssertionError):
                        build.ensure_mihomo()
            finally:
                os.chdir(original_cwd)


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

    def test_measure_download_respects_deadline_across_fallback_urls(self):
        deadline = 100.0
        with mock.patch.object(
            build.time, "monotonic", side_effect=[99.0, 101.0]
        ), mock.patch.object(build, "_download_once", return_value=0.0) as download:
            speed = build._measure_download_kbps(7890, deadline=deadline)

        self.assertEqual(speed, 0.0)
        download.assert_called_once()
        self.assertAlmostEqual(download.call_args.args[3], 1.0)

    def test_download_once_stops_reading_after_deadline(self):
        class FakeResponse:
            def __init__(self):
                self.reads = 0

            def __enter__(self):
                return self

            def __exit__(self, *exc_info):
                return False

            def read1(self, size):
                self.reads += 1
                if self.reads > 3:
                    return b""
                return b"x" * 1024

        fake_response = FakeResponse()

        class FakeOpener:
            def open(self, req, timeout):
                return fake_response

        with mock.patch.object(
            build.urllib.request, "build_opener", return_value=FakeOpener()
        ), mock.patch.object(build.time, "monotonic", side_effect=[0.0, 0.0, 6.0, 6.0]):
            speed = build._download_once("127.0.0.1", 7890, "https://speed.example", 5.0)

        self.assertEqual(speed, 0.0)
        self.assertEqual(fake_response.reads, 1)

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

    def test_collect_renames_reserved_proxy_names(self):
        url = "https://example.test/sub.yaml"
        reserved = ["手动", "DIRECT", "SPEED_TEST", "自动选择"]
        data = {
            "proxies": [
                {
                    "name": name,
                    "type": "trojan",
                    "server": f"{index}.example.com",
                    "port": 443,
                    "password": "secret",
                }
                for index, name in enumerate(reserved + ["正常节点"])
            ]
        }
        original_sources = build.NODE_SRC.copy()
        original_candidates = build.SRC_CAND.copy()
        try:
            with mock.patch.object(build, "fetch_one", return_value=data):
                nodes = build.collect([url])
        finally:
            build.NODE_SRC.clear()
            build.NODE_SRC.update(original_sources)
            build.SRC_CAND.clear()
            build.SRC_CAND.update(original_candidates)

        names = [node["name"] for node in nodes]
        self.assertEqual(len(names), 5)
        self.assertTrue(set(names).isdisjoint(build.RESERVED_PROXY_NAMES))
        self.assertIn("正常节点", names)

    def test_collect_caps_nodes_per_source(self):
        url = "https://example.test/huge.yaml"
        data = {
            "proxies": [
                {
                    "name": f"node-{index}",
                    "type": "trojan",
                    "server": f"node-{index}.example.com",
                    "port": 443,
                    "password": "secret",
                }
                for index in range(6)
            ]
        }
        original_sources = build.NODE_SRC.copy()
        original_candidates = build.SRC_CAND.copy()
        try:
            with mock.patch.object(build, "fetch_one", return_value=data), mock.patch.object(
                build, "MAX_NODES_PER_SOURCE", 2
            ):
                nodes = build.collect([url])
                collected = len(nodes)
                candidates = build.SRC_CAND.get(url)
        finally:
            build.NODE_SRC.clear()
            build.NODE_SRC.update(original_sources)
            build.SRC_CAND.clear()
            build.SRC_CAND.update(original_candidates)

        self.assertEqual(collected, 2)
        self.assertEqual(candidates, 2)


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

    def test_all_proxy_groups_follow_final_nodes_and_control_health_checks(self):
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

        # Keep the main auto/DNS groups eager, but avoid hammering free nodes from
        # every auxiliary group at the same time.
        for name, group in groups.items():
            if name == "手动":
                continue
            if name == "自动-综合最快":
                self.assertFalse(group.get("lazy", False), name)
            else:
                self.assertTrue(group.get("lazy", False), name)

        # The overall fastest group must consider every final node, not a fixed prefix.
        self.assertEqual(groups["自动-综合最快"]["proxies"], all_names)
        self.assertEqual(groups["自动-综合最快"]["interval"], 60)
        self.assertEqual(groups["自动选择"]["proxies"], all_names)
        self.assertEqual(groups["故障转移"]["proxies"], all_names)
        self.assertEqual(groups["DNS解析"]["proxies"], all_names + ["故障转移"])
        for name in all_names:
            self.assertIn(name, groups["手动"]["proxies"])
        # The rules target 手动, so its default (first) choice must be a working
        # auto group rather than DIRECT; a stale store-selected cache can make
        # a Selector fall back to its first member.
        self.assertEqual(groups["手动"]["proxies"][0], "自动-综合最快")
        self.assertIn("DIRECT", groups["手动"]["proxies"])
        self.assertIn("REJECT", groups["手动"]["proxies"])
        self.assertIn(build.STABLE_TCP_GROUP, groups["手动"]["proxies"])
        expected_tcp = [node["name"] for node in nodes if node["type"] in build.TCP_TYPES]
        self.assertEqual(groups[build.STABLE_TCP_GROUP]["proxies"], expected_tcp)

        for node_type in set(types):
            expected = [node["name"] for node in nodes if node["type"] == node_type]
            self.assertEqual(groups[f"自动-{node_type}"]["proxies"], expected)

        for region in set(regions):
            expected = [node["name"] for node in nodes if node["name"].startswith(region)]
            self.assertEqual(groups[f"地区-{region}"]["proxies"], expected)

    def test_hysteria2_protocol_cap_is_applied(self):
        original_pairs = build.probe_pairs
        original_src = build.NODE_SRC.copy()
        original_scores = build.node_scores.copy()
        original_speeds = build.speeds_kbps.copy()
        nodes = [
            {"name": f"h2-{index}", "type": "hysteria2"}
            for index in range(40)
        ]
        build.probe_pairs = [(20, node) for node in nodes]
        build.NODE_SRC.clear()
        build.NODE_SRC.update({node["name"]: f"src-{index}" for index, node in enumerate(nodes)})
        build.node_scores = {node["name"]: 50.0 for node in nodes}
        build.speeds_kbps = {node["name"]: 800.0 for node in nodes}
        try:
            selected = build.select_final_nodes()
        finally:
            build.probe_pairs = original_pairs
            build.NODE_SRC.clear()
            build.NODE_SRC.update(original_src)
            build.node_scores = original_scores
            build.speeds_kbps = original_speeds

        self.assertEqual(len(selected), build.PROTOCOL_LIMITS["hysteria2"])

    def test_write_rejects_proxy_name_colliding_with_group(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            original_out = build.OUT
            build.OUT = os.path.join(tmpdir, "fast.yaml")
            nodes = [
                {
                    "name": "手动",
                    "type": "trojan",
                    "server": "example.com",
                    "port": 443,
                    "password": "secret",
                }
            ]
            try:
                with self.assertRaisesRegex(ValueError, "名称冲突"):
                    build.write(nodes)
            finally:
                build.OUT = original_out

    def test_groups_share_cloudflare_health_check_url(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            original_out = build.OUT
            build.OUT = os.path.join(tmpdir, "fast.yaml")
            nodes = [
                {
                    "name": "node-us",
                    "type": "trojan",
                    "server": "example.com",
                    "port": 443,
                    "password": "secret",
                }
            ]
            try:
                build.write(nodes)
                with open(build.OUT, encoding="utf-8") as handle:
                    profile = build.yaml.safe_load(handle)
            finally:
                build.OUT = original_out

        self.assertEqual(build.CHECK_URL, "https://cp.cloudflare.com/generate_204")
        for group in profile["proxy-groups"]:
            if "url" in group:
                self.assertEqual(group["url"], build.CHECK_URL)


class DiscoveryTests(unittest.TestCase):
    def test_jsd_files_falls_back_from_main_to_master(self):
        payload = {"files": [{"type": "file", "name": "clash.yml", "size": 900}]}
        with mock.patch.object(build, "_gh_json", side_effect=[None, payload]) as gh_json:
            files = build._jsd_files("o/r")

        self.assertEqual(files, [("master", "clash.yml", 900)])
        self.assertEqual(gh_json.call_count, 2)

    def test_jsd_files_ignores_malformed_payload(self):
        with mock.patch.object(build, "_gh_json", side_effect=[{"files": "bad"}, None]):
            files = build._jsd_files("o/r")
        self.assertEqual(files, [])

    def test_jsd_files_skips_malformed_entries(self):
        payload = {
            "files": [
                {"name": None, "size": 500},
                {"name": 123, "size": 500},
                {"type": "file", "name": "bad.yaml", "size": "not-a-number"},
                {"type": "file", "name": "ok.yaml", "size": 1000},
            ]
        }
        with mock.patch.object(build, "_gh_json", return_value=payload):
            files = build._jsd_files("o/r")
        self.assertEqual(files, [("main", "ok.yaml", 1000)])

    def test_discover_caps_search_queries_without_token(self):
        with mock.patch.object(build, "get_gh_token", return_value=""), mock.patch.object(
            build, "_gh_json", side_effect=RuntimeError("rate limit")
        ) as gh_json:
            added = build.discover_sources({"active_sources": []})

        self.assertEqual(added, 0)
        self.assertEqual(gh_json.call_count, 8)

    def test_discover_dedupes_and_caps_repositories(self):
        payload = {
            "items": [
                {"full_name": "o/a"},
                {"full_name": "o/a"},
                {"full_name": "o/b"},
                {"full_name": "o/c"},
            ]
        }
        with mock.patch.object(build, "get_gh_token", return_value="token"), mock.patch.object(
            build, "_gh_json", return_value=payload
        ), mock.patch.object(build, "_jsd_files", return_value=[]) as jsd_files, mock.patch.object(
            build, "MAX_DISCOVERY_REPOS", 2
        ):
            added = build.discover_sources({"active_sources": []})

        self.assertEqual(added, 0)
        self.assertEqual([call.args[0] for call in jsd_files.call_args_list], ["o/a", "o/b"])


class SourceGovernanceTests(unittest.TestCase):
    def test_build_effective_sources_respects_probation_and_canonical_retired(self):
        now = time.time()
        probation_url = "https://cdn.jsdelivr.net/gh/o/prob@main/fast.yaml"
        retired_jsd = "https://cdn.jsdelivr.net/gh/o/ret@main/fast.yaml"
        retired_raw = "https://raw.githubusercontent.com/o/ret/main/fast.yaml"
        active = [
            probation_url,
            retired_raw,
            "https://cdn.jsdelivr.net/gh/o/good@main/fast.yaml",
        ]
        state = {
            "active_sources": active,
            "probation_sources": {probation_url: now + 3600},
            "retired_sources": {retired_jsd: now + 3600},
        }

        effective = build.build_effective_sources(state)

        self.assertNotIn(probation_url, effective)
        self.assertNotIn(retired_raw, effective)
        self.assertIn(active[2], effective)

    def test_expired_probation_is_retried(self):
        now = time.time()
        probation_url = "https://cdn.jsdelivr.net/gh/o/old@main/fast.yaml"
        effective = build.build_effective_sources(
            {
                "active_sources": [],
                "probation_sources": {probation_url: now - 1},
                "retired_sources": {},
            }
        )
        self.assertIn(probation_url, effective)

    def test_discovery_waits_for_cooldown_below_target(self):
        now = 1_000_000.0
        self.assertFalse(
            build.should_discover(
                {"last_discover": now - build.DISCOVERY_MIN_INTERVAL + 1},
                build.TARGET_HEALTHY_SOURCES - 3,
                now,
            )
        )
        self.assertTrue(
            build.should_discover(
                {"last_discover": now - build.DISCOVERY_MIN_INTERVAL},
                build.TARGET_HEALTHY_SOURCES - 3,
                now,
            )
        )
        self.assertFalse(
            build.should_discover(
                {"last_discover": now - 3600},
                build.TARGET_HEALTHY_SOURCES,
                now,
            )
        )
        self.assertTrue(
            build.should_discover(
                {"last_discover": now - build.DISCOVER_EVERY - 1},
                build.TARGET_HEALTHY_SOURCES,
                now,
            )
        )

    def test_discover_skips_probation_and_retired_canonical_sources(self):
        now = time.time()
        probation_url = "https://cdn.jsdelivr.net/gh/o/prob@main/fast.yaml"
        retired_url = "https://raw.githubusercontent.com/o/ret/main/fast.yaml"
        state = {
            "active_sources": [],
            "probation_sources": {probation_url: now + 3600},
            "retired_sources": {retired_url: now + 3600},
            "source_stats": {},
        }
        search_payload = {"items": [{"full_name": "o/prob"}, {"full_name": "o/ret"}]}
        with mock.patch.object(build, "_gh_json", return_value=search_payload), mock.patch.object(
            build, "_jsd_files", return_value=[("main", "fast.yaml", 1000)]
        ), mock.patch.object(build, "_count_keep", return_value=10):
            added = build.discover_sources(state)

        self.assertEqual(added, 0)
        self.assertEqual(state["active_sources"], [])


class MainFlowTests(unittest.TestCase):
    def test_main_preserves_state_when_probe_below_threshold(self):
        original_pairs = build.probe_pairs
        build.probe_pairs = []
        node = {
            "name": "node-1",
            "type": "trojan",
            "server": "example.com",
            "port": 443,
            "password": "secret",
        }
        try:
            with mock.patch.object(build, "load_state", return_value={}), mock.patch.object(
                build, "build_effective_sources", return_value=["https://example.test/sub.yaml"]
            ), mock.patch.object(build, "collect", return_value=[node]), mock.patch.object(
                build, "prefilter", return_value=[node]
            ), mock.patch.object(build, "probe", return_value=[]), mock.patch.object(
                build, "update_source_governance"
            ) as update_governance, mock.patch.object(build, "save_state") as save_state, mock.patch.object(
                build, "write"
            ) as write_profile:
                rc = build.main()
        finally:
            build.probe_pairs = original_pairs

        self.assertEqual(rc, 1)
        update_governance.assert_not_called()
        save_state.assert_not_called()
        write_profile.assert_not_called()

    def test_main_saves_state_after_profile_and_report(self):
        original_pairs = build.probe_pairs
        node = {
            "name": "node-1",
            "type": "trojan",
            "server": "example.com",
            "port": 443,
            "password": "secret",
        }
        build.probe_pairs = [(10, node)]
        order = []
        try:
            with mock.patch.object(build, "load_state", return_value={}), mock.patch.object(
                build, "build_effective_sources", return_value=["https://example.test/sub.yaml"]
            ), mock.patch.object(build, "collect", return_value=[node]), mock.patch.object(
                build, "prefilter", return_value=[node]
            ), mock.patch.object(build, "probe", return_value=[node]), mock.patch.object(
                build, "update_source_governance", return_value=1
            ), mock.patch.object(build, "should_discover", return_value=False), mock.patch.object(
                build, "select_final_nodes", return_value=[node]
            ), mock.patch.object(
                build, "write", side_effect=lambda *args: order.append("write")
            ), mock.patch.object(
                build, "write_report", side_effect=lambda *args: order.append("write_report")
            ), mock.patch.object(
                build, "save_state", side_effect=lambda *args: order.append("save_state")
            ), mock.patch.object(build, "MIN_TOTAL_VALID_NODES", 1), mock.patch.object(
                build, "MIN_CONTRIBUTING_SOURCES", 0
            ):
                rc = build.main()
        finally:
            build.probe_pairs = original_pairs

        self.assertEqual(rc, 0)
        self.assertEqual(order, ["write", "write_report", "save_state"])

    def test_main_preserves_state_when_final_nodes_below_threshold(self):
        original_pairs = build.probe_pairs
        node = {
            "name": "node-1",
            "type": "trojan",
            "server": "example.com",
            "port": 443,
            "password": "secret",
        }
        build.probe_pairs = [(10, node)]
        try:
            with mock.patch.object(build, "load_state", return_value={}), mock.patch.object(
                build, "build_effective_sources", return_value=["https://example.test/sub.yaml"]
            ), mock.patch.object(build, "collect", return_value=[node]), mock.patch.object(
                build, "prefilter", return_value=[node]
            ), mock.patch.object(build, "probe", return_value=[node]), mock.patch.object(
                build, "update_source_governance", return_value=1
            ), mock.patch.object(build, "should_discover", return_value=False), mock.patch.object(
                build, "select_final_nodes", return_value=[]
            ), mock.patch.object(build, "write") as write_profile, mock.patch.object(
                build, "write_report"
            ) as write_report, mock.patch.object(build, "save_state") as save_state, mock.patch.object(
                build, "MIN_TOTAL_VALID_NODES", 1
            ):
                rc = build.main()
        finally:
            build.probe_pairs = original_pairs

        self.assertEqual(rc, 1)
        write_profile.assert_not_called()
        write_report.assert_not_called()
        save_state.assert_not_called()


class ReportTests(unittest.TestCase):
    def test_report_counts_only_speed_verified_nodes(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            original_report = build.REPORT_FILE
            build.REPORT_FILE = os.path.join(tmpdir, "report.json")
            final_nodes = [
                {"name": "fast", "type": "trojan"},
                {"name": "slow", "type": "trojan"},
                {"name": "untested", "type": "hysteria2"},
            ]
            try:
                with mock.patch.object(build, "speeds_kbps", {"fast": 800.0, "slow": 100.0}), mock.patch.object(
                    build, "NODE_SRC", {"fast": "s1", "slow": "s2", "untested": "s3"}
                ), mock.patch.object(build, "probe_pairs", []):
                    build.write_report(
                        1,
                        3,
                        final_nodes,
                        {
                            "last_healthy_sources": 1,
                            "active_sources": [],
                            "probation_sources": {},
                            "retired_sources": {},
                        },
                    )
                with open(build.REPORT_FILE, encoding="utf-8") as handle:
                    report = json.load(handle)
            finally:
                build.REPORT_FILE = original_report

        self.assertEqual(report["final_nodes"], 3)
        self.assertEqual(report["speed_verified_nodes"], 1)
        self.assertEqual(report["unverified_nodes"], 2)
        self.assertEqual(report["avg_speed_kbps"], 800.0)
        self.assertEqual(report["max_speed_kbps"], 800.0)


if __name__ == "__main__":
    unittest.main()
