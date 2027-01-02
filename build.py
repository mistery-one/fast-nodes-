#!/usr/bin/env python3
"""
企业级高品质 Clash 订阅聚合、三阶段 Mihomo 实测、分级源池治理与质量门槛控制脚本 (build.py)

核心能力：
1. 协议感知粗筛：UDP/QUIC（hysteria2, hysteria, tuic）直通 Mihomo 实测，TCP 协议并发握手粗筛。
2. 合规校验 + 指纹去重 + 同名消歧：防畸形节点拖垮启动，跨源去重不误杀异源同名节点。
3. 三阶段实测：
   - Stage 1：Google / Cloudflare 204 延迟初筛
   - Stage 2：Top 候选二次复测去抖动
   - Stage 3：通过临时混合代理端口实测下载吞吐（KB/s），过滤慢节点并按速度优先排序
4. 分级源池治理：seed / active / probation / retired 状态机 + 健康源保底防断流 + 提前扩源。
"""

from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
import datetime
import gzip
import hashlib
import io
import json
import math
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import yaml
import zlib

SEED_SOURCES = [
    "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/all-verified/clash-0001.yaml",
    "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/all-verified/clash-0002.yaml",
    "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/all-verified/clash-0003.yaml",
    "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/all-verified/clash-0004.yaml",
    "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/all-verified/clash-0005.yaml",
    "https://cdn.jsdelivr.net/gh/Barabama/FreeNodes@main/nodes/merged.yaml",
    "https://cdn.jsdelivr.net/gh/Barabama/FreeNodes@main/nodes/clashmeta.yaml",
    "https://cdn.jsdelivr.net/gh/anaer/Sub@main/clash.yaml",
    "https://cdn.jsdelivr.net/gh/cipherorcom/free-nodes@main/mihomo.yaml",
    "https://cdn.jsdelivr.net/gh/ermaozi/get_subscribe@main/subscribe/clash.yml",
    "https://cdn.jsdelivr.net/gh/snakem982/proxypool@main/source/clash-meta-2.yaml",
    "https://cdn.jsdelivr.net/gh/lyy00702/clash-node-aggregator@main/dist/clash.yaml",
    "https://cdn.jsdelivr.net/gh/chengaopan/AutoMergePublicNodes@main/list.meta.yml",
    "https://cdn.jsdelivr.net/gh/chengaopan/AutoMergePublicNodes@main/list.yml",
    "https://cdn.jsdelivr.net/gh/LeilaoMi/AutoMergePublicNodes-Optimized@main/output/global.yaml",
    "https://cdn.jsdelivr.net/gh/haiwanai/free-nodes@main/sub.yaml",
    "https://cdn.jsdelivr.net/gh/zhuhaiuk/free-nodes@main/clash_config.yaml",
    "https://cdn.jsdelivr.net/gh/lorenzazy7kenyon/free-vpn-subscriptions@main/output/clash.yaml",
    "https://cdn.jsdelivr.net/gh/elvisl8/sub-collector@main/out/merged-clash.yaml",
    "https://cdn.jsdelivr.net/gh/Ruk1ng001/freeSub@main/clash.yaml",
    "https://cdn.jsdelivr.net/gh/jostar1101/free-clash-sub@main/clash-merged-clean.yaml",
    "https://cdn.jsdelivr.net/gh/vastguo/clash-nodes@main/clash/latest.yaml",
    "https://cdn.jsdelivr.net/gh/evangrubb/sub-web@main/front-x.yaml",
    "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/all/clash.yaml",
    "https://cdn.jsdelivr.net/gh/shifeiquan520/shifeiquan3@main/output/clash.yaml",
    "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/clash.yaml",
    "https://cdn.jsdelivr.net/gh/Barabama/FreeNodes@main/nodes/nodev2ray.yaml",
    "https://cdn.jsdelivr.net/gh/lanzm/MetaFetch@master/list.meta.yml",
    "https://cdn.jsdelivr.net/gh/ripaojiedian/freenode@main/clash",
    "https://cdn.jsdelivr.net/gh/looomix/Node-Configs@main/configs/clash/config.yaml",
    "https://cdn.jsdelivr.net/gh/auuuu4/clash-sub-auto@master/s/y37ocm2gmz4m018gwkfbrraeaijr/sub.yaml",
    "https://cdn.jsdelivr.net/gh/aghorbani84/ray-finder@master/output/clash-china.yaml",
    "https://cdn.jsdelivr.net/gh/awwy1222/node-checker-sub@main/sub.yaml",
    "https://cdn.jsdelivr.net/gh/Leechuihui/FreeHarbor@main/clients/clash.yaml",
    "https://cdn.jsdelivr.net/gh/liuweicool77-maker/free-node-hub@main/dist/free-proxies.yaml",
    "https://cdn.jsdelivr.net/gh/kzeng/free-proxy-airport@master/docs/clash.yaml",
    "https://cdn.jsdelivr.net/gh/peasoft/NoMoreWalls@master/list.meta.yml",
    "https://cdn.jsdelivr.net/gh/peasoft/NoMoreWalls@master/list.yml",
    "https://cdn.jsdelivr.net/gh/PuddinCat/BestClash@main/proxies.yaml",
    "https://cdn.jsdelivr.net/gh/mfuu/v2ray@master/clash.yaml",
    "https://cdn.jsdelivr.net/gh/mahdibland/V2RayAggregator@master/Eternity.yml",
    "https://cdn.jsdelivr.net/gh/mahdibland/SSAggregator@master/Eternity.yml",
    "https://cdn.jsdelivr.net/gh/Pawdroid/Free-servers@main/clash.yaml",
    "https://cdn.jsdelivr.net/gh/aiboboxx/clashfree@main/clash.yml",
    "https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/All_Configs_Sub.yaml",
    "https://cdn.jsdelivr.net/gh/lagzian/SS-Collector@main/mix_clash.yaml",
    "https://cdn.jsdelivr.net/gh/AzadNetCH/Clash@main/AzadNet.yml",
    "https://cdn.jsdelivr.net/gh/snakem982/proxypool@main/source/clash-meta.yaml",
    "https://cdn.jsdelivr.net/gh/Barabama/FreeNodes@main/nodes/clashfree.yaml",
    "https://cdn.jsdelivr.net/gh/Barabama/FreeNodes@main/nodes/wenode.yaml",
    "https://cdn.jsdelivr.net/gh/Barabama/FreeNodes@main/nodes/ndnode.yaml",
    "https://cdn.jsdelivr.net/gh/freefq/free@master/clash.yaml",
    "https://cdn.jsdelivr.net/gh/wrfree/free@main/clash.yaml",
    "https://cdn.jsdelivr.net/gh/w1770946466/Auto_proxy@main/Long_term_subscription_num.yaml",
    "https://cdn.jsdelivr.net/gh/vxiaov/free_proxies@main/clash/clash.provider.yaml",
    "https://cdn.jsdelivr.net/gh/openrunner/clash-freenode@main/clash.yaml",
    "https://cdn.jsdelivr.net/gh/zhangkaiitugithub/passcro@main/speednodes.yaml",
    "https://cdn.jsdelivr.net/gh/NiREvil/vless@main/sub/clash-meta.yml",
    "https://cdn.jsdelivr.net/gh/Surfboardv2ray/TGParse@main/config/clash.yaml",
    "https://cdn.jsdelivr.net/gh/Kwinshadow/TelegramV2rayCollector@main/sublinks/clash.yaml",
    "https://cdn.jsdelivr.net/gh/Alvin9999/pac2@latest/clash/config.yaml",
    "https://cdn.jsdelivr.net/gh/shaoyouvip/free@main/mihomo.yaml",
    "https://cdn.jsdelivr.net/gh/kooker/FreeSubsCheck@main/mihomo.yaml",
    # Additional tested public sources (verified 2027-01-02, raw GitHub first).
    "https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/clash.yaml",
    "https://raw.githubusercontent.com/krisxu23/FreeProxy-sub/main/output/residential-clash.yaml",
    "https://raw.githubusercontent.com/cbusifabcap/daily_free_vpn/main/sub/ClashMeta.yml",
    "https://raw.githubusercontent.com/VPN-Subcription-Links/ClashX-V2Ray-TopFreeProxy/main/combine/clash.config.yaml",
    "https://raw.githubusercontent.com/freenodess/freenodess/main/nodes/clash.yaml",
    "https://raw.githubusercontent.com/SnapdragonLee/SystemProxy/master/dist/clash_config_extra.yaml",
    "https://raw.githubusercontent.com/SnapdragonLee/SystemProxy/master/dist/clash_config_extra_US.yaml",
    "https://radarhub.top/clash.yaml",
    "https://raw.githubusercontent.com/xyfqzy/free-nodes/main/docs/subscriptions/clash.yaml",
    "https://raw.githubusercontent.com/sunmiao4458/free-proxy-airport/main/output/clash.yaml",
    "https://raw.githubusercontent.com/lemonnova/free-clash-nodes/main/clash.yaml",
    "https://raw.githubusercontent.com/badhope/nodepulse/main/site/clash.yaml",
]

KEEP_TYPES = ("hysteria2", "anytls", "trojan", "hysteria", "tuic")
UDP_TYPES = ("hysteria2", "hysteria", "tuic")
TCP_TYPES = ("trojan", "anytls")
STABLE_TCP_GROUP = "稳定-TCP"
REGION_ORDER = ("美国", "香港", "台湾", "日本", "新加坡", "韩国", "德国", "法国", "英国")
RESERVED_PROXY_NAMES = frozenset(
    {
        "DIRECT",
        "REJECT",
        "GLOBAL",
        "SPEED_TEST",
        STABLE_TCP_GROUP,
        "自动-综合最快",
        "自动选择",
        "故障转移",
        "DNS解析",
        "手动",
    }
    | {f"自动-{node_type}" for node_type in KEEP_TYPES}
    | {f"地区-{region}" for region in REGION_ORDER}
)
CHECK_URL = "https://cp.cloudflare.com/generate_204"
FALLBACK_CHECK_URL = "https://www.gstatic.com/generate_204"
SPEED_TEST_URLS = (
    "https://speed.cloudflare.com/__down?bytes=4000000",
    "https://cachefly.cachefly.net/5mb.test",
)
OUT = "fast.yaml"
REPORT_FILE = "build_report.json"
STATE_FILE = "sources_state.json"
MIHOMO_FALLBACK_VER = "v1.19.34"

MIN_RATIO = 0.03
MIN_HEALTHY_SOURCES = 5
TARGET_HEALTHY_SOURCES = 18
DISCOVER_EVERY = 6 * 3600
PROBATION_TTL = 24 * 3600
RETIRED_TTL = 7 * 86400
STATS_RETENTION = 14 * 86400
MAX_FAIL_STREAK = 3
MIN_NEW_NODES = 5
DISCOVERY_MIN_INTERVAL = 30 * 60
DISCOVERY_BUDGET_S = 300.0
MAX_SOURCES = 240
MAX_DISCOVERY_REPOS = 180
MAX_FILES_PER_REPO = 8
MAX_FETCH_BYTES = 15 * 1024 * 1024
MAX_NODES_PER_SOURCE = 2000
MAX_TOTAL_CANDIDATES = 30000
MAX_PROBE_NODES = 2200
MAX_PER_PROTOCOL = 45
PROTOCOL_LIMITS = {"hysteria2": 30, "hysteria": 15, "tuic": 8}
MAX_PER_SOURCE_SOFT = 12
MIN_TOTAL_VALID_NODES = 10
MIN_CONTRIBUTING_SOURCES = 2
MAX_AVG_DELAY_MS = 1000
SPEED_TEST_TOP_N = 120
SPEED_TEST_BUDGET_S = 720.0
SPEED_TEST_TIMEOUT_S = 7.0
FINAL_STABILITY_ROUNDS = 2
FINAL_STABILITY_PAUSE_S = 2.0
MIN_SPEED_KBPS = 500.0
SPEED_SCORE_WEIGHT = 0.70
DELAY_SCORE_WEIGHT = 0.30
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
EXTERNAL_CONTROLLER = "127.0.0.1:9090"

PROXY_APPS = [
    "com.dreamotion.roadtovalor",
    "com.dreamotion.empire",
    "com.hotplaygames.gt",
    "com.worldwar2.ww2.strategy.games",
    "com.theonegames.gunshipbattle",
    "com.forgegames.warshipswarfare",
    "com.android1939.kardsapk",
    "com.kardz.www",
    "com.example.KARDSDIY",
    "com.easytech.wc3",
    "com.easytech.wc4",
    "com.easytech.wc4.android",
    "com.easytechsg.wc4",
    "com.easytech.wc5743",
    "com.beta.wc5",
    "com.easytech.iron",
    "top.easytech.app1346",
    "dev.imranr.obtainium.fdroid",
    "com.android.vending",
    "com.google.android.play.games",
    "com.google.android.gms",
    "com.openai.chatgpt",
    "com.google.android.apps.bard",
    "ai.x.grok",
    "com.google.android.googlequicksearchbox",
    "jp.pxv.android",
    "org.eu.cocomi.pxvek",
    "com.xjs.ehviewer",
    "com.github.android",
]

NODE_SRC = {}
SRC_CAND = {}
probe_pairs = []
delays = {}
speeds_kbps = {}
node_scores = {}

_JSD_RE = re.compile(r"^https?://cdn\.jsdelivr\.net/gh/([^/]+/[^/@]+)@([^/]+)/(.+)$")
_RAW_RE = re.compile(r"^https?://raw\.githubusercontent\.com/([^/]+/[^/]+)/([^/]+)/(.+)$")
_YAML_HINT_RE = re.compile(r"(clash|mihomo|meta|sub|node|prox|merge|free|all|global|verge)", re.I)


def safe_float(value, default: float = 0.0) -> float:
    try:
        result = float(value)
        return result if math.isfinite(result) else default
    except (TypeError, ValueError, OverflowError):
        return default


def safe_int(value, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def canonical_source_key(url: str) -> str:
    m = _JSD_RE.match(url)
    if m:
        return f"gh:{m.group(1).lower()}@{m.group(2)}/{m.group(3)}"
    m = _RAW_RE.match(url)
    if m:
        return f"gh:{m.group(1).lower()}@{m.group(2)}/{m.group(3)}"
    return url.strip()


def mirror_urls(url: str) -> list:
    urls = [url]
    m = _JSD_RE.match(url)
    if m:
        repo, ref, path = m.groups()
        if ref != "latest":
            urls.append(f"https://raw.githubusercontent.com/{repo}/{ref}/{path}")
    else:
        m = _RAW_RE.match(url)
        if m:
            repo, ref, path = m.groups()
            urls.append(f"https://cdn.jsdelivr.net/gh/{repo}@{ref}/{path}")
    return urls


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _pick_two_free_ports() -> tuple[int, int]:
    """一次申请两个互不冲突的本地空闲端口。"""
    s1, s2 = _reserve_distinct_ports()
    try:
        return int(s1.getsockname()[1]), int(s2.getsockname()[1])
    finally:
        s1.close()
        s2.close()


def _reserve_distinct_ports() -> tuple[socket.socket, socket.socket]:
    s1 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s1.bind(("127.0.0.1", 0))
        s2.bind(("127.0.0.1", 0))
        if s1.getsockname()[1] == s2.getsockname()[1]:
            s2.close()
            s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s2.bind(("127.0.0.1", 0))
        return s1, s2
    except Exception:
        s1.close()
        s2.close()
        raise


def _atomic_write_text(path: str, content: str) -> None:
    """使用同目录临时文件 + fsync + os.replace 原子写盘。"""
    parent = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp_", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    except Exception:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        raise


def get_gh_token() -> str:
    for key in ("GH_PAT", "GH_TOKEN", "GITHUB_TOKEN"):
        val = os.environ.get(key, "").strip()
        if val:
            return val
    return ""


def fetch(url: str, timeout: int = 35) -> str:
    parsed = urllib.parse.urlparse(str(url))
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("仅支持 http/https 订阅源")
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept-Encoding": "gzip, identity",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read(MAX_FETCH_BYTES + 1)
        if len(raw) > MAX_FETCH_BYTES:
            raise ValueError(f"响应超过上限 {MAX_FETCH_BYTES} bytes")
        enc = (r.headers.get("Content-Encoding") or "").lower()
        if "gzip" in enc or raw[:2] == b"\x1f\x8b":
            try:
                raw = gzip.GzipFile(fileobj=io.BytesIO(raw)).read(MAX_FETCH_BYTES + 1)
            except (OSError, EOFError, zlib.error) as exc:
                raise ValueError("无效或损坏的 gzip") from exc
            if len(raw) > MAX_FETCH_BYTES:
                raise ValueError(f"解压后的响应超过上限 {MAX_FETCH_BYTES} bytes")
        return raw.decode("utf-8-sig", "ignore")


def fetch_one(url: str, timeout: int = 35):
    last_err = None
    for candidate in mirror_urls(url):
        try:
            data = yaml.safe_load(fetch(candidate, timeout=timeout))
            if isinstance(data, dict) and isinstance(data.get("proxies"), list) and data["proxies"]:
                return data
            last_err = ValueError("非包含有效 proxies 列表的 Clash YAML")
        except Exception as e:
            last_err = e
    print(f"跳过源 {url}: {last_err}", file=sys.stderr)
    return None


_NODE_COMMON_FIELDS = frozenset(
    {
        "name",
        "type",
        "server",
        "port",
        "udp",
        "tfo",
        "ip-version",
        "interface-name",
        "routing-mark",
        "mptcp",
        "dialer-proxy",
        "smux",
        "sni",
        "servername",
        "alpn",
        "skip-cert-verify",
        "client-fingerprint",
        "fingerprint",
        "tls",
        "network",
        "fast-open",
        "ca",
        "ca-str",
        "ech-opts",
    }
)
_NODE_ALLOWED_FIELDS = {
    "hysteria2": _NODE_COMMON_FIELDS
    | {
        "password",
        "ports",
        "hop-interval",
        "up",
        "down",
        "obfs",
        "obfs-password",
        "realm-opts",
        "pinSHA256",
        "protocol",
    },
    "anytls": _NODE_COMMON_FIELDS
    | {
        "password",
        "idle-session-check-interval",
        "idle-session-timeout",
        "min-idle-session",
    },
    "trojan": _NODE_COMMON_FIELDS
    | {"password", "flow", "reality-opts", "ws-opts", "grpc-opts", "h2-opts", "http-opts"},
    "hysteria": _NODE_COMMON_FIELDS
    | {
        "auth-str",
        "auth_str",
        "auth",
        "password",
        "up",
        "down",
        "obfs",
        "obfs-password",
        "protocol",
        "disable-sni",
        "ports",
        "hop-interval",
        "recv-window-conn",
        "recv-window",
        "disable-mtu-discovery",
    },
    "tuic": _NODE_COMMON_FIELDS
    | {
        "uuid",
        "password",
        "token",
        "disable-sni",
        "udp-relay-mode",
        "congestion-controller",
        "reduce-rtt",
        "heartbeat-interval",
        "request-timeout",
        "udp-over-stream",
        "udp-over-stream-version",
    },
}
_NODE_SCALAR_TEXT_FIELDS = frozenset(
    {
        "sni",
        "servername",
        "obfs",
        "obfs-password",
        "client-fingerprint",
        "fingerprint",
        "protocol",
        "auth-str",
        "auth_str",
        "auth",
        "password",
        "uuid",
        "token",
        "flow",
        "interface-name",
        "dialer-proxy",
        "ca",
        "ca-str",
    }
)
_NODE_BOOL_FIELDS = frozenset(
    {
        "udp",
        "tfo",
        "skip-cert-verify",
        "tls",
        "disable-sni",
        "fast-open",
        "mptcp",
        "reduce-rtt",
        "disable-mtu-discovery",
        "udp-over-stream",
    }
)
_NODE_DICT_FIELDS = frozenset(
    {"smux", "realm-opts", "ws-opts", "grpc-opts", "h2-opts", "http-opts", "reality-opts", "ech-opts"}
)
_NODE_NUMBER_FIELDS = frozenset(
    {
        "hop-interval",
        "heartbeat-interval",
        "request-timeout",
        "recv-window-conn",
        "recv-window",
        "min-idle-session",
        "idle-session-check-interval",
        "idle-session-timeout",
        "udp-over-stream-version",
        "routing-mark",
    }
)
_NODE_REQUIRED_TEXT_FIELDS = frozenset(
    {"network", "ip-version", "pinSHA256", "udp-relay-mode", "congestion-controller"}
)


def _coerce_bool(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ("true", "1", "yes", "on"):
            return True
        if lowered in ("false", "0", "no", "off"):
            return False
    return None


_NUMBER_RE = re.compile(r"^[0-9]+$")


def _coerce_number(value):
    if isinstance(value, bool) or value is None or isinstance(value, (dict, list)):
        return None
    if isinstance(value, int):
        return value if 0 <= value <= 0xFFFFFFFF else None
    if isinstance(value, float):
        if not math.isfinite(value) or not value.is_integer():
            return None
        number = int(value)
        return number if 0 <= number <= 0xFFFFFFFF else None
    if isinstance(value, str):
        stripped = value.strip()
        if not _NUMBER_RE.match(stripped):
            return None
        try:
            integer = int(stripped)
        except ValueError:
            return None
        return integer if 0 <= integer <= 0xFFFFFFFF else None
    return None


def _has_text_value(value) -> bool:
    if isinstance(value, float) and not math.isfinite(value):
        return False
    return isinstance(value, (str, int, float)) and not isinstance(value, bool) and bool(str(value).strip())


_BANDWIDTH_RE = re.compile(r"^\s*\+?([0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)\s*(?:[kmgt]?bps)?\s*$", re.I)
_YAML11_AMBIGUOUS_RE = re.compile(r"^\s*(?:y|yes|n|no|true|false|on|off|null|~)\s*$", re.I)
_YAML_AMBIGUOUS_TOKENS = frozenset(
    {
        "nan",
        "+nan",
        "-nan",
        "inf",
        "+inf",
        "-inf",
        "infinity",
        "+infinity",
        "-infinity",
        ".nan",
        "+.nan",
        "-.nan",
        ".inf",
        "+.inf",
        "-.inf",
        ".infinity",
        "+.infinity",
        "-.infinity",
    }
)


def _is_yaml_ambiguous_text(value: str) -> bool:
    text = value.strip()
    return bool(_YAML11_AMBIGUOUS_RE.match(text)) or text.casefold() in _YAML_AMBIGUOUS_TOKENS


def _has_yaml_ambiguous_scalar(value, _seen=None) -> bool:
    if value is None:
        return True
    if isinstance(value, bool):
        return False
    if isinstance(value, float):
        return not math.isfinite(value)
    if isinstance(value, str):
        return _is_yaml_ambiguous_text(value)
    if isinstance(value, dict):
        if _seen is None:
            _seen = set()
        if id(value) in _seen:
            return True
        _seen.add(id(value))
        try:
            return any(
                not isinstance(k, str)
                or _is_yaml_ambiguous_text(k)
                or _has_yaml_ambiguous_scalar(v, _seen)
                for k, v in value.items()
            )
        finally:
            _seen.discard(id(value))
    if isinstance(value, list):
        if _seen is None:
            _seen = set()
        if id(value) in _seen:
            return True
        _seen.add(id(value))
        try:
            return any(_has_yaml_ambiguous_scalar(v, _seen) for v in value)
        finally:
            _seen.discard(id(value))
    return False


def _valid_ports_spec(value) -> bool:
    if isinstance(value, bool) or value is None:
        return False
    if isinstance(value, int):
        return 1 <= value <= 65535
    if isinstance(value, str):
        parts = [p.strip() for p in value.split(",")]
        for part in parts:
            m = re.fullmatch(r"([0-9]{1,5})(?:-([0-9]{1,5}))?", part)
            if not m:
                return False
            start = int(m.group(1))
            end = int(m.group(2)) if m.group(2) else start
            if not (1 <= start <= end <= 65535):
                return False
        return bool(parts)
    if isinstance(value, list):
        return bool(value) and all(
            not isinstance(part, list) and _valid_ports_spec(part) for part in value
        )
    return False


def _valid_bandwidth(value) -> bool:
    if isinstance(value, (bool, type(None))):
        return False
    if isinstance(value, (int, float)):
        try:
            return value >= 0 and math.isfinite(float(value))
        except (OverflowError, ValueError, TypeError):
            return False
    if isinstance(value, str):
        m = _BANDWIDTH_RE.match(value)
        if not m:
            return False
        try:
            return math.isfinite(float(m.group(1)))
        except (ValueError, OverflowError):
            return False
    return False


def normalize_node(p: dict):
    if not isinstance(p, dict):
        return None
    ptype = str(p.get("type") or "").strip().lower()
    if ptype not in KEEP_TYPES:
        return None

    raw_server = p.get("server")
    if not isinstance(raw_server, str):
        return None
    server = raw_server.strip()
    if not server:
        return None
    raw_port = p.get("port")
    if isinstance(raw_port, bool):
        return None
    if isinstance(raw_port, str):
        text_port = raw_port.strip()
        if not re.fullmatch(r"[0-9]{1,5}", text_port):
            return None
        raw_port = int(text_port)
    elif isinstance(raw_port, float):
        if not math.isfinite(raw_port) or not raw_port.is_integer():
            return None
        raw_port = int(raw_port)
    elif not isinstance(raw_port, int):
        return None
    port = raw_port
    if not (1 <= port <= 65535):
        return None

    if ptype in ("hysteria2", "trojan", "anytls"):
        if not _has_text_value(p.get("password")):
            return None
    elif ptype == "tuic":
        has_v5 = _has_text_value(p.get("uuid")) and _has_text_value(p.get("password"))
        has_v4 = _has_text_value(p.get("token"))
        if not (has_v5 or has_v4):
            return None
    elif ptype == "hysteria":
        if not any(_has_text_value(p.get(k)) for k in ("auth-str", "auth_str", "auth")):
            return None
        # mihomo requires both bandwidth fields for Hysteria v1; reject incomplete
        # nodes here so the probe YAML and the published profile always parse.
        if not all(_valid_bandwidth(p.get(k)) for k in ("up", "down")):
            return None

    allowed_fields = _NODE_ALLOWED_FIELDS[ptype]
    node = {k: v for k, v in p.items() if k in allowed_fields}
    for key in _NODE_REQUIRED_TEXT_FIELDS:
        if key not in node:
            continue
        value = node[key]
        if not isinstance(value, str) or not value.strip():
            return None
        node[key] = value.strip()
    for key in _NODE_SCALAR_TEXT_FIELDS:
        if key not in node:
            continue
        value = node[key]
        if value is None:
            if key in ("sni", "servername"):
                node.pop(key, None)
                continue
            return None
        if isinstance(value, (dict, list)):
            return None
        if isinstance(value, bool):
            if key in ("sni", "servername"):
                node.pop(key, None)
                continue
            return None
        if isinstance(value, float) and not math.isfinite(value):
            if key in ("sni", "servername"):
                node.pop(key, None)
                continue
            return None
        text_value = str(value).strip()
        if text_value and _is_yaml_ambiguous_text(text_value):
            # Clash Verge re-serializes strings such as 'off' without quotes;
            # mihomo then reads them as YAML 1.1 booleans and rejects the whole
            # profile. SNI-like fields can safely fall back to the default; any
            # other ambiguous text field makes the node itself unusable.
            if key in ("sni", "servername"):
                node.pop(key, None)
                continue
            return None
        if text_value:
            node[key] = text_value
        else:
            node.pop(key, None)
    for key in _NODE_BOOL_FIELDS:
        if key not in node:
            continue
        coerced_bool = _coerce_bool(node[key])
        if coerced_bool is None:
            return None
        node[key] = coerced_bool
    for key in _NODE_DICT_FIELDS:
        if key in node and not isinstance(node[key], dict):
            return None
    for key in _NODE_NUMBER_FIELDS:
        if key not in node:
            continue
        coerced_number = _coerce_number(node[key])
        if coerced_number is None:
            return None
        node[key] = coerced_number
    for key in ("up", "down"):
        if key in node and not _valid_bandwidth(node[key]):
            return None
    if "ports" in node:
        if not _valid_ports_spec(node["ports"]):
            return None
    if "alpn" in node:
        alpn = node["alpn"]
        if isinstance(alpn, str):
            alpn = [part.strip() for part in alpn.split(",") if part.strip()]
        elif isinstance(alpn, list):
            parts = []
            for part in alpn:
                if isinstance(part, bool) or not isinstance(part, (str, int, float)):
                    return None
                if isinstance(part, float) and not math.isfinite(part):
                    return None
                text_part = str(part).strip()
                if not text_part:
                    return None
                parts.append(text_part)
            alpn = parts
        else:
            return None
        if alpn:
            node["alpn"] = alpn
        else:
            node.pop("alpn", None)
    for key, value in node.items():
        if key in _NODE_DICT_FIELDS or key in ("alpn", "ports"):
            continue
        if isinstance(value, (dict, list)):
            return None

    realm_opts = node.get("realm-opts")
    if ptype == "hysteria2" and isinstance(realm_opts, dict) and realm_opts.get("enable"):
        node.pop("ports", None)
        node.pop("hop-interval", None)

    raw_name = p.get("name")
    name = raw_name.strip() if isinstance(raw_name, str) else ""
    name = name or f"{ptype}-{server}:{port}"
    node["type"] = ptype
    node["server"] = server
    node["port"] = port
    node["name"] = name
    if _has_yaml_ambiguous_scalar(node):
        return None
    return node


def node_fingerprint(node: dict) -> str:
    non_identity_fields = {"name", "udp", "tfo", "dialer-proxy"}
    connection = {
        key: value
        for key, value in node.items()
        if key not in non_identity_fields
    }
    if "server" in connection:
        connection["server"] = str(connection["server"]).strip().lower()
    for key in ("sni", "servername", "host"):
        if key in connection:
            connection[key] = str(connection[key]).strip().lower()
    raw = json.dumps(connection, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha1(raw.encode("utf-8", "ignore")).hexdigest()


def load_state() -> dict:
    default_state = {
        "last_discover": 0.0,
        "last_healthy_sources": 0,
        "active_sources": [],
        "probation_sources": {},
        "retired_sources": {},
        "source_stats": {},
    }
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            raw = json.load(f)
        if not isinstance(raw, dict):
            return default_state
    except Exception:
        return default_state

    now = time.time()

    def safe_expiry(value: object, max_ttl: int) -> float:
        expiry = safe_float(value, default=0.0)
        if expiry <= now or expiry > now + max_ttl:
            return 0.0
        return expiry

    def safe_timestamp(value: object) -> float:
        timestamp = safe_float(value, default=0.0)
        if timestamp < 0 or timestamp > now + DISCOVER_EVERY:
            return 0.0
        return timestamp

    def safe_count(value: object, maximum: int = 1_000_000_000) -> int:
        count = safe_int(value, default=-1)
        return count if 0 <= count <= maximum else 0

    retired = raw.get("retired_sources")
    if isinstance(retired, list):
        retired_map = {u: now + RETIRED_TTL for u in retired if isinstance(u, str)}
    elif isinstance(retired, dict):
        retired_map = {
            k: expiry
            for k, v in retired.items()
            if isinstance(k, str) and (expiry := safe_expiry(v, RETIRED_TTL)) > 0
        }
    else:
        retired_map = {}

    probation = raw.get("probation_sources")
    probation_map = (
        {
            k: expiry
            for k, v in probation.items()
            if isinstance(k, str) and (expiry := safe_expiry(v, PROBATION_TTL)) > 0
        }
        if isinstance(probation, dict)
        else {}
    )

    active_raw = raw.get("active_sources")
    active = [u for u in active_raw if isinstance(u, str)] if isinstance(active_raw, list) else []

    stats_raw = raw.get("source_stats")
    stats = {}
    if isinstance(stats_raw, dict):
        for url, info in stats_raw.items():
            if not isinstance(url, str) or not isinstance(info, dict):
                continue
            runs = safe_count(info.get("runs"))
            stats[url] = {
                "runs": runs,
                "ok_runs": min(safe_count(info.get("ok_runs")), runs),
                "fail_streak": min(safe_count(info.get("fail_streak")), runs),
                "total_ok_nodes": safe_count(info.get("total_ok_nodes")),
                "last_ratio": min(max(safe_float(info.get("last_ratio")), 0.0), 1.0),
                "score": min(max(safe_float(info.get("score")), 0.0), 100.0),
                "last_seen": safe_timestamp(info.get("last_seen")),
            }

    return {
        "last_discover": safe_timestamp(raw.get("last_discover")),
        "last_healthy_sources": safe_count(raw.get("last_healthy_sources"), MAX_SOURCES),
        "active_sources": active,
        "probation_sources": probation_map,
        "retired_sources": retired_map,
        "source_stats": stats,
    }


def save_state(st: dict) -> None:
    now = time.time()
    stats = st.get("source_stats") or {}
    seed_keys = {canonical_source_key(u) for u in SEED_SOURCES}
    st["source_stats"] = {
        url: info
        for url, info in stats.items()
        if isinstance(info, dict)
        and (canonical_source_key(url) in seed_keys or (now - safe_float(info.get("last_seen"))) <= STATS_RETENTION)
    }
    st["probation_sources"] = {
        u: exp for u, exp in (st.get("probation_sources") or {}).items() if exp > now
    }
    st["retired_sources"] = {
        u: exp for u, exp in (st.get("retired_sources") or {}).items() if exp > now
    }
    _atomic_write_text(STATE_FILE, json.dumps(st, ensure_ascii=False, indent=2))


def _blocked_source_keys(st: dict, now: float | None = None) -> set[str]:
    """返回仍在冷却/退榜期内的规范化源 key。"""
    now = time.time() if now is None else now
    blocked = set()
    for field in ("probation_sources", "retired_sources"):
        entries = st.get(field) or {}
        if not isinstance(entries, dict):
            continue
        for url, expiry in entries.items():
            if isinstance(url, str) and safe_float(expiry) > now:
                blocked.add(canonical_source_key(url))
    return blocked


def should_discover(st: dict, healthy_count: int, now: float | None = None) -> bool:
    now = time.time() if now is None else now
    last = safe_float(st.get("last_discover"), 0.0)
    if now - last > DISCOVER_EVERY:
        return True
    if healthy_count >= TARGET_HEALTHY_SOURCES:
        return False
    return now - last >= DISCOVERY_MIN_INTERVAL


def build_effective_sources(st: dict) -> list:
    now = time.time()
    active = st.get("active_sources") or []
    probation = st.get("probation_sources") or {}
    seed_keys = {canonical_source_key(u) for u in SEED_SOURCES}
    blocked_keys = _blocked_source_keys(st, now)

    due_probation = [u for u, exp in probation.items() if exp <= now]
    merged = []
    seen_keys = set()

    for u in list(SEED_SOURCES) + list(active) + due_probation:
        k = canonical_source_key(u)
        if k in seen_keys:
            continue
        if k not in seed_keys and k in blocked_keys:
            continue
        seen_keys.add(k)
        merged.append(u)
        if len(merged) >= MAX_SOURCES:
            break
    return merged


def collect(sources: list) -> list:
    with ThreadPoolExecutor(max_workers=20) as ex:
        datas = list(ex.map(fetch_one, sources))
    ok_cnt = sum(1 for d in datas if d)
    print(f"源抓取完成：成功 {ok_cnt} / 总计 {len(sources)}")

    NODE_SRC.clear()
    SRC_CAND.clear()
    seen_fps = set()
    used_names = set(RESERVED_PROXY_NAMES)
    nodes = []

    for url, data in zip(sources, datas):
        if not data:
            SRC_CAND[url] = 0
            continue
        c = 0
        processed = 0
        source_truncated = False
        for raw_p in data.get("proxies") or []:
            if processed >= MAX_NODES_PER_SOURCE:
                source_truncated = True
                break
            processed += 1
            if len(nodes) >= MAX_TOTAL_CANDIDATES:
                print(f"候选节点总数达到上限 {MAX_TOTAL_CANDIDATES}，停止继续收集。")
                source_truncated = True
                break
            node = normalize_node(raw_p)
            if not node:
                continue
            fp = node_fingerprint(node)
            if fp in seen_fps:
                continue
            seen_fps.add(fp)

            base_name = node["name"]
            name = base_name
            if name in used_names:
                idx = 2
                while f"{base_name} [{idx}]" in used_names:
                    idx += 1
                name = f"{base_name} [{idx}]"
            node["name"] = name
            used_names.add(name)

            nodes.append(node)
            NODE_SRC[name] = url
            c += 1
        SRC_CAND[url] = c
        if source_truncated:
            print(f"源节点数达到上限，已截断：{url}")
        if len(nodes) >= MAX_TOTAL_CANDIDATES:
            break

    valid_cand_sources = sum(1 for c in SRC_CAND.values() if c > 0)
    print(f"含目标协议候选节点的有效源：{valid_cand_sources} / 总计 {len(sources)}")
    return nodes


def _gh_json(url: str, timeout: int = 20):
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/vnd.github+json",
    }
    token = get_gh_token()
    parsed = urllib.parse.urlparse(str(url))
    if token and parsed.scheme == "https" and parsed.hostname == "api.github.com":
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "ignore"))


def _fetch_mihomo_release(release_ref: str, arch: str) -> tuple[str, str]:
    endpoint = "latest" if release_ref == "latest" else f"tags/{release_ref}"
    data = _gh_json(f"https://api.github.com/repos/MetaCubeX/mihomo/releases/{endpoint}")
    tag = str(data.get("tag_name") or "").strip()
    ver = tag if tag.startswith("v") else f"v{tag}" if tag else ""
    if not ver:
        raise ValueError("Mihomo release 缺少 tag_name")
    asset_name = f"mihomo-linux-{arch}-{ver}.gz"
    for asset in data.get("assets") or []:
        if not isinstance(asset, dict) or asset.get("name") != asset_name:
            continue
        digest = str(asset.get("digest") or "").strip().lower()
        if digest.startswith("sha256:"):
            hex_digest = digest.split(":", 1)[1]
            if re.fullmatch(r"[0-9a-f]{64}", hex_digest):
                return ver, hex_digest
        raise ValueError(f"Mihomo 资产缺少有效 SHA-256 digest: {asset_name}")
    raise ValueError(f"Mihomo release 未找到资产: {asset_name}")


def _resolve_mihomo_release(arch: str) -> tuple[str, str]:
    """获取 latest 版本及其官方 SHA-256 digest；不固定版本，失败时回退已知版本。"""
    try:
        return _fetch_mihomo_release("latest", arch)
    except Exception as exc:
        print(f"警告：读取 Mihomo latest release 失败，尝试回退版本 {MIHOMO_FALLBACK_VER}: {exc}", file=sys.stderr)
    return _fetch_mihomo_release(MIHOMO_FALLBACK_VER, arch)


def _sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _cached_mihomo_valid(out_path: str, stamp_path: str, ver: str, expected_sha256: str) -> bool:
    try:
        with open(stamp_path, encoding="utf-8") as stamp_file:
            parts = stamp_file.read().strip().lower().split(":")
    except OSError:
        return False
    if len(parts) != 3:
        return False
    if parts[0] != ver.lower() or parts[1] != expected_sha256.lower():
        return False
    if not re.fullmatch(r"[0-9a-f]{64}", parts[2]):
        return False
    try:
        return _sha256_file(out_path) == parts[2]
    except OSError:
        return False


def ensure_mihomo() -> str:
    if os.environ.get("FAST_NODES_USE_SYSTEM_MIHOMO", "").strip().lower() in ("1", "true", "yes", "on"):
        system_path = shutil.which("mihomo")
        if system_path:
            print("使用系统 mihomo（已显式允许跳过 release SHA-256 校验）。")
            return system_path
    arch = "arm64" if platform.machine().lower() in ("aarch64", "arm64") else "amd64"
    ver, expected_sha256 = _resolve_mihomo_release(arch)
    out_path = os.path.abspath("./mihomo")
    stamp_path = os.path.abspath("./mihomo.sha256")
    if os.path.exists(out_path) and os.access(out_path, os.X_OK):
        if _cached_mihomo_valid(out_path, stamp_path, ver, expected_sha256):
            return out_path
        print("现有 mihomo 缺少校验标记、文件损坏或不是当前 latest 版本，重新下载并校验…")
    url = f"https://github.com/MetaCubeX/mihomo/releases/download/{ver}/mihomo-linux-{arch}-{ver}.gz"
    print(f"正在下载 mihomo 内核 ({ver}, {arch})…")
    out_dir = os.path.dirname(out_path) or "."
    gz_fd, gz_path = tempfile.mkstemp(prefix=".mihomo_gz_", suffix=".gz", dir=out_dir)
    os.close(gz_fd)
    bin_tmp = None
    try:
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=180) as r, open(gz_path, "wb") as f:
            total = 0
            while True:
                chunk = r.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > 64 * 1024 * 1024:
                    raise ValueError("mihomo 压缩包超过 64MB 上限")
                f.write(chunk)
        actual_sha256 = _sha256_file(gz_path)
        if actual_sha256 != expected_sha256:
            raise ValueError(
                f"mihomo 压缩包 SHA-256 校验失败: 期望 {expected_sha256}, 实际 {actual_sha256}"
            )
        print("mihomo 压缩包 SHA-256 校验通过。")
        bin_fd, bin_tmp = tempfile.mkstemp(prefix=".mihomo_bin_", dir=out_dir)
        os.close(bin_fd)
        total_out = 0
        with gzip.open(gz_path, "rb") as gz_in, open(bin_tmp, "wb") as bin_out:
            while True:
                chunk = gz_in.read(65536)
                if not chunk:
                    break
                total_out += len(chunk)
                if total_out > 256 * 1024 * 1024:
                    raise ValueError("mihomo 解压后超过 256MB 上限")
                bin_out.write(chunk)
        os.chmod(bin_tmp, 0o755)
        binary_sha256 = _sha256_file(bin_tmp)
        os.replace(bin_tmp, out_path)
        _atomic_write_text(stamp_path, f"{ver.lower()}:{expected_sha256}:{binary_sha256}\n")
        return out_path
    finally:
        for tmp_path in (gz_path, bin_tmp):
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass


def tcp_alive(node: dict, timeout: float = 1.2) -> bool:
    if node.get("type") in UDP_TYPES:
        return True
    host = node.get("server")
    try:
        port = int(node.get("port") or 0)
    except (TypeError, ValueError):
        return False
    if not host or not (1 <= port <= 65535):
        return False
    try:
        with socket.create_connection((str(host), port), timeout=timeout):
            return True
    except Exception:
        return False


def prefilter(nodes: list) -> list:
    with ThreadPoolExecutor(max_workers=100) as ex:
        flags = list(ex.map(tcp_alive, nodes))
    alive = [n for n, f in zip(nodes, flags) if f]
    udp_count = sum(1 for n in alive if n["type"] in UDP_TYPES)
    print(f"协议感知粗筛：存活/直通 {len(alive)} / 候选 {len(nodes)}（含 UDP/QUIC 直通 {udp_count} 个）")

    if len(alive) > MAX_PROBE_NODES:
        buckets = defaultdict(list)
        for n in alive:
            buckets[n["type"]].append(n)
        sampled = []
        while len(sampled) < MAX_PROBE_NODES:
            progressed = False
            for t in KEEP_TYPES:
                if buckets[t]:
                    sampled.append(buckets[t].pop(0))
                    progressed = True
                    if len(sampled) >= MAX_PROBE_NODES:
                        break
            if not progressed:
                break
        print(f"探测上限截断：从 {len(alive)} 按协议轮转抽样至 {len(sampled)}")
        return sampled
    return alive


def _local_urlopen(req_or_url, timeout: float):
    """访问本机 Mihomo 控制接口时绕过环境 HTTP(S)_PROXY。"""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    return opener.open(req_or_url, timeout=timeout)


def _query_delay(api_base: str, node_name: str, check_url: str, timeout_ms: int = 2000):
    encoded = urllib.parse.quote(node_name, safe="")
    encoded_url = urllib.parse.quote(check_url, safe="")
    url = f"{api_base}/proxies/{encoded}/delay?timeout={timeout_ms}&url={encoded_url}"
    try:
        with _local_urlopen(url, timeout=8) as resp:
            body = json.loads(resp.read().decode("utf-8", "ignore"))
            d = int(body.get("delay") or 0)
            return d if 0 < d <= MAX_AVG_DELAY_MS else None
    except Exception:
        return None


def _switch_selector(api_base: str, group_name: str, node_name: str) -> bool:
    encoded_group = urllib.parse.quote(group_name, safe="")
    url = f"{api_base}/proxies/{encoded_group}"
    payload = json.dumps({"name": node_name}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        method="PUT",
        headers={"Content-Type": "application/json"},
    )
    try:
        with _local_urlopen(req, timeout=5):
            return True
    except Exception:
        return False


def _download_once(proxy_host: str, proxy_port: int, url: str, timeout_s: float) -> float:
    """单次经由本地混合代理端口拉取测速文件，返回 KB/s。"""
    proxy_handler = urllib.request.ProxyHandler(
        {
            "http": f"http://{proxy_host}:{proxy_port}",
            "https": f"http://{proxy_host}:{proxy_port}",
        }
    )
    opener = urllib.request.build_opener(proxy_handler)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    start = time.monotonic()
    deadline = start + timeout_s
    downloaded = 0
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            while True:
                if time.monotonic() >= deadline:
                    break
                read_chunk = getattr(resp, "read1", None) or resp.read
                chunk = read_chunk(65536)
                if not chunk:
                    break
                downloaded += len(chunk)
                if time.monotonic() >= deadline:
                    break
    except Exception:
        return 0.0
    now = time.monotonic()
    elapsed = max(now - start, 0.05)
    if downloaded < 128 * 1024:
        return 0.0
    return (downloaded / 1024.0) / elapsed


def _measure_download_kbps(mixed_port: int, deadline: float | None = None) -> float:
    """多测速源回退 + 峰值吞吐评估，避免单点 CDN 限流误杀高速节点。"""
    best = 0.0
    for url in SPEED_TEST_URLS:
        timeout_s = SPEED_TEST_TIMEOUT_S
        if deadline is not None:
            timeout_s = min(timeout_s, deadline - time.monotonic())
            if timeout_s <= 0:
                break
        kbps = _download_once("127.0.0.1", mixed_port, url, timeout_s)
        if kbps > best:
            best = kbps
        if best >= MIN_SPEED_KBPS * 2.0:
            break
    return round(best, 1)


def _select_speed_test_pairs(speed_candidates: list, measured_speeds: dict) -> list:
    return [
        (delay, node)
        for delay, node in speed_candidates
        if measured_speeds.get(node["name"], 0.0) >= MIN_SPEED_KBPS
    ]


def _compute_node_score(delay_ms: float, speed_kbps: float, max_speed_kbps: float) -> float:
    """计算综合评分（0~100）：吞吐速度占 70%，RTT 延迟占 30%。"""
    speed_norm = (speed_kbps / max_speed_kbps) if max_speed_kbps > 0 else 0.0
    delay_norm = max(0.0, 1.0 - (delay_ms / float(MAX_AVG_DELAY_MS)))
    score = (speed_norm * SPEED_SCORE_WEIGHT + delay_norm * DELAY_SCORE_WEIGHT) * 100.0
    return round(score, 2)


def probe(nodes: list) -> list:
    global delays, probe_pairs, speeds_kbps, node_scores
    speeds_kbps = {}
    node_scores = {}

    binary = ensure_mihomo()
    api_socket, mixed_socket = _reserve_distinct_ports()
    api_port = int(api_socket.getsockname()[1])
    mixed_port = int(mixed_socket.getsockname()[1])
    api_base = f"http://127.0.0.1:{api_port}"

    cfg = {
        "mixed-port": mixed_port,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "error",
        "ipv6": False,
        "external-controller": f"127.0.0.1:{api_port}",
        "dns": {"enable": False},
        "proxies": nodes,
        "proxy-groups": [
            {
                "name": "SPEED_TEST",
                "type": "select",
                "proxies": [n["name"] for n in nodes],
            }
        ],
        "rules": ["MATCH,SPEED_TEST"],
    }

    workdir = tempfile.mkdtemp(prefix="mihomo_probe_")
    cfg_path = os.path.join(workdir, "probe.yaml")
    log_path = os.path.join(workdir, "mihomo.log")
    with open(cfg_path, "w", encoding="utf-8") as f:
        yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)

    log_file = open(log_path, "w+", encoding="utf-8", errors="ignore")
    api_socket.close()
    mixed_socket.close()
    proc = subprocess.Popen(
        [binary, "-d", workdir, "-f", cfg_path],
        stdout=log_file,
        stderr=subprocess.STDOUT,
    )

    try:
        ready = False
        for _ in range(30):
            if proc.poll() is not None:
                break
            try:
                with _local_urlopen(f"{api_base}/version", timeout=2) as resp:
                    resp.read()
                ready = True
                break
            except Exception:
                time.sleep(1)
        if not ready:
            log_file.flush()
            log_file.seek(0)
            snippet = log_file.read()[-1200:]
            print(f"警告：Mihomo 探测内核未正常启动，日志尾部：\n{snippet}", file=sys.stderr)
            probe_pairs = []
            delays = {}
            return []

        def stage1(node):
            d = _query_delay(api_base, node["name"], CHECK_URL, timeout_ms=2000)
            if d is None:
                d = _query_delay(api_base, node["name"], FALLBACK_CHECK_URL, timeout_ms=2000)
            return (d, node) if d is not None else None

        with ThreadPoolExecutor(max_workers=36) as ex:
            stage1_res = [r for r in ex.map(stage1, nodes) if r]
        stage1_res.sort(key=lambda x: x[0])

        verify_pool = stage1_res[:180]

        def stage2(pair):
            d1, node = pair
            d2 = _query_delay(api_base, node["name"], CHECK_URL, timeout_ms=2200)
            if d2 is None:
                d2 = _query_delay(api_base, node["name"], FALLBACK_CHECK_URL, timeout_ms=2200)
            if d2 is None:
                return None
            avg = (d1 + d2) / 2.0
            if max(d1, d2) > min(d1, d2) * 2.5 and avg > 300:
                return None
            return (round(avg, 1), node)

        with ThreadPoolExecutor(max_workers=24) as ex:
            rechecked = [r for r in ex.map(stage2, verify_pool) if r]

        # 只使用 Stage2 复测通过的节点；未复测的尾部节点不再绕过稳定性筛选。
        combined = list(rechecked)
        combined.sort(key=lambda x: x[0])

        # Stage 3：按协议均衡挑出延迟最低的候选做吞吐实测
        by_proto = defaultdict(list)
        for d, n in combined:
            by_proto[n["type"]].append((d, n))
        speed_candidates = []
        seen_cand = set()
        per_proto_quota = max(6, SPEED_TEST_TOP_N // max(1, len(KEEP_TYPES)))
        for t in KEEP_TYPES:
            for pair in by_proto[t][:per_proto_quota]:
                if pair[1]["name"] not in seen_cand:
                    seen_cand.add(pair[1]["name"])
                    speed_candidates.append(pair)
        for pair in combined:
            if len(speed_candidates) >= SPEED_TEST_TOP_N:
                break
            if pair[1]["name"] not in seen_cand:
                seen_cand.add(pair[1]["name"])
                speed_candidates.append(pair)

        # 单进程切换 + 串行下载：避免全局选择器互相覆盖；设置总预算防止 CI 超时。
        slow_dropped = 0
        speed_test_deadline = time.monotonic() + SPEED_TEST_BUDGET_S
        for d, node in speed_candidates:
            remaining = speed_test_deadline - time.monotonic()
            if remaining <= 0:
                print("测速预算耗尽，停止剩余候选测速。", file=sys.stderr)
                break
            name = node["name"]
            if not _switch_selector(api_base, "SPEED_TEST", name):
                continue
            kbps = _measure_download_kbps(mixed_port, speed_test_deadline)
            speeds_kbps[name] = kbps
            if kbps < MIN_SPEED_KBPS:
                slow_dropped += 1

        fast_verified = _select_speed_test_pairs(speed_candidates, speeds_kbps)
        max_speed = max((speeds_kbps.get(n["name"], 0.0) for _, n in fast_verified), default=0.0)
        for d, node in combined:
            name = node["name"]
            sp = speeds_kbps.get(name, 0.0)
            node_scores[name] = _compute_node_score(
                d,
                sp,
                max_speed if max_speed > 0 else MIN_SPEED_KBPS,
            )

        fast_verified.sort(
            key=lambda x: (
                -node_scores.get(x[1]["name"], 0.0),
                -speeds_kbps.get(x[1]["name"], 0.0),
                x[0],
            )
        )

        def final_health_check(pair):
            _, node = pair
            delay = _query_delay(api_base, node["name"], CHECK_URL, timeout_ms=2500)
            if delay is None:
                delay = _query_delay(api_base, node["name"], FALLBACK_CHECK_URL, timeout_ms=2500)
            return delay is not None

        before_final_check = len(fast_verified)
        for round_index in range(FINAL_STABILITY_ROUNDS):
            if not fast_verified:
                break
            if round_index > 0 and FINAL_STABILITY_PAUSE_S > 0:
                time.sleep(FINAL_STABILITY_PAUSE_S)
            with ThreadPoolExecutor(max_workers=24) as ex:
                final_flags = list(ex.map(final_health_check, fast_verified))
            fast_verified = [pair for pair, ok in zip(fast_verified, final_flags) if ok]
        final_dropped = before_final_check - len(fast_verified)
        if final_dropped:
            print(f"最终可用性复检（{FINAL_STABILITY_ROUNDS} 轮）剔除 {final_dropped} 个刚失效节点。")

        # 失败时宁可让本轮失败并保留旧订阅，也不发布未通过吞吐门槛的节点。
        final_pairs = fast_verified

        probe_pairs = final_pairs
        delays = {n["name"]: d for d, n in final_pairs}
        top_speed = max(speeds_kbps.values(), default=0.0)
        print(
            f"实测完成：Stage1 通过 {len(stage1_res)}，Stage2 复测稳健 {len(rechecked)}，"
            f"Stage3 带宽达标(>= {MIN_SPEED_KBPS}KB/s) {len(fast_verified)}（剔除慢节点 {slow_dropped}，最终剔除 {final_dropped}，最高 {top_speed}KB/s）"
        )
        return [n for _, n in final_pairs]
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except Exception:
                proc.kill()
        log_file.close()
        shutil.rmtree(workdir, ignore_errors=True)


def update_source_governance(st: dict, sources: list) -> int:
    now = time.time()
    okc = defaultdict(int)
    for _, node in probe_pairs:
        okc[NODE_SRC.get(node["name"], "")] += 1

    stats = st.setdefault("source_stats", {})
    probation = st.setdefault("probation_sources", {})
    retired = st.setdefault("retired_sources", {})
    seed_keys = {canonical_source_key(u) for u in SEED_SOURCES}

    healthy_sources = sum(
        1
        for url in sources
        if SRC_CAND.get(url, 0) > 0
        and okc.get(url, 0) > 0
        and (okc.get(url, 0) / SRC_CAND.get(url, 1)) >= MIN_RATIO
    )
    allow_retire = healthy_sources >= MIN_HEALTHY_SOURCES
    if not allow_retire:
        print(
            f"保底保护触发：本轮健康有效源仅 {healthy_sources} 个（< {MIN_HEALTHY_SOURCES}），暂停退榜以防断流。"
        )

    scored_active = []
    for url in sources:
        cand = SRC_CAND.get(url, 0)
        ok = okc.get(url, 0)
        ratio = (ok / cand) if cand > 0 else 0.0

        info = stats.setdefault(
            url,
            {
                "runs": 0,
                "ok_runs": 0,
                "fail_streak": 0,
                "total_ok_nodes": 0,
                "last_ratio": 0.0,
                "score": 0.0,
                "last_seen": now,
            },
        )
        info["runs"] += 1
        info["last_seen"] = now
        info["last_ratio"] = round(ratio, 4)

        is_healthy = cand > 0 and ok > 0 and ratio >= MIN_RATIO
        if is_healthy:
            info["ok_runs"] += 1
            info["fail_streak"] = 0
            info["total_ok_nodes"] += ok
            probation.pop(url, None)
        else:
            info["fail_streak"] += 1

        run_rate = info["ok_runs"] / max(info["runs"], 1)
        score = round(run_rate * 60.0 + min(ratio * 100.0, 25.0) + min(ok, 15), 2)
        info["score"] = score

        if canonical_source_key(url) in seed_keys:
            scored_active.append((score, url))
            continue

        if allow_retire and info["fail_streak"] >= MAX_FAIL_STREAK:
            if info["ok_runs"] == 0:
                retired[url] = now + RETIRED_TTL
                probation.pop(url, None)
                print(f"源退榜（长期零可用）：{url}")
            else:
                probation[url] = now + PROBATION_TTL
                print(f"源进入观察冷却（{PROBATION_TTL // 3600}h）：{url}")
        else:
            scored_active.append((score, url))

    scored_active.sort(key=lambda x: (-x[0], x[1]))
    st["active_sources"] = [u for _, u in scored_active[:MAX_SOURCES]]
    st["last_healthy_sources"] = healthy_sources
    print(f"源治理完成：本轮健康有效源 {healthy_sources} / 参与 {len(sources)}")
    return healthy_sources


def _jsd_files(repo: str, timeout: int = 20):
    for br in ("main", "master"):
        try:
            d = _gh_json(f"https://data.jsdelivr.com/v1/packages/gh/{repo}@{br}", timeout=timeout)
        except Exception:
            continue
        if not isinstance(d, dict):
            continue
        out = []

        def walk(ns, pre=""):
            if not isinstance(ns, list):
                return
            for n in ns:
                if not isinstance(n, dict):
                    continue
                name = n.get("name")
                if not isinstance(name, str) or not name:
                    continue
                if n.get("files"):
                    walk(n["files"], pre + name + "/")
                elif name.endswith((".yaml", ".yml")):
                    size = n.get("size")
                    if isinstance(size, bool) or not isinstance(size, (int, float)):
                        size = 0
                    out.append((br, pre + name, size))

        walk(d.get("files", []))
        if out:
            filtered = [
                f for f in out
                if ".github" not in f[1].lower()
                and "workflow" not in f[1].lower()
                and 200 <= f[2] <= MAX_FETCH_BYTES
            ]
            filtered.sort(key=lambda x: (1 if _YAML_HINT_RE.search(x[1]) else 0, x[2]), reverse=True)
            return filtered[:MAX_FILES_PER_REPO]
    return []


def _count_keep(url: str, timeout: int = 35) -> int:
    data = fetch_one(url, timeout=timeout)
    if not data:
        return 0
    return sum(1 for p in (data.get("proxies") or []) if normalize_node(p))


def discover_sources(st: dict) -> int:
    since = (
        datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=3)
    ).strftime("%Y-%m-%d")
    repos = []
    queries = [
        "clash+nodes",
        "hysteria2",
        "anytls",
        "free+nodes",
        "clash+meta",
        "mihomo",
        "freenode",
        "v2ray+clash",
        "clash+sub",
        "clash+subscription",
        "v2ray+free",
        "vless+free",
        "hysteria+free",
        "free+proxy",
        "proxy+subscription",
        "shadowrocket+free",
    ]
    if not get_gh_token():
        queries = queries[:8]
    for q in queries:
        try:
            encoded_q = urllib.parse.quote(f"{q} pushed:>{since}", safe="")
            r = _gh_json(
                f"https://api.github.com/search/repositories?q={encoded_q}&sort=updated&per_page=40"
            )
            repos += [i["full_name"] for i in r.get("items", []) if i.get("full_name")]
        except Exception as e:
            print(f"GitHub 搜索跳过 ({q}): {e}", file=sys.stderr)

    repos = list(dict.fromkeys(repos))[:MAX_DISCOVERY_REPOS]
    print(f"新源发掘：扫描候选仓库 {len(repos)} 个")

    now = time.time()
    existing_keys = {canonical_source_key(u) for u in list(SEED_SOURCES) + list(st.get("active_sources") or [])}
    existing_keys |= {canonical_source_key(u) for u in (st.get("probation_sources") or {})}
    existing_keys |= _blocked_source_keys(st, now)
    discovery_deadline = time.monotonic() + DISCOVERY_BUDGET_S
    budget_exhausted = False

    def scan(repo):
        nonlocal budget_exhausted
        remaining = discovery_deadline - time.monotonic()
        if remaining <= 0:
            budget_exhausted = True
            return None
        files = _jsd_files(repo, timeout=max(1.0, min(10.0, remaining / 2.0)))
        if not files:
            return None
        for br, path, _ in files[:2]:
            url = f"https://cdn.jsdelivr.net/gh/{repo}@{br}/{path}"
            if canonical_source_key(url) in existing_keys:
                continue
            remaining = discovery_deadline - time.monotonic()
            if remaining <= 0:
                budget_exhausted = True
                return None
            cnt = _count_keep(url, timeout=max(1.0, min(12.0, remaining / 2.0)))
            if cnt >= MIN_NEW_NODES:
                return (cnt, url)
        return None

    found = []
    with ThreadPoolExecutor(max_workers=10) as ex:
        for item in ex.map(scan, repos):
            if item:
                found.append(item)
    if budget_exhausted:
        print(f"新源发掘达到时间预算 {int(DISCOVERY_BUDGET_S)}s，已停止后续扫描。")
    found.sort(reverse=True)

    active = st.setdefault("active_sources", [])
    added = 0
    for cnt, url in found:
        if len(active) >= MAX_SOURCES:
            break
        k = canonical_source_key(url)
        if k not in existing_keys:
            active.append(url)
            existing_keys.add(k)
            added += 1
            print(f"增补候选源 ({cnt} 节点): {url}")
    return added


def select_final_nodes() -> list:
    def rank_key(item):
        d, node = item
        name = node["name"]
        return (-node_scores.get(name, 0.0), -speeds_kbps.get(name, 0.0), d)

    def protocol_limit(node_type: str) -> int:
        return PROTOCOL_LIMITS.get(node_type, MAX_PER_PROTOCOL)

    by_type = defaultdict(list)
    for d, node in probe_pairs:
        by_type[node["type"]].append((d, node))

    selected = []
    used_names = set()
    src_counts = defaultdict(int)

    for t, items in by_type.items():
        items.sort(key=rank_key)
        picked = 0
        for d, node in items:
            src = NODE_SRC.get(node["name"], "")
            if src_counts[src] >= MAX_PER_SOURCE_SOFT:
                continue
            selected.append((d, node))
            used_names.add(node["name"])
            src_counts[src] += 1
            picked += 1
            if picked >= protocol_limit(t):
                break

    for t, items in by_type.items():
        items.sort(key=rank_key)
        current_t = sum(1 for _, n in selected if n["type"] == t)
        for d, node in items:
            if current_t >= protocol_limit(t):
                break
            if node["name"] in used_names:
                continue
            src = NODE_SRC.get(node["name"], "")
            if src_counts[src] >= MAX_PER_SOURCE_SOFT:
                continue
            selected.append((d, node))
            used_names.add(node["name"])
            src_counts[src] += 1
            current_t += 1

    selected.sort(key=rank_key)
    return [node for _, node in selected]


REGION_MARKERS = (
    ("美国", ("美国", "united states", "_us_", "us", "🇺🇸")),
    ("香港", ("香港", "hong kong", "_hk_", "hk", "🇭🇰")),
    ("台湾", ("台湾", "taiwan", "_tw_", "tw", "🇹🇼")),
    ("日本", ("日本", "japan", "_jp_", "jp", "🇯🇵")),
    ("新加坡", ("新加坡", "singapore", "_sg_", "sg", "🇸🇬")),
    ("韩国", ("韩国", "korea", "_kr_", "kr", "🇰🇷")),
    ("德国", ("德国", "germany", "_de_", "de", "🇩🇪")),
    ("法国", ("法国", "france", "_fr_", "fr", "🇫🇷")),
    ("英国", ("英国", "united kingdom", "_uk_", "_gb_", "gb", "🇬🇧")),
)


def region_name(node_name: str) -> str:
    text = f" {str(node_name).strip().lower()} "
    for label, markers in REGION_MARKERS:
        for marker in markers:
            marker = marker.lower().strip()
            if len(marker) == 2 and marker.isascii():
                if re.search(rf"(^|[^a-z0-9]){re.escape(marker)}([^a-z0-9]|$)", text):
                    return label
            elif marker in text:
                return label
    return ""


def validate_profile(cfg: dict) -> None:
    proxies = cfg.get("proxies")
    if not isinstance(proxies, list) or not proxies:
        raise ValueError("配置缺少 proxies")
    if any(not isinstance(p, dict) for p in proxies):
        raise ValueError("proxies 含非法条目")

    names = [p.get("name") for p in proxies]
    if any(not isinstance(n, str) or not n for n in names):
        raise ValueError("代理名称必须是非空字符串")
    if len(names) != len(set(names)):
        raise ValueError("配置包含重复代理名称")

    groups = cfg.get("proxy-groups")
    if not isinstance(groups, list) or not groups:
        raise ValueError("配置缺少 proxy-groups")
    if any(not isinstance(g, dict) for g in groups):
        raise ValueError("proxy-groups 含非法条目")

    group_names = [g.get("name") for g in groups]
    if any(not isinstance(n, str) or not n for n in group_names):
        raise ValueError("代理组名称必须是非空字符串")
    if len(group_names) != len(set(group_names)):
        raise ValueError("配置包含重复代理组名称")

    overlap = set(names) & set(group_names)
    if overlap:
        raise ValueError(f"代理与代理组名称冲突: {sorted(overlap)[0]}")

    reserved_only = (RESERVED_PROXY_NAMES - set(group_names)) & set(names)
    if reserved_only:
        raise ValueError(f"代理名称使用了保留名: {sorted(reserved_only)[0]}")

    group_name_set = set(group_names)
    required_groups = {"自动选择", "故障转移", "DNS解析", "手动"}
    missing = required_groups - group_name_set
    if missing:
        raise ValueError(f"配置缺少代理组: {', '.join(sorted(missing))}")

    known_targets = set(names) | group_name_set | {"DIRECT", "REJECT", "PASS", "GLOBAL"}
    for group in groups:
        members = group.get("proxies")
        if not isinstance(members, list) or not members:
            raise ValueError(f"代理组 {group.get('name')} 缺少 proxies")
        if any(member not in known_targets for member in members):
            raise ValueError(f"代理组 {group.get('name')} 引用了不存在的代理或组")

    if not isinstance(cfg.get("rules"), list) or not cfg["rules"]:
        raise ValueError("配置缺少 rules")
    if cfg.get("external-controller") != EXTERNAL_CONTROLLER:
        raise ValueError("external-controller 配置不符合 Clash Verge 兼容设置")


def write(nodes: list) -> None:
    names = [n["name"] for n in nodes]
    by_type = defaultdict(list)
    for n in nodes:
        by_type[n["type"]].append(n["name"])

    groups = []
    proto_group_names = []
    if names:
        groups.append(
            {
                "name": "自动-综合最快",
                "type": "url-test",
                "url": CHECK_URL,
                "interval": 60,
                "tolerance": 80,
                "timeout": 2000,
                "lazy": False,
                "proxies": names,
            }
        )

    for t, lst in by_type.items():
        gname = f"自动-{t}"
        groups.append(
            {
                "name": gname,
                "type": "url-test",
                "url": CHECK_URL,
                "interval": 600,
                "tolerance": 100,
                "timeout": 2000,
                "lazy": True,
                "proxies": lst,
            }
        )
        proto_group_names.append(gname)

    groups.append(
        {
            "name": "自动选择",
            "type": "url-test",
            "url": CHECK_URL,
            "interval": 300,
            "tolerance": 50,
            "timeout": 2000,
            "lazy": True,
            "proxies": names,
        }
    )

    region_groups = defaultdict(list)
    for name in names:
        region = region_name(name)
        if region:
            region_groups[region].append(name)

    region_group_names = []
    for region in REGION_ORDER:
        lst = region_groups.get(region)
        if not lst:
            continue
        gname = f"地区-{region}"
        groups.append(
            {
                "name": gname,
                "type": "url-test",
                "url": CHECK_URL,
                "interval": 600,
                "tolerance": 100,
                "timeout": 2000,
                "lazy": True,
                "proxies": lst,
            }
        )
        region_group_names.append(gname)

    groups.append(
        {
            "name": "故障转移",
            "type": "fallback",
            "url": CHECK_URL,
            "interval": 300,
            "timeout": 2000,
            "lazy": True,
            "proxies": names,
        }
    )

    dns_proxies = list(names) + ["故障转移"]
    groups.append(
        {
            "name": "DNS解析",
            "type": "fallback",
            "url": CHECK_URL,
            "interval": 300,
            "timeout": 2000,
            "lazy": True,
            "proxies": dns_proxies,
        }
    )

    tcp_names = [n["name"] for n in nodes if n["type"] in TCP_TYPES]
    if tcp_names:
        groups.append(
            {
                "name": STABLE_TCP_GROUP,
                "type": "url-test",
                "url": CHECK_URL,
                "interval": 300,
                "tolerance": 80,
                "timeout": 2000,
                "lazy": True,
                "proxies": tcp_names,
            }
        )

    manual_proxies = ["自动-综合最快", "DIRECT", "REJECT", "自动选择"]
    if tcp_names:
        manual_proxies.append(STABLE_TCP_GROUP)
    manual_proxies += proto_group_names + region_group_names + ["故障转移"] + names

    groups.append(
        {
            "name": "手动",
            "type": "select",
            "proxies": manual_proxies,
        }
    )

    overseas_dns = [
        "https://9.9.9.9/dns-query#DNS解析",
        "https://9.9.9.10/dns-query#DNS解析",
        "https://208.67.222.222/dns-query#DNS解析",
        "https://94.140.14.14/dns-query#DNS解析",
    ]

    cfg = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "warning",
        "ipv6": False,
        "external-controller": EXTERNAL_CONTROLLER,
        "global-client-fingerprint": "chrome",
        "unified-delay": True,
        "tcp-concurrent": True,
        "keep-alive-idle": 600,
        "keep-alive-interval": 15,
        "find-process-mode": "strict",
        "profile": {
            "store-selected": True,
            "store-fake-ip": True,
        },
        "sniffer": {
            "enable": True,
            "force-dns-mapping": True,
            "parse-pure-ip": True,
            "sniff": {
                "tls": {"ports": [443, 8443]},
                "http": {"ports": [80, "8080-8999"]},
            },
        },
        "dns": {
            "cache-algorithm": "arc",
            "enable": True,
            "listen": "127.0.0.1:1053",
            "ipv6": False,
            "enhanced-mode": "redir-host",
            "default-nameserver": ["223.5.5.5", "119.29.29.29"],
            "nameserver": ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"],
            "proxy-server-nameserver": ["https://dns.alidns.com/dns-query"],
            "nameserver-policy": {
                "geosite:cn,private": ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"],
                "geosite:geolocation-!cn": overseas_dns,
                "github.com,githubusercontent.com,githubassets.com,github.io": overseas_dns,
            },
        },
        "proxies": nodes,
        "proxy-groups": groups,
        "rules": [
            "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
            "GEOIP,LAN,DIRECT,no-resolve",
            *[f"PROCESS-NAME,{p},手动" for p in PROXY_APPS],
            "DOMAIN-SUFFIX,gvt1.com,手动",
            "DOMAIN-SUFFIX,gvt2.com,手动",
            "DOMAIN-SUFFIX,googleusercontent.com,手动",
            "DOMAIN-SUFFIX,ggpht.com,手动",
            "DOMAIN-SUFFIX,openai.com,手动",
            "DOMAIN-SUFFIX,chatgpt.com,手动",
            "DOMAIN-SUFFIX,cn,DIRECT",
            "DOMAIN-KEYWORD,google,手动",
            "GEOIP,CN,DIRECT",
            "MATCH,手动",
        ],
    }
    validate_profile(cfg)
    rendered = yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False)
    parsed = yaml.safe_load(rendered)
    if not isinstance(parsed, dict):
        raise ValueError("生成的 Clash Verge 配置无法解析")
    validate_profile(parsed)
    _atomic_write_text(OUT, rendered)


def write_report(sources_count: int, candidates_count: int, final_nodes: list, st: dict) -> None:
    by_type = defaultdict(int)
    by_type_speeds = defaultdict(list)
    contributing_sources = set()
    final_speeds = []
    verified_names = set()
    for n in final_nodes:
        by_type[n["type"]] += 1
        src = NODE_SRC.get(n["name"], "")
        if src:
            contributing_sources.add(src)
        sp = speeds_kbps.get(n["name"], 0.0)
        if sp >= MIN_SPEED_KBPS:
            final_speeds.append(sp)
            verified_names.add(n["name"])
            by_type_speeds[n["type"]].append(sp)

    protocol_metrics = {
        t: {
            "count": by_type[t],
            "avg_speed_kbps": round(sum(by_type_speeds[t]) / len(by_type_speeds[t]), 1)
            if by_type_speeds[t]
            else 0.0,
            "max_speed_kbps": round(max(by_type_speeds[t]), 1)
            if by_type_speeds[t]
            else 0.0,
        }
        for t in by_type
    }

    report = {
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "sources_scanned": sources_count,
        "valid_candidate_sources": sum(1 for c in SRC_CAND.values() if c > 0),
        "healthy_sources": safe_int(st.get("last_healthy_sources")),
        "contributing_sources": len(contributing_sources),
        "candidates_after_prefilter": candidates_count,
        "probe_passed": len(probe_pairs),
        "speed_verified_nodes": len(verified_names),
        "unverified_nodes": len(final_nodes) - len(verified_names),
        "max_speed_kbps": round(max(final_speeds), 1) if final_speeds else 0.0,
        "avg_speed_kbps": round(sum(final_speeds) / len(final_speeds), 1) if final_speeds else 0.0,
        "final_nodes": len(final_nodes),
        "by_protocol": dict(by_type),
        "protocol_metrics": protocol_metrics,
        "active_sources": len(st.get("active_sources") or []),
        "probation_sources": len(st.get("probation_sources") or {}),
        "retired_sources": len(st.get("retired_sources") or {}),
    }
    _atomic_write_text(REPORT_FILE, json.dumps(report, ensure_ascii=False, indent=2))


def main() -> int:
    event_name = os.environ.get("GITHUB_EVENT_NAME", "local").strip() or "local"
    print(f"启动构建流程（触发方式：{event_name}）")

    st = load_state()
    sources = build_effective_sources(st)

    nodes = collect(sources)
    print(f"全网聚合去重候选节点总数：{len(nodes)} 个")
    if not nodes:
        print("错误：未能收集到任何候选节点！", file=sys.stderr)
        save_state(st)
        return 1

    nodes = prefilter(nodes)
    if not nodes:
        print("错误：协议感知粗筛后无一存活节点！", file=sys.stderr)
        save_state(st)
        return 1

    probe(nodes)
    if len(probe_pairs) < MIN_TOTAL_VALID_NODES:
        print(
            f"错误：深度实测达标节点数（{len(probe_pairs)}）低于门槛（{MIN_TOTAL_VALID_NODES}），保留现有订阅与源池状态。",
            file=sys.stderr,
        )
        return 1

    healthy_count = update_source_governance(st, sources)

    now = time.time()
    if should_discover(st, healthy_count, now):
        if healthy_count < TARGET_HEALTHY_SOURCES:
            print(
                f"健康有效源 {healthy_count} 低于目标 {TARGET_HEALTHY_SOURCES}，按冷却间隔提前触发新源发掘。"
            )
        added = discover_sources(st)
        st["last_discover"] = now
        print(f"新源扫描完成：本次增补 {added} 条候选源")

    final_nodes = select_final_nodes()
    contrib_sources = len({NODE_SRC.get(n["name"], "") for n in final_nodes if NODE_SRC.get(n["name"])})
    print(f"最终入选高速节点：{len(final_nodes)} 个（来自 {contrib_sources} 个不同源）")
    if len(final_nodes) < MIN_TOTAL_VALID_NODES:
        print(
            f"错误：达标节点数（{len(final_nodes)}）低于门槛（{MIN_TOTAL_VALID_NODES}），拒写 {OUT}，源池状态保持不变。",
            file=sys.stderr,
        )
        return 1
    if contrib_sources < MIN_CONTRIBUTING_SOURCES:
        print(
            f"警告：最终节点仅来自 {contrib_sources} 个源（建议 >= {MIN_CONTRIBUTING_SOURCES}），来源多样性偏低。",
            file=sys.stderr,
        )

    write(final_nodes)
    write_report(len(sources), len(nodes), final_nodes, st)
    save_state(st)
    print(f"已成功生成 {OUT}（共 {len(final_nodes)} 个节点）。")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"致命错误：{exc}", file=sys.stderr)
        sys.exit(1)
