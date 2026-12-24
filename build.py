#!/usr/bin/env python3
"""
企业级高品质 Clash 订阅聚合、双阶段 Mihomo 实测、分级源池治理与质量门槛控制脚本 (build.py)

本次全面改进要点：
1. 协议感知粗筛：
   - 对 UDP/QUIC 协议（hysteria2, hysteria, tuic）跳过 TCP 握手粗筛，直通 Mihomo 实测，避免误杀优质节点。
2. 节点合规校验 + 指纹去重 + 同名消歧：
   - 校验 server / port / 必填认证字段，防止畸形节点拖垮 Mihomo 启动。
   - 按真实连接参数 SHA-1 指纹跨源去重；异源同名自动追加 `[2]` / `[3]` 消歧，不再误丢可用节点。
3. 抓取容错与镜像回退：
   - 支持 jsDelivr ⇄ GitHub Raw 自动镜像回退、gzip 解压、UTF-8 BOM 处理与体积上限保护。
4. 有效源数量驱动的运行时治理（非纯报告）：
   - 保底防误杀：本轮健康有效源 < MIN_HEALTHY_SOURCES 时暂停退榜并保留观察源。
   - 提前扩源：健康有效源低于 TARGET_HEALTHY_SOURCES 时跳过时间冷却，强制提前触发 discover_sources()。
   - 多源分散度门槛：最终入选节点若来源过于单一（< MIN_CONTRIBUTING_SOURCES），给出告警/把关。
5. 双阶段 Mihomo 实测与稳定配置输出：
   - 动态空闲端口启动、Stage 1 初筛 + Stage 2 复测去抖动。
   - 独立 `DNS解析` 故障转移组，解耦高频测速抖动；所有写入均采用临时文件 + os.replace 原子写盘。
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
]

KEEP_TYPES = ("hysteria2", "anytls", "trojan", "hysteria", "tuic")
UDP_TYPES = ("hysteria2", "hysteria", "tuic")  # QUIC/UDP 协议，跳过 TCP 握手粗筛
CHECK_URL = "https://www.google.com/generate_204"
FALLBACK_CHECK_URL = "https://cp.cloudflare.com/generate_204"
SPEED_TEST_URL = "https://speed.cloudflare.com/__down?bytes=2000000"  # 2MB 轻量吞吐测速包
OUT = "fast.yaml"
REPORT_FILE = "build_report.json"
STATE_FILE = "sources_state.json"
MIHOMO_FALLBACK_VER = "v1.19.34"

MIN_RATIO = 0.03               # 单源可用率硬下限
MIN_HEALTHY_SOURCES = 5        # 健康有效源保底门槛（低于此值暂停退榜）
TARGET_HEALTHY_SOURCES = 12    # 目标健康有效源数（低于此值提前触发新源发掘）
DISCOVER_EVERY = 6 * 3600      # 常规自动发掘周期（秒）
PROBATION_TTL = 24 * 3600      # 观察/冷却期时长（秒）
RETIRED_TTL = 7 * 86400        # 退榜源到期后允许重新试炼（秒）
STATS_RETENTION = 14 * 86400   # 统计条目保留时长（秒）
MAX_FAIL_STREAK = 3            # 连续失败上限
MIN_NEW_NODES = 5              # 新源最少保留协议节点数
MAX_SOURCES = 160              # 活跃源上限
MAX_FILES_PER_REPO = 6         # 单仓最多扫描 YAML 数
MAX_FETCH_BYTES = 15 * 1024 * 1024
MAX_PROBE_NODES = 1500         # 单轮最多实测节点数
MAX_PER_PROTOCOL = 30          # 每类协议最多保留节点数
MAX_PER_SOURCE_SOFT = 10       # 单源软上限（兼顾多样性）
MIN_TOTAL_VALID_NODES = 10     # 最终合格节点最低门槛
MIN_CONTRIBUTING_SOURCES = 2   # 最终入选节点建议来自至少 2 个不同源
MAX_AVG_DELAY_MS = 1000        # 单节点延迟硬上限（ms）
SPEED_TEST_TOP_N = 45          # Stage 3 吞吐测速候选池上限
SPEED_TEST_TIMEOUT_S = 6.0     # 单节点下载测速超时（秒）
MIN_SPEED_KBPS = 300.0         # 网速硬门槛：低于 300 KB/s 的慢节点直接剔除
ENABLE_PUSH_TRIGGER = True
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"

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

NODE_SRC = {}      # 节点名 -> 来源 URL
SRC_CAND = {}      # 来源 URL -> 候选节点数
probe_pairs = []   # [(avg_delay_ms, node_dict), ...]
delays = {}        # 节点名 -> 平均延迟 ms
speeds_kbps = {}   # 节点名 -> 实测下载速度 KB/s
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
    """将 jsDelivr 与 GitHub Raw URL 归一化，避免同一文件被重复收录。"""
    m = _JSD_RE.match(url)
    if m:
        return f"gh:{m.group(1).lower()}@{m.group(2)}/{m.group(3)}"
    m = _RAW_RE.match(url)
    if m:
        return f"gh:{m.group(1).lower()}@{m.group(2)}/{m.group(3)}"
    return url.strip()


def mirror_urls(url: str) -> list:
    """返回主地址及对应的镜像回退地址列表。"""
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


def _reserve_distinct_ports() -> tuple[socket.socket, socket.socket]:
    """Reserve two different local ports until just before the child process starts."""
    s1 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s1.bind(("127.0.0.1", 0))
        s2.bind(("127.0.0.1", 0))
        return s1, s2
    except Exception:
        s1.close()
        s2.close()
        raise


def _atomic_write_text(path: str, text: str) -> None:
    """使用同目录临时文件并原子替换，避免写盘过程中产生半成品文件。"""
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        raise


def get_gh_token() -> str:
    """按优先级获取 GitHub Token。"""
    for key in ("GH_PAT", "GH_TOKEN", "GITHUB_TOKEN"):
        val = os.environ.get(key, "").strip()
        if val:
            return val
    return ""


def fetch(url: str, timeout: int = 35) -> str:
    """带 gzip / UTF-8 BOM 处理与体积上限的订阅抓取。"""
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
            except (OSError, EOFError) as exc:
                raise ValueError("无效或损坏的 gzip 响应") from exc
            if len(raw) > MAX_FETCH_BYTES:
                raise ValueError(f"解压后的响应超过上限 {MAX_FETCH_BYTES} bytes")
        return raw.decode("utf-8-sig", "ignore")


def fetch_one(url: str):
    """带镜像回退的 Clash YAML 抓取。"""
    last_err = None
    for candidate in mirror_urls(url):
        try:
            data = yaml.safe_load(fetch(candidate))
            if isinstance(data, dict) and isinstance(data.get("proxies"), list) and data["proxies"]:
                return data
            last_err = ValueError("非包含有效 proxies 列表的 Clash YAML")
        except Exception as e:
            last_err = e
    print(f"跳过源 {url}: {last_err}", file=sys.stderr)
    return None


def normalize_node(p: dict):
    """校验并标准化节点字段，防止单个畸形节点拖垮 Mihomo 启动。"""
    if not isinstance(p, dict):
        return None
    ptype = str(p.get("type") or "").strip().lower()
    if ptype not in KEEP_TYPES:
        return None

    server = str(p.get("server") or "").strip()
    if not server:
        return None
    try:
        port = int(p.get("port"))
    except (TypeError, ValueError):
        return None
    if not (1 <= port <= 65535):
        return None

    if ptype in ("hysteria2", "trojan", "anytls"):
        if not str(p.get("password") or "").strip():
            return None
    elif ptype == "tuic":
        has_v5 = bool(str(p.get("uuid") or "").strip() and str(p.get("password") or "").strip())
        has_v4 = bool(str(p.get("token") or "").strip())
        if not (has_v5 or has_v4):
            return None
    elif ptype == "hysteria":
        if not str(p.get("auth-str") or p.get("auth_str") or p.get("auth") or "").strip():
            return None

    name = str(p.get("name") or "").strip() or f"{ptype}-{server}:{port}"
    node = dict(p)
    node["type"] = ptype
    node["server"] = server
    node["port"] = port
    node["name"] = name
    return node


def node_fingerprint(node: dict) -> str:
    """基于真实连接参数生成 SHA-1 指纹，用于跨源去重。"""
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
    """读取并规范化分级源池状态。"""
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
    """清理过期记录并原子保存状态文件。"""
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


def build_effective_sources(st: dict) -> list:
    """构建本轮实际抓取源列表：种子 + 活跃 + 到期观察源（用归一化键去重）。"""
    now = time.time()
    retired = st.get("retired_sources") or {}
    active = st.get("active_sources") or []
    probation = st.get("probation_sources") or {}
    seed_keys = {canonical_source_key(u) for u in SEED_SOURCES}

    due_probation = [u for u, exp in probation.items() if exp <= now]
    merged = []
    seen_keys = set()

    for u in list(SEED_SOURCES) + list(active) + due_probation:
        k = canonical_source_key(u)
        if k in seen_keys:
            continue
        if k not in seed_keys and retired.get(u, 0.0) > now:
            continue
        seen_keys.add(k)
        merged.append(u)
        if len(merged) >= MAX_SOURCES:
            break
    return merged


def collect(sources: list) -> list:
    """并发抓取订阅，做字段合规校验、指纹去重与异源同名消歧。"""
    with ThreadPoolExecutor(max_workers=20) as ex:
        datas = list(ex.map(fetch_one, sources))
    ok_cnt = sum(1 for d in datas if d)
    print(f"源抓取完成：成功 {ok_cnt} / 总计 {len(sources)}")

    NODE_SRC.clear()
    SRC_CAND.clear()
    seen_fps = set()
    used_names = set()
    nodes = []

    for url, data in zip(sources, datas):
        if not data:
            SRC_CAND[url] = 0
            continue
        c = 0
        for raw_p in data.get("proxies") or []:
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

    valid_cand_sources = sum(1 for c in SRC_CAND.values() if c > 0)
    print(f"含目标协议候选节点的有效源：{valid_cand_sources} / 总计 {len(sources)}")
    return nodes


def _gh_json(url: str):
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/vnd.github+json",
    }
    token = get_gh_token()
    if token and "api.github.com" in url:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read().decode("utf-8", "ignore"))


def _resolve_mihomo_version() -> str:
    try:
        data = _gh_json("https://api.github.com/repos/MetaCubeX/mihomo/releases/latest")
        tag = str(data.get("tag_name") or "").strip()
        if tag.startswith("v"):
            return tag
    except Exception:
        pass
    return MIHOMO_FALLBACK_VER


def ensure_mihomo() -> str:
    """查找或下载 mihomo 二进制（使用 Python gzip 模块，免依赖外部 gunzip）。"""
    path = shutil.which("mihomo") or os.path.abspath("./mihomo")
    if os.path.exists(path) and os.access(path, os.X_OK):
        return path
    arch = "arm64" if platform.machine().lower() in ("aarch64", "arm64") else "amd64"
    ver = _resolve_mihomo_version()
    url = f"https://github.com/MetaCubeX/mihomo/releases/download/{ver}/mihomo-linux-{arch}-{ver}.gz"
    print(f"正在下载 mihomo 内核 ({ver}, {arch})…")
    gz_path = "mihomo.gz"
    out_path = os.path.abspath("./mihomo")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=180) as r, open(gz_path, "wb") as f:
        shutil.copyfileobj(r, f)
    with gzip.open(gz_path, "rb") as gz_in, open(out_path, "wb") as bin_out:
        shutil.copyfileobj(gz_in, bin_out)
    os.remove(gz_path)
    os.chmod(out_path, 0o755)
    return out_path


def tcp_alive(node: dict, timeout: float = 1.2) -> bool:
    """TCP 端口连通性粗筛；UDP/QUIC 协议直接放行交给 Mihomo 实测。"""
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
    """并发协议感知粗筛，并按协议轮转抽样控制单轮实测上限。"""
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


def _query_delay(api_base: str, node_name: str, check_url: str, timeout_ms: int = 2000):
    encoded = urllib.parse.quote(node_name, safe="")
    encoded_url = urllib.parse.quote(check_url, safe="")
    url = f"{api_base}/proxies/{encoded}/delay?timeout={timeout_ms}&url={encoded_url}"
    try:
        with urllib.request.urlopen(url, timeout=8) as resp:
            body = json.loads(resp.read().decode("utf-8", "ignore"))
            d = int(body.get("delay") or 0)
            return d if 0 < d <= MAX_AVG_DELAY_MS else None
    except Exception:
        return None


def _switch_selector(api_base: str, group_name: str, node_name: str) -> bool:
    """通过 Mihomo API 切换临时测速组当前节点。"""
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
        with urllib.request.urlopen(req, timeout=5):
            return True
    except Exception:
        return False


def _measure_download_kbps(mixed_port: int, url: str = SPEED_TEST_URL, timeout_s: float = SPEED_TEST_TIMEOUT_S) -> float:
    """通过临时混合代理端口拉取小文件，计算真实下载速度 (KB/s)。"""
    proxy_handler = urllib.request.ProxyHandler(
        {
            "http": f"http://127.0.0.1:{mixed_port}",
            "https": f"http://127.0.0.1:{mixed_port}",
        }
    )
    opener = urllib.request.build_opener(proxy_handler)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    start = time.monotonic()
    downloaded = 0
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                downloaded += len(chunk)
                if (time.monotonic() - start) >= timeout_s:
                    break
    except Exception:
        pass
    elapsed = max(time.monotonic() - start, 0.05)
    if downloaded <= 0:
        return 0.0
    return round((downloaded / 1024.0) / elapsed, 1)


def _select_speed_test_pairs(speed_candidates: list, measured_speeds: dict) -> list:
    """Return only nodes with a measured throughput at or above the configured hard limit."""
    return [
        (delay, node)
        for delay, node in speed_candidates
        if measured_speeds.get(node["name"], 0.0) >= MIN_SPEED_KBPS
    ]


def probe(nodes: list) -> list:
    """三阶段 Mihomo 实测：Stage 1 延迟初筛 -> Stage 2 复测去抖动 -> Stage 3 真实下载吞吐测速。"""
    global delays, probe_pairs, speeds_kbps
    speeds_kbps = {}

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
    log_file = None
    try:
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
    except Exception:
        api_socket.close()
        mixed_socket.close()
        if log_file is not None:
            log_file.close()
        shutil.rmtree(workdir, ignore_errors=True)
        raise

    try:
        ready = False
        for _ in range(30):
            if proc.poll() is not None:
                break
            try:
                urllib.request.urlopen(f"{api_base}/version", timeout=2).read()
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
                return None
            avg = (d1 + d2) / 2.0
            if max(d1, d2) > min(d1, d2) * 2.5 and avg > 300:
                return None
            return (round(avg, 1), node)

        with ThreadPoolExecutor(max_workers=24) as ex:
            rechecked = [r for r in ex.map(stage2, verify_pool) if r]

        rechecked_names = {n["name"] for _, n in rechecked}
        tail = [(d, n) for d, n in stage1_res[180:] if n["name"] not in rechecked_names]
        combined = rechecked + tail
        combined.sort(key=lambda x: x[0])

        # Stage 3：对延迟表现最好的前 SPEED_TEST_TOP_N 个节点逐一做真实下载测速
        speed_candidates = combined[:SPEED_TEST_TOP_N]
        slow_dropped = 0
        for d, node in speed_candidates:
            name = node["name"]
            if not _switch_selector(api_base, "SPEED_TEST", name):
                continue
            kbps = _measure_download_kbps(mixed_port)
            speeds_kbps[name] = kbps
            if kbps < MIN_SPEED_KBPS:
                slow_dropped += 1

        fast_verified = _select_speed_test_pairs(speed_candidates, speeds_kbps)
        # 优先把通过带宽硬门槛的节点排在前面，并按下载速度降序、延迟升序排列
        fast_verified.sort(key=lambda x: (-speeds_kbps.get(x[1]["name"], 0.0), x[0]))
        final_pairs = fast_verified

        probe_pairs = final_pairs
        delays = {n["name"]: d for d, n in final_pairs}
        top_speed = max(speeds_kbps.values(), default=0.0)
        print(
            f"实测完成：Stage1 通过 {len(stage1_res)}，Stage2 复测稳健 {len(rechecked)}，"
            f"Stage3 带宽达标(>= {MIN_SPEED_KBPS}KB/s) {len(fast_verified)}（剔除慢节点 {slow_dropped}，最高 {top_speed}KB/s）"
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
    """更新源统计并执行分级治理（含健康源保底保护），返回本轮健康有效源数。"""
    now = time.time()
    okc = defaultdict(int)
    for _, node in probe_pairs:
        okc[NODE_SRC.get(node["name"], "")] += 1

    stats = st.setdefault("source_stats", {})
    probation = st.setdefault("probation_sources", {})
    retired = st.setdefault("retired_sources", {})
    seed_keys = {canonical_source_key(u) for u in SEED_SOURCES}

    # 先统计本轮健康有效源总数，用于防断流保底决策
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


def _jsd_files(repo: str):
    for br in ("main", "master"):
        try:
            d = _gh_json(f"https://data.jsdelivr.com/v1/packages/gh/{repo}@{br}")
        except Exception:
            continue
        out = []

        def walk(ns, pre=""):
            for n in ns:
                if n.get("files"):
                    walk(n["files"], pre + n.get("name", "") + "/")
                elif n.get("name", "").endswith((".yaml", ".yml")):
                    out.append((br, pre + n["name"], n.get("size") or 0))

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


def _count_keep(url: str) -> int:
    data = fetch_one(url)
    if not data:
        return 0
    return sum(1 for p in (data.get("proxies") or []) if normalize_node(p))


def discover_sources(st: dict) -> int:
    """自动发掘 GitHub 仓库并补入 active_sources。"""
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
    ]
    for q in queries:
        try:
            encoded_q = urllib.parse.quote(f"{q} pushed:>{since}", safe="")
            r = _gh_json(
                f"https://api.github.com/search/repositories?q={encoded_q}&sort=updated&per_page=25"
            )
            repos += [i["full_name"] for i in r.get("items", []) if i.get("full_name")]
        except Exception as e:
            print(f"GitHub 搜索跳过 ({q}): {e}", file=sys.stderr)

    repos = list(dict.fromkeys(repos))[:120]
    print(f"新源发掘：扫描候选仓库 {len(repos)} 个")

    existing_keys = {canonical_source_key(u) for u in list(SEED_SOURCES) + list(st.get("active_sources") or [])}
    retired = st.get("retired_sources") or {}
    now = time.time()

    def scan(repo):
        files = _jsd_files(repo)
        if not files:
            return None
        for br, path, _ in files[:2]:
            url = f"https://cdn.jsdelivr.net/gh/{repo}@{br}/{path}"
            if canonical_source_key(url) in existing_keys or retired.get(url, 0.0) > now:
                continue
            cnt = _count_keep(url)
            if cnt >= MIN_NEW_NODES:
                return (cnt, url)
        return None

    found = []
    with ThreadPoolExecutor(max_workers=10) as ex:
        for item in ex.map(scan, repos):
            if item:
                found.append(item)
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
    """按协议保底 + 实测下载速度优先（无速度时按延迟升序）+ 单源软上限筛选最终节点。"""
    def rank_key(item):
        d, node = item
        return (-speeds_kbps.get(node["name"], 0.0), d)

    by_type = defaultdict(list)
    for d, node in probe_pairs:
        by_type[node["type"]].append((d, node))

    selected = []
    src_counts = defaultdict(int)

    for t, items in by_type.items():
        items.sort(key=rank_key)
        picked = 0
        for d, node in items:
            src = NODE_SRC.get(node["name"], "")
            if src_counts[src] >= MAX_PER_SOURCE_SOFT:
                continue
            selected.append((d, node))
            src_counts[src] += 1
            picked += 1
            if picked >= MAX_PER_PROTOCOL:
                break

    selected.sort(key=rank_key)
    return [node for _, node in selected]


def write(nodes: list) -> None:
    """生成 fast.yaml，解耦 DNS解析 组与自动测速组，并缩短自动切换间隔。"""
    names = [n["name"] for n in nodes]
    by_type = defaultdict(list)
    for n in nodes:
        by_type[n["type"]].append(n["name"])

    groups = []
    proto_group_names = []
    for t, lst in by_type.items():
        gname = f"自动-{t}"
        groups.append(
            {
                "name": gname,
                "type": "url-test",
                "url": CHECK_URL,
                "interval": 180,
                "tolerance": 100,
                "timeout": 2000,
                "lazy": True,
                "proxies": lst,
            }
        )
        proto_group_names.append(gname)

    groups.append(
        {
            "name": "故障转移",
            "type": "fallback",
            "url": CHECK_URL,
            "interval": 120,
            "timeout": 2000,
            "proxies": names,
        }
    )

    dns_proxies = names[:5] + ["故障转移"]
    groups.append(
        {
            "name": "DNS解析",
            "type": "fallback",
            "url": FALLBACK_CHECK_URL,
            "interval": 300,
            "timeout": 2000,
            "proxies": dns_proxies,
        }
    )

    groups.append(
        {
            "name": "手动",
            "type": "select",
            "proxies": ["DIRECT", "REJECT"] + proto_group_names + ["故障转移"] + names,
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
        "unified-delay": True,
        "tcp-concurrent": True,
        "keep-alive-idle": 600,
        "keep-alive-interval": 15,
        "find-process-mode": "strict",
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
    _atomic_write_text(OUT, yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False))


def write_report(sources_count: int, candidates_count: int, final_nodes: list, st: dict) -> None:
    """输出精简构建摘要（含速度统计）。"""
    by_type = defaultdict(int)
    contributing_sources = set()
    final_speeds = []
    for n in final_nodes:
        by_type[n["type"]] += 1
        src = NODE_SRC.get(n["name"], "")
        if src:
            contributing_sources.add(src)
        sp = speeds_kbps.get(n["name"])
        if sp:
            final_speeds.append(sp)

    report = {
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "sources_scanned": sources_count,
        "valid_candidate_sources": sum(1 for c in SRC_CAND.values() if c > 0),
        "healthy_sources": safe_int(st.get("last_healthy_sources")),
        "contributing_sources": len(contributing_sources),
        "candidates_after_prefilter": candidates_count,
        "probe_passed": len(probe_pairs),
        "speed_verified_nodes": len(final_speeds),
        "max_speed_kbps": round(max(final_speeds), 1) if final_speeds else 0.0,
        "avg_speed_kbps": round(sum(final_speeds) / len(final_speeds), 1) if final_speeds else 0.0,
        "final_nodes": len(final_nodes),
        "by_protocol": dict(by_type),
        "active_sources": len(st.get("active_sources") or []),
        "probation_sources": len(st.get("probation_sources") or {}),
        "retired_sources": len(st.get("retired_sources") or {}),
    }
    _atomic_write_text(REPORT_FILE, json.dumps(report, ensure_ascii=False, indent=2))


def main() -> int:
    event_name = os.environ.get("GITHUB_EVENT_NAME", "local").strip() or "local"
    print(f"启动构建流程（触发方式：{event_name}，push 自动触发已启用：{ENABLE_PUSH_TRIGGER}）")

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
    healthy_count = update_source_governance(st, sources)

    now = time.time()
    need_discover = (now - st.get("last_discover", 0.0) > DISCOVER_EVERY) or (
        healthy_count < TARGET_HEALTHY_SOURCES
    )
    if need_discover:
        if healthy_count < TARGET_HEALTHY_SOURCES:
            print(
                f"健康有效源 {healthy_count} 低于目标 {TARGET_HEALTHY_SOURCES}，提前触发新源发掘。"
            )
        added = discover_sources(st)
        st["last_discover"] = now
        print(f"新源扫描完成：本次增补 {added} 条候选源")

    save_state(st)

    final_nodes = select_final_nodes()
    contrib_sources = len({NODE_SRC.get(n["name"], "") for n in final_nodes if NODE_SRC.get(n["name"])})
    print(f"最终入选高速节点：{len(final_nodes)} 个（来自 {contrib_sources} 个不同源）")
    if len(final_nodes) < MIN_TOTAL_VALID_NODES:
        print(
            f"错误：达标节点数（{len(final_nodes)}）低于门槛（{MIN_TOTAL_VALID_NODES}），拒写 {OUT}。",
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
    print(f"已成功生成 {OUT}（共 {len(final_nodes)} 个节点）。")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"致命错误：{exc}", file=sys.stderr)
        sys.exit(1)
