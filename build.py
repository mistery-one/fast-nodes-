#!/usr/bin/env python3
"""
企业级高品质 Clash 订阅聚合、双阶段 Mihomo 实测、分级源池治理与质量门槛控制脚本 (build.py)

核心改造亮点：
1. 分级源池状态机（sources_state.json）：
   - seed（基线种子源）：永不因单次波动被永久踢出，支持宽限冷却。
   - active（活跃源）：常规参与抓取与滚动评分。
   - probation（观察/冷却源）：低效或连续失败后进入冷却期，到期后自动复测翻身。
   - retired（长期退榜）：仅针对长期无效源，且支持按 TTL 清理过期统计以控体积。
2. 原子写盘与回写安全：
   - 状态文件与产物写入采用临时文件 + os.replace，避免半截文件损坏。
   - Token 优先级：GH_PAT -> GH_TOKEN -> GITHUB_TOKEN。
3. 探测与去偏：
   - TCP 粗筛 + Mihomo 动态空闲端口启动（避免固定 19090 冲突）。
   - Stage 1 并发 Google generate_204 实测（<= MAX_AVG_DELAY_MS）。
   - Stage 2 对入围 Top 候选做二次复测，剔除抖动/假通节点；各协议保留保底名额并兼顾单源多样性。
4. 配置解耦：
   - fast.yaml 内独立 `DNS解析` 故障转移组，避免直接绑定高频抖动的 `自动-最佳`。
   - 保留本地回环与局域网绕过规则，适配 Clash Verge / Mihomo。
"""

from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
import datetime
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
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
CHECK_URL = "https://www.google.com/generate_204"
FALLBACK_CHECK_URL = "https://cp.cloudflare.com/generate_204"
OUT = "fast.yaml"
REPORT_FILE = "build_report.json"
STATE_FILE = "sources_state.json"

MIN_RATIO = 0.03               # 单源可用率硬下限
DISCOVER_EVERY = 6 * 3600      # 自动发掘周期（秒）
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
MAX_AVG_DELAY_MS = 1000        # 单节点延迟硬上限（ms）
ENABLE_PUSH_TRIGGER = True     # 对应工作流已恢复 main 分支 paths 过滤的 push 自动触发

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

NODE_SRC = {}   # 节点名 -> 来源 URL
SRC_CAND = {}   # 来源 URL -> 候选节点数
probe_pairs = []  # [(avg_delay_ms, node_dict), ...]
delays = {}       # 节点名 -> 平均延迟 ms


def _pick_free_port() -> int:
    """申请一个临时空闲本地端口，避免多任务或常驻内核冲突。"""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _atomic_write_text(path: str, content: str) -> None:
    """原子写盘，防止中断导致配置文件或状态文件损坏。"""
    parent = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp_", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
        os.replace(tmp_path, path)
    except Exception:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        raise


def _safe_float(value, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _safe_int(value, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def get_gh_token() -> str:
    """按优先级获取 GitHub Token。"""
    for key in ("GH_PAT", "GH_TOKEN", "GITHUB_TOKEN"):
        val = os.environ.get(key, "").strip()
        if val:
            return val
    return ""


def fetch(url: str, timeout: int = 45) -> str:
    """带大小上限的订阅抓取。"""
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read(MAX_FETCH_BYTES + 1)
        if len(raw) > MAX_FETCH_BYTES:
            raise ValueError(f"响应超过上限 {MAX_FETCH_BYTES} bytes")
        return raw.decode("utf-8", "ignore")


def fetch_one(url: str):
    try:
        data = yaml.safe_load(fetch(url)) or {}
    except Exception as e:
        print(f"跳过源 {url}: {e}", file=sys.stderr)
        return None
    if not isinstance(data, dict):
        print(f"跳过源 {url}: 非合法 Clash 字典", file=sys.stderr)
        return None
    return data


def load_state() -> dict:
    """读取并规范化分级源池状态。"""
    default_state = {
        "last_discover": 0.0,
        "active_sources": [],
        "probation_sources": {},  # url -> expire_ts
        "retired_sources": {},    # url -> expire_ts
        "source_stats": {},       # url -> stats dict
    }
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            raw = json.load(f)
        if not isinstance(raw, dict):
            return default_state
    except Exception:
        return default_state

    # 兼容旧版 list 格式的 retired_sources
    retired = raw.get("retired_sources")
    now = time.time()
    if isinstance(retired, list):
        retired_map = {u: now + RETIRED_TTL for u in retired if isinstance(u, str)}
    elif isinstance(retired, dict):
        retired_map = {
            k: _safe_float(v)
            for k, v in retired.items()
            if isinstance(k, str)
        }
    else:
        retired_map = {}

    probation = raw.get("probation_sources")
    probation_map = (
        {k: _safe_float(v) for k, v in probation.items() if isinstance(k, str)}
        if isinstance(probation, dict)
        else {}
    )

    active = [u for u in (raw.get("active_sources") or []) if isinstance(u, str)]
    stats = raw.get("source_stats") if isinstance(raw.get("source_stats"), dict) else {}

    return {
        "last_discover": _safe_float(raw.get("last_discover")),
        "active_sources": active,
        "probation_sources": probation_map,
        "retired_sources": retired_map,
        "source_stats": stats,
    }


def save_state(st: dict) -> None:
    """清理过期记录并原子保存状态文件。"""
    now = time.time()
    stats = st.get("source_stats") or {}
    cleaned_stats = {}
    for url, info in stats.items():
        if not isinstance(info, dict):
            continue
        last_seen = _safe_float(info.get("last_seen"))
        if isinstance(url, str) and (
            url in SEED_SOURCES or (now - last_seen) <= STATS_RETENTION
        ):
            cleaned_stats[url] = info
    st["source_stats"] = cleaned_stats

    # 到期自动释放冷却/退榜源
    st["probation_sources"] = {
        u: exp for u, exp in (st.get("probation_sources") or {}).items() if exp > now
    }
    st["retired_sources"] = {
        u: exp for u, exp in (st.get("retired_sources") or {}).items() if exp > now
    }

    _atomic_write_text(STATE_FILE, json.dumps(st, ensure_ascii=False, indent=2))


def build_effective_sources(st: dict) -> list:
    """构建本轮实际抓取源列表：种子 + 活跃 + 到期观察源（排除未到期退榜源）。"""
    now = time.time()
    retired = st.get("retired_sources") or {}
    active = st.get("active_sources") or []
    probation = st.get("probation_sources") or {}

    due_probation = [u for u, exp in probation.items() if exp <= now]
    merged = []
    seen = set()

    for u in list(SEED_SOURCES) + list(active) + due_probation:
        if u in seen:
            continue
        if u not in SEED_SOURCES and retired.get(u, 0.0) > now:
            continue
        seen.add(u)
        merged.append(u)
        if len(merged) >= MAX_SOURCES:
            break
    return merged


def collect(sources: list) -> list:
    """并发抓取订阅并按协议过滤、去重。"""
    seen, nodes = set(), []
    with ThreadPoolExecutor(max_workers=20) as ex:
        datas = list(ex.map(fetch_one, sources))
    ok_cnt = sum(1 for d in datas if d)
    print(f"源抓取完成：成功 {ok_cnt} / 总计 {len(sources)}")

    NODE_SRC.clear()
    SRC_CAND.clear()
    for url, data in zip(sources, datas):
        if not data:
            SRC_CAND[url] = 0
            continue
        c = 0
        for p in data.get("proxies") or []:
            if not isinstance(p, dict) or p.get("type") not in KEEP_TYPES:
                continue
            name = str(p.get("name") or "").strip()
            if not name or name in seen:
                continue
            seen.add(name)
            p["name"] = name
            nodes.append(p)
            NODE_SRC[name] = url
            c += 1
        SRC_CAND[url] = c
    return nodes


def ensure_mihomo() -> str:
    """查找或下载 mihomo 二进制。"""
    path = shutil.which("mihomo") or "./mihomo"
    if os.path.isfile(path) and os.access(path, os.X_OK):
        return path
    arch = "arm64" if platform.machine().lower() in ("aarch64", "arm64") else "amd64"
    url = (
        "https://github.com/MetaCubeX/mihomo/releases/download/"
        f"v1.19.34/mihomo-linux-{arch}-v1.19.34.gz"
    )
    print("正在下载 mihomo 内核…")
    req = urllib.request.Request(url, headers={"User-Agent": "build.py"})
    with urllib.request.urlopen(req, timeout=180) as r:
        gz_path = "mihomo.gz"
        with open(gz_path, "wb") as f:
            shutil.copyfileobj(r, f)
    subprocess.run(["gunzip", "-f", gz_path], check=True)
    os.chmod("./mihomo", 0o755)
    return "./mihomo"


def tcp_alive(node: dict, timeout: float = 1.2) -> bool:
    """TCP 端口连通性粗筛。"""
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
    """并发 TCP 粗筛，并控制单轮实测上限。"""
    with ThreadPoolExecutor(max_workers=100) as ex:
        flags = list(ex.map(tcp_alive, nodes))
    alive = [n for n, f in zip(nodes, flags) if f]
    print(f"TCP 粗筛：存活 {len(alive)} / 候选 {len(nodes)}")
    if len(alive) > MAX_PROBE_NODES:
        # 按协议轮转抽样，避免单一超大源占满探测配额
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
        print(f"探测上限截断：从 {len(alive)} 抽样至 {len(sampled)}")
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


def probe(nodes: list) -> list:
    """双阶段 Mihomo 实测：Stage 1 并发初筛 -> Stage 2 对 Top 候选复测去抖动。"""
    global delays, probe_pairs

    binary = ensure_mihomo()
    api_port = _pick_free_port()
    mixed_port = _pick_free_port()
    api_base = f"http://127.0.0.1:{api_port}"

    cfg = {
        "mixed-port": mixed_port,
        "allow-lan": False,
        "mode": "direct",
        "log-level": "error",
        "ipv6": False,
        "external-controller": f"127.0.0.1:{api_port}",
        "dns": {"enable": False},
        "rules": ["MATCH,DIRECT"],
        "proxies": nodes,
    }

    workdir = tempfile.mkdtemp(prefix="mihomo_probe_")
    cfg_path = os.path.join(workdir, "probe.yaml")
    try:
        with open(cfg_path, "w", encoding="utf-8") as f:
            yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)

        proc = subprocess.Popen(
            [binary, "-d", workdir, "-f", cfg_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        shutil.rmtree(workdir, ignore_errors=True)
        raise

    try:
        ready = False
        for _ in range(30):
            try:
                urllib.request.urlopen(f"{api_base}/version", timeout=2).read()
                ready = True
                break
            except Exception:
                time.sleep(1)
        if not ready:
            print("警告：Mihomo 探测内核未在预期时间内就绪。", file=sys.stderr)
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

        # Stage 2：对前 180 个候选做二次复测，计算均值并剔除明显抖动
        verify_pool = [node for _, node in stage1_res[:180]]
        verified = []

        def stage2(pair):
            d1, node = pair
            d2 = _query_delay(api_base, node["name"], CHECK_URL, timeout_ms=2200)
            if d2 is None:
                return None
            avg = (d1 + d2) / 2.0
            # 抖动过大（> 2.5x）视为不稳定节点
            if max(d1, d2) > min(d1, d2) * 2.5 and avg > 300:
                return None
            return (round(avg, 1), node)

        verify_map = {n["name"]: d for d, n in stage1_res[:180]}
        with ThreadPoolExecutor(max_workers=24) as ex:
            rechecked = [
                r for r in ex.map(stage2, [(verify_map[n["name"]], n) for n in verify_pool]) if r
            ]

        rechecked_names = {n["name"] for _, n in rechecked}
        tail = [(d, n) for d, n in stage1_res[180:] if n["name"] not in rechecked_names]
        combined = rechecked + tail
        combined.sort(key=lambda x: x[0])

        probe_pairs = combined
        delays = {n["name"]: d for d, n in combined}
        print(
            f"实测完成：Stage1 通过 {len(stage1_res)}，Stage2 复测稳健 {len(rechecked)}，最终可用 {len(combined)}"
        )
        return [n for _, n in combined]
    finally:
        try:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
        except (OSError, ProcessLookupError):
            pass
        shutil.rmtree(workdir, ignore_errors=True)


def update_source_governance(st: dict, sources: list) -> None:
    """更新源统计并执行分级治理（active / probation / retired）。"""
    now = time.time()
    okc = defaultdict(int)
    for _, node in probe_pairs:
        okc[NODE_SRC.get(node["name"], "")] += 1

    stats = st.setdefault("source_stats", {})
    if not isinstance(stats, dict):
        stats = {}
        st["source_stats"] = stats
    probation = st.setdefault("probation_sources", {})
    retired = st.setdefault("retired_sources", {})
    if not isinstance(probation, dict):
        probation = {}
        st["probation_sources"] = probation
    if not isinstance(retired, dict):
        retired = {}
        st["retired_sources"] = retired

    scored_active = []
    for url in sources:
        cand = SRC_CAND.get(url, 0)
        ok = okc.get(url, 0)
        ratio = (ok / cand) if cand > 0 else 0.0

        info = stats.get(url)
        if not isinstance(info, dict):
            info = {
                "runs": 0,
                "ok_runs": 0,
                "fail_streak": 0,
                "total_ok_nodes": 0,
                "last_ratio": 0.0,
                "score": 0.0,
                "last_seen": now,
            }
            stats[url] = info
        info["runs"] = max(_safe_int(info.get("runs")), 0)
        info["ok_runs"] = max(_safe_int(info.get("ok_runs")), 0)
        info["fail_streak"] = max(_safe_int(info.get("fail_streak")), 0)
        info["total_ok_nodes"] = max(_safe_int(info.get("total_ok_nodes")), 0)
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

        # 滚动健康分（0~100）
        run_rate = info["ok_runs"] / max(info["runs"], 1)
        score = round(run_rate * 60.0 + min(ratio * 100.0, 25.0) + min(ok, 15), 2)
        info["score"] = score

        if url in SEED_SOURCES:
            scored_active.append((score, url))
            continue

        if info["fail_streak"] >= MAX_FAIL_STREAK:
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


def _gh_json(url: str):
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
        "Accept": "application/vnd.github+json",
    }
    token = get_gh_token()
    if token and "api.github.com" in url:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read().decode("utf-8", "ignore"))


def _jsd_files(repo: str):
    for br in ("main", "master"):
        try:
            d = _gh_json(f"https://data.jsdelivr.net/v1/packages/gh/{repo}@{br}")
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
                if n.get("files"):
                    walk(n["files"], pre + n.get("name", "") + "/")
                elif n.get("name", "").endswith((".yaml", ".yml")):
                    out.append((br, pre + n["name"], n.get("size") or 0))

        walk(d.get("files", []))
        if out:
            out.sort(key=lambda x: x[2], reverse=True)
            return out[:MAX_FILES_PER_REPO]
    return []


def _count_keep(url: str) -> int:
    try:
        data = yaml.safe_load(fetch(url, timeout=20)) or {}
    except Exception:
        return 0
    if not isinstance(data, dict):
        return 0
    return sum(
        1
        for p in (data.get("proxies") or [])
        if isinstance(p, dict) and p.get("type") in KEEP_TYPES
    )


def discover_sources(st: dict) -> int:
    """自动发掘 GitHub 仓库并补入 active_sources（不直接硬改文件，交由状态机治理）。"""
    since = (
        datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=2)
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

    existing = set(SEED_SOURCES) | set(st.get("active_sources") or [])
    retired = st.get("retired_sources") or {}
    now = time.time()

    def scan(repo):
        files = [f for f in _jsd_files(repo) if ".github" not in f[1]]
        if not files:
            return None
        br, path, _ = files[0]
        url = f"https://cdn.jsdelivr.net/gh/{repo}@{br}/{path}"
        if url in existing or retired.get(url, 0.0) > now:
            return None
        cnt = _count_keep(url)
        return (cnt, url) if cnt >= MIN_NEW_NODES else None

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
        if url not in active:
            active.append(url)
            added += 1
            print(f"增补候选源 ({cnt} 节点): {url}")
    return added


def select_final_nodes() -> list:
    """按协议保底 + 延迟升序 + 单源软上限筛选最终节点。"""
    by_type = defaultdict(list)
    for d, node in probe_pairs:
        by_type[node["type"]].append((d, node))

    selected = []
    used_names = set()
    src_counts = defaultdict(int)

    # 第一轮：按单源软上限挑出多样性节点
    for t, items in by_type.items():
        items.sort(key=lambda x: x[0])
        picked = 0
        for d, node in items:
            src = NODE_SRC.get(node["name"], "")
            if src_counts[src] >= MAX_PER_SOURCE_SOFT:
                continue
            selected.append((d, node))
            used_names.add(node["name"])
            src_counts[src] += 1
            picked += 1
            if picked >= MAX_PER_PROTOCOL:
                break

    # 第二轮：若某协议不足 MAX_PER_PROTOCOL，放宽单源软上限补齐
    for t, items in by_type.items():
        items.sort(key=lambda x: x[0])
        current_t = sum(1 for _, n in selected if n["type"] == t)
        for d, node in items:
            if current_t >= MAX_PER_PROTOCOL:
                break
            if node["name"] in used_names:
                continue
            selected.append((d, node))
            used_names.add(node["name"])
            current_t += 1

    selected.sort(key=lambda x: x[0])
    return [node for _, node in selected]


def write(nodes: list) -> None:
    """生成 fast.yaml，解耦 DNS解析 组与自动测速组。"""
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
                "interval": 600,
                "tolerance": 150,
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
            "interval": 180,
            "timeout": 2000,
            "proxies": names,
        }
    )

    # 独立 DNS 解析组：优先选最稳的前 5 个节点 + 故障转移，减少首屏解析抖动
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

    境外_dns = [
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
                "geosite:geolocation-!cn": 境外_dns,
                "github.com,githubusercontent.com,githubassets.com,github.io": 境外_dns,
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
    """输出精简构建摘要（建议放入 .gitignore 或作为 Actions Artifact）。"""
    by_type = defaultdict(int)
    for n in final_nodes:
        by_type[n["type"]] += 1

    report = {
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "sources_scanned": sources_count,
        "candidates_after_tcp": candidates_count,
        "probe_passed": len(probe_pairs),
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
    print(f"全网聚合候选节点总数：{len(nodes)} 个")
    if not nodes:
        print("错误：未能收集到任何候选节点！", file=sys.stderr)
        save_state(st)
        return 1

    nodes = prefilter(nodes)
    if not nodes:
        print("错误：TCP 粗筛后无一存活节点！", file=sys.stderr)
        save_state(st)
        return 1

    probe(nodes)
    update_source_governance(st, sources)

    now = time.time()
    added = 0
    if now - st.get("last_discover", 0.0) > DISCOVER_EVERY:
        added = discover_sources(st)
        st["last_discover"] = now
        print(f"新源扫描完成：本次增补 {added} 条候选源")

    save_state(st)

    final_nodes = select_final_nodes()
    print(f"最终入选高速节点：{len(final_nodes)} 个")
    if len(final_nodes) < MIN_TOTAL_VALID_NODES:
        print(
            f"错误：达标节点数（{len(final_nodes)}）低于门槛（{MIN_TOTAL_VALID_NODES}），拒写 {OUT}。",
            file=sys.stderr,
        )
        return 1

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
