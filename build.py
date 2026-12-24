```python
#!/usr/bin/env python3
"""
企业级高品质 Clash 订阅聚合、多协议智能筛选、Mihomo 实测、源健康轮换与质量门槛控制脚本 (build.py)
特性：
- 严格筛选高品质加密/直连协议（hysteria2, anytls, trojan, hysteria, tuic）
- 双镜像容错抓取（cdn.jsdelivr.net ⇄ raw.githubusercontent.com），支持 UTF-8 BOM / gzip / 体积上限保护
- 协议感知粗筛：TCP 协议做高速握手粗筛，UDP/QUIC 协议（hysteria2, hysteria, tuic）直通 Mihomo 实测，避免误杀
- 节点指纹去重 + 异源同名自动消歧 + 字段合规校验（防止单个畸形节点拖垮 Mihomo 启动）
- Mihomo 真实 Google 延迟实测（generate_204），严格执行延迟硬门槛（<= 1000ms）与产出最低数量门槛
- 源健康度画像与连续失败淘汰（fail_streak），防止偶发网络抖动误删优质源
- 多文件/多关键词 GitHub 自动挖掘与智能扩容，并安全校验 AST 后原子回写 build.py
- 输出配置内置自动-最佳、按协议自动组、故障转移、手动选择、Sniffer、DNS 分流与完整规则
"""

import ast
import datetime
import gzip
import hashlib
import io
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
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

import yaml

SOURCES = [
    # --- 原有源 ---
    "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/all-verified/clash-0001.yaml",
    "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/all-verified/clash-0003.yaml",
    "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/all-verified/clash-0004.yaml",
    "https://cdn.jsdelivr.net/gh/Barabama/FreeNodes@main/nodes/merged.yaml",
    "https://cdn.jsdelivr.net/gh/anaer/Sub@main/clash.yaml",
    "https://cdn.jsdelivr.net/gh/cipherorcom/free-nodes@main/mihomo.yaml",
    "https://cdn.jsdelivr.net/gh/ermaozi/get_subscribe@main/subscribe/clash.yml",
    "https://cdn.jsdelivr.net/gh/snakem982/proxypool@main/source/clash-meta-2.yaml",
    "https://cdn.jsdelivr.net/gh/shaoyouvip/free@main/mihomo.yaml",
    "https://cdn.jsdelivr.net/gh/lyy00702/clash-node-aggregator@main/dist/clash.yaml",
    "https://cdn.jsdelivr.net/gh/chengaopan/AutoMergePublicNodes@main/list.meta.yml",
    "https://cdn.jsdelivr.net/gh/LeilaoMi/AutoMergePublicNodes-Optimized@main/output/global.yaml",
    "https://cdn.jsdelivr.net/gh/haiwanai/free-nodes@main/sub.yaml",
    "https://cdn.jsdelivr.net/gh/zhuhaiuk/free-nodes@main/clash_config.yaml",
    "https://cdn.jsdelivr.net/gh/lorenzazy7kenyon/free-vpn-subscriptions@main/output/clash.yaml",
    "https://cdn.jsdelivr.net/gh/elvisl8/sub-collector@main/out/merged-clash.yaml",
    "https://cdn.jsdelivr.net/gh/Ruk1ng001/freeSub@main/clash.yaml",
    "https://cdn.jsdelivr.net/gh/kooker/FreeSubsCheck@main/mihomo.yaml",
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
    # --- 新增扩充高频更新源 ---
    "https://cdn.jsdelivr.net/gh/mfuu/v2ray@master/clash.yaml",
    "https://cdn.jsdelivr.net/gh/peasoft/NoMoreWalls@master/list.meta.yml",
    "https://cdn.jsdelivr.net/gh/peasoft/NoMoreWalls@master/list.yml",
    "https://cdn.jsdelivr.net/gh/mahdibland/V2RayAggregator@master/Eternity.yml",
    "https://cdn.jsdelivr.net/gh/mahdibland/SSAggregator@master/Eternity.yml",
    "https://cdn.jsdelivr.net/gh/Pawdroid/Free-servers@main/clash.yaml",
    "https://cdn.jsdelivr.net/gh/aiboboxx/clashfree@main/clash.yml",
    "https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/All_Configs_Sub.yaml",
    "https://cdn.jsdelivr.net/gh/LalatinaHub/Mineral@master/result/nodes",
    "https://cdn.jsdelivr.net/gh/lagzian/SS-Collector@main/mix_clash.yaml",
    "https://cdn.jsdelivr.net/gh/AzadNetCH/Clash@main/AzadNet.yml",
    "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/all-verified/clash-0002.yaml",
    "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/all-verified/clash-0005.yaml",
    "https://cdn.jsdelivr.net/gh/snakem982/proxypool@main/source/clash-meta.yaml",
    "https://cdn.jsdelivr.net/gh/Barabama/FreeNodes@main/nodes/clashfree.yaml",
    "https://cdn.jsdelivr.net/gh/Barabama/FreeNodes@main/nodes/wenode.yaml",
    "https://cdn.jsdelivr.net/gh/Barabama/FreeNodes@main/nodes/ndnode.yaml",
    "https://cdn.jsdelivr.net/gh/chengaopan/AutoMergePublicNodes@main/list.yml",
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
    "https://cdn.jsdelivr.net/gh/PuddinCat/BestClash@main/proxies.yaml",
    "https://cdn.jsdelivr.net/gh/clash-config/clash-config@main/clash.yaml",
]

KEEP_TYPES = ("hysteria2", "anytls", "trojan", "hysteria", "tuic")
UDP_TYPES = ("hysteria2", "hysteria", "tuic")  # QUIC/UDP 协议，跳过 TCP 握手粗筛
CHECK_URL = "https://www.google.com/generate_204"
OUT = "fast.yaml"
API = "http://127.0.0.1:19090"

MIN_RATIO = 0.03           # 可用数/候选数 低于 3% 的劣质源记一次失败
MAX_FAIL_STREAK = 3        # 连续失败达到 3 次才永久剔除（避免偶发抖动误删）
DISCOVER_EVERY = 6 * 3600  # 每隔 6 小时自动全网探寻一轮新源
DISCOVER_LOOKBACK_DAYS = 7 # 搜索最近 7 天有更新的高活跃仓库
MAX_FILES_PER_REPO = 4     # 每个仓库最多扫描 4 个候选 YAML 文件
MIN_NEW_NODES = 5          # 新源至少包含 5 个目标协议节点才收录
MAX_SOURCES = 150          # 维护的最大活跃源上限
MIN_TOTAL_VALID_NODES = 10 # 最终产出必须至少有 10 个可用高速节点，否则拒写
MAX_AVG_DELAY_MS = 1000    # 质量硬门槛：单节点真实实测延迟 <= 1000ms
MAX_PER_PROTOCOL = 30      # 每类协议最多保留前 30 个超低延迟节点
MAX_PER_SOURCE_SOFT = 10   # 最终入选时单源软上限（保证多样性；若不足则放宽补齐）
MAX_FETCH_BYTES = 15 * 1024 * 1024  # 单个订阅文件最大读取 15 MB
MAX_PROBE_NODES = 1200     # 单次 Mihomo 实测节点上限，防止超大源拖慢或超时
MIHOMO_FALLBACK_VER = "v1.19.34"
STATE_FILE = "sources_state.json"

USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"

# 游戏与外网关键应用强制走代理（按包名匹配）
PROXY_APPS = [
    "com.dreamotion.roadtovalor",       # 勇猛之路：二战
    "com.dreamotion.empire",            # 勇猛之路：帝国
    "com.hotplaygames.gt",              # GamesToday
    "com.worldwar2.ww2.strategy.games", # Grand War : WW2
    "com.theonegames.gunshipbattle",    # GUNSHIP BATTLE
    "com.forgegames.warshipswarfare",   # Warships Mobile
    "com.android1939.kardsapk",         # KARDS
    "com.kardz.www",                    # Kardz
    "com.example.KARDSDIY",             # diykards
    "com.easytech.wc3",                 # World Conqueror 3
    "com.easytech.wc4",                 # World Conqueror 4
    "com.easytech.wc4.android",         # 世界征服者4
    "com.easytechsg.wc4",               # 世4 终夜改版
    "com.easytech.wc5743",              # World Massage
    "com.beta.wc5",                     # 世4 1.30 贝塔
    "com.easytech.iron",                # 钢铁命令
    "top.easytech.app1346",             # 模组分享站
    "dev.imranr.obtainium.fdroid",      # Obtainium
    "com.android.vending",              # Play 商店
    "com.google.android.play.games",    # Play 游戏
    "com.google.android.gms",           # microG
    "com.openai.chatgpt",
    "com.google.android.apps.bard",     # Gemini
    "ai.x.grok",                        # Grok
    "com.google.android.googlequicksearchbox",
    "jp.pxv.android",                   # pixiv
    "org.eu.cocomi.pxvek",              # Pixiv Viewer
    "com.xjs.ehviewer",                 # EhViewer
    "com.github.android",
]

CFG_HEAD = {
    "mixed-port": 17890,
    "allow-lan": False,
    "mode": "direct",
    "log-level": "error",
    "ipv6": False,
    "external-controller": "127.0.0.1:19090",
    "dns": {"enable": False},
    "rules": ["MATCH,DIRECT"],
}

NODE_SRC = {}   # 节点名 -> 来源 url
SRC_CAND = {}   # 来源 url -> 候选节点数（有效去重后）
probe_pairs = []
delays = {}

_JSD_RE = re.compile(
    r"^https?://cdn\.jsdelivr\.net/gh/([^/]+/[^/@]+)@([^/]+)/(.+)$"
)
_RAW_RE = re.compile(
    r"^https?://raw\.githubusercontent\.com/([^/]+/[^/]+)/([^/]+)/(.+)$"
)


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


def fetch(url: str, timeout: int = 35) -> str:
    """抓取 URL 文本，自动处理 gzip 与 UTF-8 BOM 并限制读取体积。"""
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
            raise ValueError(f"文件体积超过上限 {MAX_FETCH_BYTES // (1024 * 1024)} MB")
        enc = (r.headers.get("Content-Encoding") or "").lower()
        if "gzip" in enc or raw[:2] == b"\x1f\x8b":
            try:
                raw = gzip.GzipFile(fileobj=io.BytesIO(raw)).read(MAX_FETCH_BYTES + 1)
            except Exception:
                pass
        return raw.decode("utf-8-sig", "ignore")


def _parse_clash_yaml(text: str):
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        return None
    proxies = data.get("proxies")
    if isinstance(proxies, list) and proxies:
        return data
    return None


def fetch_one(url: str):
    """带镜像回退的订阅抓取。"""
    last_err = None
    for candidate in mirror_urls(url):
        try:
            text = fetch(candidate)
            data = _parse_clash_yaml(text)
            if data is not None:
                return data
            last_err = ValueError("不是包含有效 proxies 列表的 Clash YAML 配置")
        except Exception as e:
            last_err = e
    print(f"跳过源 {url}: {last_err}", file=sys.stderr)
    return None


def normalize_node(p: dict):
    """校验并标准化节点字典，防止畸形字段导致 Mihomo 启动失败。"""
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

    name = str(p.get("name") or "").strip()
    if not name:
        name = f"{ptype}-{server}:{port}"

    # 基础认证字段校验
    if ptype in ("hysteria2", "trojan", "anytls"):
        if not str(p.get("password") or "").strip():
            return None
    elif ptype == "tuic":
        # tuic v5 需要 uuid + password，v4 需要 token
        has_v5 = bool(str(p.get("uuid") or "").strip() and str(p.get("password") or "").strip())
        has_v4 = bool(str(p.get("token") or "").strip())
        if not (has_v5 or has_v4):
            return None
    elif ptype == "hysteria":
        if not str(p.get("auth-str") or p.get("auth_str") or p.get("auth") or "").strip():
            return None

    node = dict(p)
    node["type"] = ptype
    node["server"] = server
    node["port"] = port
    node["name"] = name
    return node


def node_fingerprint(node: dict) -> str:
    """基于真实连接参数生成指纹，用于跨源去重。"""
    cred = (
        node.get("password")
        or node.get("token")
        or node.get("auth-str")
        or node.get("auth_str")
        or node.get("auth")
        or ""
    )
    uuid_val = node.get("uuid") or ""
    sni = node.get("sni") or node.get("servername") or ""
    raw = f"{node['type']}|{node['server'].lower()}|{node['port']}|{uuid_val}|{cred}|{str(sni).lower()}"
    return hashlib.sha1(raw.encode("utf-8", "ignore")).hexdigest()


def load_state() -> dict:
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            st = json.load(f)
        if isinstance(st, dict):
            return st
    except Exception:
        pass
    return {}


def save_state(st: dict) -> None:
    try:
        tmp = f"{STATE_FILE}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(st, f, ensure_ascii=False, indent=2)
        os.replace(tmp, STATE_FILE)
    except Exception as e:
        print(f"保存状态文件失败: {e}", file=sys.stderr)


def collect(st: dict) -> list:
    # 先按历史健康度排序（高可用源优先占用去重/名额），再做归一化去重
    stats = st.get("source_stats") if isinstance(st.get("source_stats"), dict) else {}

    def src_score(u: str) -> float:
        info = stats.get(u) or {}
        cand = info.get("cand_total", 0)
        ok = info.get("ok_total", 0)
        streak = info.get("fail_streak", 0)
        rate = (ok / cand) if cand > 0 else 0.05  # 新源给予中性初始分
        return rate - streak * 0.2

    dedup_sources = []
    seen_keys = set()
    for u in SOURCES:
        k = canonical_source_key(u)
        if k in seen_keys:
            continue
        seen_keys.add(k)
        dedup_sources.append(u)
    SOURCES[:] = dedup_sources

    ordered = sorted(SOURCES, key=src_score, reverse=True)
    with ThreadPoolExecutor(max_workers=20) as ex:
        datas = list(ex.map(fetch_one, ordered))

    ok_sources = sum(1 for d in datas if d)
    print(f"源抓取完成：成功 {ok_sources} / 总计 {len(ordered)}")

    NODE_SRC.clear()
    SRC_CAND.clear()
    seen_fps = set()
    used_names = set()
    nodes = []

    for url, data in zip(ordered, datas):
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

            # 异源同名但不同服务器时自动消歧，避免有效节点被误丢弃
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
    return nodes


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


def tcp_alive(node: dict, timeout: float = 1.5) -> bool:
    """对 TCP 协议做快速握手粗筛；UDP/QUIC 协议直接放行交给 Mihomo 实测。"""
    if node.get("type") in UDP_TYPES:
        return True
    host = node.get("server")
    port = node.get("port")
    if not host or not isinstance(port, int) or not (1 <= port <= 65535):
        return False
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def prefilter(nodes: list) -> list:
    with ThreadPoolExecutor(max_workers=100) as ex:
        flags = list(ex.map(tcp_alive, nodes))
    alive = [n for n, f in zip(nodes, flags) if f]
    udp_count = sum(1 for n in alive if n["type"] in UDP_TYPES)
    print(f"协议感知粗筛：存活/直通 {len(alive)} / 候选 {len(nodes)}（含 UDP/QUIC 直通 {udp_count} 个）")
    return alive


def _cap_probe_nodes(nodes: list) -> list:
    """节点总量过大时按协议均衡抽样，避免超时并保障 UDP/新源覆盖。"""
    if len(nodes) <= MAX_PROBE_NODES:
        return nodes
    by_type = defaultdict(list)
    for n in nodes:
        by_type[n["type"]].append(n)
    per_type = max(50, MAX_PROBE_NODES // max(1, len(by_type)))
    selected = []
    leftovers = []
    for lst in by_type.values():
        selected.extend(lst[:per_type])
        leftovers.extend(lst[per_type:])
    if len(selected) < MAX_PROBE_NODES:
        selected.extend(leftovers[: MAX_PROBE_NODES - len(selected)])
    print(f"测速队列截断：从 {len(nodes)} 个中按协议均衡选取 {len(selected)} 个进行实测")
    return selected


def probe(nodes: list) -> list:
    """启动 mihomo，并发测试节点对 Google 的真实延迟，严格过滤 > MAX_AVG_DELAY_MS 节点。"""
    global delays, probe_pairs
    probe_pairs = []
    delays = {}

    nodes = _cap_probe_nodes(nodes)
    binary = ensure_mihomo()
    cfg = dict(CFG_HEAD)
    cfg["proxies"] = nodes
    workdir = tempfile.mkdtemp(prefix="mihomo_probe_")
    cfg_path = os.path.join(workdir, "probe.yaml")
    log_path = os.path.join(workdir, "mihomo.log")
    with open(cfg_path, "w", encoding="utf-8") as f:
        yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)

    log_file = open(log_path, "w+", encoding="utf-8", errors="ignore")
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
                urllib.request.urlopen(API + "/version", timeout=2).read()
                ready = True
                break
            except Exception:
                time.sleep(1)

        if not ready:
            log_file.flush()
            log_file.seek(0)
            snippet = log_file.read()[-1500:]
            print(f"错误：Mihomo 探测内核未能正常启动！日志尾部：\n{snippet}", file=sys.stderr)
            return []

        encoded_check = urllib.parse.quote(CHECK_URL, safe="")

        def check(p):
            name = urllib.parse.quote(p["name"], safe="")
            url = f"{API}/proxies/{name}/delay?timeout=2000&url={encoded_check}"
            try:
                body = json.loads(urllib.request.urlopen(url, timeout=8).read())
                d = body.get("delay", 0)
                if isinstance(d, (int, float)) and 0 < d <= MAX_AVG_DELAY_MS:
                    return (int(d), p)
                return None
            except Exception:
                return None

        with ThreadPoolExecutor(max_workers=36) as ex:
            got = [r for r in ex.map(check, nodes) if r]
        got.sort(key=lambda x: x[0])
        print(f"Google 真实延迟实测通过（<= {MAX_AVG_DELAY_MS}ms）：{len(got)} / 测速总数 {len(nodes)}")

        probe_pairs = got
        delays = {p["name"]: d for d, p in got}
        return [p for _, p in got]
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except Exception:
                proc.kill()
        log_file.close()
        shutil.rmtree(workdir, ignore_errors=True)


def write(nodes: list) -> None:
    names = [n["name"] for n in nodes]
    by_type = defaultdict(list)
    for n in nodes:
        by_type[n["type"]].append(n["name"])

    groups = []
    # 全协议混合自动优选组：无论协议如何，始终自动选出最快节点
    groups.append({
        "name": "自动-最佳",
        "type": "url-test",
        "url": CHECK_URL,
        "interval": 300,
        "tolerance": 100,
        "timeout": 2000,
        "lazy": True,
        "proxies": names,
    })

    proto_group_names = ["自动-最佳"]
    for t, lst in by_type.items():
        gname = f"自动-{t}"
        groups.append({
            "name": gname,
            "type": "url-test",
            "url": CHECK_URL,
            "interval": 600,
            "tolerance": 150,
            "timeout": 2000,
            "lazy": True,
            "proxies": lst,
        })
        proto_group_names.append(gname)

    groups.append({
        "name": "故障转移",
        "type": "fallback",
        "url": CHECK_URL,
        "interval": 180,
        "timeout": 2000,
        "proxies": names,
    })

    groups.append({
        "name": "手动",
        "type": "select",
        "proxies": ["DIRECT", "REJECT"] + proto_group_names + ["故障转移"] + names,
    })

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
            "listen": "0.0.0.0:1053",
            "ipv6": False,
            "enhanced-mode": "redir-host",
            "default-nameserver": ["223.5.5.5", "119.29.29.29"],
            "nameserver": ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"],
            "proxy-server-nameserver": ["https://dns.alidns.com/dns-query"],
            "nameserver-policy": {
                "geosite:cn,private": ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"],
                "geosite:geolocation-!cn": [
                    "https://9.9.9.9/dns-query#手动",
                    "https://9.9.9.10/dns-query#手动",
                    "https://208.67.222.222/dns-query#手动",
                    "https://94.140.14.14/dns-query#手动",
                    "https://94.140.15.15/dns-query#手动",
                ],
                "github.com,githubusercontent.com,githubassets.com,github.io": [
                    "https://9.9.9.9/dns-query#手动",
                    "https://9.9.9.10/dns-query#手动",
                    "https://208.67.222.222/dns-query#手动",
                    "https://94.140.14.14/dns-query#手动",
                    "https://94.140.15.15/dns-query#手动",
                ],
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
    tmp = f"{OUT}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
    os.replace(tmp, OUT)


def write_sources_file(urls: list) -> None:
    """安全回写更新后的 SOURCES 列表至 build.py（行锚定正则 + AST 校验 + 原子替换）。"""
    try:
        path = os.path.abspath(__file__)
        with open(path, encoding="utf-8") as f:
            s = f.read()
        block = "SOURCES = [\n" + "".join(f"    {json.dumps(u)},\n" for u in urls) + "]"
        s2, n = re.subn(r"^SOURCES\s*=\s*\[.*?^\]", lambda _: block, s, count=1, flags=re.M | re.S)
        if n != 1:
            print("警告：未定位到唯一的 SOURCES 定义块，跳过回写。", file=sys.stderr)
            return
        if s2 == s:
            return
        # 写入前强制语法校验，绝不破坏 build.py
        ast.parse(s2)
        tmp = f"{path}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(s2)
        os.replace(tmp, path)
        print(f"已成功安全回写 build.py：当前生效源共 {len(urls)} 条")
    except Exception as e:
        print(f"回写 build.py 失败: {e}", file=sys.stderr)


def rotate_sources(st: dict) -> None:
    """基于连续失败计数 (fail_streak) 与可用率淘汰长期低质源，避免偶发抖动误删。"""
    okc = defaultdict(int)
    for _, p in probe_pairs:
        okc[NODE_SRC.get(p["name"], "")] += 1

    stats = st.setdefault("source_stats", {})
    now = int(time.time())
    kept = []
    changed = False

    for u in SOURCES:
        c = SRC_CAND.get(u, 0)
        o = okc.get(u, 0)
        info = stats.setdefault(u, {"runs": 0, "cand_total": 0, "ok_total": 0, "fail_streak": 0, "last_ok": 0})
        info["runs"] = info.get("runs", 0) + 1
        info["cand_total"] = info.get("cand_total", 0) + c
        info["ok_total"] = info.get("ok_total", 0) + o

        healthy = c > 0 and o > 0 and (o / c >= MIN_RATIO)
        if healthy:
            info["fail_streak"] = 0
            info["last_ok"] = now
            kept.append(u)
            continue

        info["fail_streak"] = info.get("fail_streak", 0) + 1
        if info["fail_streak"] >= MAX_FAIL_STREAK:
            reason = (
                "抓取失败/无候选" if c == 0
                else ("零可用高速节点" if o == 0 else f"可用率 {o}/{c} = {o/c:.1%} 低于门槛 {MIN_RATIO:.0%}")
            )
            print(f"剔除长期低效源(连续失败 {info['fail_streak']} 次，{reason}): {u}")
            changed = True
        else:
            kept.append(u)

    if len(kept) < 5:
        print("警告：保留源数量过少，本轮暂不执行剔除以防断流。")
        return
    if changed and kept != SOURCES:
        SOURCES[:] = kept
        write_sources_file(kept)


def _get_github_token() -> str:
    """按优先级读取 GitHub Token，避免默认 Actions GITHUB_TOKEN 覆盖自定义 PAT。"""
    for key in ("GH_PAT", "GH_TOKEN", "GITHUB_TOKEN"):
        val = os.environ.get(key, "").strip()
        if val:
            return val
    return ""


def _gh_json(url: str, retries: int = 2):
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/vnd.github+json",
    }
    is_gh_api = "api.github.com" in url
    token = _get_github_token()
    if is_gh_api:
        headers["X-GitHub-Api-Version"] = "2022-11-28"
        if token:
            headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    last_err = None
    for attempt in range(retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return json.loads(r.read().decode("utf-8", "ignore"))
        except urllib.error.HTTPError as e:
            last_err = e
            if e.code in (429, 403) and is_gh_api and attempt < retries:
                retry_after = e.headers.get("Retry-After")
                remaining = e.headers.get("X-RateLimit-Remaining")
                if retry_after or remaining == "0":
                    wait_s = min(30, int(retry_after)) if (retry_after and retry_after.isdigit()) else 10
                    time.sleep(wait_s)
                    continue
            raise
        except Exception as e:
            last_err = e
            if attempt < retries:
                time.sleep(2)
                continue
            raise
    raise last_err


def _discover_code_search_urls(existing_keys: set) -> list:
    """使用 GitHub Code Search API（需 Token）直接定位含目标协议节点的 YAML 订阅文件。"""
    if not _get_github_token():
        return []
    code_queries = [
        '"proxies:" "type: hysteria2" extension:yaml',
        '"proxies:" "type: anytls" extension:yaml',
        '"proxies:" "type: tuic" extension:yaml',
        '"proxies:" "type: trojan" extension:yml',
    ]
    candidates = []
    seen = set(existing_keys)
    for q in code_queries:
        encoded = urllib.parse.quote(q, safe="")
        url = f"https://api.github.com/search/code?q={encoded}&per_page=30&sort=indexed&order=desc"
        try:
            data = _gh_json(url)
        except urllib.error.HTTPError as e:
            print(f"GitHub Code Search 跳过 ({e.code}): {q}", file=sys.stderr)
            if e.code in (401, 403):
                # Token 无权限或触发限流时停止后续 code search，无缝回退到仓库搜索
                break
            continue
        except Exception as e:
            print(f"GitHub Code Search 跳过: {e}", file=sys.stderr)
            continue

        for item in data.get("items") or []:
            repo = (item.get("repository") or {}).get("full_name") or ""
            fpath = item.get("path") or ""
            if not repo or not fpath:
                continue
            lower_p = fpath.lower()
            if ".github" in lower_p or "workflow" in lower_p:
                continue
            if not lower_p.endswith((".yaml", ".yml")):
                continue
            # 优先尝试 main 分支（fetch_one 会自动回退 raw），若需精准分支可由仓库默认分支补全
            cand_url = f"https://cdn.jsdelivr.net/gh/{repo}@main/{fpath}"
            k = canonical_source_key(cand_url)
            if k in seen:
                continue
            seen.add(k)
            candidates.append(cand_url)
        time.sleep(2)  # 遵守 GitHub Code Search 频率限制
    print(f"GitHub Code Search 命中候选订阅文件：{len(candidates)} 个")
    return candidates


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
            return out
    return []


_YAML_HINT_RE = re.compile(r"(clash|mihomo|meta|sub|node|prox|merge|free|all|global|verge)", re.I)


def _rank_repo_files(files: list) -> list:
    """过滤非配置目录，并优先选取名称匹配订阅语义且体积合理的 YAML 文件。"""
    filtered = [
        f for f in files
        if ".github" not in f[1].lower()
        and "workflow" not in f[1].lower()
        and 200 <= f[2] <= MAX_FETCH_BYTES
    ]
    filtered.sort(key=lambda x: (1 if _YAML_HINT_RE.search(x[1]) else 0, x[2]), reverse=True)
    return filtered[:MAX_FILES_PER_REPO]


def _count_keep(url: str) -> int:
    data = fetch_one(url)
    if not data:
        return 0
    return sum(1 for p in (data.get("proxies") or []) if normalize_node(p))


def discover_sources(st: dict) -> None:
    """多关键词、多文件扫描 GitHub 活跃节点仓库，并支持满额时智能替换最弱源。"""
    since = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=DISCOVER_LOOKBACK_DAYS)).strftime("%Y-%m-%d")
    repos = []
    search_queries = [
        "clash+nodes",
        "hysteria2",
        "anytls",
        "tuic+clash",
        "free+nodes",
        "clash+meta",
        "mihomo",
        "freenode",
        "v2ray+clash",
        "sub+clash",
    ]
    for q in search_queries:
        try:
            r = _gh_json(f"https://api.github.com/search/repositories?q={q}+pushed:%3E{since}&sort=updated&per_page=25")
            repos += [i["full_name"] for i in r.get("items", []) if i.get("full_name")]
        except Exception as e:
            print(f"GitHub 搜索仓库跳过 ({q}): {e}", file=sys.stderr)
    repos = list(dict.fromkeys(repos))[:120]
    print(f"新源智能发掘：扫描候选开源仓库 {len(repos)} 个")

    existing_keys = {canonical_source_key(u) for u in SOURCES}

    def scan_repo(repo):
        top_files = _rank_repo_files(_jsd_files(repo))
        hits = []
        for br, path, _ in top_files:
            url = f"https://cdn.jsdelivr.net/gh/{repo}@{br}/{path}"
            key = canonical_source_key(url)
            if key in existing_keys:
                continue
            n = _count_keep(url)
            if n >= MIN_NEW_NODES:
                hits.append((n, url))
        return hits

    found = []
    with ThreadPoolExecutor(max_workers=10) as ex:
        for hits in ex.map(scan_repo, repos):
            found.extend(hits)

    # 若配置了 GitHub Token，额外启用高精度 Code Search 直搜含目标协议的 YAML
    code_candidates = _discover_code_search_urls(existing_keys)
    if code_candidates:
        def check_code_url(u: str):
            n = _count_keep(u)
            if n >= MIN_NEW_NODES:
                return (n, u)
            if "@main/" in u:
                alt = u.replace("@main/", "@master/", 1)
                n_alt = _count_keep(alt)
                if n_alt >= MIN_NEW_NODES:
                    return (n_alt, alt)
            return None

        with ThreadPoolExecutor(max_workers=10) as ex:
            for hit in ex.map(check_code_url, code_candidates):
                if hit:
                    found.append(hit)

    # 去重并按目标协议节点数降序
    best_by_key = {}
    for n, url in found:
        k = canonical_source_key(url)
        if k not in best_by_key or n > best_by_key[k][0]:
            best_by_key[k] = (n, url)
    ranked = sorted(best_by_key.values(), key=lambda x: x[0], reverse=True)

    stats = st.get("source_stats") if isinstance(st.get("source_stats"), dict) else {}
    added = 0
    replaced = 0
    for n, url in ranked:
        if canonical_source_key(url) in existing_keys:
            continue
        if len(SOURCES) < MAX_SOURCES:
            SOURCES.append(url)
            existing_keys.add(canonical_source_key(url))
            added += 1
            print(f"成功增补高质量新源 (含 {n} 个目标协议节点): {url}")
        else:
            # 满额时：仅替换连续失败 >= 1 且历史零产出的最弱源
            weak = [
                u for u in SOURCES
                if (stats.get(u) or {}).get("fail_streak", 0) >= 1
                and (stats.get(u) or {}).get("ok_total", 0) == 0
            ]
            if not weak:
                break
            weak.sort(key=lambda u: (stats.get(u) or {}).get("fail_streak", 0), reverse=True)
            victim = weak[0]
            SOURCES[SOURCES.index(victim)] = url
            existing_keys.discard(canonical_source_key(victim))
            existing_keys.add(canonical_source_key(url))
            replaced += 1
            print(f"智能替换低效源 -> 新源 (含 {n} 个目标协议节点): {url}")

    if added or replaced:
        write_sources_file(SOURCES)
    print(f"新源扫描完成：动态增补 {added} 条，替换 {replaced} 条，当前总源数 {len(SOURCES)}")


def select_final_nodes() -> list:
    """按协议优选超低延迟节点，并施加单源软上限以提升来源多样性。"""
    by_type = defaultdict(list)
    for _, p in probe_pairs:
        by_type[p["type"]].append(p)

    final_nodes = []
    for t, lst in by_type.items():
        lst.sort(key=lambda x: delays[x["name"]])
        src_used = defaultdict(int)
        picked = []
        overflow = []
        for p in lst:
            src = NODE_SRC.get(p["name"], "")
            if src_used[src] < MAX_PER_SOURCE_SOFT:
                picked.append(p)
                src_used[src] += 1
            else:
                overflow.append(p)
            if len(picked) >= MAX_PER_PROTOCOL:
                break
        if len(picked) < MAX_PER_PROTOCOL:
            picked.extend(overflow[: MAX_PER_PROTOCOL - len(picked)])
        final_nodes.extend(picked)

    # 按延迟全局升序排列，便于 自动-最佳 / 故障转移 / 手动 顶部即为最快节点
    final_nodes.sort(key=lambda x: delays[x["name"]])
    stats_str = "，".join(f"{t}: {min(len(l), MAX_PER_PROTOCOL)}个" for t, l in by_type.items())
    print(f"各协议高速节点保留统计：{stats_str}")
    return final_nodes


def main() -> int:
    st = load_state()
    nodes = collect(st)
    print(f"全网聚合去重候选节点总数：{len(nodes)} 个")
    if not nodes:
        print("错误：未能收集到任何候选节点！", file=sys.stderr)
        return 1

    nodes = prefilter(nodes)
    if not nodes:
        print("错误：协议感知粗筛后无一存活节点！", file=sys.stderr)
        return 1

    probe(nodes)
    rotate_sources(st)

    if time.time() - st.get("last_discover", 0) > DISCOVER_EVERY:
        discover_sources(st)
        st["last_discover"] = time.time()

    save_state(st)

    final_nodes = select_final_nodes()
    print(f"最终通过质量硬门槛（延迟 <= {MAX_AVG_DELAY_MS}ms）的可用高速节点总数：{len(final_nodes)} 个")

    if len(final_nodes) < MIN_TOTAL_VALID_NODES:
        print(
            f"错误：达标高速节点数（{len(final_nodes)}）低于最低门槛（{MIN_TOTAL_VALID_NODES}）！拒绝生成配置文件，保留上一版安全配置。",
            file=sys.stderr,
        )
        return 1

    write(final_nodes)
    print(f"成功生成超低延迟 Clash 配置文件：{OUT}，包含高品质节点 {len(final_nodes)} 个。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
```
