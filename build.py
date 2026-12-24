#!/usr/bin/env python3
"""
企业级高品质 Clash 订阅聚合、多协议智能筛选、Mihomo 实测、源健康轮换与质量门槛控制脚本 (build.py)
重构特性：
- 种子源 (SEED_SOURCES) 与运行时活跃池 (sources_state.json -> active_sources) 分离，停用自改源码
- RunContext 收敛全局状态，支持显式传参、排障统计与可测试性
- 协议感知粗筛 + 动态端口隔离的 Mihomo 实测（UDP/QUIC 3000ms 超时，TCP 2000ms 超时，硬门槛 <= 1000ms）
- Code Search 尊重 default_branch + 退避保护，双镜像容错抓取与指纹去重
- fast.yaml DNS 策略解耦至独立策略组，节点附带协议与延迟标签便于排障
"""

from __future__ import annotations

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
from dataclasses import dataclass, field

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
]

KEEP_TYPES = ("hysteria2", "anytls", "trojan", "hysteria", "tuic")
UDP_TYPES = ("hysteria2", "hysteria", "tuic")
CHECK_URL = "https://www.google.com/generate_204"
OUT = "fast.yaml"
REPORT_OUT = "build_report.json"

MIN_RATIO = 0.03
MAX_FAIL_STREAK = 3
DISCOVER_EVERY = 6 * 3600
DISCOVER_LOOKBACK_DAYS = 7
MAX_REPOS_SCAN = 160
MAX_FILES_PER_REPO = 6
MAX_CODE_QUERIES = 3
MIN_NEW_NODES = 5
MAX_SOURCES = 200
MIN_TOTAL_VALID_NODES = 10
MAX_AVG_DELAY_MS = 1000
MAX_PER_PROTOCOL = 30
MAX_PER_SOURCE_SOFT = 10
MAX_FETCH_BYTES = 15 * 1024 * 1024
MAX_PROBE_NODES = 1500
MIHOMO_FALLBACK_VER = "v1.19.34"
STATE_FILE = "sources_state.json"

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

_JSD_RE = re.compile(r"^https?://cdn\.jsdelivr\.net/gh/([^/]+/[^/@]+)@([^/]+)/(.+)$")
_RAW_RE = re.compile(r"^https?://raw\.githubusercontent\.com/([^/]+/[^/]+)/([^/]+)/(.+)$")
_YAML_HINT_RE = re.compile(r"(clash|mihomo|meta|sub|node|prox|merge|free|all|global|verge)", re.I)


@dataclass
class RunContext:
    sources: list[str] = field(default_factory=list)
    node_src: dict[str, str] = field(default_factory=dict)
    src_cand: dict[str, int] = field(default_factory=dict)
    probe_pairs: list[tuple[int, dict]] = field(default_factory=list)
    delays: dict[str, int] = field(default_factory=dict)
    removed_sources: list[dict] = field(default_factory=list)


def canonical_source_key(url: str) -> str:
    m = _JSD_RE.match(url) or _RAW_RE.match(url)
    if m:
        return f"gh:{m.group(1).lower()}@{m.group(2)}/{m.group(3)}"
    return url.strip()


def mirror_urls(url: str) -> list[str]:
    urls = [url]
    m = _JSD_RE.match(url)
    if m:
        repo, ref, path = m.groups()
        if ref != "latest":
            urls.append(f"https://raw.githubusercontent.com/{repo}/{ref}/{path}")
        return urls
    m = _RAW_RE.match(url)
    if m:
        repo, ref, path = m.groups()
        urls.append(f"https://cdn.jsdelivr.net/gh/{repo}@{ref}/{path}")
    return urls


def fetch(url: str, timeout: int = 35) -> str:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept-Encoding": "gzip, identity"},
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


def _parse_clash_yaml(text: str) -> dict | None:
    data = yaml.safe_load(text)
    if isinstance(data, dict) and isinstance(data.get("proxies"), list) and data["proxies"]:
        return data
    return None


def fetch_one(url: str) -> dict | None:
    last_err = None
    for candidate in mirror_urls(url):
        try:
            data = _parse_clash_yaml(fetch(candidate))
            if data is not None:
                return data
            last_err = ValueError("不是包含有效 proxies 列表的 Clash YAML 配置")
        except Exception as e:
            last_err = e
    print(f"跳过源 {url}: {last_err}", file=sys.stderr)
    return None


def normalize_node(p: dict) -> dict | None:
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

    name = str(p.get("name") or "").strip() or f"{ptype}-{server}:{port}"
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

    node = dict(p)
    node.update({"type": ptype, "server": server, "port": port, "name": name})
    return node


def node_fingerprint(node: dict) -> str:
    cred = (
        node.get("password")
        or node.get("token")
        or node.get("auth-str")
        or node.get("auth_str")
        or node.get("auth")
        or ""
    )
    raw = (
        f"{node['type']}|{node['server'].lower()}|{node['port']}|"
        f"{node.get('uuid') or ''}|{cred}|{str(node.get('sni') or node.get('servername') or '').lower()}"
    )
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
    tmp = f"{STATE_FILE}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f, ensure_ascii=False, indent=2)
    os.replace(tmp, STATE_FILE)


def build_initial_sources(st: dict) -> list[str]:
    """合并只读种子源与持久化活跃池，并按 canonical key 去重。"""
    retired = set(st.get("retired_sources") or [])
    active = st.get("active_sources") if isinstance(st.get("active_sources"), list) else []
    merged: list[str] = []
    seen = set()
    for u in [*SEED_SOURCES, *active]:
        if not isinstance(u, str) or not u.strip():
            continue
        k = canonical_source_key(u)
        if k in seen or k in retired:
            continue
        seen.add(k)
        merged.append(u.strip())
    return merged[:MAX_SOURCES]


def collect(st: dict, ctx: RunContext) -> list[dict]:
    stats = st.get("source_stats") if isinstance(st.get("source_stats"), dict) else {}

    def src_score(u: str) -> float:
        info = stats.get(u) or {}
        cand = info.get("cand_total", 0)
        ok = info.get("ok_total", 0)
        streak = info.get("fail_streak", 0)
        rate = (ok / cand) if cand > 0 else 0.05
        return rate - streak * 0.2

    ordered = sorted(ctx.sources, key=src_score, reverse=True)
    with ThreadPoolExecutor(max_workers=20) as ex:
        datas = list(ex.map(fetch_one, ordered))

    print(f"源抓取完成：成功 {sum(1 for d in datas if d)} / 总计 {len(ordered)}")
    ctx.sources = ordered
    ctx.node_src.clear()
    ctx.src_cand.clear()

    seen_fps = set()
    used_names = set()
    nodes: list[dict] = []

    for url, data in zip(ordered, datas):
        if not data:
            ctx.src_cand[url] = 0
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

            base = node["name"]
            name = base
            idx = 2
            while name in used_names:
                name = f"{base} [{idx}]"
                idx += 1
            node["name"] = name
            used_names.add(name)

            nodes.append(node)
            ctx.node_src[name] = url
            c += 1
        ctx.src_cand[url] = c
    return nodes


def _get_github_token() -> str:
    for key in ("GH_PAT", "GH_TOKEN", "GITHUB_TOKEN"):
        val = os.environ.get(key, "").strip()
        if val:
            return val
    return ""


def _gh_json(url: str, retries: int = 2):
    headers = {"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"}
    is_gh_api = "api.github.com" in url
    token = _get_github_token()
    if is_gh_api:
        headers["X-GitHub-Api-Version"] = "2022-11-28"
        if token:
            headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    for attempt in range(retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return json.loads(r.read().decode("utf-8", "ignore"))
        except urllib.error.HTTPError as e:
            if e.code in (429, 403) and is_gh_api and attempt < retries:
                retry_after = e.headers.get("Retry-After")
                wait_s = min(30, int(retry_after)) if (retry_after and retry_after.isdigit()) else 12 * (attempt + 1)
                time.sleep(wait_s)
                continue
            raise
        except Exception:
            if attempt < retries:
                time.sleep(2)
                continue
            raise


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
    if node.get("type") in UDP_TYPES:
        return True
    host, port = node.get("server"), node.get("port")
    if not host or not isinstance(port, int):
        return False
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def prefilter(nodes: list[dict]) -> list[dict]:
    with ThreadPoolExecutor(max_workers=100) as ex:
        flags = list(ex.map(tcp_alive, nodes))
    alive = [n for n, f in zip(nodes, flags) if f]
    udp_count = sum(1 for n in alive if n["type"] in UDP_TYPES)
    print(f"协议感知粗筛：存活/直通 {len(alive)} / 候选 {len(nodes)}（含 UDP/QUIC 直通 {udp_count} 个）")
    return alive


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _cap_probe_nodes(nodes: list[dict]) -> list[dict]:
    if len(nodes) <= MAX_PROBE_NODES:
        return nodes
    by_type = defaultdict(list)
    for n in nodes:
        by_type[n["type"]].append(n)
    per_type = max(50, MAX_PROBE_NODES // max(1, len(by_type)))
    selected, leftovers = [], []
    for lst in by_type.values():
        selected.extend(lst[:per_type])
        leftovers.extend(lst[per_type:])
    if len(selected) < MAX_PROBE_NODES:
        selected.extend(leftovers[: MAX_PROBE_NODES - len(selected)])
    print(f"测速队列截断：从 {len(nodes)} 个中按协议均衡选取 {len(selected)} 个进行实测")
    return selected


def probe(nodes: list[dict], ctx: RunContext) -> list[dict]:
    ctx.probe_pairs = []
    ctx.delays = {}

    nodes = _cap_probe_nodes(nodes)
    binary = ensure_mihomo()
    ctrl_port = _pick_free_port()
    api_base = f"http://127.0.0.1:{ctrl_port}"

    cfg = {
        "mixed-port": _pick_free_port(),
        "allow-lan": False,
        "mode": "direct",
        "log-level": "error",
        "ipv6": False,
        "external-controller": f"127.0.0.1:{ctrl_port}",
        "dns": {"enable": False},
        "rules": ["MATCH,DIRECT"],
        "proxies": nodes,
    }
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
                urllib.request.urlopen(api_base + "/version", timeout=2).read()
                ready = True
                break
            except Exception:
                time.sleep(1)

        if not ready:
            log_file.flush()
            log_file.seek(0)
            print(f"错误：Mihomo 探测内核启动失败！日志尾部：\n{log_file.read()[-1500:]}", file=sys.stderr)
            return []

        encoded_check = urllib.parse.quote(CHECK_URL, safe="")

        def check(p: dict):
            timeout_ms = 3000 if p["type"] in UDP_TYPES else 2000
            name = urllib.parse.quote(p["name"], safe="")
            url = f"{api_base}/proxies/{name}/delay?timeout={timeout_ms}&url={encoded_check}"
            try:
                body = json.loads(urllib.request.urlopen(url, timeout=9).read())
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

        ctx.probe_pairs = got
        ctx.delays = {p["name"]: d for d, p in got}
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


def rotate_sources(st: dict, ctx: RunContext) -> None:
    okc = defaultdict(int)
    for _, p in ctx.probe_pairs:
        okc[ctx.node_src.get(p["name"], "")] += 1

    stats = st.setdefault("source_stats", {})
    retired = set(st.get("retired_sources") or [])
    now = int(time.time())
    kept: list[str] = []

    for u in ctx.sources:
        c = ctx.src_cand.get(u, 0)
        o = okc.get(u, 0)
        info = stats.setdefault(u, {"runs": 0, "cand_total": 0, "ok_total": 0, "fail_streak": 0, "last_ok": 0})
        info["runs"] += 1
        info["cand_total"] += c
        info["ok_total"] += o

        if c > 0 and o > 0 and (o / c >= MIN_RATIO):
            info["fail_streak"] = 0
            info["last_ok"] = now
            kept.append(u)
            continue

        info["fail_streak"] += 1
        if info["fail_streak"] >= MAX_FAIL_STREAK:
            reason = (
                "抓取失败/无候选" if c == 0
                else ("零可用高速节点" if o == 0 else f"可用率 {o}/{c} = {o/c:.1%} 低于门槛 {MIN_RATIO:.0%}")
            )
            print(f"移出活跃池(连续失败 {info['fail_streak']} 次，{reason}): {u}")
            ctx.removed_sources.append({"url": u, "reason": reason})
            if u not in SEED_SOURCES:
                retired.add(canonical_source_key(u))
        else:
            kept.append(u)

    if len(kept) < 5:
        print("警告：保留源数量过少，本轮暂不缩减活跃池以防断流。")
        return

    ctx.sources = kept
    st["active_sources"] = [u for u in kept if u not in SEED_SOURCES]
    st["retired_sources"] = sorted(retired)


def _jsd_files(repo: str) -> list[tuple[str, str, int]]:
    for br in ("main", "master"):
        try:
            d = _gh_json(f"https://data.jsdelivr.com/v1/packages/gh/{repo}@{br}")
        except Exception:
            continue
        out: list[tuple[str, str, int]] = []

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


def _rank_repo_files(files: list[tuple[str, str, int]]) -> list[tuple[str, str, int]]:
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


def _discover_code_search_urls(existing_keys: set[str]) -> list[str]:
    if not _get_github_token():
        return []
    code_queries = [
        '"proxies:" "type: hysteria2" extension:yaml',
        '"proxies:" "type: anytls" extension:yaml',
        '"proxies:" "type: tuic" extension:yaml',
    ][:MAX_CODE_QUERIES]
    candidates: list[str] = []
    seen = set(existing_keys)
    backoff = 2.0

    for q in code_queries:
        url = f"https://api.github.com/search/code?q={urllib.parse.quote(q, safe='')}&per_page=25&sort=indexed&order=desc"
        try:
            data = _gh_json(url, retries=1)
            backoff = 2.0
        except urllib.error.HTTPError as e:
            print(f"GitHub Code Search 跳过 ({e.code}): {q}", file=sys.stderr)
            if e.code in (401, 403, 429):
                break
            continue
        except Exception as e:
            print(f"GitHub Code Search 跳过: {e}", file=sys.stderr)
            backoff = min(15.0, backoff * 2)
            continue

        for item in data.get("items") or []:
            repo_obj = item.get("repository") or {}
            repo = repo_obj.get("full_name") or ""
            fpath = item.get("path") or ""
            if not repo or not fpath:
                continue
            lower_p = fpath.lower()
            if ".github" in lower_p or "workflow" in lower_p or not lower_p.endswith((".yaml", ".yml")):
                continue
            branch = str(repo_obj.get("default_branch") or "main").strip() or "main"
            cand_url = f"https://cdn.jsdelivr.net/gh/{repo}@{branch}/{fpath}"
            k = canonical_source_key(cand_url)
            if k in seen:
                continue
            seen.add(k)
            candidates.append(cand_url)
        time.sleep(backoff)

    print(f"GitHub Code Search 命中候选订阅文件：{len(candidates)} 个")
    return candidates


def discover_sources(st: dict, ctx: RunContext) -> None:
    since = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=DISCOVER_LOOKBACK_DAYS)).strftime("%Y-%m-%d")
    repos: list[str] = []
    search_queries = [
        "clash+nodes", "hysteria2", "anytls", "tuic+clash", "free+nodes",
        "clash+meta", "mihomo", "freenode", "v2ray+clash", "sub+clash",
    ]
    for q in search_queries:
        try:
            r = _gh_json(f"https://api.github.com/search/repositories?q={q}+pushed:%3E{since}&sort=updated&per_page=25")
            repos += [i["full_name"] for i in r.get("items", []) if i.get("full_name")]
        except Exception as e:
            print(f"GitHub 搜索仓库跳过 ({q}): {e}", file=sys.stderr)
    repos = list(dict.fromkeys(repos))[:MAX_REPOS_SCAN]
    print(f"新源智能发掘：扫描候选开源仓库 {len(repos)} 个")

    retired = set(st.get("retired_sources") or [])
    existing_keys = {canonical_source_key(u) for u in ctx.sources} | retired

    def scan_repo(repo: str):
        hits = []
        for br, path, _ in _rank_repo_files(_jsd_files(repo)):
            url = f"https://cdn.jsdelivr.net/gh/{repo}@{br}/{path}"
            if canonical_source_key(url) in existing_keys:
                continue
            n = _count_keep(url)
            if n >= MIN_NEW_NODES:
                hits.append((n, url))
        return hits

    found: list[tuple[int, str]] = []
    with ThreadPoolExecutor(max_workers=10) as ex:
        for hits in ex.map(scan_repo, repos):
            found.extend(hits)

    for u in _discover_code_search_urls(existing_keys):
        n = _count_keep(u)
        if n >= MIN_NEW_NODES:
            found.append((n, u))
        elif "@main/" in u:
            alt = u.replace("@main/", "@master/", 1)
            n_alt = _count_keep(alt)
            if n_alt >= MIN_NEW_NODES:
                found.append((n_alt, alt))

    best_by_key: dict[str, tuple[int, str]] = {}
    for n, url in found:
        k = canonical_source_key(url)
        if k not in best_by_key or n > best_by_key[k][0]:
            best_by_key[k] = (n, url)
    ranked = sorted(best_by_key.values(), key=lambda x: x[0], reverse=True)

    stats = st.get("source_stats") if isinstance(st.get("source_stats"), dict) else {}
    added = replaced = 0

    for n, url in ranked:
        k = canonical_source_key(url)
        if k in existing_keys:
            continue
        if len(ctx.sources) < MAX_SOURCES:
            ctx.sources.append(url)
            existing_keys.add(k)
            added += 1
            print(f"成功增补高质量新源 (含 {n} 个目标协议节点): {url}")
        else:
            replaceable = [
                u for u in ctx.sources
                if u not in SEED_SOURCES
                and (stats.get(u) or {}).get("fail_streak", 0) >= 1
                and (stats.get(u) or {}).get("ok_total", 0) == 0
            ]
            if not replaceable:
                break
            replaceable.sort(key=lambda u: (stats.get(u) or {}).get("fail_streak", 0), reverse=True)
            victim = replaceable[0]
            ctx.sources[ctx.sources.index(victim)] = url
            existing_keys.discard(canonical_source_key(victim))
            existing_keys.add(k)
            replaced += 1
            print(f"智能替换低效源 -> 新源 (含 {n} 个目标协议节点): {url}")

    st["active_sources"] = [u for u in ctx.sources if u not in SEED_SOURCES]
    print(f"新源扫描完成：动态增补 {added} 条，替换 {replaced} 条，当前总源数 {len(ctx.sources)}")


def select_final_nodes(ctx: RunContext) -> list[dict]:
    by_type = defaultdict(list)
    for _, p in ctx.probe_pairs:
        by_type[p["type"]].append(p)

    final_nodes: list[dict] = []
    for t, lst in by_type.items():
        lst.sort(key=lambda x: ctx.delays[x["name"]])
        src_used = defaultdict(int)
        picked, overflow = [], []
        for p in lst:
            src = ctx.node_src.get(p["name"], "")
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

    final_nodes.sort(key=lambda x: ctx.delays[x["name"]])
    stats_str = "，".join(f"{t}: {min(len(l), MAX_PER_PROTOCOL)}个" for t, l in by_type.items())
    print(f"各协议高速节点保留统计：{stats_str}")
    return final_nodes


def write(nodes: list[dict], ctx: RunContext) -> None:
    labeled_nodes: list[dict] = []
    used_names = set()
    for p in nodes:
        raw_name = p["name"]
        ms = ctx.delays.get(raw_name, 0)
        tag = f"[{p['type']}|{ms}ms]"
        base = raw_name if raw_name.endswith(tag) else f"{raw_name} {tag}"
        name = base
        idx = 2
        while name in used_names:
            name = f"{base} #{idx}"
            idx += 1
        used_names.add(name)
        item = dict(p)
        item["name"] = name
        labeled_nodes.append(item)

    names = [n["name"] for n in labeled_nodes]
    by_type = defaultdict(list)
    for n in labeled_nodes:
        by_type[n["type"]].append(n["name"])

    groups = [
        {
            "name": "自动-最佳",
            "type": "url-test",
            "url": CHECK_URL,
            "interval": 300,
            "tolerance": 100,
            "timeout": 2000,
            "lazy": True,
            "proxies": names,
        }
    ]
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
        "name": "DNS解析",
        "type": "fallback",
        "url": CHECK_URL,
        "interval": 300,
        "timeout": 2000,
        "proxies": ["自动-最佳", "故障转移", *names],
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
                    "https://9.9.9.9/dns-query#DNS解析",
                    "https://9.9.9.10/dns-query#DNS解析",
                    "https://208.67.222.222/dns-query#DNS解析",
                    "https://94.140.14.14/dns-query#DNS解析",
                    "https://94.140.15.15/dns-query#DNS解析",
                ],
                "github.com,githubusercontent.com,githubassets.com,github.io": [
                    "https://9.9.9.9/dns-query#DNS解析",
                    "https://9.9.9.10/dns-query#DNS解析",
                    "https://208.67.222.222/dns-query#DNS解析",
                    "https://94.140.14.14/dns-query#DNS解析",
                    "https://94.140.15.15/dns-query#DNS解析",
                ],
            },
        },
        "proxies": labeled_nodes,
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

    report = {
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "total_sources": len(ctx.sources),
        "probe_passed": len(ctx.probe_pairs),
        "output_nodes": len(labeled_nodes),
        "removed_sources": ctx.removed_sources,
    }
    tmp_r = f"{REPORT_OUT}.tmp"
    with open(tmp_r, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    os.replace(tmp_r, REPORT_OUT)


def main() -> int:
    st = load_state()
    ctx = RunContext(sources=build_initial_sources(st))

    nodes = collect(st, ctx)
    print(f"全网聚合去重候选节点总数：{len(nodes)} 个")
    if not nodes:
        print("错误：未能收集到任何候选节点！", file=sys.stderr)
        return 1

    nodes = prefilter(nodes)
    if not nodes:
        print("错误：协议感知粗筛后无一存活节点！", file=sys.stderr)
        return 1

    probe(nodes, ctx)
    rotate_sources(st, ctx)

    if time.time() - st.get("last_discover", 0) > DISCOVER_EVERY:
        discover_sources(st, ctx)
        st["last_discover"] = time.time()

    save_state(st)

    final_nodes = select_final_nodes(ctx)
    print(f"最终通过质量硬门槛（延迟 <= {MAX_AVG_DELAY_MS}ms）的可用高速节点总数：{len(final_nodes)} 个")

    if len(final_nodes) < MIN_TOTAL_VALID_NODES:
        print(
            f"错误：达标高速节点数（{len(final_nodes)}）低于最低门槛（{MIN_TOTAL_VALID_NODES}）！拒绝生成配置文件，保留上一版安全配置。",
            file=sys.stderr,
        )
        return 1

    write(final_nodes, ctx)
    print(f"成功生成超低延迟 Clash 配置文件：{OUT}，包含高品质节点 {len(final_nodes)} 个；摘要已写入 {REPORT_OUT}。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
