```python
#!/usr/bin/env python3
"""
企业级高品质 Mihomo 订阅聚合与深度质量治理引擎 (build.py)
专为 Clash Verge Rev（桌面端）与 Clash Meta for Android（CMFA）双端深度定制。

核心改进：
1. 修复原脚本致命缺陷：
   - 修复 TCP 粗筛误杀 UDP/QUIC 协议（hysteria2 / hysteria / tuic）的严重 Bug，仅对 TCP 协议做 TCP 握手预筛。
   - 修复按节点名去重导致的同名覆盖/异名重复节点泛滥，改为按规范化连接指纹（SHA-1）精确去重。
   - 彻底移除正则自修改脚本自身代码的危险逻辑，数据源与运行状态解耦至 sources.json / sources_state.json。
   - 修复 Mihomo 临时目录泄漏与异常退出残留僵尸进程问题，采用动态空闲端口 + try/finally 强清理 + 原子写入。
   - 修复 shebang 错误与 os.system("gunzip ...") 不安全调用，改为纯 Python gzip/zipfile 解压与跨平台适配。
2. 完整 GitHub Token 赋能：
   - 自动读取 GITHUB_TOKEN / GH_TOKEN 环境变量，解锁 5000次/时 Core API 与 30次/分 Search API 额度。
   - 自动拉取最新 MetaCubeX/mihomo 正式版内核（含架构自动识别与缓存）。
   - 多关键词智能挖掘高活跃开源节点仓库 + jsDelivr/raw.githubusercontent.com 自动镜像回退。
   - 可选支持自动推送至 GitHub Gist（--gist-id / GIST_ID）。
3. 严格节点校验、双阶段测速与 EMA 源健康治理：
   - 逐协议严格校验必填字段（支持 hysteria2 / anytls / vless / tuic / trojan / hysteria），自动过滤畸形配置。
   - 两轮延迟实测（可选 --double-check）+ 抖动惩罚评分（median + 0.5*jitter），剔除偶发假活节点。
   - 源健康度采用 EMA 平滑评分与失败冷却机制（Cooldown），避免单次网络波动误杀优质源。
   - 产出前执行 mihomo -t 配置语法校验，不达标绝不覆盖线上旧配置。
4. 双端专属输出（Clash Verge Rev + CMFA + 统一兼容版）：
   - dist/clash-verge.yaml：桌面端优化（fake-ip、Sniffer、geox/MRS 规则集、区域与场景分组、零安卓包名冗余）。
   - dist/cmfa.yaml：安卓端优化（完整保留 29 个游戏/外网应用分流规则、省电长间隔测速、Captive Portal 放行）。
   - dist/fast.yaml：双端通用兼容版（无缝替代原脚本输出文件名）。
   - dist/meta.json：本次构建遥测统计。
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import gzip
import hashlib
import io
import json
import os
import platform
import re
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

try:
    import yaml
except ImportError:
    print("缺少 PyYAML 依赖，请先执行: pip install pyyaml", file=sys.stderr)
    sys.exit(2)


# ============================================================
# 默认常量与个人专属分流配置
# ============================================================

DEFAULT_PROTOCOLS = ("hysteria2", "anytls", "vless", "tuic", "trojan", "hysteria")
UDP_NATIVE_PROTOCOLS = {"hysteria2", "hysteria", "tuic", "wireguard"}

CHECK_URLS = [
    "https://www.gstatic.com/generate_204",
    "https://www.google.com/generate_204",
]
PRIMARY_CHECK_URL = CHECK_URLS[0]

FALLBACK_MIHOMO_VERSION = "v1.19.34"
USER_AGENT = "Mihomo-Sub-Engine/2.0 (Clash-Verge-CMFA)"

# 完整保留原有 29 个游戏与外网关键应用包名（仅注入 CMFA / 统一兼容配置）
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
    "com.openai.chatgpt",               # ChatGPT
    "com.google.android.apps.bard",     # Gemini
    "ai.x.grok",                        # Grok
    "com.google.android.googlequicksearchbox",
    "jp.pxv.android",                   # pixiv
    "org.eu.cocomi.pxvek",              # Pixiv Viewer
    "com.xjs.ehviewer",                 # EhViewer
    "com.github.android",               # GitHub
]

# 地区识别规则（按优先顺序匹配）
REGION_PATTERNS: List[Tuple[str, str, re.Pattern[str]]] = [
    ("HK", "🇭🇰 香港", re.compile(r"香港|(?<![a-z])hk(?![a-z])|hong\s*kong", re.I)),
    ("TW", "🇹🇼 台湾", re.compile(r"台湾|台北|台中|(?<![a-z])tw(?![a-z])|taiwan|taipei", re.I)),
    ("SG", "🇸🇬 新加坡", re.compile(r"新加坡|狮城|(?<![a-z])sg(?![a-z])|singapore", re.I)),
    ("JP", "🇯🇵 日本", re.compile(r"日本|东京|大阪|(?<![a-z])jp(?![a-z])|japan|tokyo|osaka", re.I)),
    ("KR", "🇰🇷 韩国", re.compile(r"韩国|首尔|(?<![a-z])kr(?![a-z])|korea|seoul", re.I)),
    ("US", "🇺🇸 美国", re.compile(r"美国|洛杉矶|硅谷|圣何塞|纽约|达拉斯|(?<![a-z])us(?![a-z])|united\s*states|usa|los\s*angeles|san\s*jose|new\s*york|seattle|chicago", re.I)),
    ("UK", "🇬🇧 英国", re.compile(r"英国|伦敦|(?<![a-z])uk(?![a-z])|(?<![a-z])gb(?![a-z])|united\s*kingdom|london", re.I)),
    ("DE", "🇩🇪 德国", re.compile(r"德国|法兰克福|(?<![a-z])de(?![a-z])|germany|frankfurt", re.I)),
    ("NL", "🇳🇱 荷兰", re.compile(r"荷兰|阿姆斯特丹|(?<![a-z])nl(?![a-z])|netherlands|amsterdam", re.I)),
    ("FR", "🇫🇷 法国", re.compile(r"法国|巴黎|(?<![a-z])fr(?![a-z])|france|paris", re.I)),
    ("CA", "🇨🇦 加拿大", re.compile(r"加拿大|多伦多|温哥华|(?<![a-z])ca(?![a-z])|canada|toronto|vancouver", re.I)),
    ("AU", "🇦🇺 澳大利亚", re.compile(r"澳大利亚|澳洲|悉尼|(?<![a-z])au(?![a-z])|australia|sydney", re.I)),
]

PROTO_SHORT = {
    "hysteria2": "HY2",
    "hysteria": "HY1",
    "anytls": "ANY",
    "vless": "VLESS",
    "tuic": "TUIC",
    "trojan": "TROJAN",
    "ss": "SS",
}

FAKE_IP_FILTER = [
    "*.lan",
    "*.local",
    "*.localhost",
    "localhost.ptlogin2.qq.com",
    "*.msftconnecttest.com",
    "*.msftncsi.com",
    "connectivitycheck.gstatic.com",
    "connectivitycheck.android.com",
    "clients3.google.com",
    "time.*.com",
    "time.*.gov",
    "time.android.com",
    "time.apple.com",
    "pool.ntp.org",
    "*.ntp.org.cn",
    "ntp.*.com",
    "stun.*.*",
    "stun.*.*.*",
    "+.stun.*.*",
    "+.stun.*.*.*",
    "+.market.xiaomi.com",
    "*.steamcontent.com",
    "*.mcdn.bilivideo.cn",
    "*.push.apple.com",
    "*.music.163.com",
    "*.126.net",
]

# 内置高可靠 seed（当 sources.json 不存在时自动初始化）
DEFAULT_SEEDS = [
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
]


# ============================================================
# 日志与基础工具
# ============================================================

_print_lock = threading.Lock()


def log(msg: str, level: str = "INFO") -> None:
    ts = dt.datetime.now().strftime("%H:%M:%S")
    stream = sys.stderr if level in ("WARN", "ERROR") else sys.stdout
    with _print_lock:
        print(f"[{ts}] [{level}] {msg}", file=stream, flush=True)


def get_github_token() -> Optional[str]:
    for key in ("GITHUB_TOKEN", "GH_TOKEN"):
        val = os.environ.get(key, "").strip()
        if val:
            return val
    return None


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(content, encoding="utf-8")
    os.replace(tmp, path)


def atomic_write_json(path: Path, data: Any) -> None:
    atomic_write_text(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")


def atomic_write_yaml(path: Path, data: Any) -> None:
    content = yaml.safe_dump(data, allow_unicode=True, sort_keys=False, width=120)
    atomic_write_text(path, content)


# ============================================================
# HTTP 与镜像回退抓取
# ============================================================

def mirror_candidates(url: str) -> List[str]:
    """为 jsDelivr / GitHub raw 链接自动生成镜像回退地址。"""
    urls = [url]
    m = re.match(r"^https://cdn\.jsdelivr\.net/gh/([^/@]+)/([^/@]+)@([^/]+)/(.+)$", url)
    if m:
        owner, repo, branch, path = m.groups()
        urls.append(f"https://fastly.jsdelivr.net/gh/{owner}/{repo}@{branch}/{path}")
        urls.append(f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}")
    else:
        m2 = re.match(r"^https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/([^/]+)/(.+)$", url)
        if m2:
            owner, repo, branch, path = m2.groups()
            urls.append(f"https://cdn.jsdelivr.net/gh/{owner}/{repo}@{branch}/{path}")
    return urls


def http_get_text(url: str, timeout: int = 25, headers: Optional[Dict[str, str]] = None, max_bytes: int = 25 * 1024 * 1024) -> str:
    hdrs = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(max_bytes)
        return raw.decode("utf-8", errors="ignore")


def fetch_clash_yaml(url: str, timeout: int = 25) -> Tuple[Optional[Dict[str, Any]], str]:
    """带镜像回退的 Clash YAML 抓取器，返回 (解析后的字典, 实际命中的URL)。"""
    last_err = ""
    for candidate in mirror_candidates(url):
        try:
            text = http_get_text(candidate, timeout=timeout)
            stripped = text.lstrip()
            if not stripped or stripped.startswith(("<!DOCTYPE", "<html", "<HTML")):
                last_err = "返回 HTML 页面"
                continue
            data = yaml.safe_load(text)
            if isinstance(data, dict) and isinstance(data.get("proxies"), list):
                return data, candidate
            last_err = "缺少 proxies 列表"
        except Exception as e:
            last_err = str(e)
    return None, last_err


def github_api_json(url: str, token: Optional[str], timeout: int = 20) -> Any:
    hdrs = {
        "User-Agent": USER_AGENT,
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=hdrs)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        remaining = resp.headers.get("X-RateLimit-Remaining")
        if remaining is not None and remaining.isdigit() and int(remaining) <= 2:
            log(f"GitHub API 配额接近耗尽 (remaining={remaining})", "WARN")
        return json.loads(resp.read().decode("utf-8", errors="ignore"))


def push_to_gist(gist_id: str, files_map: Dict[str, Path], token: str) -> bool:
    """可选：将生成的配置同步推送至指定 GitHub Gist。"""
    payload_files = {}
    for remote_name, local_path in files_map.items():
        if local_path.exists():
            payload_files[remote_name] = {"content": local_path.read_text(encoding="utf-8")}
    if not payload_files:
        return False
    body = json.dumps({"files": payload_files}).encode("utf-8")
    req = urllib.request.Request(
        f"https://api.github.com/gists/{gist_id}",
        data=body,
        method="PATCH",
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            ok = 200 <= resp.status < 300
            if ok:
                log(f"已成功同步 {len(payload_files)} 个配置到 Gist: {gist_id}")
            return ok
    except Exception as e:
        log(f"Gist 同步失败 ({gist_id}): {e}", "ERROR")
        return False


# ============================================================
# 数据源池与 EMA 健康度状态管理（彻底替代自修改脚本）
# ============================================================

def load_sources(path: Path) -> List[str]:
    if not path.exists():
        log(f"未找到 {path}，使用内置 {len(DEFAULT_SEEDS)} 个种子源初始化")
        atomic_write_json(path, {"sources": DEFAULT_SEEDS})
        return list(DEFAULT_SEEDS)
    raw = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(raw, list):
        urls = raw
    elif isinstance(raw, dict):
        urls = raw.get("sources", [])
    else:
        urls = []
    # 保序去重 & 基本校验
    seen = set()
    clean = []
    for u in urls:
        if isinstance(u, str):
            u = u.strip()
            if u.startswith(("http://", "https://")) and u not in seen:
                seen.add(u)
                clean.append(u)
    return clean


def save_sources(path: Path, urls: List[str]) -> None:
    dedup = list(dict.fromkeys(urls))
    atomic_write_json(path, {
        "updated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "count": len(dedup),
        "sources": dedup,
    })


def load_state(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {"last_discover": 0, "stats": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            data.setdefault("last_discover", 0)
            data.setdefault("stats", {})
            return data
    except Exception:
        pass
    return {"last_discover": 0, "stats": {}}


def save_state(path: Path, state: Dict[str, Any]) -> None:
    atomic_write_json(path, state)


def update_source_health(
    sources: List[str],
    state: Dict[str, Any],
    cand_counts: Dict[str, int],
    ok_counts: Dict[str, int],
    min_ratio: float,
    max_consecutive_fails: int = 5,
    cooldown_hours: int = 12,
    min_active_floor: int = 8,
) -> List[str]:
    """
    基于 EMA 健康度与冷却机制淘汰长期低效/失效源。
    - 单次失败仅记录计数与冷却，不立刻误杀优质源。
    - 仅当连续失败 >= max_consecutive_fails 或多轮 EMA 可用率极低时才永久移除。
    """
    now = time.time()
    stats = state.setdefault("stats", {})
    kept: List[str] = []
    evicted = 0

    for u in sources:
        st = stats.setdefault(u, {
            "runs": 0,
            "ok_runs": 0,
            "consecutive_fails": 0,
            "ema_ratio": 0.10,
            "last_cand": 0,
            "last_ok": 0,
            "cooldown_until": 0,
        })
        if u not in cand_counts:
            # 本轮处于冷却期跳过，保留源
            kept.append(u)
            continue

        c = cand_counts.get(u, 0)
        o = ok_counts.get(u, 0)
        ratio = (o / c) if c > 0 else 0.0
        st["runs"] += 1
        st["last_cand"] = c
        st["last_ok"] = o
        st["ema_ratio"] = round(0.7 * st.get("ema_ratio", ratio) + 0.3 * ratio, 4)

        if c > 0 and o > 0:
            st["ok_runs"] += 1
            st["consecutive_fails"] = 0
            st["cooldown_until"] = 0
            st["last_seen_ok"] = int(now)
            kept.append(u)
        else:
            st["consecutive_fails"] = st.get("consecutive_fails", 0) + 1
            if st["consecutive_fails"] >= max_consecutive_fails:
                evicted += 1
                log(f"淘汰长期失效源 (连续失败 {st['consecutive_fails']} 次): {u}", "WARN")
                continue
            if st["consecutive_fails"] >= 2:
                st["cooldown_until"] = int(now + cooldown_hours * 3600)
                log(f"源进入冷却 {cooldown_hours}h (连续失败 {st['consecutive_fails']} 次): {u}", "WARN")
            kept.append(u)

        # 对长期运行但可用率持续极低的源做淘汰
        if st["runs"] >= 4 and st["ema_ratio"] < min_ratio and o == 0 and u in kept:
            kept.remove(u)
            evicted += 1
            log(f"淘汰长期低质源 (EMA={st['ema_ratio']:.1%} < {min_ratio:.0%}): {u}", "WARN")

    if len(kept) < min_active_floor and len(sources) >= min_active_floor:
        log(f"活跃源不足保底值 ({len(kept)} < {min_active_floor})，取消本轮淘汰以防断流", "WARN")
        return sources

    if evicted:
        log(f"源池治理完成：本轮淘汰 {evicted} 个，剩余 {len(kept)} 个活跃源")
    return kept


def discover_sources(
    current_sources: List[str],
    token: Optional[str],
    keep_types: Iterable[str],
    max_sources: int = 55,
    min_new_nodes: int = 6,
) -> List[str]:
    """利用 GitHub API（带 Token 支持）多关键词自动发掘高活跃优质节点源。"""
    keep_set = set(keep_types)
    since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=3)).strftime("%Y-%m-%d")
    queries = [
        "clash+nodes",
        "mihomo+clash",
        "hysteria2+clash",
        "anytls+clash",
        "vless+reality+clash",
        "free+nodes+clash",
        "freenode+clash",
    ]
    if not token:
        log("未检测到 GITHUB_TOKEN/GH_TOKEN，自动降级搜索频率以避免 403 限流", "WARN")
        queries = queries[:3]

    repos: List[str] = []
    for q in queries:
        try:
            url = f"https://api.github.com/search/repositories?q={q}+pushed:%3E{since}&sort=updated&per_page=10"
            data = github_api_json(url, token=token, timeout=18)
            for item in data.get("items", []):
                full_name = item.get("full_name")
                if full_name and full_name not in repos:
                    repos.append(full_name)
        except Exception as e:
            log(f"GitHub 仓库搜索跳过 ({q}): {e}", "WARN")
        time.sleep(0.3 if token else 1.5)

    repos = repos[:40]
    log(f"新源智能发掘：待深度扫描仓库 {len(repos)} 个")

    def find_best_yaml(repo: str) -> Optional[Tuple[int, str]]:
        # 优先使用 jsDelivr 目录树接口（零 GitHub API 消耗）
        for br in ("main", "master"):
            try:
                tree = json.loads(http_get_text(f"https://data.jsdelivr.com/v1/packages/gh/{repo}@{br}", timeout=15))
            except Exception:
                continue
            candidates: List[Tuple[str, int]] = []

            def walk(nodes: list, prefix: str = "") -> None:
                for n in nodes:
                    name = n.get("name", "")
                    if "files" in n and isinstance(n["files"], list):
                        if name.startswith(".") or name.lower() in ("test", "tests", "docs", "examples"):
                            continue
                        walk(n["files"], f"{prefix}{name}/")
                    elif name.endswith((".yaml", ".yml")):
                        size = int(n.get("size", 0))
                        # 跳过过小(<1KB)或超大(>12MB)文件
                        if 1024 <= size <= 12 * 1024 * 1024:
                            candidates.append((f"{prefix}{name}", size))

            walk(tree.get("files", []))
            if not candidates:
                continue
            # 优先挑选文件名包含 clash / mihomo / sub / merged / global 的配置
            def score_file(item: Tuple[str, int]) -> Tuple[int, int]:
                fname, sz = item
                low = fname.lower()
                bonus = sum(1 for kw in ("clash", "mihomo", "meta", "merged", "global", "sub", "node") if kw in low)
                return (bonus, sz)

            best_path, _ = max(candidates, key=score_file)
            url = f"https://cdn.jsdelivr.net/gh/{repo}@{br}/{best_path}"
            if url in current_sources:
                return None
            data, _ = fetch_clash_yaml(url, timeout=18)
            if not data:
                return None
            cnt = sum(1 for p in data.get("proxies", []) if isinstance(p, dict) and p.get("type") in keep_set)
            if cnt >= min_new_nodes:
                return (cnt, url)
            return None
        return None

    found: List[Tuple[int, str]] = []
    with ThreadPoolExecutor(max_workers=8) as ex:
        for res in ex.map(find_best_yaml, repos):
            if res:
                found.append(res)

    found.sort(key=lambda x: x[0], reverse=True)
    updated = list(current_sources)
    added = 0
    for cnt, url in found:
        if len(updated) >= max_sources:
            break
        if url not in updated:
            updated.append(url)
            added += 1
            log(f"增补高质新源 (目标协议 {cnt} 个): {url}")
    log(f"新源扫描完成：本轮新增 {added} 个源（池总量 {len(updated)}/{max_sources}）")
    return updated


# ============================================================
# 节点清洗、严格协议校验与指纹去重
# ============================================================

def _as_bool(v: Any, default: Optional[bool] = None) -> Optional[bool]:
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        low = v.strip().lower()
        if low in ("true", "1", "yes"):
            return True
        if low in ("false", "0", "no"):
            return False
    return default


def _as_port(v: Any) -> Optional[int]:
    try:
        p = int(v)
        return p if 1 <= p <= 65535 else None
    except Exception:
        return None


def _is_valid_host(host: Any) -> bool:
    if not isinstance(host, str):
        return False
    h = host.strip()
    if not h or " " in h or h.startswith(("127.", "0.0.0.0")):
        return False
    return len(h) <= 253


def sanitize_node(raw: Dict[str, Any], keep_types: set) -> Optional[Dict[str, Any]]:
    """逐协议严格校验并规范化节点字段，防止单个畸形节点拖垮整个 Mihomo。"""
    if not isinstance(raw, dict):
        return None
    ptype = str(raw.get("type", "")).strip().lower()
    if ptype not in keep_types:
        return None

    server = raw.get("server")
    port = _as_port(raw.get("port"))
    if not _is_valid_host(server) or port is None:
        return None

    node = dict(raw)
    node["type"] = ptype
    node["server"] = str(server).strip()
    node["port"] = port
    node["name"] = str(raw.get("name", "")).strip() or f"{ptype}-{server}:{port}"

    # 规范化常见布尔/列表字段
    if "alpn" in node:
        if isinstance(node["alpn"], str):
            node["alpn"] = [x.strip() for x in node["alpn"].split(",") if x.strip()]
        elif not isinstance(node["alpn"], list):
            node.pop("alpn", None)

    if "skip-cert-verify" in node:
        b = _as_bool(node["skip-cert-verify"])
        if b is None:
            node.pop("skip-cert-verify", None)
        else:
            node["skip-cert-verify"] = b

    if "udp" in node:
        b = _as_bool(node["udp"])
        if b is None:
            node.pop("udp", None)
        else:
            node["udp"] = b

    # 协议必填校验
    if ptype == "vless":
        if not node.get("uuid") or len(str(node["uuid"]).strip()) < 8:
            return None
        node.setdefault("udp", True)
        ropts = node.get("reality-opts")
        if isinstance(ropts, dict):
            pk = ropts.get("public-key")
            if not pk or not isinstance(pk, str):
                return None
    elif ptype == "trojan":
        if not node.get("password"):
            return None
        node.setdefault("udp", True)
    elif ptype == "hysteria2":
        if not node.get("password"):
            return None
    elif ptype == "anytls":
        if not node.get("password"):
            return None
    elif ptype == "tuic":
        if not node.get("uuid") or not node.get("password"):
            return None
    elif ptype == "hysteria":
        if not node.get("up") or not node.get("down"):
            return None
        if not node.get("auth_str") and not node.get("auth-str") and not node.get("auth"):
            return None

    return node


def node_fingerprint(n: Dict[str, Any]) -> str:
    """按连接核心要素生成 SHA-1 唯一指纹，精准去重。"""
    ropts = n.get("reality-opts") if isinstance(n.get("reality-opts"), dict) else {}
    ws = n.get("ws-opts") if isinstance(n.get("ws-opts"), dict) else {}
    grpc = n.get("grpc-opts") if isinstance(n.get("grpc-opts"), dict) else {}
    key_obj = [
        n.get("type", ""),
        str(n.get("server", "")).lower(),
        str(int(n.get("port", 0))),
        str(n.get("uuid", "")),
        str(n.get("password", "")),
        str(n.get("auth_str", n.get("auth-str", ""))),
        str(n.get("sni", n.get("servername", ""))).lower(),
        str(n.get("network", "")).lower(),
        str(ws.get("path", "")),
        str(grpc.get("grpc-service-name", "")),
        str(ropts.get("public-key", "")),
        str(ropts.get("short-id", "")),
    ]
    raw = "|".join(key_obj).encode("utf-8", errors="ignore")
    return hashlib.sha1(raw).hexdigest()[:16]


def detect_region(name: str) -> Tuple[str, str]:
    for code, label, pat in REGION_PATTERNS:
        if pat.search(name):
            return code, label
    return "OTHER", "🌐 其他"


def collect_nodes(
    sources: List[str],
    state: Dict[str, Any],
    keep_types: Iterable[str],
    max_workers: int = 16,
) -> Tuple[List[Dict[str, Any]], Dict[str, str], Dict[str, int]]:
    """并发抓取非冷却期源，执行严格清洗与指纹去重。"""
    now = time.time()
    stats = state.get("stats", {})
    active_urls = [u for u in sources if stats.get(u, {}).get("cooldown_until", 0) <= now]
    skipped_cd = len(sources) - len(active_urls)
    if skipped_cd:
        log(f"跳过处于冷却期的源 {skipped_cd} 个，本次实际抓取 {len(active_urls)} 个")

    keep_set = set(keep_types)
    results: Dict[str, Optional[Dict[str, Any]]] = {}
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        fut_map = {ex.submit(fetch_clash_yaml, u): u for u in active_urls}
        for fut in as_completed(fut_map):
            url = fut_map[fut]
            try:
                data, _ = fut.result()
                results[url] = data
            except Exception as e:
                log(f"抓取异常 {url}: {e}", "WARN")
                results[url] = None

    ok_sources = sum(1 for v in results.values() if v is not None)
    log(f"源抓取完成：成功 {ok_sources} / 尝试 {len(active_urls)}")

    seen_fp = set()
    nodes: List[Dict[str, Any]] = []
    node_src: Dict[str, str] = {}
    cand_counts: Dict[str, int] = {}
    seq = 0

    for url in active_urls:
        data = results.get(url)
        if not data:
            cand_counts[url] = 0
            continue
        cnt = 0
        for raw in data.get("proxies", []):
            node = sanitize_node(raw, keep_set)
            if not node:
                continue
            fp = node_fingerprint(node)
            if fp in seen_fp:
                continue
            seen_fp.add(fp)
            seq += 1
            # 暂存原始名称用于地区识别，同时赋唯一探测 ID（杜绝 Mihomo 重名冲突）
            orig_name = node["name"]
            node["_orig_name"] = orig_name
            node["_fp"] = fp
            probe_name = f"P{seq:05d}_{fp[:6]}"
            node["name"] = probe_name
            nodes.append(node)
            node_src[probe_name] = url
            cnt += 1
        cand_counts[url] = cnt

    log(f"清洗与指纹去重完成：有效候选节点 {len(nodes)} 个")
    return nodes, node_src, cand_counts


# ============================================================
# Mihomo 内核管理（安全解压 + 自动拉取最新版本 + 语法校验）
# ============================================================

def _detect_mihomo_asset_keywords() -> Tuple[str, str]:
    sys_name = platform.system().lower()
    machine = platform.machine().lower()
    os_key = "linux"
    if "darwin" in sys_name or "mac" in sys_name:
        os_key = "darwin"
    elif "windows" in sys_name:
        os_key = "windows"
    arch_key = "arm64" if machine in ("aarch64", "arm64") else "amd64"
    return os_key, arch_key


def ensure_mihomo(token: Optional[str], cache_dir: Path = Path(".cache")) -> str:
    existing = shutil.which("mihomo")
    if existing:
        return existing

    os_key, arch_key = _detect_mihomo_asset_keywords()
    ext = ".exe" if os_key == "windows" else ""
    cached_bin = cache_dir / f"mihomo{ext}"
    if cached_bin.exists():
        return str(cached_bin.resolve())

    cache_dir.mkdir(parents=True, exist_ok=True)
    version = FALLBACK_MIHOMO_VERSION
    try:
        rel = github_api_json("https://api.github.com/repos/MetaCubeX/mihomo/releases/latest", token=token, timeout=15)
        tag = rel.get("tag_name")
        if isinstance(tag, str) and tag.startswith("v"):
            version = tag
    except Exception as e:
        log(f"获取 Mihomo 最新版本失败，回退至 {version}: {e}", "WARN")

    archive_ext = "zip" if os_key == "windows" else "gz"
    asset_name = f"mihomo-{os_key}-{arch_key}-{version}.{archive_ext}"
    dl_url = f"https://github.com/MetaCubeX/mihomo/releases/download/{version}/{asset_name}"
    log(f"正在下载 Mihomo 内核：{asset_name}")

    req = urllib.request.Request(dl_url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=180) as resp:
        blob = resp.read()

    if archive_ext == "gz":
        data = gzip.decompress(blob)
        cached_bin.write_bytes(data)
    else:
        with zipfile.ZipFile(io.BytesIO(blob)) as zf:
            target = next((n for n in zf.namelist() if n.endswith(".exe")), None)
            if not target:
                raise RuntimeError("Mihomo zip 中未找到可执行文件")
            cached_bin.write_bytes(zf.read(target))

    if os_key != "windows":
        cached_bin.chmod(0o755)
    log(f"Mihomo 内核就绪：{cached_bin}")
    return str(cached_bin.resolve())


def validate_config_with_mihomo(binary: str, cfg_path: Path) -> Tuple[bool, str]:
    with tempfile.TemporaryDirectory(prefix="mihomo_val_") as wd:
        try:
            proc = subprocess.run(
                [binary, "-t", "-d", wd, "-f", str(cfg_path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=30,
            )
            return proc.returncode == 0, proc.stdout.strip()
        except Exception as e:
            return False, str(e)


# ============================================================
# 智能预筛（UDP 协议免 TCP 误杀）+ Mihomo 双阶段真实测速
# ============================================================

def tcp_prefilter(nodes: List[Dict[str, Any]], timeout: float = 1.5, max_workers: int = 120) -> List[Dict[str, Any]]:
    """仅对 TCP 协议做端口连通性预筛；QUIC/UDP 协议直接放行交给 Mihomo 实测！"""
    udp_nodes = [n for n in nodes if n["type"] in UDP_NATIVE_PROTOCOLS]
    tcp_nodes = [n for n in nodes if n["type"] not in UDP_NATIVE_PROTOCOLS]

    def tcp_ok(n: Dict[str, Any]) -> bool:
        try:
            with socket.create_connection((n["server"], int(n["port"])), timeout=timeout):
                return True
        except Exception:
            return False

    alive_tcp: List[Dict[str, Any]] = []
    if tcp_nodes:
        with ThreadPoolExecutor(max_workers=max_workers) as ex:
            for n, ok in zip(tcp_nodes, ex.map(tcp_ok, tcp_nodes)):
                if ok:
                    alive_tcp.append(n)

    kept = udp_nodes + alive_tcp
    log(
        f"智能预筛完成：UDP 协议免误杀直通 {len(udp_nodes)} 个，"
        f"TCP 预筛存活 {len(alive_tcp)}/{len(tcp_nodes)}，进入实测总计 {len(kept)} 个"
    )
    return kept


def _clean_node_for_mihomo(n: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in n.items() if not k.startswith("_")}


def probe_nodes(
    binary: str,
    nodes: List[Dict[str, Any]],
    max_delay_ms: int = 900,
    double_check: bool = True,
    max_workers: int = 40,
) -> List[Tuple[float, int, Dict[str, Any]]]:
    """
    启动隔离的临时 Mihomo 实例并发真实测速：
    - 返回 [(综合评分, 实测中位延迟ms, 节点字典), ...]，按综合评分升序排列。
    - 强制 try/finally 清理进程与临时目录，杜绝残留。
    """
    if not nodes:
        return []

    ctrl_port = pick_free_port()
    mixed_port = pick_free_port()
    api_base = f"http://127.0.0.1:{ctrl_port}"
    workdir = Path(tempfile.mkdtemp(prefix="mihomo_probe_"))
    cfg_path = workdir / "probe.yaml"

    probe_cfg = {
        "mixed-port": mixed_port,
        "allow-lan": False,
        "mode": "direct",
        "log-level": "silent",
        "ipv6": False,
        "external-controller": f"127.0.0.1:{ctrl_port}",
        "dns": {"enable": False},
        "proxies": [_clean_node_for_mihomo(n) for n in nodes],
        "rules": ["MATCH,DIRECT"],
    }
    atomic_write_yaml(cfg_path, probe_cfg)

    proc: Optional[subprocess.Popen[bytes]] = None
    try:
        proc = subprocess.Popen(
            [binary, "-d", str(workdir), "-f", str(cfg_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        ready = False
        for _ in range(40):
            if proc.poll() is not None:
                raise RuntimeError("Mihomo 探测进程意外退出")
            try:
                urllib.request.urlopen(f"{api_base}/version", timeout=1).read()
                ready = True
                break
            except Exception:
                time.sleep(0.5)
        if not ready:
            raise RuntimeError("Mihomo 探测 API 启动超时")

        def query_delay(name: str, target_url: str, timeout_ms: int) -> Optional[int]:
            q_name = urllib.parse.quote(name, safe="")
            q_url = urllib.parse.quote(target_url, safe="")
            req_url = f"{api_base}/proxies/{q_name}/delay?timeout={timeout_ms}&url={q_url}"
            try:
                body = json.loads(urllib.request.urlopen(req_url, timeout=(timeout_ms / 1000.0) + 3).read())
                d = int(body.get("delay", 0))
                return d if 0 < d <= max_delay_ms else None
            except Exception:
                return None

        # 第 1 轮：全量初筛
        def round1(n: Dict[str, Any]) -> Optional[Tuple[int, Dict[str, Any]]]:
            d = query_delay(n["name"], CHECK_URLS[0], min(max_delay_ms + 800, 2500))
            return (d, n) if d is not None else None

        with ThreadPoolExecutor(max_workers=max_workers) as ex:
            passed_r1 = [r for r in ex.map(round1, nodes) if r is not None]
        log(f"第 1 轮实测通过 (<= {max_delay_ms}ms)：{len(passed_r1)} / {len(nodes)}")

        if not passed_r1:
            return []

        if not double_check:
            results = [(float(d), d, n) for d, n in passed_r1]
            results.sort(key=lambda x: x[0])
            return results

        # 第 2 轮：换 Google 204 复测稳定性并计算抖动惩罚
        def round2(item: Tuple[int, Dict[str, Any]]) -> Optional[Tuple[float, int, Dict[str, Any]]]:
            d1, n = item
            d2 = query_delay(n["name"], CHECK_URLS[1], min(max_delay_ms + 600, 2200))
            if d2 is None:
                return None
            med = int(round(statistics.median([d1, d2])))
            jitter = abs(d1 - d2)
            score = med + 0.5 * jitter
            return (score, med, n)

        with ThreadPoolExecutor(max_workers=max(16, max_workers // 2)) as ex:
            passed_r2 = [r for r in ex.map(round2, passed_r1) if r is not None]
        passed_r2.sort(key=lambda x: x[0])
        log(f"第 2 轮稳定复测通过：{len(passed_r2)} / {len(passed_r1)}")
        return passed_r2
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=8)
            except Exception:
                proc.kill()
        shutil.rmtree(workdir, ignore_errors=True)


# ============================================================
# 优选裁剪与双端（Clash Verge Rev / CMFA）配置构建
# ============================================================

def select_and_rename(
    ranked: List[Tuple[float, int, Dict[str, Any]]],
    per_proto_limit: int = 25,
    per_region_limit: int = 20,
    max_total: int = 120,
) -> Tuple[List[Dict[str, Any]], Dict[str, str], Dict[str, int], Dict[str, int]]:
    """
    兼顾协议多样性与地区覆盖率进行精选，并生成唯一、人类可读的规范化节点名。
    """
    by_proto_cnt: Dict[str, int] = defaultdict(int)
    by_region_cnt: Dict[str, int] = defaultdict(int)
    region_seq: Dict[str, int] = defaultdict(int)

    selected: List[Dict[str, Any]] = []
    node_region_map: Dict[str, str] = {}
    kept_probe_names: List[str] = []

    for score, med_ms, n in ranked:
        if len(selected) >= max_total:
            break
        ptype = n["type"]
        rcode, _ = detect_region(n.get("_orig_name", ""))
        if by_proto_cnt[ptype] >= per_proto_limit and by_region_cnt[rcode] >= per_region_limit:
            continue
        by_proto_cnt[ptype] += 1
        by_region_cnt[rcode] += 1
        region_seq[rcode] += 1

        clean = _clean_node_for_mihomo(n)
        proto_tag = PROTO_SHORT.get(ptype, ptype.upper())
        flag = dict((c, lbl.split()[0]) for c, lbl, _ in REGION_PATTERNS).get(rcode, "🌐")
        new_name = f"{flag} {rcode} | {proto_tag} | {region_seq[rcode]:02d} | {med_ms}ms"
        kept_probe_names.append(n["name"])
        clean["name"] = new_name
        clean["_orig_probe"] = n["name"]
        clean["_delay"] = med_ms
        clean["_region"] = rcode
        selected.append(clean)
        node_region_map[new_name] = rcode

    return selected, node_region_map, dict(by_proto_cnt), dict(by_region_cnt)


def build_profile_config(
    nodes_meta: List[Dict[str, Any]],
    profile_kind: str,  # "verge" | "cmfa" | "unified"
    dns_mode: str = "fake-ip",
) -> Dict[str, Any]:
    """构建面向 Clash Verge Rev、CMFA 或双端通用的生产级 Mihomo 配置。"""
    is_mobile = profile_kind == "cmfa"
    include_android_apps = profile_kind in ("cmfa", "unified")

    proxies = [{k: v for k, v in n.items() if not k.startswith("_")} for n in nodes_meta]
    all_names = [n["name"] for n in nodes_meta]

    by_region: Dict[str, List[str]] = defaultdict(list)
    by_proto: Dict[str, List[str]] = defaultdict(list)
    for n in nodes_meta:
        by_region[n["_region"]].append(n["name"])
        by_proto[n["type"]].append(n["name"])

    interval_auto = 900 if is_mobile else 300
    interval_fallback = 300 if is_mobile else 180

    # 构建地区分组（仅生成存在节点的地区）
    region_group_names: List[str] = []
    region_groups: List[Dict[str, Any]] = []
    region_label_map = {c: lbl for c, lbl, _ in REGION_PATTERNS}
    region_label_map["OTHER"] = "🌐 其他"
    ordered_codes = ["HK", "SG", "JP", "TW", "US", "KR", "UK", "DE", "NL", "FR", "CA", "AU", "OTHER"]
    for code in ordered_codes:
        lst = by_region.get(code)
        if not lst:
            continue
        gname = region_label_map[code]
        region_group_names.append(gname)
        region_groups.append({
            "name": gname,
            "type": "url-test",
            "url": PRIMARY_CHECK_URL,
            "interval": interval_auto,
            "tolerance": 120,
            "timeout": 2500,
            "lazy": True,
            "proxies": lst,
        })

    # 构建协议分组
    proto_group_names: List[str] = []
    proto_groups: List[Dict[str, Any]] = []
    for ptype in DEFAULT_PROTOCOLS:
        lst = by_proto.get(ptype)
        if not lst:
            continue
        gname = f"协议-{PROTO_SHORT.get(ptype, ptype.upper())}"
        proto_group_names.append(gname)
        proto_groups.append({
            "name": gname,
            "type": "url-test",
            "url": PRIMARY_CHECK_URL,
            "interval": interval_auto,
            "tolerance": 150,
            "timeout": 2500,
            "lazy": True,
            "proxies": lst,
        })

    selector_pool = ["♻️ 自动选择", "🛡️ 故障转移"] + region_group_names + proto_group_names + ["DIRECT"]

    proxy_groups: List[Dict[str, Any]] = [
        {
            "name": "🚀 节点选择",
            "type": "select",
            "proxies": ["♻️ 自动选择", "🛡️ 故障转移"] + region_group_names + proto_group_names + all_names + ["DIRECT"],
        },
        {
            "name": "♻️ 自动选择",
            "type": "url-test",
            "url": PRIMARY_CHECK_URL,
            "interval": interval_auto,
            "tolerance": 100,
            "timeout": 2500,
            "lazy": True,
            "proxies": all_names,
        },
        {
            "name": "🛡️ 故障转移",
            "type": "fallback",
            "url": PRIMARY_CHECK_URL,
            "interval": interval_fallback,
            "timeout": 2500,
            "lazy": True,
            "proxies": all_names,
        },
        {
            "name": "🤖 AI 服务",
            "type": "select",
            "proxies": [g for g in ["🇺🇸 美国", "🇸🇬 新加坡", "🇯🇵 日本", "🇹🇼 台湾", "🚀 节点选择"] if g in selector_pool or g == "🚀 节点选择"] + ["♻️ 自动选择"],
        },
        {
            "name": "🐙 GitHub",
            "type": "select",
            "proxies": ["🚀 节点选择", "♻️ 自动选择"] + region_group_names + ["DIRECT"],
        },
        {
            "name": "🎮 游戏/外网",
            "type": "select",
            "proxies": ["🚀 节点选择", "♻️ 自动选择"] + region_group_names + ["DIRECT"],
        },
        *region_groups,
        *proto_groups,
    ]

    # 高速 MetaCubeX GEOX 镜像（确保 Verge Rev 与 CMFA 开箱即用不报错）
    geox_url = {
        "geoip": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.dat",
        "geosite": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geosite.dat",
        "mmdb": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/country.mmdb",
    }

    dns_cfg: Dict[str, Any] = {
        "enable": True,
        "ipv6": False,
        "cache-algorithm": "arc",
        "enhanced-mode": dns_mode,
        "respect-rules": True,
        "default-nameserver": ["223.5.5.5", "119.29.29.29"],
        "proxy-server-nameserver": [
            "https://dns.alidns.com/dns-query",
            "223.5.5.5",
            "119.29.29.29",
        ],
        "nameserver": [
            "https://dns.alidns.com/dns-query",
            "https://doh.pub/dns-query",
        ],
        "nameserver-policy": {
            "geosite:cn,private": [
                "https://dns.alidns.com/dns-query",
                "https://doh.pub/dns-query",
            ],
            "geosite:geolocation-!cn": [
                "https://1.1.1.1/dns-query#🚀 节点选择",
                "https://9.9.9.9/dns-query#🚀 节点选择",
            ],
            "+.github.com,+.githubusercontent.com,+.githubassets.com,+.github.io": [
                "https://1.1.1.1/dns-query#🐙 GitHub",
                "https://9.9.9.9/dns-query#🐙 GitHub",
            ],
        },
    }
    if dns_mode == "fake-ip":
        dns_cfg["fake-ip-range"] = "198.18.0.1/16"
        dns_cfg["fake-ip-filter"] = FAKE_IP_FILTER

    rules: List[str] = [
        # 本地与局域网直连
        "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
        "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
        "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
        "GEOSITE,private,DIRECT",
        "GEOIP,LAN,DIRECT,no-resolve",
    ]

    if include_android_apps:
        rules.extend(f"PROCESS-NAME,{pkg},🎮 游戏/外网" for pkg in PROXY_APPS)

    rules.extend([
        # AI 服务专项分流
        "DOMAIN-SUFFIX,openai.com,🤖 AI 服务",
        "DOMAIN-SUFFIX,chatgpt.com,🤖 AI 服务",
        "DOMAIN-SUFFIX,oaistatic.com,🤖 AI 服务",
        "DOMAIN-SUFFIX,oaiusercontent.com,🤖 AI 服务",
        "DOMAIN-SUFFIX,anthropic.com,🤖 AI 服务",
        "DOMAIN-SUFFIX,claude.ai,🤖 AI 服务",
        "DOMAIN-SUFFIX,gemini.google.com,🤖 AI 服务",
        "DOMAIN-SUFFIX,generativelanguage.googleapis.com,🤖 AI 服务",
        "DOMAIN-SUFFIX,x.ai,🤖 AI 服务",
        "DOMAIN-SUFFIX,grok.com,🤖 AI 服务",
        # GitHub 专项分流
        "GEOSITE,github,🐙 GitHub",
        "DOMAIN-SUFFIX,github.com,🐙 GitHub",
        "DOMAIN-SUFFIX,githubusercontent.com,🐙 GitHub",
        "DOMAIN-SUFFIX,githubassets.com,🐙 GitHub",
        # Google / 常用外网资源
        "DOMAIN-SUFFIX,gvt1.com,🚀 节点选择",
        "DOMAIN-SUFFIX,gvt2.com,🚀 节点选择",
        "DOMAIN-SUFFIX,googleusercontent.com,🚀 节点选择",
        "DOMAIN-SUFFIX,ggpht.com,🚀 节点选择",
        "GEOSITE,google,🚀 节点选择",
        "GEOSITE,pixiv,🚀 节点选择",
        # 国内直连
        "DOMAIN-SUFFIX,cn,DIRECT",
        "GEOSITE,cn,DIRECT",
        "GEOIP,CN,DIRECT",
        # 兜底
        "MATCH,🚀 节点选择",
    ])

    cfg: Dict[str, Any] = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "warning",
        "ipv6": False,
        "unified-delay": True,
        "tcp-concurrent": True,
        "keep-alive-idle": 600,
        "keep-alive-interval": 15,
        "global-client-fingerprint": "chrome",
        "find-process-mode": "strict",
        "geodata-mode": True,
        "geo-auto-update": True,
        "geo-update-interval": 48 if is_mobile else 24,
        "geox-url": geox_url,
        "profile": {
            "store-selected": True,
            "store-fake-ip": dns_mode == "fake-ip",
        },
        "sniffer": {
            "enable": True,
            "force-dns-mapping": True,
            "parse-pure-ip": True,
            "override-destination": True,
            "sniff": {
                "HTTP": {"ports": [80, "8080-8880"], "override-destination": True},
                "TLS": {"ports": [443, 8443]},
                "QUIC": {"ports": [443, 8443]},
            },
            "skip-domain": [
                "Mijia Cloud",
                "+.push.apple.com",
            ],
        },
        "dns": dns_cfg,
        "proxies": proxies,
        "proxy-groups": proxy_groups,
        "rules": rules,
    }
    return cfg


# ============================================================
# 主流程
# ============================================================

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Mihomo 订阅聚合与双端优化构建引擎")
    p.add_argument("--sources", default="sources.json", help="源池 JSON 文件路径")
    p.add_argument("--state", default="sources_state.json", help="源健康状态 JSON 文件路径")
    p.add_argument("--out-dir", default="dist", help="产出目录")
    p.add_argument("--protocols", default=",".join(DEFAULT_PROTOCOLS), help="保留协议列表（逗号分隔）")
    p.add_argument("--dns-mode", choices=("fake-ip", "redir-host"), default="fake-ip", help="DNS 模式")
    p.add_argument("--max-delay", type=int, default=900, help="单节点最大允许真实延迟(ms)")
    p.add_argument("--min-nodes", type=int, default=10, help="最低合格产出节点数门槛")
    p.add_argument("--per-proto-limit", type=int, default=25, help="单协议最多保留节点数")
    p.add_argument("--per-region-limit", type=int, default=20, help="单地区最多保留节点数")
    p.add_argument("--max-total", type=int, default=120, help="最终最多输出节点数")
    p.add_argument("--min-ratio", type=float, default=0.03, help="源健康度最低 EMA 可用率")
    p.add_argument("--discover-hours", type=float, default=6.0, help="自动挖掘新源间隔(小时)")
    p.add_argument("--no-discover", action="store_true", help="跳过 GitHub 新源自动发掘")
    p.add_argument("--no-double-check", action="store_true", help="关闭第 2 轮稳定性复测")
    p.add_argument("--gist-id", default=os.environ.get("GIST_ID", "").strip(), help="可选：自动推送到 GitHub Gist ID")
    p.add_argument("--dry-run", action="store_true", help="仅抓取清洗并打印统计，不启动测速或覆盖文件")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    token = get_github_token()
    keep_types = tuple(x.strip().lower() for x in args.protocols.split(",") if x.strip())
    sources_path = Path(args.sources)
    state_path = Path(args.state)
    out_dir = Path(args.out_dir)

    log(
        f"启动构建引擎 | 协议={','.join(keep_types)} | DNS={args.dns_mode} | "
        f"延迟门槛={args.max_delay}ms | GitHub Token={'已启用' if token else '未设置'}"
    )

    sources = load_sources(sources_path)
    state = load_state(state_path)
    if not sources:
        log("源池为空，终止执行", "ERROR")
        return 1

    # 1. 抓取、清洗与指纹去重
    nodes, node_src, cand_counts = collect_nodes(sources, state, keep_types)
    if not nodes:
        log("未能收集到任何有效候选节点，保留现有配置", "ERROR")
        return 1

    if args.dry_run:
        by_p = defaultdict(int)
        for n in nodes:
            by_p[n["type"]] += 1
        log(f"[DRY-RUN] 各协议有效候选：{dict(by_p)}")
        return 0

    # 2. 智能预筛（UDP 协议直通，杜绝 TCP 误杀）
    alive_candidates = tcp_prefilter(nodes)
    if not alive_candidates:
        log("预筛后无候选节点，保留现有配置", "ERROR")
        return 1

    # 3. 准备内核并执行双阶段真实测速
    binary = ensure_mihomo(token=token)
    ranked = probe_nodes(
        binary=binary,
        nodes=alive_candidates,
        max_delay_ms=args.max_delay,
        double_check=not args.no_double_check,
    )

    # 4. 统计各源可用节点并执行 EMA 健康度治理
    ok_counts: Dict[str, int] = defaultdict(int)
    for _, _, n in ranked:
        src = node_src.get(n["name"])
        if src:
            ok_counts[src] += 1

    sources = update_source_health(sources, state, cand_counts, ok_counts, min_ratio=args.min_ratio)

    # 5. 定时自动挖掘 GitHub 新源
    if not args.no_discover and (time.time() - state.get("last_discover", 0) >= args.discover_hours * 3600):
        sources = discover_sources(sources, token=token, keep_types=keep_types)
        state["last_discover"] = int(time.time())

    save_sources(sources_path, sources)
    save_state(state_path, state)

    # 6. 精选裁剪与规范化命名
    selected, _, proto_stats, region_stats = select_and_rename(
        ranked,
        per_proto_limit=args.per_proto_limit,
        per_region_limit=args.per_region_limit,
        max_total=args.max_total,
    )
    log(f"精选完成：总计 {len(selected)} 个节点 | 协议分布={proto_stats} | 地区分布={region_stats}")

    if len(selected) < args.min_nodes:
        log(f"合格节点数 {len(selected)} 低于门槛 {args.min_nodes}，拒绝覆盖线上配置！", "ERROR")
        return 1

    # 7. 生成双端专属配置 + 统一兼容配置，并逐一通过 mihomo -t 校验后原子落盘
    outputs = {
        "clash-verge.yaml": build_profile_config(selected, "verge", dns_mode=args.dns_mode),
        "cmfa.yaml": build_profile_config(selected, "cmfa", dns_mode=args.dns_mode),
        "fast.yaml": build_profile_config(selected, "unified", dns_mode=args.dns_mode),
    }

    written_files: Dict[str, Path] = {}
    with tempfile.TemporaryDirectory(prefix="mihomo_stage_") as stage_dir:
        for fname, cfg in outputs.items():
            staged = Path(stage_dir) / fname
            atomic_write_yaml(staged, cfg)
            ok, msg = validate_config_with_mihomo(binary, staged)
            if not ok:
                log(f"配置语法校验失败 ({fname})：\n{msg}", "ERROR")
                return 1
            target = out_dir / fname
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(staged, target)
            written_files[fname] = target
            log(f"校验通过并已发布：{target}")

    # 8. 写出遥测元数据
    delays_ms = [n["_delay"] for n in selected]
    meta = {
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "total_nodes": len(selected),
        "protocols": proto_stats,
        "regions": region_stats,
        "latency_ms": {
            "min": min(delays_ms),
            "p50": int(statistics.median(delays_ms)),
            "p90": sorted(delays_ms)[int(0.9 * (len(delays_ms) - 1))],
            "max": max(delays_ms),
        },
        "active_sources": len(sources),
        "dns_mode": args.dns_mode,
    }
    atomic_write_json(out_dir / "meta.json", meta)

    # 9. 可选推送至 GitHub Gist
    if args.gist_id:
        if token:
            push_to_gist(args.gist_id, written_files, token)
        else:
            log("指定了 GIST_ID 但未提供 GITHUB_TOKEN，跳过 Gist 同步", "WARN")

    log(f"全部构建完成！P50 延迟={meta['latency_ms']['p50']}ms，P90 延迟={meta['latency_ms']['p90']}ms")
    return 0


if __name__ == "__main__":
    sys.exit(main())
```
