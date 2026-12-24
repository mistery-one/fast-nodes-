```python
#!/usr/bin/env python3
"""
企业级高品质 Clash 订阅聚合、多协议智能筛选、Mihomo 实测与源自动轮换与质量门槛控制脚本 (build.py)
特性：
- 严格筛选高品质加密/直连协议（hysteria2, anytls, trojan, hysteria, tuic）
- TCP 粗筛 + Mihomo 真实 Google 延迟实测（generate_204），并引入严格的质量门槛控制：
  * 最大延迟硬门槛：单节点真实延迟超过 1000ms 直接过滤淘汰，只保留毫秒级流畅节点！
  * 单源健康度门槛：可用数/候选数 低于设定阈值的低质源自动淘汰。
  * 产出质量门槛：最终合格节点数必须达到设定门槛，否则拒写配置，保障 Clash Verge 体验。
- 扩充全网海量高可用源池，定时从 GitHub/jsDelivr 多源自动挖掘、深度扫描、自动增补与清理。
- 输出配置内置强力流量嗅探 (Sniffer)、优化的 DNS 策略及完整的分流规则，完美适配 Clash Verge / Mihomo。
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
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
CHECK_URL = "https://www.google.com/generate_204"
OUT = "fast.yaml"
API = "http://127.0.0.1:19090"
MIN_RATIO = 0.03          # 可用数/候选数 低于 3% 的劣质源淘汰
DISCOVER_EVERY = 6 * 3600 # 每隔 6 小时自动全网探寻一轮新源（提高更新频率）
MIN_NEW_NODES = 5         # 新源至少要有 5 个以上保留协议节点才考虑收录
MAX_SOURCES = 100         # 维护的最大活跃源上限（已从 50 提高到 100）
MIN_TOTAL_VALID_NODES = 10# 最终产出必须至少有 10 个可用高速节点，否则拒绝生成低质配置
MAX_AVG_DELAY_MS = 1000   # 质量硬门槛：单节点真实实测延迟超过 1000ms 直接过滤剔除！
STATE_FILE = "sources_state.json"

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

NODE_SRC = {}   # 节点名 → 来源 url
SRC_CAND = {}   # 来源 url → 候选节点数


def fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})
    with urllib.request.urlopen(req, timeout=45) as r:
        return r.read().decode("utf-8", "ignore")


def fetch_one(url: str):
    try:
        data = yaml.safe_load(fetch(url)) or {}
    except Exception as e:
        print(f"跳过源 {url}: {e}", file=sys.stderr)
        return None
    if not isinstance(data, dict):
        print(f"跳过源 {url}: 不是有效的 Clash 字典配置", file=sys.stderr)
        return None
    return data


def collect() -> list:
    from concurrent.futures import ThreadPoolExecutor
    seen, nodes = set(), []
    with ThreadPoolExecutor(max_workers=20) as ex:
        datas = list(ex.map(fetch_one, SOURCES))
    print(f"源抓取完成：成功 {sum(1 for d in datas if d)} / 总计 {len(SOURCES)}")
    NODE_SRC.clear()
    SRC_CAND.clear()
    for url, data in zip(SOURCES, datas):
        if not data:
            SRC_CAND[url] = 0
            continue
        c = 0
        for p in data.get("proxies") or []:
            if not isinstance(p, dict) or p.get("type") not in KEEP_TYPES:
                continue
            name = p.get("name")
            if not name or name in seen:
                continue
            seen.add(name)
            nodes.append(p)
            NODE_SRC[name] = url
            c += 1
        SRC_CAND[url] = c
    return nodes


def ensure_mihomo() -> str:
    path = shutil.which("mihomo") or "./mihomo"
    if os.path.exists(path):
        return path
    import platform
    arch = "arm64" if platform.machine() in ("aarch64", "arm64") else "amd64"
    url = ("https://github.com/MetaCubeX/mihomo/releases/download/"
           f"v1.19.34/mihomo-linux-{arch}-v1.19.34.gz")
    print("正在下载 mihomo 内核…")
    with urllib.request.urlopen(url, timeout=180) as r, open("mihomo.gz", "wb") as f:
        shutil.copyfileobj(r, f)
    os.system("gunzip -f mihomo.gz && chmod +x mihomo")
    return "./mihomo"


def tcp_alive(node: dict, timeout: float = 1.2) -> bool:
    import socket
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
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=100) as ex:
        flags = list(ex.map(tcp_alive, nodes))
    alive = [n for n, f in zip(nodes, flags) if f]
    print(f"TCP 粗筛：存活 {len(alive)} / 候选 {len(nodes)}")
    return alive


probe_pairs = []
delays = {}


def probe(nodes: list) -> list:
    """启动 mihomo，并发测试节点对 Google 的真实延迟，严格过滤 > 1000ms 节点。"""
    binary = ensure_mihomo()
    cfg = dict(CFG_HEAD)
    cfg["proxies"] = nodes
    workdir = tempfile.mkdtemp()
    cfg_path = os.path.join(workdir, "probe.yaml")
    with open(cfg_path, "w", encoding="utf-8") as f:
        yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)

    proc = subprocess.Popen([binary, "-d", workdir, "-f", cfg_path],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    try:
        # 等待 API 就绪
        for _ in range(30):
            try:
                urllib.request.urlopen(API + "/version", timeout=2).read()
                break
            except Exception:
                time.sleep(1)

        def check(p):
            name = urllib.parse.quote(p["name"], safe="")
            # 单节点延迟检测超时设置为 2000ms
            url = f"{API}/proxies/{name}/delay?timeout=2000&url={urllib.parse.quote(CHECK_URL, safe='')}"
            try:
                body = json.loads(urllib.request.urlopen(url, timeout=8).read())
                d = body.get("delay", 0)
                # 严格质量门槛：延迟必须有效且不超过 MAX_AVG_DELAY_MS (1000ms)
                if 0 < d <= MAX_AVG_DELAY_MS:
                    return (d, p)
                return None
            except Exception:
                return None

        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=36) as ex:
            got = [r for r in ex.map(check, nodes) if r]
        got.sort(key=lambda x: x[0])  # 延迟升序排列（最快节点排前面）
        print(f"Google 真实延迟实测通过（<= {MAX_AVG_DELAY_MS}ms）：{len(got)} / 测速总数 {len(nodes)}")

        global delays, probe_pairs
        probe_pairs = got
        delays = {p["name"]: d for d, p in got}
        return [p for _, p in got]
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except Exception:
            proc.kill()
        shutil.rmtree(workdir, ignore_errors=True)
    return ok


def write(nodes: list) -> None:
    from collections import defaultdict
    names = [n["name"] for n in nodes]
    by_type = defaultdict(list)
    for n in nodes:
        by_type[n["type"]].append(n["name"])

    groups = []
    proto_group_names = []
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
            "proxies": lst
        })
        proto_group_names.append(gname)

    groups.append({
        "name": "故障转移",
        "type": "fallback",
        "url": CHECK_URL,
        "interval": 180,
        "timeout": 2000,
        "proxies": names
    })
    
    # 增强版“手动”分组，支持 DIRECT, REJECT 及各协议自动组、故障转移和所有精选高速节点
    groups.append({
        "name": "手动",
        "type": "select",
        "proxies": ["DIRECT", "REJECT"] + proto_group_names + ["故障转移"] + names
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
        # 启用高级流量嗅探（Sniffer），大幅提高域名及进程规则命中率
        "sniffer": {
            "enable": True,
            "force-dns-mapping": True,
            "parse-pure-ip": True,
            "sniff": {
                "tls": {"ports": [443, 8443]},
                "http": {"ports": [80, "8080-8999"]}
            }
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
                "geosite:geolocation-!cn": ["https://9.9.9.9/dns-query#手动", "https://9.9.9.10/dns-query#手动", "https://208.67.222.222/dns-query#手动", "https://94.140.14.14/dns-query#手动", "https://94.140.15.15/dns-query#手动"],
                "github.com,githubusercontent.com,githubassets.com,github.io": ["https://9.9.9.9/dns-query#手动", "https://9.9.9.10/dns-query#手动", "https://208.67.222.222/dns-query#手动", "https://94.140.14.14/dns-query#手动", "https://94.140.15.15/dns-query#手动"],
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
    with open(OUT, "w", encoding="utf-8") as f:
        yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)


def write_sources_file(urls: list) -> None:
    """自动回写更新后的 SOURCES 列表至 build.py 自身文件。"""
    import re
    try:
        path = os.path.abspath(__file__)
        with open(path, encoding="utf-8") as f:
            s = f.read()
        block = "SOURCES = [\n" + "".join(f'    "{u}",\n' for u in urls) + "]"
        s2 = re.sub(r'SOURCES\s*=\s*\[.*?\]', lambda _: block, s, count=1, flags=re.S)
        if s2 != s:
            with open(path, "w", encoding="utf-8") as f:
                f.write(s2)
            print(f"已成功自动回写 build.py：当前生效源共 {len(urls)} 条")
    except Exception as e:
        print(f"回写 build.py 失败: {e}", file=sys.stderr)


def load_state() -> dict:
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_state(st: dict) -> None:
    try:
        with open(STATE_FILE, "w", encoding="utf-8") as f:
            json.dump(st, f)
    except Exception:
        pass


def rotate_sources() -> None:
    """严格质量与数量门槛：淘汰可用率为 0 或低于 MIN_RATIO 的劣质源。"""
    from collections import defaultdict
    okc = defaultdict(int)
    for _, p in probe_pairs:
        okc[NODE_SRC.get(p["name"], "")] += 1
    kept = []
    for u in SOURCES:
        c = SRC_CAND.get(u, 0)
        o = okc.get(u, 0)
        if c == 0:
            print(f"剔除无效源(无候选/抓取失败): {u}")
            continue
        if o == 0:
            print(f"剔除劣质源(零可用高速节点): {u}")
            continue
        if o / c < MIN_RATIO:
            print(f"剔除低效源(可用率 {o}/{c} = {o/c:.1%} 低于门槛 {MIN_RATIO:.0%}): {u}")
            continue
        kept.append(u)
    if len(kept) < 5:
        print("警告：通过筛选的高质量源数量较少，本轮暂不执行大面积剔除以防断流。")
        return
    if kept != SOURCES:
        SOURCES[:] = kept
        write_sources_file(kept)


def _gh_json(url: str):
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
        "Accept": "application/vnd.github+json"
    }
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token and "api.github.com" in url:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read().decode("utf-8", "ignore"))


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


def _count_keep(url: str) -> int:
    try:
        data = yaml.safe_load(fetch(url)) or {}
    except Exception:
        return 0
    if not isinstance(data, dict):
        return 0
    return sum(1 for p in (data.get("proxies") or [])
               if isinstance(p, dict) and p.get("type") in KEEP_TYPES)


def discover_sources() -> None:
    """自动多词联想发掘 GitHub 最新高热度优质开源节点仓库。"""
    import datetime
    since = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=2)).strftime("%Y-%m-%d")
    repos = []
    # 拓展多样化高频更新关键词
    search_queries = [
        "clash+nodes", "hysteria2", "anytls", "free+nodes",
        "clash+meta", "mihomo", "freenode", "v2ray+clash"
    ]
    for q in search_queries:
        try:
            r = _gh_json(f"https://api.github.com/search/repositories?q={q}+pushed:%3E{since}&sort=updated&per_page=25")
            repos += [i["full_name"] for i in r.get("items", [])]
        except Exception as e:
            print(f"GitHub 搜索仓库跳过 ({q}): {e}", file=sys.stderr)
    repos = list(dict.fromkeys(repos))[:100]
    print(f"新源智能发掘：扫描候选开源仓库 {len(repos)} 个")

    def scan(repo):
        fl = [f for f in _jsd_files(repo) if ".github" not in f[1]]
        if not fl:
            return None
        br, path, _ = max(fl, key=lambda x: x[2])
        url = f"https://cdn.jsdelivr.net/gh/{repo}@{br}/{path}"
        if url in SOURCES:
            return None
        n = _count_keep(url)
        return (n, url) if n >= MIN_NEW_NODES else None

    found = []
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=10) as ex:
        for x in ex.map(scan, repos):
            if x:
                found.append(x)
    found.sort(reverse=True)
    added = 0
    for n, url in found:
        if len(SOURCES) >= MAX_SOURCES:
            break
        if url not in SOURCES:
            SOURCES.append(url)
            added += 1
            print(f"成功增补高质量新源 (含 {n} 个目标协议节点): {url}")
    if added:
        write_sources_file(SOURCES)
    print(f"新源扫描完成：本次动态增补 {added} 条优质源")


def main() -> int:
    nodes = collect()
    print(f"全网聚合候选节点总数：{len(nodes)} 个")
    if not nodes:
        print("错误：未能收集到任何候选节点！", file=sys.stderr)
        return 1

    nodes = prefilter(nodes)
    if not nodes:
        print("错误：TCP 粗筛后无一存活节点！", file=sys.stderr)
        return 1

    ok = probe(nodes)
    rotate_sources()

    st = load_state()
    if time.time() - st.get("last_discover", 0) > DISCOVER_EVERY:
        discover_sources()
        st["last_discover"] = time.time()
        save_state(st)

    # 按协议分组，各类按实测延迟严格升序，优选前 25 个超低延迟节点
    from collections import defaultdict
    by_type = defaultdict(list)
    for _, p in probe_pairs:
        by_type[p["type"]].append(p)

    final_nodes = []
    for t, lst in by_type.items():
        lst.sort(key=lambda x: delays[x["name"]])
        selected = lst[:25]
        final_nodes.extend(selected)

    print("各协议高速节点保留统计：" + "，".join(f"{t}: {min(len(l), 25)}个" for t, l in by_type.items()))
    print(f"最终通过质量硬门槛（延迟 <= {MAX_AVG_DELAY_MS}ms）的可用高速节点总数：{len(final_nodes)} 个")

    # 严格门槛把关：未达到最低高速节点要求时，坚决不写配置以保护体验
    if len(final_nodes) < MIN_TOTAL_VALID_NODES:
        print(f"错误：达标高速节点数（{len(final_nodes)}）低于设定的最低门槛（{MIN_TOTAL_VALID_NODES}）！拒绝生成配置文件，保留上一版安全配置。", file=sys.stderr)
        return 1

    write(final_nodes)
    print(f"成功生成超低延迟 Clash 配置文件：{OUT}，包含高品质节点 {len(final_nodes)} 个。完美适配 GitHub 及 Clash Verge！")
    return 0


if __name__ == "__main__":
    sys.exit(main())
```
