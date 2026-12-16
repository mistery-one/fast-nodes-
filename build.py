#!/usr/bin/env python3
"""抓取多个免费订阅源 → 只保留 hysteria2/anytls/trojan → 用 mihomo
逐个实测能否连上 Google（generate_204）→ 只把通过的节点写进 fast.yaml。

由 GitHub Actions 定时执行；本地没有 mihomo 时会自动下载 Linux 版内核。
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
    "https://cdn.jsdelivr.net/gh/Barabama/FreeNodes@main/nodes/clashmeta.yaml",
    "https://cdn.jsdelivr.net/gh/Barabama/FreeNodes@main/nodes/nodev2ray.yaml",
    "https://cdn.jsdelivr.net/gh/PuddinCat/BestClash@main/proxies.yaml",
    "https://cdn.jsdelivr.net/gh/ReaJason/Clash-Butler@master/clash.yaml",
    "https://cdn.jsdelivr.net/gh/ReaJason/Clash-Butler@master/conf/clash_release.yaml",
    "https://cdn.jsdelivr.net/gh/ReaJason/Clash-Butler@master/conf/clash_test.yaml",
    "https://cdn.jsdelivr.net/gh/aiboboxx/clashfree@master/clash20260301.yml",
    "https://cdn.jsdelivr.net/gh/aiboboxx/clashfree@master/clash20260302.yml",
    "https://cdn.jsdelivr.net/gh/aiboboxx/clashfree@master/clash20260303.yml",
    "https://cdn.jsdelivr.net/gh/aiboboxx/clashfree@master/clash20260304.yml",
    "https://cdn.jsdelivr.net/gh/aiboboxx/clashfree@master/clash20260305.yml",
    "https://cdn.jsdelivr.net/gh/aiboboxx/clashfree@master/clash20260306.yml",
    "https://cdn.jsdelivr.net/gh/aiboboxx/clashfree@master/clash20260307.yml",
    "https://cdn.jsdelivr.net/gh/aiboboxx/clashfree@master/clash20260308.yml",
    "https://cdn.jsdelivr.net/gh/aiboboxx/clashfree@master/clash20260309.yml",
    "https://cdn.jsdelivr.net/gh/aiboboxx/clashfree@master/clash20260310.yml",
    "https://cdn.jsdelivr.net/gh/anaer/Sub@main/clash.yaml",
    "https://cdn.jsdelivr.net/gh/chengaopan/AutoMergePublicNodes@main/config.yml",
    "https://cdn.jsdelivr.net/gh/chengaopan/AutoMergePublicNodes@main/list.meta.yml",
    "https://cdn.jsdelivr.net/gh/chengaopan/AutoMergePublicNodes@main/list.yml",
    "https://cdn.jsdelivr.net/gh/ermaozi/get_subscribe@main/subscribe/clash.yml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/clash.yaml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/sub.yaml",
    "https://cdn.jsdelivr.net/gh/jifeng250/free-nodes@main/clash.yaml",
    "https://cdn.jsdelivr.net/gh/lanzm/MetaFetch@master/config.yaml",
    "https://cdn.jsdelivr.net/gh/lanzm/MetaFetch@master/list.meta.yml",
    "https://cdn.jsdelivr.net/gh/lanzm/MetaFetch@master/sources.yaml",
    "https://cdn.jsdelivr.net/gh/learnLi/free-nodes@main/config.yml",
    "https://cdn.jsdelivr.net/gh/nodesfree/clashnode@main/subscribe/clash.yaml",
    "https://cdn.jsdelivr.net/gh/nodesfree/clashnode@main/subscribe/clash.yml",
    "https://cdn.jsdelivr.net/gh/nodesfree/v2raynode@main/subscribe/clash.yml",
    "https://cdn.jsdelivr.net/gh/nonPointer/ClashHelper@master/template.yaml",
    "https://cdn.jsdelivr.net/gh/peasoft/NoMoreWalls@master/config.yml",
    "https://cdn.jsdelivr.net/gh/peasoft/NoMoreWalls@master/list.meta.yml",
    "https://cdn.jsdelivr.net/gh/peasoft/NoMoreWalls@master/list.yml",
    "https://cdn.jsdelivr.net/gh/poolguy/FreeNodes@main/nodes/all.yaml",
    "https://cdn.jsdelivr.net/gh/poolguy/FreeNodes@main/nodes/history.yaml",
    "https://cdn.jsdelivr.net/gh/poolguy/FreeNodes@main/nodes/mihomo.yaml",
    "https://cdn.jsdelivr.net/gh/rokcso/dimrail@main/configs/clash.yaml",
    "https://cdn.jsdelivr.net/gh/shuaidaoya/FreeNodes@main/nodes/all.yaml",
    "https://cdn.jsdelivr.net/gh/shuaidaoya/FreeNodes@main/nodes/history.yaml",
    "https://cdn.jsdelivr.net/gh/shuaidaoya/FreeNodes@main/nodes/mihomo.yaml",
    "https://cdn.jsdelivr.net/gh/snakem982/proxypool@main/source/clash-meta-2.yaml",
    "https://cdn.jsdelivr.net/gh/vxiaov/free_proxies@main/clash/clash.provider.yaml",
    "https://cdn.jsdelivr.net/gh/wanghaojie319-bot/FreeNodes@main/nodes/all.yaml",
    "https://cdn.jsdelivr.net/gh/wanghaojie319-bot/FreeNodes@main/nodes/history.yaml",
    "https://cdn.jsdelivr.net/gh/wanghaojie319-bot/FreeNodes@main/nodes/mihomo.yaml",
    "https://cdn.jsdelivr.net/gh/wkwyygy168/FreeNodes@main/nodes/all.yaml",
    "https://cdn.jsdelivr.net/gh/wkwyygy168/FreeNodes@main/nodes/history.yaml",
    "https://cdn.jsdelivr.net/gh/wkwyygy168/FreeNodes@main/nodes/mihomo.yaml",
    "https://cdn.jsdelivr.net/gh/yy1588133/proxy-pool@main/clash.yaml",
    "https://cdn.jsdelivr.net/gh/zhangkaiitugithub/passcro@main/meta.yaml",
    "https://cdn.jsdelivr.net/gh/zhangkaiitugithub/passcro@main/speednodes.yaml",
    "https://cdn.jsdelivr.net/gh/zhuhaiuk/free-nodes@main/clash_config.yaml",
    "https://cdn.jsdelivr.net/gh/chengaopan/AutoMergePublicNodes@main/snippets/nodes.meta.yml",
    "https://cdn.jsdelivr.net/gh/chengaopan/AutoMergePublicNodes@main/snippets/nodes.yml",
    "https://cdn.jsdelivr.net/gh/chengaopan/AutoMergePublicNodes@main/snippets/nodes_CN.meta.yml",
    "https://cdn.jsdelivr.net/gh/chengaopan/AutoMergePublicNodes@main/snippets/nodes_DE.meta.yml",
    "https://cdn.jsdelivr.net/gh/chengaopan/AutoMergePublicNodes@main/snippets/nodes_FR.meta.yml",
    "https://cdn.jsdelivr.net/gh/chengaopan/AutoMergePublicNodes@main/snippets/nodes_GB.meta.yml",
    "https://cdn.jsdelivr.net/gh/chengaopan/AutoMergePublicNodes@main/snippets/nodes_HK.meta.yml",
    "https://cdn.jsdelivr.net/gh/chengaopan/AutoMergePublicNodes@main/snippets/nodes_HK.yml",
    "https://cdn.jsdelivr.net/gh/chengaopan/AutoMergePublicNodes@main/snippets/nodes_JP.meta.yml",
    "https://cdn.jsdelivr.net/gh/chengaopan/AutoMergePublicNodes@main/snippets/nodes_JP.yml",
    "https://cdn.jsdelivr.net/gh/chengaopan/AutoMergePublicNodes@main/snippets/nodes_RU.meta.yml",
    "https://cdn.jsdelivr.net/gh/chengaopan/AutoMergePublicNodes@main/snippets/nodes_SG.meta.yml",
    "https://cdn.jsdelivr.net/gh/chengaopan/AutoMergePublicNodes@main/snippets/nodes_SG.yml",
    "https://cdn.jsdelivr.net/gh/chengaopan/AutoMergePublicNodes@main/snippets/nodes_US.meta.yml",
    "https://cdn.jsdelivr.net/gh/chengaopan/AutoMergePublicNodes@main/snippets/nodes_US.yml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/2025/10-28.yaml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/2025/10-29.yaml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/2025/10-30.yaml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/2025/11-02.yaml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/2025/11-04.yaml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/2025/11-05.yaml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/2025/11-06.yaml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/2025/11-07.yaml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/2025/11-11.yaml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/2025/11-12.yaml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/2025/11-13.yaml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/2025/11-14.yaml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/2025/11-15.yaml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/2025/11-18.yaml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/2025/11-21.yaml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/2025/11-24.yaml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/2025/11-25.yaml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/2025/11-26.yaml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/2025/11-27.yaml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/2025/11-28.yaml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/2025/11-29.yaml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/2025/11-30.yaml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/2025/12-01.yaml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/2025/12-02.yaml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/2025/12-04.yaml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/2025/12-05.yaml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/2025/12-06.yaml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/2025/12-07.yaml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/2025/12-09.yaml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/2025/12-10.yaml",
    "https://cdn.jsdelivr.net/gh/go4sharing/sub@main/2025/12-11.yaml",
]
KEEP_TYPES = ("hysteria2", "anytls", "trojan", "hysteria", "tuic")
CHECK_URL = "https://www.google.com/generate_204"
OUT = "fast.yaml"
API = "http://127.0.0.1:19090"
MAX_DELAY = 900
PER_TYPE = 20
# 外网应用强制走代理（按包名匹配）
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
src_of = {}


def fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=45) as r:
        return r.read().decode("utf-8", "ignore")


def fetch_one(url: str):
    try:
        data = yaml.safe_load(fetch(url)) or {}
    except Exception as e:
        print(f"跳过 {url}: {e}", file=sys.stderr)
        return None
    if not isinstance(data, dict):
        print(f"跳过 {url}: 不是 Clash 配置", file=sys.stderr)
        return None
    return data


def collect() -> list:
    from concurrent.futures import ThreadPoolExecutor
    seen, nodes = set(), []
    with ThreadPoolExecutor(max_workers=16) as ex:
        datas = list(ex.map(fetch_one, SOURCES))
    print(f"源抓取完成：{sum(1 for d in datas if d)} / {len(SOURCES)}")
    for url, data in zip(SOURCES, datas):
        if not data:
            continue
        for p in data.get("proxies") or []:
            if p.get("type") not in KEEP_TYPES:
                continue
            name = p.get("name")
            if not name or name in seen:
                continue
            seen.add(name)
            src_of[name] = url
            nodes.append(p)
    return nodes


def ensure_mihomo() -> str:
    path = shutil.which("mihomo") or "./mihomo"
    if os.path.exists(path):
        return path
    import platform
    arch = "arm64" if platform.machine() in ("aarch64", "arm64") else "amd64"
    url = ("https://github.com/MetaCubeX/mihomo/releases/download/"
           f"v1.19.34/mihomo-linux-{arch}-v1.19.34.gz")
    print("下载 mihomo 内核…")
    with urllib.request.urlopen(url, timeout=180) as r, open("mihomo.gz", "wb") as f:
        shutil.copyfileobj(r, f)
    os.system("gunzip -f mihomo.gz && chmod +x mihomo")
    return "./mihomo"


def tcp_alive(node: dict, timeout: float = 2.0) -> bool:
    import socket
    host, port = node.get("server"), int(node.get("port") or 0)
    if not host or not port:
        return False
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def prefilter(nodes: list) -> list:
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=40) as ex:
        flags = list(ex.map(tcp_alive, nodes))
    alive = [n for n, f in zip(nodes, flags) if f]
    print(f"TCP 粗筛：{len(alive)} / {len(nodes)} 端口可达")
    return alive


probe_pairs = []
delays = {}


def probe(nodes: list) -> list:
    """启动 mihomo，逐个测节点到 Google 的延迟，返回通过的节点。"""
    binary = ensure_mihomo()
    cfg = dict(CFG_HEAD)
    cfg["proxies"] = nodes
    workdir = tempfile.mkdtemp()
    cfg_path = os.path.join(workdir, "probe.yaml")
    with open(cfg_path, "w", encoding="utf-8") as f:
        yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)

    proc = subprocess.Popen([binary, "-d", workdir, "-f", cfg_path],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # 等 API 就绪
    for _ in range(30):
        try:
            urllib.request.urlopen(API + "/version", timeout=2).read()
            break
        except Exception:
            time.sleep(1)

    def check(p):
        name = urllib.parse.quote(p["name"], safe="")
        url = f"{API}/proxies/{name}/delay?timeout=2500&url={urllib.parse.quote(CHECK_URL, safe='')}"
        try:
            body = json.loads(urllib.request.urlopen(url, timeout=8).read())
            d = body.get("delay", 0)
            return (d, p) if d > 0 else None
        except Exception:
            return None

    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=8) as ex:
        got = [r for r in ex.map(check, nodes) if r]
    got.sort(key=lambda x: x[0])                 # 按延迟升序
    print(f"Google 实测：{len(got)} / {len(nodes)} 可用")
    global delays, probe_pairs
    probe_pairs = got
    delays = {p["name"]: d for d, p in got}
    ok = [p for _, p in got]

    proc.terminate()
    try:
        proc.wait(timeout=10)
    except Exception:
        proc.kill()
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
        groups.append({"name": gname, "type": "url-test", "url": CHECK_URL,
                       "interval": 900, "tolerance": 175, "lazy": True, "proxies": lst})
        proto_group_names.append(gname)
    groups.append({"name": "故障转移", "type": "fallback", "url": CHECK_URL,
                   "interval": 180, "proxies": names})
    groups.append({"name": "手动", "type": "select",
                   "proxies": proto_group_names + ["故障转移"] + names})
    head = dict(CFG_HEAD)
    head.pop("external-controller", None)
    cfg = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "warning",
        "ipv6": False,
        "unified-delay": True,
        "tcp-concurrent": True,
        "dns": {
            "enable": True,
            "listen": "0.0.0.0:1053",
            "ipv6": False,
            "enhanced-mode": "redir-host",
            "default-nameserver": ["223.5.5.5", "119.29.29.29"],
            "nameserver": ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"],
            "proxy-server-nameserver": ["https://dns.alidns.com/dns-query"],
            "nameserver-policy": {
                "github.com,githubusercontent.com,githubassets.com,github.io": "https://1.1.1.1/dns-query#手动",
            },
        },
        "proxies": nodes,
        "proxy-groups": groups,
        "rules": [
            "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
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


def main() -> int:
    nodes = collect()
    print(f"候选节点 {len(nodes)} 个")
    if not nodes:
        return 1
    nodes = prefilter(nodes)
    if not nodes:
        return 1
    ok = probe(nodes)
    # 按协议分组：延迟 >MAX_DELAY 的不要；名额按各源通过的节点数比例分配
    from collections import defaultdict
    by_type = defaultdict(list)
    for _, p in probe_pairs:
        if delays[p["name"]] <= MAX_DELAY:
            by_type[p["type"]].append(p)

    ok = []
    for t, lst in by_type.items():
        cnt = defaultdict(int)
        for p in lst:
            cnt[src_of.get(p["name"], "")] += 1
        total = sum(cnt.values())
        quota = min(PER_TYPE, total)
        raw = {s: quota * c / total for s, c in cnt.items()}
        alloc = {s: int(raw[s]) for s in raw}
        left = quota - sum(alloc.values())
        for s in sorted(raw, key=lambda s: raw[s] - alloc[s], reverse=True)[:left]:
            alloc[s] += 1
        per = defaultdict(list)
        for p in lst:
            per[src_of.get(p["name"], "")].append(p)
        picked = 0
        for s, n in alloc.items():
            per[s].sort(key=lambda x: delays[x["name"]])
            ok.extend(per[s][:n])
            picked += min(n, len(per[s]))
        print(f"{t}: 可用 {total}，按源分配取 {picked}")
    print(f"初筛保留：{len(ok)} 个")
    if len(ok) < 3:
        print("可用节点太少，保留上一次的 fast.yaml", file=sys.stderr)
        return 1
    # 二次复测：隔 5 秒再测一遍，两次都过才保留
    time.sleep(5)
    pass2 = {p["name"] for p in probe(ok)}
    ok = [p for p in ok if p["name"] in pass2]
    print(f"二次复测后：{len(ok)} 个")
    if len(ok) < 3:
        print("二次复测后节点太少，保留上一次的 fast.yaml", file=sys.stderr)
        return 1
    write(ok)
    print(f"已写出 {OUT}，节点 {len(ok)} 个")
    return 0


if __name__ == "__main__":
    sys.exit(main())
