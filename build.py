# L2
#!/usr/bin/env python3
# L4
"""抓取多个免费订阅源 → 只保留 hysteria2/anytls/trojan → 用 mihomo
# L6
逐个实测能否连上 Google（generate_204）→ 只把通过的节点写进 fast.yaml。
# L8

# L10
由 GitHub Actions 定时执行；本地没有 mihomo 时会自动下载 Linux 版内核。
# L12
每轮会自动删掉不可用/可用率低的源，每 12 小时搜一批 GitHub 新源加进来。
# L14
"""
# L16
import json
# L18
import os
# L20
import shutil
# L22
import subprocess
# L24
import sys
# L26
import tempfile
# L28
import time
# L30
import urllib.parse
# L32
import urllib.request
# L34

# L36
import yaml
# L38

# L40
SOURCES = [
# L42
    "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/all-verified/clash-0001.yaml",
# L44
    "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/all-verified/clash-0003.yaml",
# L46
    "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/all-verified/clash-0004.yaml",
# L48
    "https://cdn.jsdelivr.net/gh/lyy00702/clash-node-aggregator@main/dist/clash.yaml",
# L50
    "https://cdn.jsdelivr.net/gh/chengaopan/AutoMergePublicNodes@main/list.meta.yml",
# L52
    "https://cdn.jsdelivr.net/gh/LeilaoMi/AutoMergePublicNodes-Optimized@main/output/global.yaml",
# L54
    "https://cdn.jsdelivr.net/gh/haiwanai/free-nodes@main/sub.yaml",
# L56
    "https://cdn.jsdelivr.net/gh/zhuhaiuk/free-nodes@main/clash_config.yaml",
# L58
    "https://cdn.jsdelivr.net/gh/lorenzazy7kenyon/free-vpn-subscriptions@main/output/clash.yaml",
# L60
    "https://cdn.jsdelivr.net/gh/elvisl8/sub-collector@main/out/merged-clash.yaml",
# L62
    "https://cdn.jsdelivr.net/gh/Ruk1ng001/freeSub@main/clash.yaml",
# L64
    "https://cdn.jsdelivr.net/gh/kooker/FreeSubsCheck@main/mihomo.yaml",
# L66
    "https://cdn.jsdelivr.net/gh/jostar1101/free-clash-sub@main/clash-merged-clean.yaml",
# L68
    "https://cdn.jsdelivr.net/gh/vastguo/clash-nodes@main/clash/latest.yaml",
# L70
    "https://cdn.jsdelivr.net/gh/evangrubb/sub-web@main/front-x.yaml",
# L72
    "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/all/clash.yaml",
# L74
    "https://cdn.jsdelivr.net/gh/shifeiquan520/shifeiquan3@main/output/clash.yaml",
# L76
    "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/clash.yaml",
# L78
    "https://cdn.jsdelivr.net/gh/Barabama/FreeNodes@main/nodes/nodev2ray.yaml",
# L80
    "https://cdn.jsdelivr.net/gh/lanzm/MetaFetch@master/list.meta.yml",
# L82
]
# L84
KEEP_TYPES = ("hysteria2", "anytls", "trojan", "hysteria", "tuic")
# L86
CHECK_URL = "https://www.google.com/generate_204"
# L88
OUT = "fast.yaml"
# L90
API = "http://127.0.0.1:19090"
# L92
MIN_RATIO = 0.03        # 可用数/候选数 低于这个比例就删源
# L94
DISCOVER_EVERY = 12 * 3600   # 每隔多久去找一批新源（秒）
# L96
MIN_NEW_NODES = 5       # 新源至少要有几个保留类型节点才收
# L98
MAX_SOURCES = 40
# L100
STATE_FILE = "sources_state.json"
# L102
# 外网应用强制走代理（按包名匹配）
# L104
PROXY_APPS = [
# L106
    "com.dreamotion.roadtovalor",       # 勇猛之路：二战
# L108
    "com.dreamotion.empire",            # 勇猛之路：帝国
# L110
    "com.hotplaygames.gt",              # GamesToday
# L112
    "com.worldwar2.ww2.strategy.games", # Grand War : WW2
# L114
    "com.theonegames.gunshipbattle",    # GUNSHIP BATTLE
# L116
    "com.forgegames.warshipswarfare",   # Warships Mobile
# L118
    "com.android1939.kardsapk",         # KARDS
# L120
    "com.kardz.www",                    # Kardz
# L122
    "com.example.KARDSDIY",             # diykards
# L124
    "com.easytech.wc3",                 # World Conqueror 3
# L126
    "com.easytech.wc4",                 # World Conqueror 4
# L128
    "com.easytech.wc4.android",         # 世界征服者4
# L130
    "com.easytechsg.wc4",               # 世4 终夜改版
# L132
    "com.easytech.wc5743",              # World Massage
# L134
    "com.beta.wc5",                     # 世4 1.30 贝塔
# L136
    "com.easytech.iron",                # 钢铁命令
# L138
    "top.easytech.app1346",             # 模组分享站
# L140
    "dev.imranr.obtainium.fdroid",      # Obtainium
# L142
    "com.android.vending",              # Play 商店
# L144
    "com.google.android.play.games",    # Play 游戏
# L146
    "com.google.android.gms",           # microG
# L148
    "com.openai.chatgpt",
# L150
    "com.google.android.apps.bard",     # Gemini
# L152
    "ai.x.grok",                        # Grok
# L154
    "com.google.android.googlequicksearchbox",
# L156
    "jp.pxv.android",                   # pixiv
# L158
    "org.eu.cocomi.pxvek",              # Pixiv Viewer
# L160
    "com.xjs.ehviewer",                 # EhViewer
# L162
    "com.github.android",
# L164
]
# L166
CFG_HEAD = {
# L168
    "mixed-port": 17890,
# L170
    "allow-lan": False,
# L172
    "mode": "direct",
# L174
    "log-level": "error",
# L176
    "ipv6": False,
# L178
    "external-controller": "127.0.0.1:19090",
# L180
    "dns": {"enable": False},
# L182
    "rules": ["MATCH,DIRECT"],
# L184
}
# L186

# L188
NODE_SRC = {}   # 节点名 → 来源 url
# L190
SRC_CAND = {}   # 来源 url → 候选节点数
# L192

# L194

# L196
def fetch(url: str) -> str:
# L198
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
# L200
    with urllib.request.urlopen(req, timeout=45) as r:
# L202
        return r.read().decode("utf-8", "ignore")
# L204

# L206

# L208
def fetch_one(url: str):
# L210
    try:
# L212
        data = yaml.safe_load(fetch(url)) or {}
# L214
    except Exception as e:
# L216
        print(f"跳过 {url}: {e}", file=sys.stderr)
# L218
        return None
# L220
    if not isinstance(data, dict):
# L222
        print(f"跳过 {url}: 不是 Clash 配置", file=sys.stderr)
# L224
        return None
# L226
    return data
# L228

# L230

# L232
def collect() -> list:
# L234
    from concurrent.futures import ThreadPoolExecutor
# L236
    seen, nodes = set(), []
# L238
    with ThreadPoolExecutor(max_workers=16) as ex:
# L240
        datas = list(ex.map(fetch_one, SOURCES))
# L242
    print(f"源抓取完成：{sum(1 for d in datas if d)} / {len(SOURCES)}")
# L244
    NODE_SRC.clear()
# L246
    SRC_CAND.clear()
# L248
    for url, data in zip(SOURCES, datas):
# L250
        if not data:
# L252
            SRC_CAND[url] = 0
# L254
            continue
# L256
        c = 0
# L258
        for p in data.get("proxies") or []:
# L260
            if not isinstance(p, dict) or p.get("type") not in KEEP_TYPES:
# L262
                continue
# L264
            name = p.get("name")
# L266
            if not name or name in seen:
# L268
                continue
# L270
            seen.add(name)
# L272
            nodes.append(p)
# L274
            NODE_SRC[name] = url
# L276
            c += 1
# L278
        SRC_CAND[url] = c
# L280
    return nodes
# L282

# L284

# L286
def ensure_mihomo() -> str:
# L288
    path = shutil.which("mihomo") or "./mihomo"
# L290
    if os.path.exists(path):
# L292
        return path
# L294
    import platform
# L296
    arch = "arm64" if platform.machine() in ("aarch64", "arm64") else "amd64"
# L298
    url = ("https://github.com/MetaCubeX/mihomo/releases/download/"
# L300
           f"v1.19.34/mihomo-linux-{arch}-v1.19.34.gz")
# L302
    print("下载 mihomo 内核…")
# L304
    with urllib.request.urlopen(url, timeout=180) as r, open("mihomo.gz", "wb") as f:
# L306
        shutil.copyfileobj(r, f)
# L308
    os.system("gunzip -f mihomo.gz && chmod +x mihomo")
# L310
    return "./mihomo"
# L312

# L314

# L316
def tcp_alive(node: dict, timeout: float = 1.2) -> bool:
# L318
    import socket
# L320
    host, port = node.get("server"), int(node.get("port") or 0)
# L322
    if not host or not port:
# L324
        return False
# L326
    try:
# L328
        with socket.create_connection((host, port), timeout=timeout):
# L330
            return True
# L332
    except Exception:
# L334
        return False
# L336

# L338

# L340
def prefilter(nodes: list) -> list:
# L342
    from concurrent.futures import ThreadPoolExecutor
# L344
    with ThreadPoolExecutor(max_workers=80) as ex:
# L346
        flags = list(ex.map(tcp_alive, nodes))
# L348
    alive = [n for n, f in zip(nodes, flags) if f]
# L350
    print(f"TCP 粗筛：{len(alive)} / {len(nodes)} 端口可达")
# L352
    return alive
# L354

# L356

# L358
probe_pairs = []
# L360
delays = {}
# L362

# L364

# L366
def probe(nodes: list) -> list:
# L368
    """启动 mihomo，逐个测节点到 Google 的延迟，返回通过的节点。"""
# L370
    binary = ensure_mihomo()
# L372
    cfg = dict(CFG_HEAD)
# L374
    cfg["proxies"] = nodes
# L376
    workdir = tempfile.mkdtemp()
# L378
    cfg_path = os.path.join(workdir, "probe.yaml")
# L380
    with open(cfg_path, "w", encoding="utf-8") as f:
# L382
        yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
# L384

# L386
    proc = subprocess.Popen([binary, "-d", workdir, "-f", cfg_path],
# L388
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
# L390

# L392
    # 等 API 就绪
# L394
    for _ in range(30):
# L396
        try:
# L398
            urllib.request.urlopen(API + "/version", timeout=2).read()
# L400
            break
# L402
        except Exception:
# L404
            time.sleep(1)
# L406

# L408
    def check(p):
# L410
        name = urllib.parse.quote(p["name"], safe="")
# L412
        url = f"{API}/proxies/{name}/delay?timeout=1800&url={urllib.parse.quote(CHECK_URL, safe='')}"
# L414
        try:
# L416
            body = json.loads(urllib.request.urlopen(url, timeout=8).read())
# L418
            d = body.get("delay", 0)
# L420
            return (d, p) if d > 0 else None
# L422
        except Exception:
# L424
            return None
# L426

# L428
    from concurrent.futures import ThreadPoolExecutor
# L430
    with ThreadPoolExecutor(max_workers=32) as ex:
# L432
        got = [r for r in ex.map(check, nodes) if r]
# L434
    got.sort(key=lambda x: x[0])                 # 按延迟升序
# L436
    print(f"Google 实测：{len(got)} / {len(nodes)} 可用")
# L438
    global delays, probe_pairs
# L440
    probe_pairs = got
# L442
    delays = {p["name"]: d for d, p in got}
# L444
    ok = [p for _, p in got]
# L446

# L448
    proc.terminate()
# L450
    try:
# L452
        proc.wait(timeout=10)
# L454
    except Exception:
# L456
        proc.kill()
# L458
    return ok
# L460

# L462

# L464
def write(nodes: list) -> None:
# L466
    from collections import defaultdict
# L468
    names = [n["name"] for n in nodes]
# L470
    by_type = defaultdict(list)
# L472
    for n in nodes:
# L474
        by_type[n["type"]].append(n["name"])
# L476

# L478
    groups = []
# L480
    proto_group_names = []
# L482
    for t, lst in by_type.items():
# L484
        gname = f"自动-{t}"
# L486
        groups.append({"name": gname, "type": "url-test", "url": CHECK_URL,
# L488
                       "interval": 900, "tolerance": 175, "timeout": 3000, "lazy": True, "proxies": lst})
# L490
        proto_group_names.append(gname)
# L492
    groups.append({"name": "故障转移", "type": "fallback", "url": CHECK_URL,
# L494
                   "interval": 180, "timeout": 3000, "proxies": names})
# L496
    groups.append({"name": "手动", "type": "select",
# L498
                   "proxies": proto_group_names + ["故障转移"] + names})
# L500
    head = dict(CFG_HEAD)
# L502
    head.pop("external-controller", None)
# L504
    cfg = {
# L506
        "mixed-port": 7890,
# L508
        "allow-lan": False,
# L510
        "mode": "rule",
# L512
        "log-level": "warning",
# L514
        "ipv6": False,
# L516
        "unified-delay": True,
# L518
        "tcp-concurrent": True,
# L520
        "keep-alive-idle": 600,
# L522
        "keep-alive-interval": 15,
# L524
        "find-process-mode": "strict",
# L526
        "dns": {
# L528
            "cache-algorithm": "arc",
# L530
            "enable": True,
# L532
            "listen": "0.0.0.0:1053",
# L534
            "ipv6": False,
# L536
            "enhanced-mode": "redir-host",
# L538
            "default-nameserver": ["223.5.5.5", "119.29.29.29"],
# L540
            "nameserver": ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"],
# L542
            "proxy-server-nameserver": ["https://dns.alidns.com/dns-query"],
# L544
            "nameserver-policy": {
# L546
                "geosite:cn,private": ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"],
# L548
                "geosite:geolocation-!cn": ["https://9.9.9.9/dns-query#手动", "https://9.9.9.10/dns-query#手动", "https://208.67.222.222/dns-query#手动", "https://94.140.14.14/dns-query#手动", "https://94.140.15.15/dns-query#手动"],
# L550
                "github.com,githubusercontent.com,githubassets.com,github.io": ["https://9.9.9.9/dns-query#手动", "https://9.9.9.10/dns-query#手动", "https://208.67.222.222/dns-query#手动", "https://94.140.14.14/dns-query#手动", "https://94.140.15.15/dns-query#手动"],
# L552
            },
# L554
        },
# L556
        "proxies": nodes,
# L558
        "proxy-groups": groups,
# L560
        "rules": [
# L562
            "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
# L564
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
# L566
            *[f"PROCESS-NAME,{p},手动" for p in PROXY_APPS],
# L568
            "DOMAIN-SUFFIX,gvt1.com,手动",
# L570
            "DOMAIN-SUFFIX,gvt2.com,手动",
# L572
            "DOMAIN-SUFFIX,googleusercontent.com,手动",
# L574
            "DOMAIN-SUFFIX,ggpht.com,手动",
# L576
            "DOMAIN-SUFFIX,openai.com,手动",
# L578
            "DOMAIN-SUFFIX,chatgpt.com,手动",
# L580
            "DOMAIN-SUFFIX,cn,DIRECT",
# L582
            "DOMAIN-KEYWORD,google,手动",
# L584
            "GEOIP,CN,DIRECT",
# L586
            "MATCH,手动",
# L588
        ],
# L590
    }
# L592
    with open(OUT, "w", encoding="utf-8") as f:
# L594
        yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
# L596

# L598

# L600
def write_sources_file(urls: list) -> None:
# L602
    """把 SOURCES 写回 build.py 自己。"""
# L604
    import re
# L606
    try:
# L608
        path = os.path.abspath(__file__)
# L610
        s = open(path, encoding="utf-8").read()
# L612
        block = "SOURCES = [\n" + "".join(f'    "{u}",\n' for u in urls) + "]"
# L614
        s2 = re.sub(r'SOURCES\s*=\s*\[.*?\]', block, s, count=1, flags=re.S)
# L616
        if s2 != s:
# L618
            open(path, "w", encoding="utf-8").write(s2)
# L620
            print(f"已写回 build.py：SOURCES {len(urls)} 条")
# L622
    except Exception as e:
# L624
        print(f"写回 build.py 失败: {e}", file=sys.stderr)
# L626

# L628

# L630
def load_state() -> dict:
# L632
    try:
# L634
        return json.load(open(STATE_FILE, encoding="utf-8"))
# L636
    except Exception:
# L638
        return {}
# L640

# L642

# L644
def save_state(st: dict) -> None:
# L646
    try:
# L648
        json.dump(st, open(STATE_FILE, "w", encoding="utf-8"))
# L650
    except Exception:
# L652
        pass
# L654

# L656

# L658
def rotate_sources() -> None:
# L660
    """按本轮实测结果删源：0 可用、或 可用/候选 < MIN_RATIO 的删掉。"""
# L662
    from collections import defaultdict
# L664
    okc = defaultdict(int)
# L666
    for _, p in probe_pairs:
# L668
        okc[NODE_SRC.get(p["name"], "")] += 1
# L670
    kept = []
# L672
    for u in SOURCES:
# L674
        c = SRC_CAND.get(u, 0)
# L676
        o = okc.get(u, 0)
# L678
        if c == 0:
# L680
            print(f"删源(抓不到/无保留类型节点): {u}")
# L682
            continue
# L684
        if o == 0:
# L686
            print(f"删源(0 可用): {u}")
# L688
            continue
# L690
        if o / c < MIN_RATIO:
# L692
            print(f"删源(可用率 {o}/{c} = {o/c:.1%} < {MIN_RATIO:.0%}): {u}")
# L694
            continue
# L696
        kept.append(u)
# L698
    if len(kept) < 3:
# L700
        print("可保留的源太少，本轮不删源")
# L702
        return
# L704
    if kept != SOURCES:
# L706
        SOURCES[:] = kept
# L708
        write_sources_file(kept)
# L710

# L712

# L714
def _gh_json(url: str):
# L716
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0",
# L718
                                                "Accept": "application/vnd.github+json"})
# L720
    with urllib.request.urlopen(req, timeout=20) as r:
# L722
        return json.loads(r.read().decode("utf-8", "ignore"))
# L724

# L726

# L728
def _jsd_files(repo: str):
# L730
    for br in ("main", "master"):
# L732
        try:
# L734
            d = _gh_json(f"https://data.jsdelivr.com/v1/packages/gh/{repo}@{br}")
# L736
        except Exception:
# L738
            continue
# L740
        out = []
# L742

# L744
        def walk(ns, pre=""):
# L746
            for n in ns:
# L748
                if n.get("files"):
# L750
                    walk(n["files"], pre + n.get("name", "") + "/")
# L752
                elif n.get("name", "").endswith((".yaml", ".yml")):
# L754
                    out.append((br, pre + n["name"], n.get("size", 0)))
# L756
        walk(d.get("files", []))
# L758
        if out:
# L760
            return out
# L762
    return []
# L764

# L766

# L768
def _count_keep(url: str) -> int:
# L770
    try:
# L772
        data = yaml.safe_load(fetch(url)) or {}
# L774
    except Exception:
# L776
        return 0
# L778
    if not isinstance(data, dict):
# L780
        return 0
# L782
    return sum(1 for p in (data.get("proxies") or [])
# L784
               if isinstance(p, dict) and p.get("type") in KEEP_TYPES)
# L786

# L788

# L790
def discover_sources() -> None:
# L792
    """GitHub 搜最近更新的仓库 → 扫其 Clash yaml → 节点够多的加进 SOURCES。"""
# L794
    import datetime
# L796
    since = (datetime.datetime.utcnow() - datetime.timedelta(days=2)).strftime("%Y-%m-%d")
# L798
    repos = []
# L800
    for q in ("clash+nodes", "hysteria2", "anytls", "free+nodes", "clash+meta"):
# L802
        try:
# L804
            r = _gh_json(f"https://api.github.com/search/repositories?q={q}+pushed:%3E{since}&sort=updated&per_page=10")
# L806
            repos += [i["full_name"] for i in r.get("items", [])]
# L808
        except Exception as e:
# L810
            print(f"GitHub 搜索失败({q}): {e}", file=sys.stderr)
# L812
    repos = list(dict.fromkeys(repos))[:30]
# L814
    print(f"找新源：候选仓库 {len(repos)} 个")
# L816

# L818
    def scan(repo):
# L820
        fl = [f for f in _jsd_files(repo) if ".github" not in f[1]]
# L822
        if not fl:
# L824
            return None
# L826
        br, path, _ = max(fl, key=lambda x: x[2])
# L828
        url = f"https://cdn.jsdelivr.net/gh/{repo}@{br}/{path}"
# L830
        if url in SOURCES:
# L832
            return None
# L834
        n = _count_keep(url)
# L836
        return (n, url) if n >= MIN_NEW_NODES else None
# L838

# L840
    found = []
# L842
    from concurrent.futures import ThreadPoolExecutor
# L844
    with ThreadPoolExecutor(max_workers=8) as ex:
# L846
        for x in ex.map(scan, repos):
# L848
            if x:
# L850
                found.append(x)
# L852
    found.sort(reverse=True)
# L854
    added = 0
# L856
    for n, url in found:
# L858
        if len(SOURCES) >= MAX_SOURCES:
# L860
            break
# L862
        if url not in SOURCES:
# L864
            SOURCES.append(url)
# L866
            added += 1
# L868
            print(f"加新源 ({n} 节点): {url}")
# L870
    if added:
# L872
        write_sources_file(SOURCES)
# L874
    print(f"新源：加了 {added} 条")
# L876

# L878

# L880
def main() -> int:
# L882
    nodes = collect()
# L884
    print(f"候选节点 {len(nodes)} 个")
# L886
    if not nodes:
# L888
        return 1
# L890
    nodes = prefilter(nodes)
# L892
    if not nodes:
# L894
        return 1
# L896
    ok = probe(nodes)
# L898
    rotate_sources()
# L900
    st = load_state()
# L902
    if time.time() - st.get("last_discover", 0) > DISCOVER_EVERY:
# L904
        discover_sources()
# L906
        st["last_discover"] = time.time()
# L908
        save_state(st)
# L910
    # 按协议分组，每类按延迟取前 15 个
# L912
    from collections import defaultdict
# L914
    by_type = defaultdict(list)
# L916
    for _, p in probe_pairs:
# L918
        by_type[p["type"]].append(p)
# L920
    ok = []
# L922
    for t, lst in by_type.items():
# L924
        lst.sort(key=lambda x: delays[x["name"]])
# L926
        ok.extend(lst[:15])
# L928
    print("各协议保留：" + "，".join(f"{t} {min(len(l),15)}" for t, l in by_type.items()))
# L930
    if len(ok) < 3:
# L932
        print("可用节点太少，保留上一次的 fast.yaml", file=sys.stderr)
# L934
        return 1
# L936
    write(ok)
# L938
    print(f"已写出 {OUT}，节点 {len(ok)} 个")
# L940
    return 0
# L942

# L944

# L946
if __name__ == "__main__":
# L948
    sys.exit(main())
