```python
# ... existing code ...
import subprocess
import sys
import tempfile
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request
import yaml

# ... existing code ...
MAX_PER_SOURCE_SOFT = 10
MIN_TOTAL_VALID_NODES = 10
MIN_CONTRIBUTING_SOURCES = 2
MAX_AVG_DELAY_MS = 1000
SPEED_TEST_TOP_N = 60
SPEED_TEST_TIMEOUT_S = 7.0
MIN_SPEED_KBPS = 500.0
SPEED_SCORE_WEIGHT = 0.70
DELAY_SCORE_WEIGHT = 0.30
ENABLE_PUSH_TRIGGER = True
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"

# ... existing code ...
NODE_SRC: dict[str, str] = {}
SRC_CAND: dict[str, int] = {}
probe_pairs: list[tuple[float, dict[str, Any]]] = []
delays: dict[str, float] = {}
speeds_kbps: dict[str, float] = {}
node_scores: dict[str, float] = {}

_JSD_RE = re.compile(r"^https?://cdn\.jsdelivr\.net/gh/([^/]+/[^/@]+)@([^/]+)/(.+)$")
# ... existing code ...
def mirror_urls(url: str) -> list[str]:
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
# ... existing code ...
def fetch_one(url: str) -> dict[str, Any] | None:
    last_err: Exception | None = None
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


def normalize_node(p: Any) -> dict[str, Any] | None:
    if not isinstance(p, dict):
        return None
    ptype = str(p.get("type") or "").strip().lower()
# ... existing code ...
def build_effective_sources(st: dict[str, Any]) -> list[str]:
    now = time.time()
    retired = st.get("retired_sources") or {}
    active = st.get("active_sources") or []
    probation = st.get("probation_sources") or {}
    seed_keys = {canonical_source_key(u) for u in SEED_SOURCES}

    due_probation = [u for u, exp in probation.items() if exp <= now]
    merged: list[str] = []
    seen_keys: set[str] = set()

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


def collect(sources: list[str]) -> list[dict[str, Any]]:
    with ThreadPoolExecutor(max_workers=20) as ex:
        datas = list(ex.map(fetch_one, sources))
    ok_cnt = sum(1 for d in datas if d)
# ... existing code ...
def _gh_json(url: str) -> Any:
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/vnd.github+json",
    }
# ... existing code ...
def prefilter(nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    with ThreadPoolExecutor(max_workers=100) as ex:
        flags = list(ex.map(tcp_alive, nodes))
    alive = [n for n, f in zip(nodes, flags) if f]
# ... existing code ...
def _query_delay(api_base: str, node_name: str, check_url: str, timeout_ms: int = 2000) -> int | None:
    encoded = urllib.parse.quote(node_name, safe="")
    encoded_url = urllib.parse.quote(check_url, safe="")
    url = f"{api_base}/proxies/{encoded}/delay?timeout={timeout_ms}&url={encoded_url}"
# ... existing code ...
def _select_speed_test_pairs(
    speed_candidates: list[tuple[float, dict[str, Any]]],
    measured_speeds: dict[str, float],
) -> list[tuple[float, dict[str, Any]]]:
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


def probe(nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    global delays, probe_pairs, speeds_kbps, node_scores
    speeds_kbps = {}
    node_scores = {}

# ... existing code ...
        fast_verified = _select_speed_test_pairs(speed_candidates, speeds_kbps)
        max_speed = max((speeds_kbps.get(n["name"], 0.0) for _, n in fast_verified), default=0.0)
        for d, node in combined:
            name = node["name"]
            sp = speeds_kbps.get(name, 0.0)
            node_scores[name] = _compute_node_score(d, sp, max_speed if max_speed > 0 else MIN_SPEED_KBPS)

        fast_verified.sort(
            key=lambda x: (-node_scores.get(x[1]["name"], 0.0), -speeds_kbps.get(x[1]["name"], 0.0), x[0])
        )
        if len(fast_verified) >= MIN_TOTAL_VALID_NODES:
            final_pairs = fast_verified
        else:
            fast_names = {n["name"] for _, n in fast_verified}
            fallback_tail = [(d, n) for d, n in combined if n["name"] not in fast_names]
            final_pairs = fast_verified + fallback_tail

        probe_pairs = final_pairs
        delays = {n["name"]: d for d, n in final_pairs}
        top_speed = max(speeds_kbps.values(), default=0.0)
        print(
            f"实测完成：Stage1 通过 {len(stage1_res)}，Stage2 复测稳健 {len(rechecked)}，"
            f"Stage3 带宽达标(>= {MIN_SPEED_KBPS}KB/s) {len(fast_verified)}（剔除慢节点 {slow_dropped}，最高 {top_speed}KB/s）"
        )
        return [n for _, n in final_pairs]
# ... existing code ...
def update_source_governance(st: dict[str, Any], sources: list[str]) -> int:
    now = time.time()
    okc: dict[str, int] = defaultdict(int)
    for _, node in probe_pairs:
        okc[NODE_SRC.get(node["name"], "")] += 1

# ... existing code ...
def _jsd_files(repo: str) -> list[tuple[str, str, int]]:
    for br in ("main", "master"):
        try:
            d = _gh_json(f"https://data.jsdelivr.com/v1/packages/gh/{repo}@{br}")
        except Exception:
            continue
        out: list[tuple[str, str, int]] = []

        def walk(ns: list[dict[str, Any]], pre: str = "") -> None:
            for n in ns:
                if n.get("files"):
                    walk(n["files"], pre + n.get("name", "") + "/")
                elif n.get("name", "").endswith((".yaml", ".yml")):
                    out.append((br, pre + n["name"], n.get("size") or 0))

        walk(d.get("files", []))
# ... existing code ...
def select_final_nodes() -> list[dict[str, Any]]:
    def rank_key(item: tuple[float, dict[str, Any]]) -> tuple[float, float, float]:
        d, node = item
        name = node["name"]
        return (-node_scores.get(name, 0.0), -speeds_kbps.get(name, 0.0), d)

    by_type: dict[str, list[tuple[float, dict[str, Any]]]] = defaultdict(list)
    for d, node in probe_pairs:
        by_type[node["type"]].append((d, node))

# ... existing code ...
def write(nodes: list[dict[str, Any]]) -> None:
    names = [n["name"] for n in nodes]
    by_type: dict[str, list[str]] = defaultdict(list)
    for n in nodes:
        by_type[n["type"]].append(n["name"])

    groups: list[dict[str, Any]] = []
    if names:
        groups.append(
            {
                "name": "自动-综合最快",
                "type": "url-test",
                "url": CHECK_URL,
                "interval": 150,
                "tolerance": 80,
                "timeout": 2000,
                "lazy": False,
                "proxies": names[:15],
            }
        )

    proto_group_names: list[str] = []
    for t, lst in by_type.items():
        gname = f"自动-{t}"
        groups.append(
# ... existing code ...
    groups.append(
        {
            "name": "手动",
            "type": "select",
            "proxies": ["DIRECT", "REJECT", "自动-综合最快"] + proto_group_names + ["故障转移"] + names,
        }
    )

    overseas_dns = [
# ... existing code ...
def write_report(
    sources_count: int,
    candidates_count: int,
    final_nodes: list[dict[str, Any]],
    st: dict[str, Any],
) -> None:
    by_type: dict[str, int] = defaultdict(int)
    by_type_speeds: dict[str, list[float]] = defaultdict(list)
    contributing_sources: set[str] = set()
    final_speeds: list[float] = []
    for n in final_nodes:
        ptype = n["type"]
        by_type[ptype] += 1
        src = NODE_SRC.get(n["name"], "")
        if src:
            contributing_sources.add(src)
        sp = speeds_kbps.get(n["name"])
        if sp:
            final_speeds.append(sp)
            by_type_speeds[ptype].append(sp)

    protocol_metrics = {
        t: {
            "count": by_type[t],
            "avg_speed_kbps": round(sum(by_type_speeds[t]) / len(by_type_speeds[t]), 1)
            if by_type_speeds[t]
            else 0.0,
            "max_speed_kbps": round(max(by_type_speeds[t]), 1) if by_type_speeds[t] else 0.0,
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
        "speed_verified_nodes": len(final_speeds),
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
# ... existing code ...
```
