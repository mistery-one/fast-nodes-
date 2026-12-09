#!/usr/bin/env python3
"""抓取多个免费订阅源，按协议筛出 hysteria2/anytls/hysteria/tuic，
生成一份完整的 Clash 配置 fast.yaml。由 GitHub Actions 定时执行。"""
import re
import sys
import urllib.request

import yaml

SOURCES = [
    "https://cdn.jsdelivr.net/gh/Barabama/FreeNodes@main/nodes/clashmeta.yaml",
    "https://cdn.jsdelivr.net/gh/ermaozi/get_subscribe@main/subscribe/clash.yml",
    "https://cdn.jsdelivr.net/gh/anaer/Sub@main/clash.yaml",
]
KEEP_TYPES = ("hysteria2", "anytls", "hysteria", "tuic")
OUT = "fast.yaml"


def fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=45) as r:
        return r.read().decode("utf-8", "ignore")


def main() -> int:
    seen, nodes = set(), []
    for url in SOURCES:
        try:
            data = yaml.safe_load(fetch(url)) or {}
        except Exception as e:                      # 某个源挂了不影响其它源
            print(f"跳过 {url}: {e}", file=sys.stderr)
            continue
        for p in data.get("proxies") or []:
            if p.get("type") not in KEEP_TYPES:
                continue
            name = p.get("name")
            if not name or name in seen:
                continue
            seen.add(name)
            nodes.append(p)

    if not nodes:
        print("没有抓到任何节点，放弃本次更新", file=sys.stderr)
        return 1

    names = [n["name"] for n in nodes]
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
            "nameserver": [
                "https://dns.alidns.com/dns-query",
                "https://doh.pub/dns-query",
            ],
            "proxy-server-nameserver": ["https://dns.alidns.com/dns-query"],
            "nameserver-policy": {
                "geosite:cn": [
                    "https://dns.alidns.com/dns-query",
                    "https://doh.pub/dns-query",
                ],
                "geosite:geolocation-!cn": [
                    "https://1.1.1.1/dns-query#自动选择",
                    "https://dns.google/dns-query#自动选择",
                ],
            },
        },
        "proxies": nodes,
        "proxy-groups": [
            {
                "name": "自动选择",
                "type": "url-test",
                "url": "https://www.gstatic.com/generate_204",
                "interval": 300,
                "tolerance": 80,
                "proxies": names,
            },
            {
                "name": "故障转移",
                "type": "fallback",
                "url": "https://www.gstatic.com/generate_204",
                "interval": 180,
                "proxies": names,
            },
            {"name": "手动", "type": "select", "proxies": ["自动选择", "故障转移"] + names},
        ],
        "rules": [
            "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
            "DOMAIN-SUFFIX,cn,DIRECT",
            "GEOIP,CN,DIRECT",
            "MATCH,手动",
        ],
    }
    with open(OUT, "w", encoding="utf-8") as f:
        yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
    print(f"生成 {OUT}，节点 {len(nodes)} 个")
    return 0


if __name__ == "__main__":
    sys.exit(main())
