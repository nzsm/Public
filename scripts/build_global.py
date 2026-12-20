#!/usr/bin/env python3
# 境外可用节点池：拉公开订阅 -> 用 mihomo 内核逐个真测速 -> 输出两份订阅（两份都只有「自动」+「出口」两组）
import os, sys, json, time, random, subprocess, tempfile, threading, urllib.request, urllib.parse, socket
import yaml

OUT = os.environ.get("OUT_DIR", "out")
MIHOMO = os.environ.get("MIHOMO_BIN", "./.work/mihomo")
SUBS = [
    "https://gh-proxy.com/https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/clash.yml",
    "https://gh-proxy.com/https://raw.githubusercontent.com/ripaojiedian/freenode/main/clash",
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/clash.yml",
    "https://raw.githubusercontent.com/ripaojiedian/freenode/main/clash",
]
KEEP_TYPES = {"ss", "vmess", "vless", "trojan", "hysteria", "hysteria2", "tuic", "http", "socks5"}
TEST_URL = "https://www.gstatic.com/generate_204"
PORT = 19099

def log(*a):
    print(*a, flush=True)

def fetch():
    nodes, seen = [], set()
    for u in SUBS:
        try:
            req = urllib.request.Request(u, headers={"User-Agent": "clash-verge/1.7"})
            txt = urllib.request.urlopen(req, timeout=45).read().decode("utf-8", "ignore")
            d = yaml.safe_load(txt) or {}
            ps = d.get("proxies") or []
            got = 0
            for p in ps:
                if not isinstance(p, dict) or p.get("type") not in KEEP_TYPES:
                    continue
                k = (str(p.get("server")), int(p.get("port") or 0), p.get("type"))
                if k in seen:
                    continue
                seen.add(k); nodes.append(p); got += 1
            log(f"  {u.split('/')[2]:22s} {len(ps):4d} 个 → 收 {got}")
        except Exception as e:
            log(f"  {u[:60]} 拉取失败 {type(e).__name__}")
    return nodes

def name_all(nodes):
    out = []
    for i, p in enumerate(nodes):
        q = dict(p); q["name"] = f"G{i:03d}"
        out.append(q)
    return out

def wait_api(sec=25):
    for _ in range(sec * 4):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{PORT}/version", timeout=2).read()
            return True
        except Exception:
            time.sleep(0.25)
    return False

def main():
    os.makedirs(OUT, exist_ok=True)
    log("[1/4] 拉订阅")
    base = fetch()
    log(f"  合计 {len(base)} 个可用类型节点")
    if not base:
        log("没有节点，退出"); return 1
    nodes = name_all(base)
    # 内核测速用的临时配置：所有节点 + 一个 select，规则随便
    cfg = {"mixed-port": 17899, "allow-lan": False, "mode": "global", "log-level": "silent",
           "external-controller": f"127.0.0.1:{PORT}", "ipv6": False,
           "dns": {"enable": True, "nameserver": ["223.5.5.5", "1.1.1.1"]},
           "proxies": nodes,
           "proxy-groups": [{"name": "SEL", "type": "select", "proxies": [p["name"] for p in nodes] + ["DIRECT"]}],
           "rules": ["MATCH,SEL"]}
    d = tempfile.mkdtemp(prefix="gm_")
    open(os.path.join(d, "config.yaml"), "w").write(yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False))
    log(f"[2/4] 启动内核测速（{len(nodes)} 个）")
    proc = subprocess.Popen([MIHOMO, "-d", d, "-f", os.path.join(d, "config.yaml")],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not wait_api():
            log("内核 API 没起来"); return 1
        alive, lock = [], threading.Lock()
        idx = [0]
        def worker():
            while True:
                with lock:
                    if idx[0] >= len(nodes): return
                    p = nodes[idx[0]]; idx[0] += 1
                q = urllib.parse.quote(p["name"], safe="")
                u = f"http://127.0.0.1:{PORT}/proxies/{q}/delay?timeout=5000&url=" + urllib.parse.quote(TEST_URL, safe="")
                try:
                    r = json.load(urllib.request.urlopen(u, timeout=9))
                    if r.get("delay", 0) > 0:
                        with lock: alive.append((r["delay"], p))
                except Exception:
                    pass
        ts = [threading.Thread(target=worker) for _ in range(24)]
        [t.start() for t in ts]; [t.join() for t in ts]
        log(f"  真测通 {len(alive)} / {len(nodes)}")
        alive.sort(key=lambda x: x[0])
        keep = alive[:80]
        log(f"[3/4] 保留最快 {len(keep)} 个")
        out = []
        for delay, p in keep:
            q = dict(p); q["name"] = f'{p.get("type")}-{p.get("server")}-{p.get("port")}'
            out.append(q)
        # 去重名字
        seen = set(); uniq = []
        for q in out:
            n = q["name"]; i = 2
            while n in seen:
                n = f'{q["name"]}#{i}'; i += 1
            q["name"] = n; seen.add(n); uniq.append(q)
        doc = {
            "mixed-port": 7890, "allow-lan": False, "mode": "rule", "log-level": "warning", "ipv6": False,
            "dns": {"enable": True, "ipv6": False, "nameserver": ["223.5.5.5", "119.29.29.29"]},
            "proxies": uniq,
            "proxy-groups": [
                {"name": "自动", "type": "url-test", "url": TEST_URL, "interval": 300,
                 "tolerance": 100, "lazy": True, "proxies": [q["name"] for q in uniq]},
                {"name": "出口", "type": "select", "proxies": ["自动", "DIRECT"]},
            ],
            "rules": ["MATCH,自动"],
        }
        open(os.path.join(OUT, "global.yaml"), "w", encoding="utf-8").write(
            "# 境外可用节点池 · 内核实测筛选 · 每次运行自动换\n" + yaml.safe_dump(doc, allow_unicode=True, sort_keys=False))
        st = {"generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "tested": len(nodes), "alive": len(alive), "kept": len(uniq),
              "by_type": {}}
        for q in uniq: st["by_type"][q["type"]] = st["by_type"].get(q["type"], 0) + 1
        json.dump(st, open(os.path.join(OUT, "global-stats.json"), "w"), ensure_ascii=False, indent=1)
        log("[4/4] 已写 out/global.yaml", json.dumps(st, ensure_ascii=False))
        return 0
    finally:
        proc.terminate()

if __name__ == "__main__":
    sys.exit(main())
