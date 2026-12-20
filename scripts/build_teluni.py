#!/usr/bin/env python3
"""只保留「电信 + 联通」出口的国内代理池，输出成用户熟悉的 IP 直列格式（proxies 内联 IP:端口）。
移动/其他运营商一律剔除；出口必须是电信或联通，且 https 真通。
"""
import os, sys, time, json, ipaddress, concurrent.futures as cf
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build_https as bh

OUT = os.environ.get("OUT_DIR", "out")
LIMIT = int(os.environ.get("LIMIT", "0"))
NETS = []
CIDR_SRC = [
    ("https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/chinanet.txt", "电信"),
    ("https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/unicom.txt", "联通"),
]

def load_nets():
    nets = []
    for u, isp in CIDR_SRC:
        txt = bh.http_get(u) or ""
        n = 0
        for line in txt.split("\n"):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                nets.append((ipaddress.ip_network(line, strict=False), isp)); n += 1
            except Exception:
                pass
        print(f"  {isp} 段 {n}", flush=True)
    return nets

def which(nets, ip):
    try:
        a = ipaddress.ip_address(ip)
    except Exception:
        return None
    for net, isp in nets:
        if a in net:
            return isp
    return None

def main():
    os.makedirs(OUT, exist_ok=True)
    t0 = time.time()
    print("[1/4] 拉源", flush=True)
    texts = [bh.http_get(u) for u in bh.SRC]
    print(f"  {sum(len(t) for t in texts)//1024} KB", flush=True)
    print("[2/4] 只留电信/联通网段", flush=True)
    nets = load_nets()
    cand = bh.candidates(texts)
    jobs, seen = [], set()
    for ip, ports in cand.items():
        isp = which(nets, ip)
        if isp:
            for p in ports:
                if (ip, p) not in seen:
                    seen.add((ip, p)); jobs.append((ip, p, isp))
    if LIMIT:
        jobs = jobs[:LIMIT]
    print(f"  电信/联通候选 {len(jobs)} 个 ip:port", flush=True)
    print("[3/4] 并发验活（443 握手 + https 回显 + 出口归属）", flush=True)
    local_ip = (bh.http_get(f"https://{bh.ECHO_HOST}", 20) or "").strip()
    got = []
    with cf.ThreadPoolExecutor(max_workers=bh.CONC) as ex:
        futs = {ex.submit(bh.probe, (ip, p)): isp for ip, p, isp in jobs}
        i = 0
        for f in cf.as_completed(futs):
            i += 1
            isp_hint = futs[f]
            try:
                r = f.result()
            except Exception:
                r = None
            if r:
                if r["exit"] == local_ip:
                    continue
                real = bh.annotate([r])
                if not real:
                    continue
                r = real[0]
                if r.get("isp") not in ("电信", "联通"):     # 出口必须是电信/联通
                    continue
                passed = 0
                for host in bh.VERIFY_HOSTS:
                    if bh.domain_ok(r, host):
                        passed += 1
                if passed == 0 and r["type"] != "socks5":
                    continue                                  # http 假节点一律不要
                r["passed"] = passed
                r["tier"] = "A" if passed >= 2 else "B"
                got.append(r)
                print(f"  ✓ {r['isp']} {r['type']:<6} {r['server']}:{r['port']} → 出口 {r['exit']} 域名 {passed}/3", flush=True)
            if i % 1000 == 0:
                print(f"  …{i}/{len(jobs)} 命中 {len(got)}", flush=True)
    print(f"[4/4] 可用 {len(got)} 个，用时 {int(time.time()-t0)}s", flush=True)
    write(got, int(time.time() - t0), len(jobs))
    return 0

def write(nodes, secs, tested):
    order = {"电信": 0, "联通": 1}
    nodes.sort(key=lambda x: (x.get("tier") != "A", order.get(x.get("isp"), 9), -x.get("passed", 0), x["exit"]))
    L = []
    L.append("# ============================================================")
    L.append("# 国内出口 · 电信+联通专用池（移动及其他运营商全部剔除）")
    L.append("# 自动更新：GitHub Actions 每 3 小时重跑一次，只留真能走 https 的")
    L.append(f"# 生成时间 {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime())}，本轮测 {tested} 个，存活 {len(nodes)} 个")
    L.append("# 用法：导入 → 「出口」选「国内自动」")
    L.append("# ============================================================")
    L.append("")
    L.append("mixed-port: 7890")
    L.append("allow-lan: false")
    L.append("mode: rule")
    L.append("log-level: warning")
    L.append("ipv6: false")
    L.append("")
    L.append("dns:")
    L.append("  enable: true")
    L.append("  ipv6: false")
    L.append("  nameserver:")
    L.append("    - 223.5.5.5")
    L.append("    - 119.29.29.29")
    L.append("  fallback:")
    L.append("    - 223.6.6.6")
    L.append("")
    if not nodes:
        L.append("proxies: []")
        L.append("")
        L.append("proxy-groups:")
        L.append('  - name: "国内自动"')
        L.append("    type: url-test")
        L.append('    url: "https://www.baidu.com/"')
        L.append("    interval: 300")
        L.append("    tolerance: 100")
        L.append("    proxies: []")
        L.append("")
        L.append('  - name: "出口"')
        L.append("    type: select")
        L.append("    proxies:")
        L.append("      - 国内自动")
        L.append("      - DIRECT")
        L.append("")
        L.append("rules:")
        L.append("  - MATCH,出口")
        open(os.path.join(OUT, "teluni.yaml"), "w", encoding="utf-8").write("\n".join(L) + "\n")
        json.dump({"generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "total": 0,
                   "tested": tested, "seconds": secs}, open(os.path.join(OUT, "teluni-stats.json"), "w"), ensure_ascii=False)
        return
    names = []
    L.append("proxies:")
    for n in nodes:
        nm = f'{n["isp"]}-{n["server"]}'
        names.append(nm)
        L.append(f'  - name: "{nm}"')
        L.append(f'    type: {n["type"]}')
        L.append(f'    server: {n["server"]}')
        L.append(f'    port: {n["port"]}')
        L.append("    udp: true")
        if n["type"] == "http":
            L.append("    skip-cert-verify: true")
    L.append("")
    L.append("proxy-groups:")
    L.append('  - name: "国内自动"')
    L.append("    type: url-test")
    L.append('    url: "https://www.baidu.com/"')
    L.append("    interval: 300")
    L.append("    tolerance: 100")
    L.append("    proxies:")
    for nm in names:
        L.append(f'      - "{nm}"')
    L.append("")
    L.append('  - name: "出口"')
    L.append("    type: select")
    L.append("    proxies:")
    L.append('      - "国内自动"')
    for nm in names:
        L.append(f'      - "{nm}"')
    L.append("      - DIRECT")
    L.append("")
    L.append("rules:")
    L.append("  - MATCH,出口")
    open(os.path.join(OUT, "teluni.yaml"), "w", encoding="utf-8").write("\n".join(L) + "\n")
    st = {"generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "total": len(nodes),
          "tested": tested, "seconds": secs,
          "by_isp": {}, "exits": [n["exit"] for n in nodes], "tier_a": sum(1 for n in nodes if n["tier"] == "A")}
    for n in nodes:
        st["by_isp"][n["isp"]] = st["by_isp"].get(n["isp"], 0) + 1
    json.dump(st, open(os.path.join(OUT, "teluni-stats.json"), "w"), ensure_ascii=False, indent=1)
    print("  已写 out/teluni.yaml", json.dumps(st, ensure_ascii=False)[:200], flush=True)

if __name__ == "__main__":
    sys.exit(main())
