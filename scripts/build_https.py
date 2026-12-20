#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
第二条流水线：只产「真能走 https(443)」且出口在中国境内的节点。

和 build.py 的区别：
  build.py       —— 主要以 80 端口验活，节点多但大量不支持 443
  build_https.py —— 必须通过 SSL 握手 + 用 https 回显出口 IP + 出口在 CN 段
                    产出的 out/https.yaml 里没有 DST-PORT,443,DIRECT，
                    抖音/淘宝/腾讯/360/百度/豆包的 https 真的会走这些节点

只用标准库，GitHub Actions 零依赖。
环境变量：CONCURRENCY(默认 200) TIMEOUT(默认 6) LIMIT(默认 0=全测)
          SEED_V4 内置兜底节点，形如 39.106.165.196:1080，逗号分隔
"""
import concurrent.futures as cf
import ipaddress, json, os, re, socket, ssl, time
import urllib.request

T = float(os.environ.get("TIMEOUT", "6"))
CONC = int(os.environ.get("CONCURRENCY", "200"))
LIMIT = int(os.environ.get("LIMIT", "0"))
OUT_DIR = os.environ.get("OUT_DIR", "out")
ECHO_HOST = "checkip.amazonaws.com"
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36"
SEED = [x.strip() for x in os.environ.get("SEED_V4", "39.106.165.196:1080").split(",") if x.strip()]

SRC = [
    "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/all/data.txt",
    "https://raw.githubusercontent.com/ALIILAPRO/Proxy/main/socks5.txt",
    "https://raw.githubusercontent.com/ALIILAPRO/Proxy/main/http.txt",
    "https://raw.githubusercontent.com/MuRongPIG/Proxy-Master/main/socks5.txt",
    "https://raw.githubusercontent.com/MuRongPIG/Proxy-Master/main/http.txt",
    "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt",
    "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/all.txt",
    "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt",
    "https://raw.githubusercontent.com/zloi-user/hideip.me/main/socks5.txt",
    "https://raw.githubusercontent.com/zloi-user/hideip.me/main/https.txt",
    "https://raw.githubusercontent.com/ErcinDedeoglu/proxies/main/proxies/socks5.txt",
    "https://raw.githubusercontent.com/rdavydov/proxy-list/main/proxies/socks5.txt",
    "https://raw.githubusercontent.com/prxchk/proxy-list/main/socks5.txt",
    "https://raw.githubusercontent.com/iplocate/free-proxy-list/main/protocols/socks5.txt",
    "https://raw.githubusercontent.com/Barabama/FreeNodes/main/nodes/clashmeta.yaml",
]
CN_SRC = "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china.txt"

CATS = ["抖音", "阿里", "腾讯", "360", "百度", "豆包"]
CAT_DOMAINS = {
    "抖音": ["douyin.com", "iesdouyin.com", "amemv.com", "snssdk.com", "douyinpic.com", "douyinstatic.com"],
    "阿里": ["taobao.com", "tmall.com", "alicdn.com", "alipay.com", "aliyun.com", "aliyuncs.com", "tbcdn.cn"],
    "腾讯": ["qq.com", "tencent.com", "myqcloud.com", "gtimg.com", "qpic.cn", "weixin.com"],
    "360":  ["360.cn", "so.com", "qhimg.com", "qhres.com", "360safe.com"],
    "百度": ["baidu.com", "bdstatic.com", "bdimg.com", "baidupcs.com", "bcebos.com"],
    "豆包": ["doubao.com", "doubaocdn.com", "volces.com", "volcengine.com"],
}
CAT_HEALTH = {c: "https://www.baidu.com/" for c in CATS}  # 统一用百度做探活，比各站稳


def http_get(url, timeout=45):
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read().decode("utf-8", "ignore")
    except Exception as e:
        print(f"  ! {url.split('/')[2]} {type(e).__name__}", flush=True)
        return ""


def load_cn():
    txt = http_get(CN_SRC)
    nets = []
    for l in txt.splitlines():
        l = l.strip()
        if l and not l.startswith("#"):
            try:
                nets.append(ipaddress.ip_network(l, strict=False))
            except ValueError:
                pass
    print(f"  CN CIDR: {len(nets)}", flush=True)
    return nets


def in_cn(nets, ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in nets)


def candidates(texts):
    pat = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})")
    seen = {}
    for t in texts:
        for m in pat.finditer(t):
            try:
                ipaddress.ip_address(m.group(1))
            except ValueError:
                continue
            p = int(m.group(2))
            if 0 < p < 65536:
                seen.setdefault(m.group(1), set()).add(p)
    return seen


IPRE = re.compile(rb"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


# ---------------- 探测：阻塞 socket（已实测可行） ----------------
def tls_echo(sock):
    ctx = ssl.create_default_context()
    ts = ctx.wrap_socket(sock, server_hostname=ECHO_HOST)
    ts.settimeout(T)
    try:
        ts.sendall(f"GET / HTTP/1.1\r\nHost: {ECHO_HOST}\r\nUser-Agent: {UA}\r\nConnection: close\r\n\r\n".encode())
        data = b""
        while len(data) < 900:
            try:
                c = ts.recv(400)
            except Exception:
                break
            if not c:
                break
            data += c
    finally:
        try:
            ts.close()
        except Exception:
            pass
    body = data.split(b"\r\n\r\n", 1)[-1]
    m = IPRE.search(body)
    return m.group(1).decode() if m else None


def via_socks5(ip, port):
    s = socket.create_connection((ip, port), T)
    s.settimeout(T)
    try:
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            return None
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(ECHO_HOST)]) + ECHO_HOST.encode() + (443).to_bytes(2, "big"))
        h = s.recv(4)
        if len(h) < 4 or h[1] != 0:
            return None
        if h[3] == 1:
            s.recv(6)
        elif h[3] == 3:
            n = s.recv(1)[0]
            s.recv(n + 2)
        else:
            s.recv(18)
        return tls_echo(s)
    finally:
        try:
            s.close()
        except Exception:
            pass


def via_http(ip, port):
    s = socket.create_connection((ip, port), T)
    s.settimeout(T)
    try:
        s.sendall(f"CONNECT {ECHO_HOST}:443 HTTP/1.1\r\nHost: {ECHO_HOST}:443\r\n"
                  f"User-Agent: {UA}\r\n\r\n".encode())
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 4096:
            c = s.recv(1024)
            if not c:
                break
            buf += c
        if b" 200" not in buf.split(b"\r\n")[0]:
            return None
        return tls_echo(s)
    finally:
        try:
            s.close()
        except Exception:
            pass


# ---- 域名级验收：光能连 checkip 不够，必须能真的打开目标站 ----
VERIFY_HOSTS = ["www.douyin.com", "www.taobao.com", "www.qq.com"]


def _tls_get(sock, host, path="/"):
    ctx = ssl.create_default_context()
    ts = ctx.wrap_socket(sock, server_hostname=host)
    ts.settimeout(T)
    try:
        ts.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {UA}\r\nConnection: close\r\n\r\n".encode())
        data = b""
        while b"\r\n\r\n" not in data and len(data) < 1200:
            c = ts.recv(512)
            if not c:
                break
            data += c
    finally:
        try:
            ts.close()
        except Exception:
            pass
    line = data.split(b"\r\n")[0].decode("latin1", "ignore")
    for code in ("200", "301", "302", "403"):
        if f" {code}" in line:
            return True
    return False


def _socks_connect(ip, port, host):
    s = socket.create_connection((ip, port), T)
    s.settimeout(T)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        s.close(); return None
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host.encode() + (443).to_bytes(2, "big"))
    h = s.recv(4)
    if len(h) < 4 or h[1] != 0:
        s.close(); return None
    if h[3] == 1:          # 必须把 BND.ADDR/PORT 排干净，否则这些字节会喂进 TLS
        s.recv(6)
    elif h[3] == 3:
        n = s.recv(1)[0]
        s.recv(n + 2)
    else:
        s.recv(18)
    return s


def domain_ok(node, host):
    ip, port, kind = node["server"], node["port"], node["type"]
    try:
        if kind == "socks5":
            s = _socks_connect(ip, port, host)
            if not s:
                return False
            try:
                return _tls_get(s, host)
            finally:
                s.close()
        else:
            s = socket.create_connection((ip, port), T)
            s.settimeout(T)
            try:
                s.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\nUser-Agent: {UA}\r\n\r\n".encode())
                buf = b""
                while b"\r\n\r\n" not in buf and len(buf) < 4096:
                    c = s.recv(1024)
                    if not c:
                        break
                    buf += c
                if b" 200" not in buf.split(b"\r\n")[0]:
                    return False
                return _tls_get(s, host)
            finally:
                s.close()
    except Exception:
        return False


def probe(job):
    ip, port = job
    for fn in (via_socks5, via_http):
        try:
            exit_ip = fn(ip, port)
        except Exception:
            exit_ip = None
        if exit_ip:
            return {"server": ip, "port": port,
                    "type": "socks5" if fn is via_socks5 else "http", "exit": exit_ip}
    return None


def main():
    t0 = time.time()
    print("[1/5] 拉源", flush=True)
    texts = [http_get(u) for u in SRC]
    print(f"  {sum(len(t) for t in texts)//1024} KB", flush=True)

    print("[2/5] 过滤中国段", flush=True)
    nets = load_cn()
    cand = candidates(texts)
    jobs = []
    for ip, ports in cand.items():
        if in_cn(nets, ip):
            for p in ports:
                jobs.append((ip, p))
    for s in SEED:                       # 内置兜底节点永远进候选
        if ":" in s:
            a, b = s.split(":")[:2]
            try:
                if (a, int(b)) not in jobs:
                    jobs.append((a, int(b)))
            except ValueError:
                pass
    if LIMIT:
        jobs = jobs[:LIMIT]
    print(f"  候选 {len(cand)} 个 IP → {len(jobs)} 个 ip:port", flush=True)

    print("[3/5] 并发验活（443 握手 + https 回显）", flush=True)
    local_ip = (http_get(f"https://{ECHO_HOST}", 20) or "").strip()
    print(f"  runner 出口 IP: {local_ip}", flush=True)
    got = []
    with cf.ThreadPoolExecutor(max_workers=CONC) as ex:
        for i, r in enumerate(ex.map(probe, jobs), 1):
            if r:
                if r["exit"] == local_ip:      # 假节点：出口就是自己
                    continue
                if not in_cn(nets, r["exit"]):  # 出口必须落在国内段，挡掉境外出口
                    continue
                passed = 0
                for host in VERIFY_HOSTS:
                    if domain_ok(r, host):
                        passed += 1
                r["tier"] = "A" if passed >= 2 else "B"
                r["passed"] = passed
                tail = "能打开网页" if r["tier"] == "A" else f"仅443通({passed}/3)"
                print(f"    └ {r['server']}:{r['port']} 域名验收 {passed}/3 → {r['tier']} {tail}", flush=True)
                got.append(r)
                print(f"  ✓ {r['type']:<6} {r['server']}:{r['port']} → 出口 {r['exit']}", flush=True)
            if i % 1000 == 0:
                print(f"  …{i}/{len(jobs)}，命中 {len(got)}", flush=True)

    print(f"[4/5] 可用 {len(got)} 个，用时 {int(time.time()-t0)}s", flush=True)
    print("[4.5/5] 查出口归属", flush=True)
    got = annotate(got) if got else got
    order = {"电信": 0, "联通": 1, "移动": 2, "其他": 3}
    got.sort(key=lambda x: (x.get("tier") != "A", x["type"] != "socks5",
                            -x.get("passed", 0), order.get(x["isp"], 3), x["exit"], x["port"]))
    write_yaml(got, local_ip, int(time.time() - t0))
    print("[5/5] 已写 out/https.yaml", flush=True)



def annotate(nodes):
    """给每个出口 IP 打上运营商/城市标签，Agent 侧按电信/联通优先排序"""
    ips = sorted({n["exit"] for n in nodes})
    info = {}
    for i in range(0, len(ips), 100):
        chunk = [{"query": ip, "fields": "query,isp,as,city,regionName"} for ip in ips[i:i + 100]]
        try:
            req = urllib.request.Request("http://ip-api.com/batch?lang=zh-CN",
                                         data=json.dumps(chunk).encode(),
                                         headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=30) as r:
                for d in json.loads(r.read()):
                    info[d.get("query")] = d
        except Exception as e:
            print(f"  ! 归属查询失败 {type(e).__name__}", flush=True)
        time.sleep(1.2)
    for n in nodes:
        d = info.get(n["exit"], {}) or {}
        isp = (d.get("isp") or "") + (d.get("as") or "")
        if "电信" in isp or "chinanet" in isp.lower():
            n["isp"] = "电信"
        elif "联通" in isp or "unicom" in isp.lower():
            n["isp"] = "联通"
        elif "移动" in isp or "cmcc" in isp.lower() or "mobile" in isp.lower():
            n["isp"] = "移动"
        else:
            n["isp"] = "其他"
        n["city"] = (d.get("city") or "").replace("市", "")
    print("  运营商分布:", {k: sum(1 for n in nodes if n["isp"] == k)
                        for k in ("电信", "联通", "移动", "其他")}, flush=True)
    return nodes


def write_yaml(nodes, local_ip, secs):
    os.makedirs(OUT_DIR, exist_ok=True)
    names, seen = {}, set()
    L = []
    L.append("# 自动生成 · " + time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()))
    L.append(f"# https 专用版：{len(nodes)} 个节点，全部通过 SSL 握手 + https 回显，出口在中国境内")
    L.append("# 这份配置里没有 DST-PORT,443,DIRECT，六类站点的 https 真的走节点")
    L.append("# 由 cn-proxy-auto 定时任务生成，请勿手工修改")
    L.append("mixed-port: 7890")
    L.append("allow-lan: false")
    L.append("mode: rule")
    L.append("log-level: warning")
    L.append("ipv6: false")
    L.append("dns:")
    L.append("  enable: true")
    L.append("  ipv6: false")
    L.append("  nameserver:")
    L.append("    - 223.5.5.5")
    L.append("    - 119.29.29.29")
    L.append("proxies:")
    for n in nodes:
        p = n["server"].split(".")
        nm = f'{n.get("tier", "?")}-{n.get("isp", "?")}-{n["type"]}-{p[0]}-{p[1]}-{n["port"]}'
        while nm in seen:
            nm += "x"
        seen.add(nm)
        names[(n["server"], n["port"])] = nm
        L.append(f'  - name: "{nm}"')
        L.append(f'    type: {n["type"]}')
        L.append(f'    server: {n["server"]}')
        L.append(f'    port: {n["port"]}')
        L.append("    udp: true")
        if n["type"] == "http":
            L.append("    skip-cert-verify: true")
    L.append("proxy-groups:")
    L.append('  - name: "自动"')
    L.append("    type: fallback")
    L.append(f'    url: "{CAT_HEALTH["抖音"]}"')
    L.append("    interval: 60")
    L.append("    tolerance: 50")
    L.append("    proxies:")
    for n in nodes:
        L.append(f'      - "{names[(n["server"], n["port"])]}"')
    if not nodes:
        L.append("      - DIRECT")
    L.append('  - name: "出口"')
    L.append("    type: select")
    L.append("    proxies:")
    L.append('      - "自动"')
    for c in CATS:
        L.append(f'      - "{c}出口"')
    L.append("      - DIRECT")
    for i, c in enumerate(CATS):
        L.append(f'  - name: "{c}出口"')
        L.append("    type: fallback")
        L.append(f'    url: "{CAT_HEALTH[c]}"')
        L.append("    interval: 60")
        L.append("    tolerance: 100")
        L.append("    proxies:")
        # 节点少的时候切片会让某组全是死节点，这里每组都挂全量（轮换起点不同）+ DIRECT 兜底
        mine = nodes  # 六组用同一顺序，避免某组先挑到刚掉线的节点
        for n in mine:
            L.append(f'      - "{names[(n["server"], n["port"])]}"')
        L.append("      - DIRECT")
    L.append("rules:")
    L.append("  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve")
    L.append("  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve")
    L.append("  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve")
    L.append("  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve")
    for echo in (ECHO_HOST, "ipinfo.io", "ip-api.com", "icanhazip.com",
                 "ip.sb", "myip.ipip.net", "cip.cc", "ipip.net"):
        L.append(f"  - DOMAIN-SUFFIX,{echo},出口")
    for c in CATS:
        for d in CAT_DOMAINS[c]:
            L.append(f"  - DOMAIN-SUFFIX,{d},{c}出口")
    L.append("  - MATCH,DIRECT")
    with open(os.path.join(OUT_DIR, "https.yaml"), "w", encoding="utf-8") as f:
        f.write("\n".join(L) + "\n")
    stats = dict(generated=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                 total=len(nodes), seconds=secs,
                 by_type={t: sum(1 for n in nodes if n["type"] == t) for t in ("socks5", "http")},
                 by_isp={t: sum(1 for n in nodes if n.get("isp") == t) for t in ("电信", "联通", "移动", "其他")},
                 exits=[n["exit"] for n in nodes][:20])
    with open(os.path.join(OUT_DIR, "https-stats.json"), "w", encoding="utf-8") as f:
        json.dump(stats, f, ensure_ascii=False, indent=2)
    print(json.dumps(stats, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
