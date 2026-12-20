#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
自动构建「国内出口」Clash/Mihomo 节点池。

流程：拉源 → 按中国 IP 段过滤 → 并发真实验活（必须换 IP，且出口在国内）
     → 按运营商分组 → 输出 out/clash.yaml（可被 FlClash 当订阅直接导入）

只用标准库，GitHub Actions 里零依赖运行。
环境变量：
  LIMIT       只测前 N 个候选（调试用，默认 0 = 全测）
  ONLY_HTTPS  1 = 只保留支持 https(CONNECT) 的节点
  OUT_DIR     输出目录，默认 out
  CONCURRENCY 并发数，默认 300
"""
import asyncio, concurrent.futures, ipaddress, os, re, socket, ssl, sys, time, json
from bisect import bisect_right

SOURCES = [
    "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt",
    "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt",
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
    "https://raw.githubusercontent.com/clarketm/proxy-list/master/proxy-list-raw.txt",
    "https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/socks5.txt",
    "https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/http.txt",
    "https://raw.githubusercontent.com/zloi-user/hideip.me/main/https.txt",
    "https://raw.githubusercontent.com/zloi-user/hideip.me/main/socks5.txt",
    "https://raw.githubusercontent.com/roosterkid/openproxylist/main/HTTPS_RAW.txt",
    "https://raw.githubusercontent.com/roosterkid/openproxylist/main/SOCKS5_RAW.txt",
    "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/countries/CN/data.txt",
    "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt",
    "https://raw.githubusercontent.com/MuRongPIG/Proxy-Master/main/socks5.txt",
    "https://raw.githubusercontent.com/MuRongPIG/Proxy-Master/main/http.txt",
    "https://raw.githubusercontent.com/Barabama/FreeNodes/main/nodes/clashmeta.yaml",
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/all.txt",
    "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/all/data.txt",
    "https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/http.txt",
    "https://raw.githubusercontent.com/ALIILAPRO/Proxy/main/http.txt",
    "https://raw.githubusercontent.com/ErcinDedeoglu/proxies/main/proxies/http.txt",
    "https://raw.githubusercontent.com/rdavydov/proxy-list/main/proxies/http.txt",
    "https://raw.githubusercontent.com/prxchk/proxy-list/main/http.txt",
]
ISP_SRC = {
    "cn":      "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china.txt",
    "cmcc":    "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/cmcc.txt",
    "telecom": "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/chinanet.txt",
    "unicom":  "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/unicom.txt",
}
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36"
T = float(os.environ.get("TIMEOUT", "8"))
CONC = int(os.environ.get("CONCURRENCY", "300"))
LIMIT = int(os.environ.get("LIMIT", "0"))
ONLY_HTTPS = os.environ.get("ONLY_HTTPS", "0") == "1"
OUT_DIR = os.environ.get("OUT_DIR", "out")
PROBE_HOST = "checkip.amazonaws.com"
TLS_HOST = "www.baidu.com"

# 复用 build_https.py 里已经实测可行的阻塞式探测（原先的 tls_ok 用 StreamReader
# 调 wrap_socket，必然抛异常 → https 永远判成 False，这是历史 https=0 的根因）
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from build_https import via_socks5 as _v5, via_http as _vh  # noqa: E402


_TLS_POOL = concurrent.futures.ThreadPoolExecutor(max_workers=max(CONC, 64))


SKIP_TLS = os.environ.get("SKIP_TLS", "0") == "1"


def https_probe(ip, port):
    if SKIP_TLS:          # 主流水线只要 80 端口的广度，https 交给 build_https.py
        return False
    for fn in (_v5, _vh):
        try:
            if fn(ip, port):
                return True
        except Exception:
            pass
    return False



def http_get(url, timeout=30):
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


# ---- 四大类（抖音/阿里/腾讯/360）分流的域名清单 ----
CAT_DOMAINS = {
    "抖音": ["douyin.com", "douyinvod.com", "douyinpic.com", "douyinstatic.com", "douyincdn.com",
             "iesdouyin.com", "amemv.com", "snssdk.com", "byteimg.com", "bytedance.com",
             "bytecdn.cn", "bytednsdoc.com", "pstatp.com", "toutiao.com", "zijieapi.com",
             "volccdn.com", "ibytedtos.com", "ixigua.com", "bytegoofy.com", "douyinec.com"],
    "阿里": ["taobao.com", "tmall.com", "tmall.hk", "alipay.com", "alipayobjects.com", "alipay.cn",
             "aliyun.com", "aliyuncs.com", "alicdn.com", "1688.com", "alibaba.com", "dingtalk.com",
             "alibaba-inc.com", "taobaocdn.com", "tbcdn.cn", "amap.com", "autonavi.com",
             "youku.com", "uc.cn", "ucweb.com", "cainiao.com"],
    "腾讯": ["qq.com", "qqmail.com", "qpic.cn", "qlogo.cn", "gtimg.com", "gtimg.cn", "weixin.com",
             "wechat.com", "weixinbridge.com", "tencent.com", "tencent-cloud.com",
             "tencentcloudapi.com", "myqcloud.com", "qcloud.com", "tenpay.com",
             "servicewechat.com", "qidian.com", "tencentmusic.com"],
    "360": ["360.cn", "360.com", "so.com", "360safe.com", "qhimg.com", "qhres.com", "qhcdn.com",
            "qihoo.com", "qihoo.net", "360tp.com"],
    "百度": ["baidu.com", "bdstatic.com", "bdimg.com", "baidupcs.com", "bcebos.com",
             "baiducontent.com", "bdurl.cn", "iqiyi.com"],
    "豆包": ["doubao.com", "doubaocdn.com", "volces.com", "volcengine.com"],
}
CATS = ("抖音", "阿里", "腾讯", "360", "百度", "豆包")
# 豆包属于字节系，节点归属上看不出区别，所以和抖音共用同一批归属节点
CAT_ALIAS = {"豆包": "抖音"}
# 六家各走一条独立链路：每家绑定一个城市出口（按 ip-api 的城市字段匹配，含"市"字也认）
CAT_CITY = {"抖音": "北京", "阿里": "杭州", "腾讯": "深圳", "360": "上海", "百度": "广州", "豆包": "成都"}
CAT_HEALTH = {"抖音": "http://www.douyin.com/", "阿里": "http://www.taobao.com/",
              "腾讯": "http://www.qq.com/", "360": "http://www.so.com/",
              "百度": "http://www.baidu.com/", "豆包": "http://www.doubao.com/"}
OWNER_KEY = [("百度", ("baidu", "百度")),
             ("阿里", ("阿里", "alibaba", "aliyun")),
             ("腾讯", ("腾讯", "tencent")),
             ("360", ("360", "qihoo", "奇虎", "奇安信")),
             ("抖音", ("字节", "bytedance", "volcengine", "火山"))]


def owner_of(ip, cache):
    """按 ip 归属打标：抖音/阿里/腾讯/360/其他（查不到就归其他）"""
    txt = (cache.get(ip) or {}).get("txt", "")
    low = txt.lower()
    for key, kws in OWNER_KEY:
        if any(k.lower() in low for k in kws):
            return key
    return "其他"


def load_owners(ips):
    """ip-api 批量查归属，失败返回空 dict（不影响主流程）"""
    import urllib.request
    out = {}
    for i in range(0, len(ips), 100):
        chunk = ips[i:i + 100]
        try:
            body = json.dumps([{"query": ip, "fields": "query,isp,org,as,city"} for ip in chunk]).encode()
            req = urllib.request.Request("http://ip-api.com/batch?lang=zh-CN", data=body,
                                         headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=30) as r:
                for item in json.loads(r.read()):
                    out[item.get("query", "")] = {
                        "txt": " ".join(str(item.get(k, "")) for k in ("isp", "org", "as")),
                        "city": item.get("city", "") or "",
                    }
        except Exception as e:
            print(f"  归属识别跳过（{e}）", flush=True)
            break
    return out


def load_cidrs(urls):
    sets = {}
    for k, u in urls.items():
        try:
            txt = http_get(u).decode("utf-8", "ignore")
            nets = []
            for line in txt.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    nets.append(ipaddress.ip_network(line, strict=False))
                except ValueError:
                    pass
            ranges = sorted((int(n.network_address), int(n.broadcast_address)) for n in nets)
            merged = []
            for a, b in ranges:
                if merged and a <= merged[-1][1] + 1:
                    merged[-1] = (merged[-1][0], max(b, merged[-1][1]))
                else:
                    merged.append((a, b))
            sets[k] = (merged, [m[0] for m in merged])
            print(f"[cidr] {k}: {len(merged)} 段", flush=True)
        except Exception as e:
            print(f"[cidr] {k} 失败: {e}", flush=True)
            sets[k] = ([], [])
    return sets


def in_ranges(rng, ip_int):
    ranges, starts = rng
    i = bisect_right(starts, ip_int) - 1
    return i >= 0 and ranges[i][0] <= ip_int <= ranges[i][1]


def parse_candidates(texts):
    pat = re.compile(r"(?:([a-z0-9]+)://)?(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})")
    seen = {}
    for t in texts:
        for m in pat.finditer(t):
            try:
                ipaddress.ip_address(m.group(2))
            except ValueError:
                continue
            seen.setdefault(m.group(2), set()).add(int(m.group(3)))
    return seen


async def tls_ok(r, w):
    ctx = ssl.create_default_context()
    try:
        tr = await asyncio.wait_for(ctx.wrap_socket(r, server_hostname=TLS_HOST), T)
    except Exception:
        return False
    try:
        t0 = time.time()
        tr.write(f"HEAD / HTTP/1.1\r\nHost: {TLS_HOST}\r\nUser-Agent: {UA}\r\nConnection: close\r\n\r\n".encode())
        line = await asyncio.wait_for(tr.readline(), T)
        tr.close()
        return b"200" in line or b"30" in line
    except Exception:
        return False


async def read_body(r, maxlen=400):
    head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), T)
    m = re.search(rb"(?i)content-length:\s*(\d+)", head)
    if m:
        return await asyncio.wait_for(r.readexactly(min(int(m.group(1)), maxlen)), T)
    return await asyncio.wait_for(r.read(maxlen), T)


async def probe_socks5(ip, port):
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(ip, port), T)
        w.write(b"\x05\x01\x00"); await w.drain()
        if await asyncio.wait_for(r.readexactly(2), T) != b"\x05\x00":
            w.close(); return None
        # 1) https 能力
        w.write(b"\x05\x01\x00\x03" + bytes([len(TLS_HOST)]) + TLS_HOST.encode() + (443).to_bytes(2, "big"))
        await w.drain()
        h = await asyncio.wait_for(r.readexactly(4), T)
        https = False
        if h[1] == 0:
            if h[3] == 1: await r.readexactly(6)
            elif h[3] == 3:
                n = await r.readexactly(1); await r.readexactly(n[0] + 2)
            else: await r.readexactly(18)
            https = await asyncio.get_running_loop().run_in_executor(_TLS_POOL, https_probe, ip, port)
        w.close()
        # 2) 出口 IP
        r, w = await asyncio.wait_for(asyncio.open_connection(ip, port), T)
        w.write(b"\x05\x01\x00"); await w.drain()
        if await asyncio.wait_for(r.readexactly(2), T) != b"\x05\x00":
            w.close(); return None
        w.write(b"\x05\x01\x00\x03" + bytes([len(PROBE_HOST)]) + PROBE_HOST.encode() + (80).to_bytes(2, "big"))
        await w.drain()
        h = await asyncio.wait_for(r.readexactly(4), T)
        if h[1] != 0:
            w.close(); return None
        if h[3] == 1: await r.readexactly(6)
        elif h[3] == 3:
            n = await r.readexactly(1); await r.readexactly(n[0] + 2)
        else: await r.readexactly(18)
        w.write(f"GET / HTTP/1.1\r\nHost: {PROBE_HOST}\r\nUser-Agent: {UA}\r\nConnection: close\r\n\r\n".encode())
        await w.drain()
        body = (await read_body(r)).decode("utf-8", "ignore")
        w.close()
        m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", body)
        return (m.group(1) if m else None, https, "socks5")
    except Exception:
        return None


async def probe_http(ip, port):
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(ip, port), T)
        w.write(f"CONNECT {TLS_HOST}:443 HTTP/1.1\r\nHost: {TLS_HOST}:443\r\nUser-Agent: {UA}\r\n\r\n".encode())
        await w.drain()
        line = await asyncio.wait_for(r.readline(), T)
        https = False
        if b" 200" in line:
            while True:
                l = await asyncio.wait_for(r.readline(), T)
                if l in (b"\r\n", b"\n", b""):
                    break
            https = await asyncio.get_running_loop().run_in_executor(_TLS_POOL, https_probe, ip, port)
        w.close()
    except Exception:
        https = False
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(ip, port), T)
        w.write(f"GET http://{PROBE_HOST}/ HTTP/1.1\r\nHost: {PROBE_HOST}\r\nUser-Agent: {UA}\r\nConnection: close\r\n\r\n".encode())
        await w.drain()
        body = (await read_body(r)).decode("utf-8", "ignore")
        w.close()
        m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", body)
        return (m.group(1) if m else None, https, "http")
    except Exception:
        return None


async def probe(ip, port, sem, my_ip, cidr):
    async with sem:
        res = await probe_socks5(ip, port)
        if not res or res[0] in (None, my_ip):
            other = await probe_http(ip, port)
            if other and other[0] not in (None, my_ip):
                res = other
            elif not res:
                res = other
        if not res or not res[0] or res[0] == my_ip:
            return None
        exit_ip, https, kind = res
        try:
            ei = int(ipaddress.ip_address(exit_ip))
        except ValueError:
            return None
        if not in_ranges(cidr["cn"], ei):
            return None
        isp = "cmcc" if in_ranges(cidr["cmcc"], ei) else \
              "telecom" if in_ranges(cidr["telecom"], ei) else \
              "unicom" if in_ranges(cidr["unicom"], ei) else "cloud"
        return dict(server=ip, port=port, kind=kind, exit=exit_ip, isp=isp, https=https)


def main():
    t0 = time.time()
    print(f"[1/4] 拉源 {len(SOURCES)} 个", flush=True)
    texts = []
    for u in SOURCES:
        try:
            texts.append(http_get(u, 40).decode("utf-8", "ignore"))
        except Exception as e:
            print(f"  源失败 {u}: {e}", flush=True)
    raw = parse_candidates(texts)
    print(f"  去重后 {len(raw)} 个 IP", flush=True)

    cidr = load_cidrs(ISP_SRC)
    cands = []
    for ip, ports in raw.items():
        i = int(ipaddress.ip_address(ip))
        if not in_ranges(cidr["cn"], i):
            continue
        for p in sorted(ports):
            cands.append((ip, p))
    print(f"[2/4] 中国大陆候选 {len(cands)} 个", flush=True)
    if LIMIT:
        cands = cands[:LIMIT]

    try:
        my_ip = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})",
                          http_get("http://checkip.amazonaws.com", 15).decode()).group(1)
    except Exception:
        my_ip = "0.0.0.0"
    print(f"  runner 出口 IP: {my_ip}", flush=True)

    async def run():
        sem = asyncio.Semaphore(CONC)
        tasks = [probe(ip, p, sem, my_ip, cidr) for ip, p in cands]
        out = []
        for coro in asyncio.as_completed(tasks):
            r = await coro
            if r:
                out.append(r)
                print(f"  ✓ {r['server']}:{r['port']} → {r['exit']} [{r['isp']}] https={r['https']}", flush=True)
        return out

    nodes = asyncio.run(run())
    if ONLY_HTTPS:
        nodes = [n for n in nodes if n["https"]]
    nodes.sort(key=lambda n: (not n["https"], n["isp"], n["server"]))
    print(f"[3/4] 真实可用 {len(nodes)} 个（https {sum(1 for n in nodes if n['https'])} 个）", flush=True)

    # ---- 归属打标（抖音/阿里/腾讯/360），查不到就归"其他" ----
    owners = load_owners(sorted({n["server"] for n in nodes})) if nodes else {}
    for n in nodes:
        n["cat"] = owner_of(n["server"], owners)
        n["city"] = (owners.get(n["server"]) or {}).get("city", "")
    cat_cnt = {k: sum(1 for n in nodes if n["cat"] == k) for k in CATS + ("其他",)}
    print(f"      归属分布 {cat_cnt}", flush=True)

    # ---------------- 输出配置 ----------------
    any_https = any(n["https"] for n in nodes)
    isp_name = {"cmcc": "移动", "telecom": "电信", "unicom": "联通", "cloud": "机房"}
    names, used = {}, {}
    for n in nodes:
        base = f"{isp_name[n['isp']]}-{n['exit'].replace('.', '-')}"
        used[base] = used.get(base, 0) + 1
        names[(n["server"], n["port"])] = f"{base}-{used[base]:02d}" if used[base] > 1 else base

    L = []
    L.append(f"# 自动生成 · {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}")
    L.append(f"# 节点数 {len(nodes)}（其中支持 https {sum(1 for n in nodes if n['https'])} 个）")
    L.append("# 六大类各走一条独立链路：抖音=北京 阿里=杭州 腾讯=深圳 360=上海 百度=广州 豆包=成都")
    L.append("# 某城市本轮没货时用剩余节点交错补位，六组互不重复，不会全塌成「自动」")
    L.append("# 由 cn-proxy-auto 定时任务生成，请勿手工修改")
    L.append("mixed-port: 7890")
    L.append("allow-lan: false")
    L.append("mode: rule")
    L.append("log-level: warning")
    L.append("ipv6: true")
    L.append("unified-delay: true")
    L.append("tcp-concurrent: true")
    L.append("dns:")
    L.append("  enable: true")
    L.append("  ipv6: true")
    L.append("  nameserver: [223.5.5.5, 119.29.29.29, '2400:3200::1']")
    L.append("proxies:")
    for n in nodes:
        L.append(f'  - {{name: "{names[(n["server"], n["port"])]}", type: {n["kind"]}, '
                 f'server: {n["server"]}, port: {n["port"]}, udp: true}}')
    if not nodes:
        L.append('  - {name: "占位-无可用节点", type: http, server: 127.0.0.1, port: 1}')
    L.append("proxy-groups:")
    L.append('  - name: "自动"')
    L.append("    type: url-test")
    L.append(f'    url: "http://{PROBE_HOST}/"')
    L.append("    interval: 300")
    L.append("    tolerance: 100")
    L.append("    lazy: false")
    L.append("    proxies:")
    for n in nodes:
        L.append(f'      - "{names[(n["server"], n["port"])]}"')
    if not nodes:
        L.append('      - "占位-无可用节点"')
    if any_https:
        L.append('  - name: "仅HTTPS"')
        L.append("    type: url-test")
        L.append(f'    url: "https://{TLS_HOST}"')
        L.append("    interval: 300")
        L.append("    tolerance: 100")
        L.append("    lazy: true")
        L.append("    proxies:")
        for n in nodes:
            if n["https"]:
                L.append(f'      - "{names[(n["server"], n["port"])]}"')
    L.append('  - name: "出口"')
    L.append("    type: select")
    L.append("    proxies:")
    L.append('      - "自动"')
    if any_https:
        L.append('      - "仅HTTPS"')
    # 四大类专属出口组：有归属节点就用专属节点，没有就回落"自动"
    for cat in CATS:
        L.append(f'      - "{cat}出口"')
    L.append("      - DIRECT")

    # 先按城市分配；某城市本轮没货时，用剩余节点交错补位（六组互不重复），
    # 避免界面上六个出口组全是「自动」被当成没生效
    city_nodes = {}
    for cat in CATS:
        ck = CAT_CITY.get(cat, "")
        city_nodes[cat] = [n for n in nodes if ck and ck in (n.get("city") or "")]
    used = {(n["server"], n["port"]) for lst in city_nodes.values() for n in lst}
    left = [n for n in nodes if (n["server"], n["port"]) not in used]
    for i, cat in enumerate(CATS):
        if not city_nodes[cat]:
            city_nodes[cat] = left[i::len(CATS)]

    for cat in CATS:
        ck = CAT_CITY.get(cat, "")
        mine = city_nodes[cat]
        L.append(f'  - name: "{cat}出口"')
        L.append("    type: fallback")
        L.append(f'    url: "{CAT_HEALTH.get(cat, "http://" + PROBE_HOST + "/")}"')
        L.append("    interval: 600")
        L.append("    proxies:")
        if mine:
            for n in mine:
                L.append(f'      - "{names[(n["server"], n["port"])]}"')
        else:
            L.append(f'      - "自动"   # 本轮一个节点都没有，只能回落自动')

    L.append("rules:")
    L.append("  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve")
    L.append("  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve")
    L.append("  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve")
    L.append("  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve")
    L.append("  - IP-CIDR6,fc00::/7,DIRECT,no-resolve")
    L.append(f"  - DOMAIN-SUFFIX,{PROBE_HOST},出口")
    if not any_https:
        L.append("  # 本批没有支持 https 的节点：443 直连，且必须排在四大类规则之前，")
        L.append("  # 否则抖音/淘宝/QQ/360 的 https 页面会被送进不支持 443 的节点而打不开")
        L.append("  - DST-PORT,443,DIRECT")
        L.append("  - DST-PORT,8443,DIRECT")
    L.append("  # 六大类分流（对 80 端口的请求生效）：抖音/阿里/腾讯/360/百度/豆包")
    for cat in CATS:
        for d in CAT_DOMAINS[cat]:
            L.append(f"  - DOMAIN-SUFFIX,{d},{cat}出口")
    L.append("  - MATCH,出口")

    os.makedirs(OUT_DIR, exist_ok=True)
    with open(os.path.join(OUT_DIR, "clash.yaml"), "w", encoding="utf-8") as f:
        f.write("\n".join(L) + "\n")
    stats = dict(generated=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                 total=len(nodes), https=sum(1 for n in nodes if n["https"]),
                 by_isp={k: sum(1 for n in nodes if n["isp"] == k) for k in ("cmcc", "telecom", "unicom", "cloud")},
                 by_owner=cat_cnt,
                 candidates=len(cands), seconds=round(time.time() - t0, 1))
    with open(os.path.join(OUT_DIR, "stats.json"), "w", encoding="utf-8") as f:
        json.dump(stats, f, ensure_ascii=False, indent=2)
    print("[4/4] 已写出", os.path.join(OUT_DIR, "clash.yaml"), flush=True)
    print(json.dumps(stats, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
