#!/usr/bin/env python3
"""NetLab - IP conflict, speed/throttle and DNS filter experiments (1 laptop + 1 phone hotspot).
Run: python netlab.py   (Python 3.8+, no extra libraries)
Opens automatically at http://127.0.0.1:8765
Other devices on the hotspot can open http://<laptop-ip>:8765/m to run their own speed test.
Gateway (Devices tab): a proxy on this laptop that applies a speed limit and a content filter per device."""
import http.server, json, os, re, socket, struct, subprocess, platform, threading, time, urllib.request, webbrowser, random, concurrent.futures as cf, select, socketserver, ipaddress
from urllib.parse import urlparse, parse_qs

OS = platform.system(); WIN = OS == "Windows"; PORT = 8765
NF = 0x08000000 if WIN else 0

def run(cmd, t=15):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=t, errors="ignore", creationflags=NF).stdout
    except Exception:
        return ""

def chk(s):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.\-]*", s or ""): raise ValueError("invalid input")
    return s

def ping(host, ms=1000):
    if WIN: cmd = ["ping", "-n", "1", "-w", str(ms), host]
    else: cmd = ["ping", "-c", "1", "-W", str(ms if OS == "Darwin" else max(1, ms // 1000)), host]
    out = run(cmd, ms // 1000 + 4)
    m = re.search(r"(?:time|waktu)\s*[=<]\s*([\d.,]+)\s*ms", out, re.I)
    ok = bool(m) and "ttl" in out.lower()
    return {"ok": ok, "ms": float(m.group(1).replace(",", ".")) if ok else None}

def arp():
    mac = r"((?:[0-9a-f]{1,2}[:-]){5}[0-9a-f]{1,2})"  # macOS arp drops leading zeros (e.g. 0:1a:2b:...)
    out = run(["arp", "-a"]); res = []
    if not re.search(mac, out, re.I): out = run(["ip", "neigh"])
    for ln in out.splitlines():
        m = re.search(r"(\d+\.\d+\.\d+\.\d+).*?" + mac, ln, re.I)
        if m:
            a = ":".join(x.zfill(2) for x in re.split(r"[:-]", m.group(2))).upper()
            if a != "FF:FF:FF:FF:FF:FF" and not a.startswith("01:00:5E"): res.append([m.group(1), a])
    return res

def info():
    ip = "?"
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("8.8.8.8", 80)); ip = s.getsockname()[0]; s.close()
    except Exception: pass
    gw, dns = "", []
    if WIN:
        m = re.search(r"0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)", run(["route", "print", "0.0.0.0"]))
        gw = m.group(1) if m else ""
        on = False
        for ln in run(["ipconfig", "/all"]).splitlines():
            f = re.findall(r"\b\d+\.\d+\.\d+\.\d+\b", ln)
            if "dns" in ln.lower() and f: on = True; dns += f
            elif on and f and ":" not in ln: dns += f
            else: on = False
    else:
        o = run(["ip", "route"]) or run(["route", "-n", "get", "default"])
        m = re.search(r"default via (\S+)", o) or re.search(r"gateway:\s*(\S+)", o)
        gw = m.group(1) if m else ""
        try: dns = re.findall(r"^nameserver\s+(\S+)", open("/etc/resolv.conf").read(), re.M)
        except Exception: pass
    return {"ip": ip, "gw": gw, "dns": list(dict.fromkeys(dns)), "os": OS}

def ipcheck(ip):
    if ip == info()["ip"]: return {"self": True}
    p = ping(ip); mac = dict(arp()).get(ip)
    return {"self": False, "ok": p["ok"], "ms": p["ms"], "mac": mac, "inuse": p["ok"] or bool(mac)}

def dnsq(server, name, timeout=3):
    if server == "system":
        try: return {"rcode": 0, "ips": sorted({a[4][0] for a in socket.getaddrinfo(name, None, socket.AF_INET)})}
        except socket.gaierror: return {"rcode": 3, "ips": []}
    q = struct.pack(">HHHHHH", random.randint(0, 65535), 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(p)]) + p.encode("idna") for p in name.strip(".").split(".")) + b"\0" + struct.pack(">HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(timeout)
    try:
        s.sendto(q, (server, 53)); d, _ = s.recvfrom(4096)
    except socket.timeout: return {"error": "timeout (DNS server did not respond)"}
    except Exception as e: return {"error": str(e)}
    finally: s.close()
    try:
        _, fl, qd, an = struct.unpack(">HHHH", d[:8]); pos = 12
        def skip(p):
            while True:
                l = d[p]
                if l == 0: return p + 1
                if l & 0xC0 == 0xC0: return p + 2
                p += l + 1
        for _ in range(qd): pos = skip(pos) + 4
        ips = []
        for _ in range(an):
            pos = skip(pos); t, _, _, rl = struct.unpack(">HHIH", d[pos:pos + 10]); pos += 10
            if t == 1 and rl == 4: ips.append(".".join(map(str, d[pos:pos + 4])))
            pos += rl
        return {"rcode": fl & 15, "ips": ips}
    except Exception as e: return {"error": "parse: " + str(e)}

# ---- engine download/upload (dipakai Speed Test & Load Test) ----
L = {"run": False, "bytes": 0, "t0": 0, "t1": 0, "stop": False, "wb": None, "limit": 0, "dur": 10, "kind": "down", "err": ""}
SPEED = os.environ.get("NETLAB_SPEED", "https://speed.cloudflare.com")
LK = threading.Lock(); UA = {"User-Agent": "Mozilla/5.0"}

def alive(): return not L["stop"] and time.time() - L["t0"] < L["dur"]

def add(n):
    with LK:
        L["bytes"] += n
        if L["wb"] is None and time.time() - L["t0"] >= 1.5: L["wb"] = (L["bytes"], time.time())  # drop 1.5s TCP warm-up
    while L["limit"] and L["bytes"] > L["limit"] * (time.time() - L["t0"]) and alive(): time.sleep(0.005)

def worker():
    blob = b"0" * 1048576
    while alive():
        try:
            if L["kind"] == "down":
                r = urllib.request.urlopen(urllib.request.Request(SPEED + "/__down?bytes=50000000", headers=UA), timeout=10)
                while alive():
                    b = r.read(65536)
                    if not b: break
                    add(len(b))
                r.close()
            else:
                urllib.request.urlopen(urllib.request.Request(SPEED + "/__up", data=blob, headers=UA), timeout=10).read(); add(len(blob))
        except Exception as e:
            L["err"] = str(e)[:90]; time.sleep(0.5)

def start(conns, limit_mbps, dur, kind):
    if L["run"]: return
    L.update(run=True, bytes=0, wb=None, stop=False, err="", limit=limit_mbps * 125000, kind=kind, dur=dur, t0=time.time(), t1=0)
    ths = [threading.Thread(target=worker, daemon=True) for _ in range(conns)]
    for t in ths: t.start()
    def fin():
        for t in ths: t.join()
        L["t1"] = time.time(); L["run"] = False
    threading.Thread(target=fin, daemon=True).start()

def status():
    if not L["t0"]: return {"run": L["run"], "mbps": 0, "err": L["err"], "bytes": 0, "t": time.time()}
    end = min(L["t1"] or time.time(), L["t0"] + L["dur"]); wb = L["wb"]
    if wb and end - wb[1] >= 1: mbps = (L["bytes"] - wb[0]) * 8 / (end - wb[1]) / 1e6
    else: mbps = L["bytes"] * 8 / max(end - L["t0"], 0.001) / 1e6
    return {"run": L["run"], "mbps": mbps, "err": L["err"], "bytes": L["bytes"], "t": time.time()}

# ---- Many Users engine: N virtual users, each with its own byte counter and optional per-user cap ----
U = {"run": False, "t0": 0, "t1": 0, "dur": 10, "cap": 0, "stop": False, "u": []}

def u_alive(): return not U["stop"] and time.time() - U["t0"] < U["dur"]

def u_add(i, n):
    u = U["u"][i]
    with LK:
        u["b"] += n
        if u["wb"] is None and time.time() - U["t0"] >= 1.5: u["wb"] = (u["b"], time.time())
    while U["cap"] and u["b"] > U["cap"] * (time.time() - U["t0"]) and u_alive(): time.sleep(0.005)

def u_worker(i):
    while u_alive():
        try:
            r = urllib.request.urlopen(urllib.request.Request(SPEED + "/__down?bytes=50000000", headers=UA), timeout=10)
            while u_alive():
                b = r.read(65536)
                if not b: break
                u_add(i, len(b))
            r.close()
        except Exception: time.sleep(0.5)

def users_start(conns, cap_mbps, dur):
    if U["run"]: return
    U.update(run=True, stop=False, t0=time.time(), t1=0, dur=dur, cap=cap_mbps * 125000, u=[{"b": 0, "wb": None} for _ in conns])
    ths = [threading.Thread(target=u_worker, args=(i,), daemon=True) for i, c in enumerate(conns) for _ in range(c)]
    for t in ths: t.start()
    def fin():
        for t in ths: t.join()
        U["t1"] = time.time(); U["run"] = False
    threading.Thread(target=fin, daemon=True).start()

def users_status():
    end = min(U["t1"] or time.time(), U["t0"] + U["dur"]); out = []
    for u in U["u"]:
        wb = u["wb"]
        out.append((u["b"] - wb[0]) * 8 / (end - wb[1]) / 1e6 if wb and end - wb[1] >= 1 else u["b"] * 8 / max(end - U["t0"], 0.001) / 1e6)
    return {"run": U["run"], "mbps": out}

# ---- Devices: who is on the hotspot + per-device speed reports ----
DEV = {}  # ip -> report sent by that device's /m page

def scan():
    me = info(); ip = me["ip"]; b = ip.rsplit(".", 1)[0]
    rng = range(1, 15) if b == "172.20.10" else range(1, 255)  # iPhone hotspot is a /28
    ips = [f"{b}.{i}" for i in rng if f"{b}.{i}" != ip]
    with cf.ThreadPoolExecutor(32) as ex: pr = dict(zip(ips, ex.map(lambda h: ping(h, 700), ips)))
    mac = {a: m for a, m in arp() if a.startswith(b + ".")}
    out = [{"ip": ip, "mac": "", "ms": None, "state": "laptop", "gw": False}]
    for h in ips:
        if pr[h]["ok"] or h in mac:
            out.append({"ip": h, "mac": mac.get(h, ""), "ms": pr[h]["ms"], "state": "up" if pr[h]["ok"] else "arp", "gw": h == me["gw"]})
    return {"devs": out, "me": ip}

def num(x):
    try:
        v = float(x); return round(v, 2) if v - v == 0 else None
    except Exception: return None

MOBILE = r"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>NetLab device test</title>
<style>body{font:16px system-ui,-apple-system,sans-serif;padding:20px;max-width:480px;margin:auto}input,button{font:inherit;padding:10px;border-radius:8px;border:1px solid #ccc;width:100%;box-sizing:border-box;margin:6px 0}button{background:#6366f1;color:#fff;border:0;font-weight:600}button:disabled{opacity:.5}pre{background:#f3f4f6;padding:12px;border-radius:8px;white-space:pre-wrap;min-height:80px}</style></head><body>
<h2>NetLab: test this device</h2><p>Keep this page open and stay close to the phone hotspot. It takes about 25 seconds.</p>
<input id="n" placeholder="Name this device, e.g. Budi's phone"><button id="b" onclick="go()">Start test</button><pre id="o"></pre>
<script>
const $=i=>document.getElementById(i),o=t=>$('o').textContent+=t+'\n';
async function stream(url,ms){const t0=performance.now();let n=0;const c=new AbortController(),to=setTimeout(()=>c.abort(),ms);try{const r=await fetch(url,{cache:'no-store',signal:c.signal}),rd=r.body.getReader();for(;;){const x=await rd.read();if(x.done)break;n+=x.value.length}}catch(e){if(!n)throw e}clearTimeout(to);return n*8/((performance.now()-t0)/1000)/1e6}
async function go(){$('b').disabled=true;$('o').textContent='';let ping=null,dl=null,ul=null,net=null;
try{const p=[];for(let i=0;i<8;i++){const t=performance.now();await fetch('/dl?kb=1&_='+i+'_'+Date.now(),{cache:'no-store'});p.push(performance.now()-t)}p.sort((a,b)=>a-b);ping=p[p.length>>1];o('Ping to laptop: '+ping.toFixed(0)+' ms')}catch(e){o('Ping failed: '+e)}
try{dl=await stream('/dl?mb=30&_='+Date.now(),8000);o('Download via hotspot: '+dl.toFixed(1)+' Mbps')}catch(e){o('Download failed: '+e)}
try{const t=performance.now();await fetch('/ul',{method:'POST',body:new Uint8Array(6*1048576)});ul=48/((performance.now()-t)/1000);o('Upload via hotspot: '+ul.toFixed(1)+' Mbps')}catch(e){o('Upload failed: '+e)}
try{net=await stream('https://speed.cloudflare.com/__down?bytes=40000000',8000);o('Internet download: '+net.toFixed(1)+' Mbps')}catch(e){o('Internet test failed: '+e)}
try{await fetch('/report?'+new URLSearchParams({name:$('n').value,ping:ping??'',dl:dl??'',ul:ul??'',net:net??''}));o('Sent to NetLab. Done.')}catch(e){o('Could not send result: '+e)}
$('b').disabled=false}
</script></body></html>"""

# ---- Gateway: HTTP/HTTPS proxy with a per-device speed limit and a domain-based content filter ----
CATS = {
    "adult": ["pornhub.com", "xvideos.com", "xnxx.com", "xhamster.com", "redtube.com", "youporn.com", "onlyfans.com", "spankbang.com", "chaturbate.com"],
    "gambling": ["bet365.com", "1xbet.com", "stake.com", "pokerstars.com", "draftkings.com", "fanduel.com", "betway.com", "888casino.com"],
    "vpn_proxy": ["proxysite.com", "hide.me", "nordvpn.com", "protonvpn.com", "windscribe.com", "hidemyass.com", "kproxy.com", "croxyproxy.com", "psiphon.ca"],
    "social": ["facebook.com", "instagram.com", "tiktok.com", "x.com", "twitter.com", "snapchat.com"],
}
KW = ["porn", "xvideos", "xnxx", "xhamster", "hentai"]  # hostname keywords, only used with the adult category
POL = {"cats": ["adult"], "custom": [], "domains": set(), "kw": [], "dev": {}}
STAT = {}; PX = {"srv": None, "port": int(os.environ.get("NETLAB_PROXY_PORT", 8899))}
BK = {}; BL = threading.Lock()
PF = os.path.join(os.path.dirname(os.path.abspath(__file__)), "netlab_policy.json")

def rebuild():
    d = set(POL["custom"])
    for c in POL["cats"]: d.update(CATS.get(c, []))
    POL["domains"] = d; POL["kw"] = KW if "adult" in POL["cats"] else []

def psave():
    try: open(PF, "w").write(json.dumps({k: POL[k] for k in ("cats", "custom", "dev")}))
    except Exception: pass

try:
    POL.update(json.load(open(PF)))
except Exception: pass
rebuild()

def blocked(h):
    h = h.lower().rstrip(".")
    return any(h == d or h.endswith("." + d) for d in POL["domains"]) or any(k in h for k in POL["kw"])

def safe_ip(host):  # never let a hotspot device reach this laptop or the local network through the proxy
    for a in socket.getaddrinfo(host, None, socket.AF_INET):
        if ipaddress.ip_address(a[4][0]).is_global: return a[4][0]
    raise ValueError("private or unresolvable address")

def throttle(ip, d, n):
    mb = (POL["dev"].get(ip) or {}).get("limit") or 0
    if not mb: return 0
    k = (ip, d); now = time.time()
    with BL:
        t = max(BK.get(k, 0), now); BK[k] = t + n / (mb * 125000.0)
    return t - now

def stat(ip): return STAT.setdefault(ip, {"b": 0, "x": 0})

class P(socketserver.BaseRequestHandler):
    def reply(self, code, text):
        body = f"<h2>{text}</h2><p>NetLab gateway</p>".encode()
        try: self.request.sendall(f"HTTP/1.1 {code} {text}\r\nContent-Type: text/html\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)
        except Exception: pass
    def handle(self):
        c = self.request; ip = self.client_address[0]; up = None; c.settimeout(30)
        try:
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < 65536:
                d = c.recv(4096)
                if not d: return
                buf += d
            head, _, rest = buf.partition(b"\r\n\r\n")
            lines = head.decode("latin-1").split("\r\n"); parts = lines[0].split(" ")
            if len(parts) < 3: return
            meth, target = parts[0], parts[1]
            if meth == "CONNECT":
                host, _, port = target.rpartition(":"); port = int(port or 443)
            else:
                u = urlparse(target); host = u.hostname; port = u.port or 80
                if not host: return self.reply(400, "This is a proxy: set it in the device's Wi-Fi proxy settings")
            if (POL["dev"].get(ip) or {}).get("filter") and blocked(host):
                stat(ip)["x"] += 1; return self.reply(403, "Blocked by NetLab content filter")
            try: addr = safe_ip(host)
            except Exception: return self.reply(502, "Cannot reach this address")
            up = socket.create_connection((addr, port), 10)
            if meth == "CONNECT": c.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            else:
                path = (u.path or "/") + ("?" + u.query if u.query else "")
                hs = [l for l in lines[1:] if l.split(":", 1)[0].lower() not in ("proxy-connection", "connection", "keep-alive", "proxy-authorization")]
                up.sendall((f"{meth} {path} {parts[2]}\r\n" + "\r\n".join(hs) + "\r\nConnection: close\r\n\r\n").encode("latin-1"))
            if rest: up.sendall(rest)
            c.settimeout(None); up.settimeout(None); st = stat(ip)
            while PX["srv"]:
                r, _, _ = select.select([c, up], [], [], 30)
                if not r: return
                for sk in r:
                    d = sk.recv(16384)
                    if not d: return
                    w = throttle(ip, "u" if sk is c else "d", len(d))
                    if w > 0: time.sleep(w)
                    (up if sk is c else c).sendall(d); st["b"] += len(d)
        except Exception: pass
        finally:
            if up: up.close()

def lanip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("8.8.8.8", 80)); a = s.getsockname()[0]; s.close(); return a
    except Exception: return "?"

def proxy_set(on):
    if on and not PX["srv"]:
        class S(socketserver.ThreadingTCPServer): allow_reuse_address = True; daemon_threads = True
        PX["srv"] = S(("0.0.0.0", PX["port"]), P); threading.Thread(target=PX["srv"].serve_forever, daemon=True).start()
    elif not on and PX["srv"]:
        srv = PX["srv"]; PX["srv"] = None; srv.shutdown(); srv.server_close()

def policy():
    return {"run": bool(PX["srv"]), "port": PX["port"], "ip": lanip(), "cats": POL["cats"], "custom": POL["custom"], "catlist": list(CATS), "dev": POL["dev"], "stat": STAT, "t": time.time()}

def policy_dev(q):
    ip = chk(q["ip"]); d = POL["dev"].setdefault(ip, {"limit": 0.0, "filter": False})
    if "limit" in q: d["limit"] = max(0.0, min(1000.0, float(q["limit"] or 0)))
    if "filter" in q: d["filter"] = q["filter"] == "1"
    psave(); return {"ok": 1}

def policy_block(q):
    POL["cats"] = [c for c in q.get("cats", "").split(",") if c in CATS]
    POL["custom"] = [x.lower() for x in re.split(r"[\s,]+", q.get("custom", "")) if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.\-]*", x)]
    rebuild(); psave(); return {"ok": 1}

def api(p, q):
    if p == "/api/info": return info()
    if p == "/api/ping": return ping(chk(q["host"]))
    if p == "/api/ipcheck": return ipcheck(chk(q["ip"]))
    if p == "/api/dns": return dnsq("system" if q["server"] == "system" else chk(q["server"]), chk(q["name"]))
    if p == "/api/load/start":
        start(max(1, min(64, int(q["conns"]))), float(q.get("limit") or 0), max(3, min(120, int(float(q["dur"])))), "up" if q["kind"] == "up" else "down"); return {"ok": 1}
    if p == "/api/load/status": return status()
    if p == "/api/load/stop": L["stop"] = True; return {"ok": 1}
    if p == "/api/users/start":
        conns = [max(1, min(32, int(x))) for x in q["conns"].split(",")][:20]
        users_start(conns, max(0.0, float(q.get("cap") or 0)), max(3, min(120, int(float(q["dur"]))))); return {"ok": 1}
    if p == "/api/users/status": return users_status()
    if p == "/api/users/stop": U["stop"] = True; return {"ok": 1}
    if p == "/api/scan": return scan()
    if p == "/api/devrep": return DEV
    if p == "/api/policy": return policy()
    if p == "/api/policy/proxy": proxy_set(q.get("on") == "1"); return policy()
    if p == "/api/policy/dev": return policy_dev(q)
    if p == "/api/policy/block": return policy_block(q)
    return {"error": "404"}

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def local(self): return self.client_address[0] in ("127.0.0.1", "::1")
    def send(self, body, ct):
        self.send_response(200); self.send_header("Content-Type", ct); self.send_header("Content-Length", str(len(body))); self.send_header("Cache-Control", "no-store"); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        u = urlparse(self.path); q = {k: v[0] for k, v in parse_qs(u.query).items()}
        # other devices on the hotspot may only use the speed-test page; the full tool stays local
        if not self.local() and u.path not in ("/m", "/dl", "/report"): return self.send_error(403)
        if u.path == "/": return self.send(PAGE.encode(), "text/html; charset=utf-8")
        if u.path == "/m": return self.send(MOBILE.encode(), "text/html; charset=utf-8")
        if u.path == "/dl":
            n = int(q["mb"]) * 1048576 if "mb" in q else int(q.get("kb", 1)) * 1024
            n = max(1, min(n, 100 * 1048576)); blob = b"0" * 65536
            self.send_response(200); self.send_header("Content-Type", "application/octet-stream"); self.send_header("Content-Length", str(n)); self.send_header("Cache-Control", "no-store"); self.end_headers()
            try:
                while n > 0: c = blob[:min(n, 65536)]; self.wfile.write(c); n -= len(c)
            except Exception: pass
            return
        if u.path == "/report":
            DEV[self.client_address[0]] = {"name": (q.get("name") or "")[:30], "ping": num(q.get("ping")), "dl": num(q.get("dl")), "ul": num(q.get("ul")), "net": num(q.get("net")), "t": time.time()}
            return self.send(b'{"ok":1}', "application/json")
        try: body = json.dumps(api(u.path, q)).encode()
        except Exception as e: body = json.dumps({"error": str(e)}).encode()
        self.send(body, "application/json")
    def do_POST(self):
        if urlparse(self.path).path != "/ul": return self.send_error(404)
        left = int(self.headers.get("Content-Length") or 0)
        if left > 64 * 1048576: return self.send_error(413)
        while left > 0:
            b = self.rfile.read(min(65536, left))
            if not b: break
            left -= len(b)
        self.send(b"ok", "text/plain")

PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>NetLab</title><meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{color-scheme:light dark;--bg:#f5f6fa;--card:#fff;--tx:#161a23;--mu:#6b7280;--bd:#e3e6ee;--a:#6366f1;--a2:#8b5cf6;--g:#10b981;--r:#ef4444;--y:#f59e0b}
@media(prefers-color-scheme:dark){:root{--bg:#0d0f16;--card:#171a24;--tx:#e8eaf2;--mu:#8b92a6;--bd:#272b3a}}
*{box-sizing:border-box}body{margin:0;font:14.5px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;background:var(--bg);color:var(--tx);display:flex;min-height:100vh}
aside{width:220px;padding:20px 14px;border-right:1px solid var(--bd);position:sticky;top:0;height:100vh;flex-shrink:0}
.logo{font:800 20px system-ui;background:linear-gradient(90deg,var(--a),var(--a2));-webkit-background-clip:text;color:transparent;margin:0 8px 18px}
aside button{display:block;width:100%;text-align:left;padding:10px 12px;margin:3px 0;border:0;border-radius:10px;background:none;color:var(--mu);font:600 14px system-ui;cursor:pointer}
aside button.on{background:linear-gradient(90deg,var(--a),var(--a2));color:#fff}aside button:not(.on):hover{background:var(--bd)}
main{flex:1;padding:24px;max-width:980px;min-width:0}h1{margin:0 0 4px;font-size:24px}h3{margin:0 0 8px}.sub{color:var(--mu);margin:0 0 18px}
.card{background:var(--card);border:1px solid var(--bd);border-radius:14px;padding:16px;margin:14px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}.tile{background:var(--bg);border-radius:10px;padding:10px 12px}.tile small{color:var(--mu);display:block}.tile b{font:700 20px ui-monospace,monospace;word-break:break-all}
input,select,textarea{font:inherit;padding:8px 10px;border:1px solid var(--bd);border-radius:8px;background:var(--bg);color:var(--tx)}textarea{width:100%}
button.b{padding:9px 16px;border:0;border-radius:9px;background:linear-gradient(90deg,var(--a),var(--a2));color:#fff;font:600 14px system-ui;cursor:pointer}button.g{padding:9px 14px;border:1px solid var(--bd);border-radius:9px;background:none;color:var(--tx);cursor:pointer}button:disabled{opacity:.5}
.row{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin:8px 0}.mu{color:var(--mu)}.ok{color:var(--g);font-weight:700}.bad{color:var(--r);font-weight:700}.warn{color:var(--y);font-weight:600}
.seg{display:inline-flex;border:1px solid var(--bd);border-radius:10px;overflow:hidden}.seg button{border:0;padding:8px 16px;background:none;color:var(--tx);cursor:pointer;font-weight:600}.seg .on{background:var(--a);color:#fff}
.how{border-left:3px solid var(--a);padding:6px 12px;background:var(--bg);border-radius:0 8px 8px 0;margin:10px 0}.how ol{margin:4px 0;padding-left:20px}
canvas{width:100%;height:110px;background:var(--bg);border-radius:10px}table{width:100%;border-collapse:collapse}th,td{padding:8px;border-bottom:1px solid var(--bd);text-align:left;vertical-align:middle}th{color:var(--mu);font-size:12px;text-transform:uppercase}td input{width:100%}
.bar{height:8px;border-radius:4px;margin:3px 0}.pill{display:inline-block;padding:2px 10px;border-radius:20px;font-size:12px;font-weight:700;background:var(--a);color:#fff}
@media(max-width:760px){body{flex-direction:column}aside{width:auto;height:auto;position:static;display:flex;flex-wrap:wrap;gap:4px;border:0}aside button{width:auto}.logo{width:100%}}
@media print{aside,.noprint{display:none}}
</style></head><body>
<aside><div class="logo">NetLab</div><div id="nav"></div></aside>
<main>
<div class="row noprint" style="justify-content:space-between"><span class="mu">Recording results to:</span><div class="seg" id="seg"></div></div>

<section id="p0"><h1>Overview</h1><p class="sub">Your network at a glance. Phone hotspot = the "router", laptop = the only client.</p>
<div class="card"><div class="grid" id="tiles"></div><div class="row"><button class="g" onclick="info()">Refresh</button></div></div>
<div class="card"><h3>Experiment progress</h3><div id="prog"></div></div>
<div class="card how"><b>Recommended order</b><ol><li>Speed &amp; Throttle (safe)</li><li>Many Users (auto limit)</li><li>DNS Filter (no settings changed)</li><li>IP Conflict (last, it can cut your internet)</li><li>Report: export CSV</li></ol></div></section>

<section id="p1" hidden><h1>IP Conflict</h1><p class="sub">Experiment 1: what happens when two devices claim the same IP.</p>
<div class="card how"><b>Idea:</b> the hotspot only has one client, so you create the conflict by giving your laptop the <b>phone's own IP (the gateway)</b>. Before = manual conflicting IP, After = back to automatic (DHCP). See the guide for the exact clicks.</div>
<div class="card"><h3>Live ping</h3><div class="row">Target <input id="h1" value="8.8.8.8" size="12"> Duration (s) <input id="d1" type="number" value="60" style="width:80px"><button class="b" id="b1" onclick="run1()">Start</button><button class="g" onclick="stop1=true">Stop</button></div>
<canvas id="cv1" width="900" height="110"></canvas><div class="grid" id="st1" style="margin-top:10px"></div></div>
<div class="card"><h3>Is this IP in use?</h3><div class="row"><input id="ic" placeholder="e.g. 172.20.10.1" size="18"><button class="b" onclick="ipcheck()">Check</button></div><div id="ico" class="mu"></div></div></section>

<section id="p2" hidden><h1>Speed &amp; Throttle</h1><p class="sub">Experiment 2: how a full download affects latency, with and without a bandwidth cap.</p>
<div class="card"><h3>Speed test</h3><div class="row"><button class="b" id="bq" onclick="quick()">Run (~15 s)</button><span class="mu">Run it first: the average speed is what you base your limit on.</span></div>
<canvas id="cvq" width="900" height="110"></canvas><div class="grid" id="sq" style="margin-top:10px"></div></div>
<div class="card"><h3>Throttle test</h3>
<div class="how"><b>What is the point?</b> Without a cap, a few heavy downloads fill the whole link and every other app waits in line, so ping rises. With a cap below the link speed, the line keeps some room free and ping stays low. This test shows that effect.<br><b>Are you the router?</b> Yes, in effect. NetLab applies the cap on your laptop, which is what a router's bandwidth rule does for a device. It models the router rule, it does not change the real hotspot.</div>
<div class="row">Connections <input id="c2" type="number" value="16" style="width:70px"> Limit Mbps (empty = none) <input id="l2" type="number" style="width:90px"> Duration (s) <input id="d2" type="number" value="20" style="width:70px"><button class="b" id="b2" onclick="run2()">Start</button><button class="g" onclick="api('load/stop')">Stop</button></div>
<div class="warn" id="w2"></div><small class="mu">Speed (Mbps) over time</small><canvas id="cvs2" width="900" height="110"></canvas><small class="mu">Ping (ms) over time, red marks = lost packets</small><canvas id="cv2" width="900" height="110"></canvas><div class="grid" id="st2" style="margin-top:10px"></div></div></section>

<section id="p3" hidden><h1>Many Users</h1><p class="sub">Experiment 4: many users share one line, and the line limits each user automatically.</p>
<div class="card how"><b>Idea:</b> NetLab creates N virtual users on your laptop. User 1 is a heavy user (many connections), the others are normal (1 connection each). With <b>no limit</b>, speed is shared per connection, so the heavy user grabs most of the line. With <b>auto limit</b>, every user is capped at <b>line speed &divide; N</b>, and the cap shrinks by itself as more users join. That is what a router's fair-share rule does.<br><b>Honest note:</b> all virtual users run on one laptop and one hotspot, so this simulates many devices, it is not many real devices.</div>
<div class="card"><div class="row">Users <input id="n4" type="number" value="5" style="width:70px"> Heavy user connections <input id="h4" type="number" value="8" style="width:70px"> Line speed Mbps <input id="k4" type="number" style="width:90px" placeholder="from quick test"> Duration (s) <input id="d4" type="number" value="20" style="width:70px"></div>
<div class="row">Mode <select id="m4"><option value="free">No limit (saved as BEFORE)</option><option value="auto">Auto limit = line / users (saved as AFTER)</option></select><button class="b" id="b4" onclick="run4()">Start</button><button class="g" onclick="api('users/stop')">Stop</button></div>
<div class="warn" id="cap4"></div><div class="grid" id="st4"></div><table id="t4"></table></div></section>

<section id="p4" hidden><h1>DNS Filter</h1><p class="sub">Experiment 3: does the filtering DNS block what it should, and can it be bypassed?</p>
<div class="card how"><b>How this works with phone + laptop (no settings changed)</b><ol>
<li><b>Before:</b> ask Google 8.8.8.8 (no filter) about the test domains. They should resolve to IP addresses.</li>
<li><b>After:</b> ask CleanBrowsing Family 185.228.168.168 about the same domains. Filtered ones should come back blocked (no IP, NXDOMAIN, or 0.0.0.0).</li>
<li>NetLab always asks 8.8.8.8 too as a reference, so "blocked here but open on 8.8.8.8" = the filter works, and the bypass test is already built in.</li>
<li>Put 1-2 normal domains in "normal" as a control: they must stay open or the filter is too aggressive (or the server is failing).</li></ol></div>
<div class="card"><div class="row">Server <select id="s3"><option value="8.8.8.8">Google 8.8.8.8 (no filter)</option><option value="185.228.168.168">CleanBrowsing Family 185.228.168.168</option><option value="185.228.169.168">CleanBrowsing Family 185.228.169.168</option><option value="127.0.0.1">Local filter 127.0.0.1 (dnsfilter.py)</option><option value="system">System DNS (hotspot default)</option></select></div>
Domains that should be blocked (space separated)<textarea id="bl" rows="2">pornhub.com xvideos.com xnxx.com proxysite.com</textarea>
Normal domains (must stay open)<textarea id="nl" rows="1">google.com wikipedia.org</textarea>
<div class="row"><label><input type="checkbox" id="df"> A different IP than 8.8.8.8 counts as blocked (use only if the filter redirects to a block page)</label></div>
<div class="row"><button class="b" id="b3" onclick="run3()">Run test</button></div><div id="o3" class="mu"></div><table id="t3o"></table></div></section>

<section id="p5" hidden><h1>Report</h1><p class="sub">Before vs After. Cells are editable; the manual rows are yours to fill.</p>
<div class="card"><table id="rt"></table><div class="row noprint"><button class="b" onclick="expR()">Export CSV</button><button class="g" onclick="print()">Print / PDF</button><button class="g" onclick="if(confirm('Delete all results?')){R={};localStorage.removeItem('nl_r');drawR()}">Reset</button></div></div>
<div class="card"><h3>Visual comparison</h3><div id="bars"></div></div></section>
<section id="p6" hidden><h1>Devices</h1><p class="sub">Who is connected to the hotspot, how good each connection is, and each device's speed.</p>
<div class="card"><div class="row"><button class="b" id="b6" onclick="scan()">Scan devices</button><button class="b" id="b6q" onclick="quality()">Measure ping quality (15 s)</button><button class="g" onclick="expD()">Export CSV</button><button class="g" onclick="print()">Print / PDF</button></div>
<div class="warn" id="w6"></div><div class="grid" id="st6"></div><div style="overflow-x:auto"><table id="t6"></table></div></div>
<div class="card"><h3>Gateway: speed limit and content filter per device</h3>
<div class="how"><b>How it works:</b> this laptop becomes a proxy. A device that uses it gets its own speed limit and a domain filter; the hotspot itself cannot do either. On each device: Wi-Fi settings &rarr; Configure Proxy &rarr; Manual &rarr; Server <b id="gip">-</b>, Port <b id="gport">-</b>. Devices without that setting are not limited or filtered. The filter works on domain names only (it cannot read HTTPS content). The limit applies to download and upload each.</div>
<div class="row"><button class="b" id="bg" onclick="gwToggle()">Start gateway</button><span id="gst" class="mu"></span></div>
<div class="row"><b>Block:</b><span id="gcats"></span></div>
<textarea id="gcu" rows="2" placeholder="Extra domains to block, space separated"></textarea>
<div class="row"><button class="g" onclick="saveBlock()">Save filter</button><span class="mu" id="gsv"></span></div>
<div style="overflow-x:auto"><table id="t7"></table></div>
<div class="row">All devices: limit <input id="ga" type="number" min="0" step="any" style="width:80px" placeholder="Mbps"> <label><input type="checkbox" id="gf"> filter on</label><button class="g" onclick="applyAll()">Apply to all</button><span class="mu">Limit 0 or empty = no limit.</span></div></div>
<div class="card how" id="m6"><b>Speed per device:</b> scan first, then follow the instructions here.</div>
<div class="card how"><b>What the numbers mean</b><ul><li><b>Ping / loss / jitter</b>: measured by this laptop to each device (automatic).</li><li><b>Hotspot down/up</b>: the Wi-Fi speed between that device and this laptop, through the phone hotspot.</li><li><b>Internet down</b>: that device's own speed to the internet. Both come from the device itself, because this laptop cannot see other devices' traffic.</li></ul></div></section>
</main>
<script>
const $=i=>document.getElementById(i),sleep=ms=>new Promise(r=>setTimeout(r,ms)),esc=s=>String(s).replace(/&/g,'&amp;').replace(/"/g,'&quot;').replace(/</g,'&lt;');
const api=async p=>{try{return await(await fetch('/api/'+p)).json()}catch(e){return{error:String(e)}}};
const fmt=(x,d=1)=>(x==null||isNaN(x))?'-':x.toFixed(d);
const st=s=>{const ok=s.filter(x=>x!=null),l=s.length-ok.length;return{n:s.length,lost:l,loss:s.length?l/s.length*100:0,avg:ok.length?ok.reduce((a,b)=>a+b,0)/ok.length:NaN,max:ok.length?Math.max(...ok):NaN}};
const tiles=(id,a)=>$(id).innerHTML=a.map(([k,v])=>`<div class="tile"><small>${k}</small><b>${v}</b></div>`).join('');
const NAMES=['Overview','IP Conflict','Speed & Throttle','Many Users','DNS Filter','Report','Devices'];let MODE='before';
$('nav').innerHTML=NAMES.map((n,i)=>`<button data-i="${i}" onclick="tab(${i})">${n}</button>`).join('');
$('seg').innerHTML=['before','after'].map(m=>`<button data-m="${m}" onclick="setMode('${m}')">${m.toUpperCase()}</button>`).join('');
function tab(n){NAMES.forEach((_,i)=>$('p'+i).hidden=i!=n);document.querySelectorAll('#nav button').forEach(b=>b.classList.toggle('on',b.dataset.i==n));if(n==5)drawR();if(n==3&&!$('k4').value&&lastDown)$('k4').value=Math.round(lastDown);if(n==0)prog();clearInterval(poll6);if(n==6){if(!DV.length)scan();poll();poll6=setInterval(poll,2000)}}
function setMode(m){MODE=m;document.querySelectorAll('#seg button').forEach(b=>b.classList.toggle('on',b.dataset.m==m))}

// ---- results ----
const ROWS=[[1,'Packet loss during conflict (%)',1,'low'],[1,'Conflict warning shown? (manual)',0],[2,'Ping delay while download is full (ms)',1,'low'],[2,'Packet loss while download is full (%)',1,'low'],[2,'Video call quality (manual)',0],[3,'Test domains blocked (x out of y)',0],[3,'Bypassed when DNS is changed by hand?',0],[4,"Heavy user's share of the line (%)",1,'low'],[4,'Slowest user speed (Mbps)',1,'high'],[4,'Fairness index (1 = perfectly fair)',1,'high']];
let R=JSON.parse(localStorage.getItem('nl_r')||'{}');
function setR(i,v,w){w=w||MODE;(R[i]=R[i]||{})[w]=String(v);localStorage.setItem('nl_r',JSON.stringify(R));drawR()}
const gv=(i,w)=>(R[i]&&R[i][w])||'';
function drawR(){$('rt').innerHTML='<tr><th>Exp</th><th>Measure</th><th>Before</th><th>After</th><th>Change</th></tr>'+ROWS.map((r,i)=>{const b=parseFloat(gv(i,'before')),a=parseFloat(gv(i,'after')),d=r[2]&&!isNaN(a)&&!isNaN(b)?a-b:null;return`<tr><td>${r[0]}</td><td>${r[1]}</td>`+['before','after'].map(w=>`<td><input value="${esc(gv(i,w))}" onchange="setR(${i},this.value,'${w}')"></td>`).join('')+`<td class="${d==null?'':((r[3]=='high'?d>0:d<0)?'ok':'bad')}">${d==null?'':(d>0?'+':'')+fmt(d)}</td></tr>`}).join('');
$('bars').innerHTML=ROWS.map((r,i)=>[r,i]).filter(([r])=>r[2]).map(([r,i])=>{const b=parseFloat(gv(i,'before'))||0,a=parseFloat(gv(i,'after'))||0,m=Math.max(b,a,.01);return`<div style="margin:10px 0"><b>${r[1]}</b><div class="bar" style="width:${b/m*100}%;background:var(--r)"></div><small class="mu">Before ${fmt(b)}</small><div class="bar" style="width:${a/m*100}%;background:var(--g)"></div><small class="mu">After ${fmt(a)}</small></div>`}).join('')}
function expR(){const t=[['Experiment','Measure','Before','After'],...ROWS.map((r,i)=>[r[0],r[1],gv(i,'before'),gv(i,'after')])].map(r=>r.map(c=>'"'+String(c).replace(/"/g,'""')+'"').join(',')).join('\n');const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([t],{type:'text/csv'}));a.download='results.csv';a.click()}
function prog(){$('prog').innerHTML=[[0,'Experiment 1: IP conflict'],[2,'Experiment 2: speed & throttle'],[5,'Experiment 3: DNS filter'],[7,'Experiment 4: many users']].map(([i,n])=>`<div class="row"><span style="width:240px">${n}</span><span class="pill" style="background:${gv(i,'before')?'var(--g)':'var(--bd)'}">Before</span><span class="pill" style="background:${gv(i,'after')?'var(--g)':'var(--bd)'}">After</span></div>`).join('')}

// ---- overview ----
async function info(){const i=await api('info');tiles('tiles',i.error?[['Error',i.error]]:[['Laptop IP',i.ip],['Gateway (phone)',i.gw||'-'],['DNS',(i.dns||[]).join(', ')||'-'],['OS',i.os]])}

// ---- ping + chart ----
function chart(id,s,unit='ms',col='#6366f1'){const c=$(id),x=c.getContext('2d'),W=c.width,H=c.height;x.clearRect(0,0,W,H);const ok=s.filter(v=>v!=null),mx=Math.max(unit=='ms'?50:1,...ok)*1.1;x.strokeStyle=col;x.lineWidth=2;x.beginPath();let st=false;const n=Math.max(s.length,60);s.forEach((v,i)=>{const px=i/(n-1)*W;if(v==null){x.fillStyle='#ef4444';x.fillRect(px-2,H-8,4,8);st=false}else{const py=H-v/mx*(H-14)-4;st?x.lineTo(px,py):x.moveTo(px,py);st=true}});x.stroke();x.fillStyle='#8b92a6';x.font='11px system-ui';x.fillText(Math.round(mx)+' '+unit,4,12)}
async function pingLoop(host,secs,onTick,stop){const s=[],t0=Date.now();while(Date.now()-t0<secs*1000&&!stop()){const t=Date.now(),r=await api('ping?host='+encodeURIComponent(host));s.push(r.ok?r.ms:null);onTick(s);const w=1000-(Date.now()-t);if(w>0)await sleep(w)}return s}
const pt=(id,cv,s)=>{const x=st(s);chart(cv,s);tiles(id,[['Sent',x.n],['Lost',x.lost],['Loss %',fmt(x.loss)],['Avg ms',fmt(x.avg)],['Max ms',fmt(x.max)]])};

// ---- 1 IP conflict ----
let stop1=false;
async function run1(){stop1=false;$('b1').disabled=true;const s=await pingLoop($('h1').value.trim(),+$('d1').value||60,s=>pt('st1','cv1',s),()=>stop1);if(s.length)setR(0,fmt(st(s).loss));$('b1').disabled=false}
async function ipcheck(){$('ico').textContent='Checking...';const r=await api('ipcheck?ip='+encodeURIComponent($('ic').value.trim()));$('ico').innerHTML=r.error?r.error:r.self?'This IP belongs to this laptop.':r.inuse?`<span class="bad">IN USE</span> by another device (MAC ${r.mac||'?'}, ping ${r.ok?fmt(r.ms)+' ms':'no reply'}).`:'<span class="ok">No answer</span> (ping and ARP): probably free.'}

// ---- 2 speed ----
let lastDown=0;
async function runLoad(conns,limit,dur,kind,host,onP){await api(`load/start?conns=${conns}&limit=${limit}&dur=${dur}&kind=${kind}`);let s=[],sp=[],pb=0,pt0=null;const pl=host?pingLoop(host,dur,x=>{s=x},()=>false):Promise.resolve();let d;do{await sleep(1000);d=await api('load/status');if(pt0!=null&&d.t>pt0)sp.push((d.bytes-pb)*8/(d.t-pt0)/1e6);pb=d.bytes;pt0=d.t;onP&&onP(d,s,sp)}while(d.run);await pl;return{mbps:d.mbps,err:d.err,ping:s.length?st(s):null,s,sp}}
async function quick(){$('bq').disabled=true;tiles('sq',[['Idle ping ms','...'],['Average speed','-']]);const p=st(await pingLoop('8.8.8.8',5,()=>{},()=>false)),t=m=>tiles('sq',[['Idle ping ms',fmt(p.avg)],['Average speed Mbps',m]]);t('...');
const r=await runLoad(4,0,10,'down','',(d,s,sp)=>{chart('cvq',sp,'Mbps','#10b981');t(fmt(d.mbps))});lastDown=r.mbps;chart('cvq',r.sp,'Mbps','#10b981');t(fmt(r.mbps));if(r.err)$('sq').insertAdjacentHTML('beforeend',`<div class="warn">${esc(r.err)}</div>`);$('bq').disabled=false}
async function run2(){const lim=+$('l2').value||0;$('w2').textContent=(lim&&lastDown&&lim>=lastDown*.9)?`Limit ${lim} Mbps is close to or above your measured ${fmt(lastDown)} Mbps, so it will not be noticeable. Use about 70-80% of it.`:'';
$('b2').disabled=true;const show=(m,s,sp)=>{chart('cvs2',sp,'Mbps','#10b981');pt('st2','cv2',s);$('st2').insertAdjacentHTML('afterbegin',`<div class="tile"><small>Average speed Mbps</small><b>${fmt(m)}</b></div>`)};
const r=await runLoad(+$('c2').value||1,lim,+$('d2').value||20,'down','8.8.8.8',(d,s,sp)=>show(d.mbps,s,sp));show(r.mbps,r.s,r.sp);if(r.err)$('w2').textContent=r.err;if(r.ping){setR(2,fmt(r.ping.avg));setR(3,fmt(r.ping.loss))}$('b2').disabled=false}

// ---- 4 many users ----
async function run4(){const N=Math.max(2,Math.min(20,+$('n4').value||5)),H=+$('h4').value||8,link=+$('k4').value||0,auto=$('m4').value=='auto',dur=+$('d4').value||20,conns=[H,...Array(N-1).fill(1)];
if(auto&&!link){alert('Enter the line speed first (run the quick speed test on the Speed page).');return}
const cap=auto?link/N:0;$('cap4').textContent=auto?`Auto limit: ${fmt(link)} Mbps / ${N} users = ${fmt(cap,2)} Mbps per user`:'';$('b4').disabled=true;
await api(`users/start?conns=${conns.join(',')}&cap=${cap}&dur=${dur}`);let s=[];const pl=pingLoop('8.8.8.8',dur,x=>{s=x},()=>false);let d;
do{await sleep(1000);d=await api('users/status');draw4(d.mbps,conns,s)}while(d.run);await pl;const r=draw4(d.mbps,conns,s);
const w=auto?'after':'before';setR(7,fmt(r.share),w);setR(8,fmt(r.min,2),w);setR(9,fmt(r.jain,2),w);$('b4').disabled=false}
function draw4(m,conns,s){const sum=m.reduce((a,b)=>a+b,0),mx=Math.max(...m,.01),jain=sum?sum*sum/(m.length*m.reduce((a,b)=>a+b*b,0)):0,share=sum?m[0]/sum*100:0,p=st(s);
tiles('st4',[['Total Mbps',fmt(sum)],['Heavy user share %',fmt(share)],['Slowest user Mbps',fmt(Math.min(...m),2)],['Fairness index',fmt(jain,2)],['Ping avg ms',fmt(p.avg)],['Ping loss %',fmt(p.loss)]]);
$('t4').innerHTML='<tr><th>User</th><th>Connections</th><th>Mbps</th><th></th></tr>'+m.map((v,i)=>`<tr><td>User ${i+1}${i?'':' (heavy)'}</td><td>${conns[i]}</td><td>${fmt(v,2)}</td><td style="width:45%"><div class="bar" style="width:${v/mx*100}%;background:${i?'var(--a)':'var(--y)'}"></div></td></tr>`).join('');return{share,min:Math.min(...m),jain}}

// ---- 3 DNS ----
const res=a=>!a.error&&a.rcode==0&&a.ips.length>0;
function verdict(a,ref,diff){if(a.error)return'ERROR';const bad=a.rcode!=0||!a.ips.length||a.ips.some(i=>/^(0\.0\.0\.0|127\.)/.test(i));if(!res(ref))return bad?'N/A (reference failed too)':'RESOLVE';if(bad)return'BLOCKED';if(!a.ips.some(i=>ref.ips.includes(i)))return diff?'BLOCKED':'DIFFERENT IP (check manually)';return'RESOLVE'}
async function run3(){const srv=$('s3').value,bl=$('bl').value.split(/\s+/).filter(Boolean),nl=$('nl').value.split(/\s+/).filter(Boolean),diff=$('df').checked;if(!bl.length){alert('Enter at least one domain that should be blocked.');return}
$('b3').disabled=true;$('o3').textContent='Testing...';const rows=[];
for(const [d,g] of [...bl.map(d=>[d,'should block']),...nl.map(d=>[d,'normal'])]){const a=await api(`dns?server=${encodeURIComponent(srv)}&name=${encodeURIComponent(d)}`),ref=await api(`dns?server=8.8.8.8&name=${encodeURIComponent(d)}`);rows.push({d,g,a,ref,v:verdict(a,ref,diff)})}
const x=rows.filter(r=>r.g=='should block'&&r.v=='BLOCKED').length,byp=rows.some(r=>r.g=='should block'&&r.v=='BLOCKED'&&res(r.ref)),nOk=rows.filter(r=>r.g=='normal'&&r.v=='RESOLVE').length,bp=x?(byp?'Yes':'No'):'-';
const show=a=>a.error?a.error:`rcode ${a.rcode}: ${a.ips.join(', ')||'(empty)'}`;
$('t3o').innerHTML='<tr><th>Domain</th><th>Type</th><th>Chosen server</th><th>8.8.8.8</th><th>Result</th></tr>'+rows.map(r=>`<tr><td>${esc(r.d)}</td><td>${r.g}</td><td>${show(r.a)}</td><td>${show(r.ref)}</td><td class="${r.v=='BLOCKED'?'ok':r.v=='RESOLVE'?'':'bad'}">${r.v}</td></tr>`).join('');
$('o3').innerHTML=`Blocked <b>${x}/${bl.length}</b> &nbsp;|&nbsp; Normal domains still open <b>${nOk}/${nl.length}</b> &nbsp;|&nbsp; Blocked but open via 8.8.8.8: <b>${bp}</b>`;setR(5,`${x} out of ${bl.length}`);setR(6,bp);$('b3').disabled=false}

// ---- 6 devices ----
let DV=[],DQ={},DS={},DN=JSON.parse(localStorage.getItem('nl_n')||'{}'),poll6=null;
const jit=s=>{const o=s.filter(x=>x!=null);if(o.length<2)return NaN;let t=0;for(let i=1;i<o.length;i++)t+=Math.abs(o[i]-o[i-1]);return t/(o.length-1)};
async function scan(){$('b6').disabled=true;$('w6').textContent='Scanning... (a few seconds)';const r=await api('scan');$('b6').disabled=false;if(r.error){$('w6').textContent=r.error;return}$('w6').textContent='';DV=r.devs;drawG();
$('m6').innerHTML=`<b>Speed per device:</b> on each phone or laptop you want to measure, join the hotspot, open the browser and go to <b>http://${r.me}:${location.port||80}/m</b>, then press Start. The result appears in the table above by itself. If it does not load, allow Python through the firewall on this laptop.`;drawD()}
async function poll(){const r=await api('devrep');if(!r.error){DS=r;drawD()}const g=await api('policy');if(!g.error){GP=g;drawG()}}
async function quality(){const t=DV.filter(d=>d.state!='laptop');if(!t.length){$('w6').textContent='Scan first.';return}$('b6q').disabled=true;await Promise.all(t.map(async d=>{DQ[d.ip]=await pingLoop(d.ip,15,x=>{DQ[d.ip]=x;drawD()},()=>false)}));$('b6q').disabled=false;drawD()}
function drawD(){if(document.activeElement&&$('t6').contains(document.activeElement))return;
const o=DV.filter(d=>d.state!='laptop'),up=o.filter(d=>d.state=='up').length;
tiles('st6',[['Devices connected (besides this laptop)',o.length],['Including this laptop',o.length+1],['Answer ping',up],['Seen in ARP only',o.length-up]]);
$('t6').innerHTML='<tr><th>Name</th><th>IP</th><th>MAC</th><th>Ping avg ms</th><th>Loss %</th><th>Jitter ms</th><th>Hotspot down Mbps</th><th>Hotspot up Mbps</th><th>Internet down Mbps</th></tr>'+DV.map(d=>{
const k=d.mac||d.ip,r=DS[d.ip]||{},me=d.state=='laptop',q=DQ[d.ip]?st(DQ[d.ip]):null,def=me?'This laptop':d.gw?'iPhone (hotspot)':(r.name||''),priv=d.mac&&(parseInt(d.mac[1],16)&2)?' <small class="mu">(private MAC)</small>':'';
return`<tr><td><input value="${esc(DN[k]||def)}" placeholder="name this device" onchange="DN['${k}']=this.value;localStorage.setItem('nl_n',JSON.stringify(DN))"></td><td>${d.ip}</td><td>${d.mac||'-'}${priv}</td><td>${q?fmt(q.avg):fmt(d.ms)}</td><td>${q?fmt(q.loss):'-'}</td><td>${q?fmt(jit(DQ[d.ip])):'-'}</td><td>${fmt(r.dl)}</td><td>${fmt(r.ul)}</td><td>${me?fmt(lastDown||null):fmt(r.net)}</td></tr>`}).join('')}
let GP=null,GPREV={};
async function gwToggle(){await api('policy/proxy?on='+(GP&&GP.run?0:1));await poll()}
async function saveBlock(){const c=[...document.querySelectorAll('#gcats input:checked')].map(x=>x.value).join(',');await api('policy/block?cats='+c+'&custom='+encodeURIComponent($('gcu').value));$('gsv').textContent='Saved';setTimeout(()=>$('gsv').textContent='',1500)}
async function setDev(ip,k,v){await api(`policy/dev?ip=${ip}&${k}=${encodeURIComponent(v)}`);await poll()}
async function applyAll(){for(const d of DV.filter(d=>d.state!='laptop'&&!d.gw))await api(`policy/dev?ip=${d.ip}&limit=${encodeURIComponent($('ga').value||0)}&filter=${$('gf').checked?1:0}`);await poll()}
function drawG(){if(!GP)return;$('gip').textContent=GP.ip;$('gport').textContent=GP.port;$('bg').textContent=GP.run?'Stop gateway':'Start gateway';$('gst').textContent=GP.run?'Running':'Stopped';
if(!$('gcats').children.length){$('gcats').innerHTML=GP.catlist.map(c=>`<label><input type="checkbox" value="${c}" ${GP.cats.includes(c)?'checked':''}> ${c.replace('_','/')}</label>`).join(' ');$('gcu').value=GP.custom.join(' ')}
if(document.activeElement&&$('t7').contains(document.activeElement))return;
const o=DV.filter(d=>d.state!='laptop'&&!d.gw);
$('t7').innerHTML='<tr><th>Device</th><th>IP</th><th>Limit Mbps</th><th>Filter</th><th>Now Mbps</th><th>Total MB</th><th>Blocked</th></tr>'+(o.length?o.map(d=>{const p=GP.dev[d.ip]||{},s=GP.stat[d.ip]||{b:0,x:0},pv=GPREV[d.ip],now=pv&&GP.t>pv[1]?(s.b-pv[0])*8/(GP.t-pv[1])/1e6:NaN;GPREV[d.ip]=[s.b,GP.t];
return`<tr><td>${esc(DN[d.mac||d.ip]||(DS[d.ip]||{}).name||'')||'-'}</td><td>${d.ip}</td><td><input type="number" min="0" step="any" style="width:90px" value="${p.limit||''}" onchange="setDev('${d.ip}','limit',this.value||0)"></td><td><input type="checkbox" ${p.filter?'checked':''} onchange="setDev('${d.ip}','filter',this.checked?1:0)"></td><td>${fmt(now,2)}</td><td>${fmt(s.b/1e6)}</td><td>${s.x}</td></tr>`}).join(''):'<tr><td colspan="7" class="mu">Scan devices first.</td></tr>')}
function expD(){const t=[...$('t6').rows].map(r=>[...r.cells].map(c=>c.querySelector('input')?c.querySelector('input').value:c.textContent)).map(r=>r.map(c=>'"'+String(c).replace(/"/g,'""')+'"').join(',')).join('\n');const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([t],{type:'text/csv'}));a.download='devices.csv';a.click()}

setMode('before');drawR();info();tab(0);
</script></body></html>
"""

if __name__ == "__main__":
    srv = http.server.ThreadingHTTPServer((os.environ.get("NETLAB_HOST", "0.0.0.0"), PORT), H)
    print(f"NetLab running at http://127.0.0.1:{PORT}  (Ctrl+C to stop)")
    threading.Timer(1, lambda: webbrowser.open(f"http://127.0.0.1:{PORT}")).start()
    try: srv.serve_forever()
    except KeyboardInterrupt: pass
