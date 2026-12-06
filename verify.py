#!/usr/bin/env python3
"""
1) دانلود subscriptionها (subs.txt)
2) نگه‌داشتن کانفیگ‌هایی که SNI دارند
3) تست host:port روی check-host.net از همه‌ی نودهای ایران (همه باید موفق باشند)
4) اتصال واقعی با xray و تست generate_204
5) نوشتن کانفیگ‌های سالم در verified.txt
"""
import base64
import json
import os
import random
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import parse_qs, quote, unquote, urlencode, urlparse

import requests
import yaml

CH = "https://check-host.net"
HDR = {"Accept": "application/json"}
XRAY = os.environ.get("XRAY_BIN", "xray")
TEST_URL = os.environ.get("TEST_URL", "http://cp.cloudflare.com/generate_204")
MAX_CHECK = int(os.environ.get("MAX_CHECK", "300"))      # سقف تعداد هدف برای check-host
CH_WORKERS = int(os.environ.get("CH_WORKERS", "4"))
XRAY_WORKERS = int(os.environ.get("XRAY_WORKERS", "10"))
OUT_FILE = os.environ.get("OUT_FILE", "verified.txt")
SCHEMES = ("vmess://", "vless://", "trojan://", "ss://")


def log(*a):
    print(*a, flush=True)


def b64d(s: str) -> str:
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s).decode("utf-8", "ignore")


# ---------------------------------------------------------------- sub formats -> URI
def g(d, *keys, default=None):
    for k in keys:
        if not isinstance(d, dict):
            return default
        d = d.get(k)
        if d is None:
            return default
    return d


def first(x):
    return x[0] if isinstance(x, list) and x else x


def _alpn(x):
    return ",".join(x) if isinstance(x, list) else x


def host_uri(h):
    h = str(h)
    return f"[{h}]" if ":" in h and not h.startswith("[") else h


def node_to_uri(n):
    """دیکشنری یکدست (از هر فرمتی) -> لینک استاندارد"""
    try:
        proto, host, port = n["proto"], n["host"], int(n["port"])
        if not host:
            return None
        name = quote(str(n.get("name") or "cfg"), safe="")
        if proto == "ss":
            ui = base64.urlsafe_b64encode(f"{n['method']}:{n['password']}".encode()).decode().rstrip("=")
            return f"ss://{ui}@{host_uri(host)}:{port}#{name}"
        sec = n.get("sec") or "none"
        net = n.get("net") or "tcp"
        if proto == "vmess":
            j = {"v": "2", "ps": str(n.get("name") or "cfg"), "add": host, "port": str(port),
                 "id": n["id"], "aid": str(n.get("aid") or 0), "scy": n.get("scy") or "auto",
                 "net": net, "type": n.get("headerType") or "none", "host": n.get("hostHeader") or "",
                 "path": (n.get("service") if net == "grpc" else n.get("path")) or "",
                 "tls": "tls" if sec == "tls" else "", "sni": n.get("sni") or "",
                 "alpn": n.get("alpn") or "", "fp": n.get("fp") or ""}
            return "vmess://" + base64.b64encode(json.dumps(j).encode()).decode()
        q = {"type": net, "security": sec, "sni": n.get("sni"), "host": n.get("hostHeader"),
             "path": n.get("path"), "serviceName": n.get("service"), "mode": n.get("mode"),
             "flow": n.get("flow"), "fp": n.get("fp"), "alpn": n.get("alpn"), "pbk": n.get("pbk"),
             "sid": n.get("sid"), "spx": n.get("spx"), "headerType": n.get("headerType"),
             "allowInsecure": "1" if n.get("insecure") else None}
        if proto == "vless":
            q["encryption"] = "none"
        q = {k: v for k, v in q.items() if v not in (None, "")}
        secret = n["id"] if proto == "vless" else n["password"]
        return f"{proto}://{quote(str(secret), safe='')}@{host_uri(host)}:{port}?{urlencode(q)}#{name}"
    except Exception:
        return None


def from_clash(p):
    t = p.get("type")
    if t not in ("vmess", "vless", "trojan", "ss"):
        return None
    n = {"proto": t, "host": p.get("server"), "port": p.get("port"), "name": p.get("name")}
    if t == "ss":
        if p.get("plugin"):
            return None
        n.update(method=p.get("cipher"), password=p.get("password"))
        return n
    n.update(id=p.get("uuid"), password=p.get("password"), flow=p.get("flow"),
             aid=p.get("alterId"), scy=p.get("cipher"), sni=p.get("servername") or p.get("sni"),
             fp=p.get("client-fingerprint"), alpn=_alpn(p.get("alpn")),
             insecure=p.get("skip-cert-verify"))
    ro = p.get("reality-opts")
    if ro:
        n.update(sec="reality", pbk=ro.get("public-key"), sid=ro.get("short-id"))
    elif p.get("tls") or t == "trojan":
        n["sec"] = "tls"
    net = p.get("network") or "tcp"
    if net == "ws":
        o = p.get("ws-opts") or {}
        n.update(path=o.get("path"), hostHeader=first(g(o, "headers", "Host")))
        if o.get("v2ray-http-upgrade"):
            net = "httpupgrade"
    elif net == "grpc":
        n["service"] = g(p, "grpc-opts", "grpc-service-name")
    elif net in ("xhttp", "splithttp"):
        o = p.get("xhttp-opts") or {}
        n.update(path=o.get("path"), hostHeader=o.get("host"), mode=o.get("mode"))
    n["net"] = net
    return n


def from_singbox(o):
    m = {"vless": "vless", "vmess": "vmess", "trojan": "trojan", "shadowsocks": "ss"}.get(o.get("type"))
    if not m:
        return None
    n = {"proto": m, "host": o.get("server"), "port": o.get("server_port"), "name": o.get("tag")}
    if m == "ss":
        if o.get("plugin"):
            return None
        n.update(method=o.get("method"), password=o.get("password"))
        return n
    tls = o.get("tls") or {}
    n.update(id=o.get("uuid"), password=o.get("password"), flow=o.get("flow"),
             aid=o.get("alter_id"), scy=o.get("security"), sni=tls.get("server_name"),
             fp=g(tls, "utls", "fingerprint"), alpn=_alpn(tls.get("alpn")),
             insecure=tls.get("insecure"))
    if g(tls, "reality", "enabled"):
        n.update(sec="reality", pbk=g(tls, "reality", "public_key"), sid=g(tls, "reality", "short_id"))
    elif tls.get("enabled"):
        n["sec"] = "tls"
    tr = o.get("transport") or {}
    net = tr.get("type") or "tcp"
    if net in ("ws", "httpupgrade"):
        n.update(path=tr.get("path"),
                 hostHeader=first(g(tr, "headers", "Host")) or first(tr.get("host")))
    elif net == "grpc":
        n["service"] = tr.get("service_name")
    n["net"] = net
    return n


def from_xray(o):
    m = {"vless": "vless", "vmess": "vmess", "trojan": "trojan",
         "shadowsocks": "ss"}.get(o.get("protocol"))
    if not m:
        return None
    s = o.get("settings") or {}
    srv = first(s.get("vnext")) or first(s.get("servers")) or s
    usr = first(srv.get("users")) or srv
    n = {"proto": m, "host": srv.get("address"), "port": srv.get("port"), "name": o.get("tag"),
         "id": usr.get("id"), "password": srv.get("password") or usr.get("password"),
         "flow": usr.get("flow"), "aid": usr.get("alterId"), "scy": usr.get("security"),
         "method": srv.get("method")}
    if m == "ss":
        return n
    st = o.get("streamSettings") or {}
    tl, rl = st.get("tlsSettings") or {}, st.get("realitySettings") or {}
    n.update(sec=st.get("security") or "none",
             sni=tl.get("serverName") or rl.get("serverName"),
             fp=tl.get("fingerprint") or rl.get("fingerprint"), alpn=_alpn(tl.get("alpn")),
             insecure=tl.get("allowInsecure"), pbk=rl.get("publicKey"),
             sid=rl.get("shortId"), spx=rl.get("spiderX"))
    net = st.get("network") or "tcp"
    if net == "ws":
        w = st.get("wsSettings") or {}
        n.update(path=w.get("path"), hostHeader=g(w, "headers", "Host") or w.get("host"))
    elif net == "grpc":
        n["service"] = g(st, "grpcSettings", "serviceName")
    elif net == "httpupgrade":
        h = st.get("httpupgradeSettings") or {}
        n.update(path=h.get("path"), hostHeader=h.get("host"))
    elif net in ("xhttp", "splithttp"):
        h = st.get("xhttpSettings") or st.get("splithttpSettings") or {}
        n.update(path=h.get("path"), hostHeader=h.get("host"), mode=h.get("mode"))
    elif net == "tcp" and g(st, "tcpSettings", "header", "type") == "http":
        r = g(st, "tcpSettings", "header", "request") or {}
        n.update(headerType="http", path=first(r.get("path")),
                 hostHeader=first(g(r, "headers", "Host")))
    n["net"] = net
    return n


def from_json(obj):
    """xray/v2ray JSON، sing-box JSON، clash (به صورت JSON/YAML) -> لیست لینک"""
    out = []

    def handle(o):
        if "protocol" in o:
            n = from_xray(o)
        elif "server_port" in o:
            n = from_singbox(o)
        else:
            n = from_clash(o)
        u = node_to_uri(n) if n else None
        if u:
            out.append(u)

    def walk(x):
        if isinstance(x, list):
            for i in x:
                walk(i)
        elif isinstance(x, dict):
            found = False
            for key in ("outbounds", "proxies"):
                if isinstance(x.get(key), list):
                    found = True
                    for o in x[key]:
                        if isinstance(o, dict):
                            handle(o)
            if not found and ("protocol" in x or ("type" in x and "server" in x)):
                handle(x)

    walk(obj)
    return out


def b64d_safe(s):
    try:
        return b64d("".join(s.split()))
    except Exception:
        return ""


def extract(text, depth=0):
    """تشخیص خودکار فرمت ساب: لینک خام، base64، base64 خط‌به‌خط، JSON (xray/sing-box)، YAML (clash)"""
    t = text.strip().lstrip("\ufeff")
    if not t:
        return []
    if t[0] in "[{":
        try:
            r = from_json(json.loads(t))
            if r:
                return r
        except ValueError:
            pass
    uris = [l.strip() for l in t.splitlines() if l.strip().startswith(SCHEMES)]
    if uris:
        return uris
    if "proxies" in t or "outbounds" in t:
        try:
            obj = yaml.safe_load(t)
            if isinstance(obj, (dict, list)):
                r = from_json(obj)
                if r:
                    return r
        except yaml.YAMLError:
            pass
    if depth < 2:
        lines = [l.strip() for l in t.splitlines() if l.strip()]
        # اگر وسط متن padding (=) باشد، هر خط base64 مستقل است؛ وگرنه یک base64 بلندِ شکسته
        per_line = len(lines) > 1 and any(l.endswith("=") for l in lines[:-1])
        if not per_line:
            d = b64d_safe(t)
            if d and d != t:
                r = extract(d, depth + 1)
                if r:
                    return r
        if len(lines) > 1:
            out = []
            for l in lines:
                d = b64d_safe(l)
                if d:
                    out += extract(d, depth + 1)
            return out
    return []


def fetch_configs(path="subs.txt"):
    urls = [l.strip() for l in open(path, encoding="utf-8")
            if l.strip() and not l.startswith("#")]
    out = []
    for u in urls:
        try:
            t = requests.get(u, timeout=60, headers={"User-Agent": "v2rayN/6.45"}).text
            found = extract(t)
            log(f"[fetch] {u} -> {len(found)} configs")
            out += found
        except Exception as e:
            log(f"[fetch] FAILED {u}: {e}")
    return list(dict.fromkeys(out))


# ---------------------------------------------------------------- parse
def build_stream(net, sec, p, sni):
    net = (net or "tcp").lower()
    if net == "splithttp":
        net = "xhttp"
    if net not in ("tcp", "ws", "grpc", "httpupgrade", "xhttp"):
        return None
    s = {"network": net, "security": sec}
    path, host = p.get("path") or "/", p.get("host") or ""
    if net == "ws":
        s["wsSettings"] = {"path": path, "headers": {"Host": host} if host else {}}
    elif net == "grpc":
        s["grpcSettings"] = {"serviceName": p.get("serviceName") or p.get("path") or "",
                             "multiMode": p.get("mode") == "multi"}
    elif net == "httpupgrade":
        s["httpupgradeSettings"] = {"path": path, "host": host}
    elif net == "xhttp":
        s["xhttpSettings"] = {"path": path, "host": host, "mode": p.get("mode") or "auto"}
    elif net == "tcp" and p.get("headerType") == "http":
        s["tcpSettings"] = {"header": {"type": "http", "request": {
            "path": [path], "headers": {"Host": [host] if host else []}}}}
    fp = p.get("fp") or "chrome"
    if sec == "tls":
        t = {"fingerprint": fp,
             "allowInsecure": str(p.get("allowInsecure", p.get("insecure", ""))) in ("1", "true")}
        if sni:
            t["serverName"] = sni
        if p.get("alpn"):
            t["alpn"] = unquote(p["alpn"]).split(",")
        s["tlsSettings"] = t
    elif sec == "reality":
        if not p.get("pbk"):
            return None
        s["realitySettings"] = {"serverName": sni, "fingerprint": fp, "publicKey": p["pbk"],
                                "shortId": p.get("sid", ""), "spiderX": p.get("spx", "")}
    elif sec != "none":
        return None
    return s


def parse(uri):
    """برمی‌گرداند dict یا None (اگر پشتیبانی نشود یا SNI نداشته باشد)."""
    try:
        if uri.startswith("vmess://"):
            j = json.loads(b64d(uri[8:]))
            host, port = j["add"], int(j["port"])
            sni = j.get("sni") or ""
            sec = "tls" if j.get("tls") == "tls" else "none"
            p = {"path": j.get("path"), "host": j.get("host"), "alpn": j.get("alpn"),
                 "fp": j.get("fp"), "headerType": j.get("type"), "serviceName": j.get("path")}
            st = build_stream(j.get("net"), sec, p, sni)
            if not st:
                return None
            ob = {"protocol": "vmess", "settings": {"vnext": [{"address": host, "port": port, "users": [{
                "id": j["id"], "alterId": int(j.get("aid") or 0),
                "security": j.get("scy") or "auto"}]}]}, "streamSettings": st}
        elif uri.startswith("ss://"):
            body = uri[5:].partition("#")[0]
            body, _, q = body.partition("?")
            if "plugin=" in q:
                return None
            if "@" not in body:
                body = b64d(body)
            userinfo, hp = body.rsplit("@", 1)
            userinfo = unquote(userinfo)
            if ":" not in userinfo:
                userinfo = b64d(userinfo)
            method, pw = userinfo.split(":", 1)
            host, port = hp.rsplit(":", 1)
            host, port = host.strip("[]"), int(port.strip("/"))
            ob = {"protocol": "shadowsocks", "settings": {"servers": [{
                "address": host, "port": port, "method": method, "password": pw}]}}
            return {"uri": uri, "host": host, "port": port, "sni": "", "sec": "none",
                    "outbound": ob}
        else:
            u = urlparse(uri)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            host, port = u.hostname, u.port
            sec = (q.get("security") or ("tls" if u.scheme == "trojan" else "none")).lower()
            sni = q.get("sni") or q.get("peer") or ""
            if not host or not port or sec not in ("none", "tls", "reality"):
                return None
            if sec == "reality" and not sni:
                return None
            st = build_stream(q.get("type"), sec, q, sni)
            if not st:
                return None
            if u.scheme == "vless":
                user = {"id": unquote(u.username), "encryption": "none"}
                if q.get("flow"):
                    user["flow"] = q["flow"]
                ob = {"protocol": "vless", "settings": {"vnext": [{
                    "address": host, "port": port, "users": [user]}]}, "streamSettings": st}
            else:  # trojan
                ob = {"protocol": "trojan", "settings": {"servers": [{
                    "address": host, "port": port, "password": unquote(u.username)}]},
                    "streamSettings": st}
        return {"uri": uri, "host": host, "port": port, "sni": sni, "sec": sec,
                "outbound": ob}
    except Exception:
        return None


# ---------------------------------------------------------------- check-host
def iran_nodes():
    r = requests.get(f"{CH}/nodes/hosts", headers=HDR, timeout=30)
    r.raise_for_status()
    return sorted(n for n, i in r.json()["nodes"].items() if i["location"][0].lower() == "ir")


def ok_entry(v):
    if not v:
        return False
    entries = v[0] if isinstance(v[0], list) else v
    return any(isinstance(e, dict) and "time" in e for e in entries)


def check_target(target, nodes):
    """True فقط اگر همه‌ی نودهای ایران به target وصل شوند."""
    try:
        params = [("host", target)] + [("node", n) for n in nodes]
        r = None
        for i in range(4):
            r = requests.get(f"{CH}/check-tcp", params=params, headers=HDR, timeout=30)
            if r.status_code == 200:
                break
            time.sleep(5 * (i + 1))
        if r is None or r.status_code != 200:
            return False
        rid = r.json()["request_id"]
        res = {}
        for _ in range(15):
            time.sleep(3)
            res = requests.get(f"{CH}/check-result/{rid}", headers=HDR, timeout=30).json()
            if all(res.get(n) is not None for n in nodes):
                break
        return all(ok_entry(res.get(n)) for n in nodes)
    except Exception as e:
        log(f"[check-host] {target}: {e}")
        return False


# ---------------------------------------------------------------- xray
def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_xray(c):
    port = free_port()
    cfg = {"log": {"loglevel": "none"},
           "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks",
                         "settings": {"udp": False}}],
           "outbounds": [c["outbound"]]}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(cfg, f)
        path = f.name
    proc = subprocess.Popen([XRAY, "run", "-c", path],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(30):  # صبر تا پورت باز شود
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        px = f"socks5h://127.0.0.1:{port}"
        r = requests.get(TEST_URL, proxies={"http": px, "https": px}, timeout=10)
        return r.status_code in (200, 204)
    except Exception:
        return False
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
        os.unlink(path)


# ---------------------------------------------------------------- main
def main():
    raw = fetch_configs()
    parsed = [c for c in map(parse, raw) if c]
    log(f"[parse] {len(raw)} raw -> {len(parsed)} قابل‌پشتیبانی توسط xray")

    # گروه‌بندی بر اساس host:port تا هر هدف یک‌بار روی check-host تست شود
    groups = {}
    for c in parsed:
        groups.setdefault(f"{c['host']}:{c['port']}", []).append(c)
    targets = list(groups)
    random.shuffle(targets)
    targets = targets[:MAX_CHECK]

    nodes = iran_nodes()
    if not nodes:
        log("[check-host] هیچ نود ایرانی پیدا نشد"); sys.exit(1)
    log(f"[check-host] {len(nodes)} نود ایران: {', '.join(nodes)}")
    log(f"[check-host] تست {len(targets)} هدف از {len(groups)}")

    with ThreadPoolExecutor(CH_WORKERS) as ex:
        results = list(ex.map(lambda t: check_target(t, nodes), targets))
    alive = [c for t, ok in zip(targets, results) if ok for c in groups[t]]
    log(f"[check-host] {sum(results)} آدرس روی همه‌ی نودهای ایران جواب دادند ({len(alive)} کانفیگ)")

    # برای reality: دامنه‌ی SNI هم باید از همه‌ی نودهای ایران روی پورت 443 در دسترس باشد
    sni_targets = sorted({f"{c['sni']}:443" for c in alive if c["sec"] == "reality"})
    if sni_targets:
        log(f"[check-host] تست {len(sni_targets)} دامنه‌ی SNI مربوط به reality")
        with ThreadPoolExecutor(CH_WORKERS) as ex:
            sni_ok = dict(zip(sni_targets, ex.map(lambda t: check_target(t, nodes), sni_targets)))
        alive = [c for c in alive
                 if c["sec"] != "reality" or sni_ok.get(f"{c['sni']}:443")]
        log(f"[check-host] {sum(sni_ok.values())} دامنه‌ی SNI سالم؛ {len(alive)} کانفیگ باقی ماند")

    with ThreadPoolExecutor(XRAY_WORKERS) as ex:
        results = list(ex.map(test_xray, alive))
    good = [c["uri"] for c, ok in zip(alive, results) if ok]
    log(f"[xray] {len(good)} / {len(alive)} کانفیگ وصل شدند")

    with open(OUT_FILE, "w", encoding="utf-8") as f:
        f.write("\n".join(good) + ("\n" if good else ""))


if __name__ == "__main__":
    main()
