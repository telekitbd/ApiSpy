"""
ApiSpy - Windows API / traffic inspector (apps + websites).

Captures HTTP/HTTPS traffic from your own PC using mitmproxy and shows every
request/response (URL, headers, body, JSON) in a local UI.

Modes
  apps   : capture chosen programs only (mitmproxy "local" mode, Windows + Admin).
           Works even for apps that ignore the system proxy.
  system : sets the Windows system proxy -> browsers and most apps are captured.

Use only on your own PC and on apps/sites you are allowed to test.
"""
import asyncio
import base64
import collections
import json
import os
import secrets
import subprocess
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import psutil

APP_PORT = int(os.environ.get("APISPY_UI_PORT", "8765"))
PROXY_PORT = int(os.environ.get("APISPY_PROXY_PORT", "8080"))
MAX_BODY = 1024 * 1024  # keep up to 1 MB per body
MAX_FLOWS = 5000
TOKEN = secrets.token_urlsafe(16)
IS_WIN = sys.platform.startswith("win")


def resource_path(rel):
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, rel)


def is_admin():
    if not IS_WIN:
        return os.geteuid() == 0 if hasattr(os, "geteuid") else False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


# ---------------------------------------------------------------- flow store
class Store:
    def __init__(self):
        self.lock = threading.Lock()
        self.seq = 0
        self.order = collections.deque()
        self.flows = {}

    def add(self, rec):
        with self.lock:
            self.seq += 1
            rec["seq"] = self.seq
            self.order.append(rec["id"])
            self.flows[rec["id"]] = rec
            while len(self.order) > MAX_FLOWS:
                self.flows.pop(self.order.popleft(), None)

    def summaries(self, since=0):
        with self.lock:
            out = []
            for fid in self.order:
                r = self.flows.get(fid)
                if r and r["seq"] > since:
                    out.append({k: r[k] for k in (
                        "id", "seq", "ts", "method", "scheme", "host", "path",
                        "status", "ctype", "size", "dur", "app", "error", "ws")})
            return out

    def get(self, fid):
        with self.lock:
            return self.flows.get(fid)

    def clear(self):
        with self.lock:
            self.order.clear()
            self.flows.clear()


STORE = Store()


def _body(msg):
    """Return (text_or_None, b64_or_None, size)."""
    try:
        raw = msg.raw_content or b""
    except Exception:
        raw = b""
    try:
        data = msg.content or b""  # decoded (gzip/br/...)
    except Exception:
        data = raw
    size = len(data)
    if not data:
        return "", None, 0
    chunk = data[:MAX_BODY]
    try:
        text = chunk.decode("utf-8")
        return text, None, size
    except UnicodeDecodeError:
        pass
    try:
        t = msg.get_text(strict=False)
        if t and sum(c.isprintable() or c in "\r\n\t" for c in t[:2000]) > 0.9 * len(t[:2000]):
            return t[:MAX_BODY], None, size
    except Exception:
        pass
    return None, base64.b64encode(chunk).decode(), size


_pid_cache = {}


def process_for_port(port):
    """Find which local process owns the client socket (system-proxy mode)."""
    now = time.time()
    hit = _pid_cache.get(port)
    if hit and now - hit[1] < 30:
        return hit[0]
    name = None
    try:
        for c in psutil.net_connections(kind="tcp"):
            if c.laddr and c.laddr.port == port and c.pid:
                name = psutil.Process(c.pid).name()
                break
    except Exception:
        pass
    _pid_cache[port] = (name, now)
    if len(_pid_cache) > 4000:
        _pid_cache.clear()
    return name


class Addon:
    def __init__(self, label_hint):
        self.label_hint = label_hint  # e.g. "chrome.exe" when exactly one app selected

    def _rec(self, flow):
        req = flow.request
        rq_text, rq_b64, rq_size = _body(req)
        rec = {
            "id": flow.id,
            "ts": req.timestamp_start,
            "method": req.method,
            "scheme": req.scheme,
            "host": req.pretty_host,
            "path": req.path,
            "url": req.pretty_url,
            "status": None,
            "ctype": "",
            "size": 0,
            "dur": None,
            "error": None,
            "ws": False,
            "app": self.label_hint or "",
            "req": {"headers": list(req.headers.items(True)), "text": rq_text,
                    "b64": rq_b64, "size": rq_size, "http": req.http_version},
            "res": None,
        }
        try:
            peer = flow.client_conn.peername
            if peer and not self.label_hint:
                rec["app"] = process_for_port(peer[1]) or ""
        except Exception:
            pass
        return rec

    def response(self, flow):
        try:
            rec = self._rec(flow)
            res = flow.response
            rs_text, rs_b64, rs_size = _body(res)
            rec["status"] = res.status_code
            rec["ctype"] = (res.headers.get("content-type", "") or "").split(";")[0].strip()
            rec["size"] = rs_size
            if res.timestamp_end and flow.request.timestamp_start:
                rec["dur"] = round((res.timestamp_end - flow.request.timestamp_start) * 1000)
            rec["res"] = {"headers": list(res.headers.items(True)), "text": rs_text,
                          "b64": rs_b64, "size": rs_size, "http": res.http_version,
                          "reason": res.reason}
            STORE.add(rec)
        except Exception as e:  # never break the proxy
            print("addon error:", e, file=sys.stderr)

    def error(self, flow):
        try:
            rec = self._rec(flow)
            rec["error"] = str(flow.error.msg) if flow.error else "error"
            STORE.add(rec)
        except Exception as e:
            print("addon error:", e, file=sys.stderr)


# ------------------------------------------------------------- system proxy
class SystemProxy:
    KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"

    def __init__(self):
        self.saved = None

    def _refresh(self):
        try:
            import ctypes
            w = ctypes.windll.wininet
            w.InternetSetOptionW(0, 39, 0, 0)  # settings changed
            w.InternetSetOptionW(0, 37, 0, 0)  # refresh
        except Exception:
            pass

    def enable(self, port):
        if not IS_WIN:
            return
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.KEY, 0,
                            winreg.KEY_READ | winreg.KEY_SET_VALUE) as k:
            if self.saved is None:
                self.saved = {}
                for n in ("ProxyEnable", "ProxyServer", "ProxyOverride"):
                    try:
                        self.saved[n] = winreg.QueryValueEx(k, n)
                    except FileNotFoundError:
                        self.saved[n] = None
            winreg.SetValueEx(k, "ProxyServer", 0, winreg.REG_SZ, f"127.0.0.1:{port}")
            winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 1)
        self._refresh()

    def restore(self):
        if not IS_WIN or self.saved is None:
            return
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.KEY, 0,
                                winreg.KEY_SET_VALUE) as k:
                for n, v in self.saved.items():
                    if v is None:
                        try:
                            winreg.DeleteValue(k, n)
                        except FileNotFoundError:
                            pass
                    else:
                        winreg.SetValueEx(k, n, 0, v[1], v[0])
        finally:
            self.saved = None
            self._refresh()


# ------------------------------------------------------------------ capture
class Capture:
    def __init__(self):
        self.thread = None
        self.loop = None
        self.master = None
        self.running = False
        self.mode = None
        self.apps = []
        self.error = None
        self.sysproxy = SystemProxy()

    def start(self, mode, apps):
        if self.running:
            raise RuntimeError("Already running")
        self.error = None
        if mode == "apps":
            if not IS_WIN:
                raise RuntimeError("Per-app capture needs Windows (mitmproxy local mode).")
            if not is_admin():
                raise RuntimeError("Run ApiSpy as Administrator for per-app capture.")
            spec = "local:" + ",".join(apps) if apps else "local"
            modes = [spec]
        else:
            modes = [f"regular@{PROXY_PORT}"]
        hint = apps[0] if (mode == "apps" and len(apps) == 1) else ""
        ready = threading.Event()
        state = {}

        def runner():
            async def main():
                from mitmproxy import options
                from mitmproxy.tools.dump import DumpMaster
                opts = options.Options(mode=modes, listen_host="127.0.0.1" if mode == "system" else "")
                if mode == "system":
                    opts.update(listen_port=PROXY_PORT)
                m = DumpMaster(opts, with_termlog=False, with_dumper=False)
                m.addons.add(Addon(hint))
                self.master = m
                self.loop = asyncio.get_running_loop()
                ready.set()
                await m.run()

            try:
                asyncio.run(main())
            except Exception as e:  # noqa
                state["err"] = str(e)
                self.error = str(e)
                ready.set()
            finally:
                self.running = False

        self.thread = threading.Thread(target=runner, daemon=True)
        self.thread.start()
        ready.wait(15)
        time.sleep(0.8)
        if "err" in state:
            raise RuntimeError(state["err"])
        self.running = True
        self.mode = mode
        self.apps = apps
        if mode == "system":
            self.sysproxy.enable(PROXY_PORT)

    def stop(self):
        self.sysproxy.restore()
        if self.master and self.loop and self.running:
            try:
                self.loop.call_soon_threadsafe(self.master.shutdown)
            except Exception:
                pass
        if self.thread:
            self.thread.join(5)
        self.running = False
        self.mode = None


CAP = Capture()


# ----------------------------------------------------------------- helpers
def list_apps():
    seen = {}
    for p in psutil.process_iter(["name", "pid"]):
        try:
            n = p.info["name"]
            if n:
                seen.setdefault(n, 0)
                seen[n] += 1
        except Exception:
            pass
    skip = {"system", "registry", "idle", "svchost.exe", "csrss.exe", "wininit.exe",
            "smss.exe", "services.exe", "lsass.exe", "winlogon.exe", "dwm.exe",
            "fontdrvhost.exe", "system idle process", "memory compression"}
    return sorted(({"name": n, "count": c} for n, c in seen.items()
                   if n.lower() not in skip), key=lambda x: x["name"].lower())


def cert_path():
    return os.path.join(os.path.expanduser("~"), ".mitmproxy", "mitmproxy-ca-cert.cer")


def ensure_cert():
    p = cert_path()
    if not os.path.exists(p):
        try:
            from mitmproxy.certs import CertStore
            d = os.path.dirname(p)
            os.makedirs(d, exist_ok=True)
            CertStore.from_store(d, "mitmproxy", 2048)
        except Exception as e:
            return None, str(e)
    return p, None


def install_cert():
    p, err = ensure_cert()
    if err or not p:
        return False, err or "cert not found"
    if not IS_WIN:
        return False, f"Install manually: {p}"
    args = ["certutil", "-addstore", "-f", "Root", p] if is_admin() \
        else ["certutil", "-user", "-addstore", "-f", "Root", p]
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=60)
        ok = r.returncode == 0
        return ok, (r.stdout + r.stderr).strip()[-300:]
    except Exception as e:
        return False, str(e)


def to_har():
    entries = []
    for s in STORE.summaries(0):
        r = STORE.get(s["id"])
        if not r or not r.get("res"):
            continue
        q, p = r["req"], r["res"]
        u = urlparse(r["url"])
        entries.append({
            "startedDateTime": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(r["ts"] or 0)) + "Z",
            "time": r["dur"] or 0,
            "request": {
                "method": r["method"], "url": r["url"], "httpVersion": q["http"],
                "headers": [{"name": a, "value": b} for a, b in q["headers"]],
                "queryString": [{"name": k, "value": v[0]} for k, v in parse_qs(u.query).items()],
                "cookies": [], "headersSize": -1, "bodySize": q["size"],
                "postData": {"mimeType": dict(q["headers"]).get("content-type", ""),
                             "text": q["text"] or ""} if q["size"] else None,
            },
            "response": {
                "status": r["status"], "statusText": p.get("reason") or "", "httpVersion": p["http"],
                "headers": [{"name": a, "value": b} for a, b in p["headers"]],
                "cookies": [], "headersSize": -1, "bodySize": p["size"], "redirectURL": "",
                "content": {"size": p["size"], "mimeType": r["ctype"],
                            "text": p["text"] if p["text"] is not None else (p["b64"] or ""),
                            **({"encoding": "base64"} if p["text"] is None and p["b64"] else {})},
            },
            "cache": {}, "timings": {"send": 0, "wait": r["dur"] or 0, "receive": 0},
        })
    for e in entries:
        if e["request"]["postData"] is None:
            del e["request"]["postData"]
    return {"log": {"version": "1.2", "creator": {"name": "ApiSpy", "version": "1.0"},
                    "entries": entries}}


# ---------------------------------------------------------------- web server
class Handler(BaseHTTPRequestHandler):
    server_version = "ApiSpy"

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json", extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _auth(self, qs):
        host = (self.headers.get("Host") or "").split(":")[0]
        if host not in ("127.0.0.1", "localhost"):
            return False  # blocks DNS-rebinding
        return (self.headers.get("X-Token") == TOKEN) or (qs.get("t", [""])[0] == TOKEN)

    def do_GET(self):
        u = urlparse(self.path)
        qs = parse_qs(u.query)
        if u.path in ("/", "/index.html"):
            host = (self.headers.get("Host") or "").split(":")[0]
            if host not in ("127.0.0.1", "localhost"):
                return self._send(403, "forbidden", "text/plain")
            with open(resource_path("ui/index.html"), "rb") as f:
                return self._send(200, f.read(), "text/html; charset=utf-8")
        if not self._auth(qs):
            return self._send(403, {"error": "forbidden"})
        if u.path == "/api/status":
            return self._send(200, {"running": CAP.running, "mode": CAP.mode, "apps": CAP.apps,
                                    "admin": is_admin(), "windows": IS_WIN,
                                    "proxy_port": PROXY_PORT, "error": CAP.error,
                                    "count": len(STORE.order), "cert": cert_path()})
        if u.path == "/api/flows":
            since = int(qs.get("since", ["0"])[0])
            return self._send(200, {"flows": STORE.summaries(since)})
        if u.path.startswith("/api/flow/"):
            r = STORE.get(u.path.rsplit("/", 1)[1])
            return self._send(200 if r else 404, r or {"error": "not found"})
        if u.path == "/api/apps":
            return self._send(200, {"apps": list_apps()})
        if u.path == "/api/export.har":
            return self._send(200, to_har(), "application/json",
                              {"Content-Disposition": 'attachment; filename="apispy.har"'})
        self._send(404, {"error": "not found"})

    def do_POST(self):
        u = urlparse(self.path)
        qs = parse_qs(u.query)
        if not self._auth(qs):
            return self._send(403, {"error": "forbidden"})
        n = int(self.headers.get("Content-Length") or 0)
        try:
            data = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            data = {}
        try:
            if u.path == "/api/start":
                CAP.start(data.get("mode", "system"), [a for a in data.get("apps", []) if a])
                return self._send(200, {"ok": True})
            if u.path == "/api/stop":
                CAP.stop()
                return self._send(200, {"ok": True})
            if u.path == "/api/clear":
                STORE.clear()
                return self._send(200, {"ok": True})
            if u.path == "/api/install-cert":
                ok, msg = install_cert()
                return self._send(200, {"ok": ok, "msg": msg})
        except Exception as e:
            return self._send(200, {"ok": False, "error": str(e)})
        self._send(404, {"error": "not found"})


def open_ui(url):
    if IS_WIN:
        for exe in ("msedge", "chrome"):
            try:
                subprocess.Popen(f'start "" {exe} --app="{url}"', shell=True)
                return
            except Exception:
                pass
    webbrowser.open(url)


def main():
    headless = "--no-ui" in sys.argv
    srv = ThreadingHTTPServer(("127.0.0.1", APP_PORT), Handler)
    url = f"http://127.0.0.1:{APP_PORT}/?t={TOKEN}"
    print("ApiSpy UI:", url, flush=True)
    if not headless:
        threading.Timer(0.6, open_ui, args=(url,)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        CAP.stop()


if __name__ == "__main__":
    main()
