#!/usr/bin/env python3
"""RDP gate admin server (hinas, LAN-only). stdlib only.
Listens 127.0.0.1:8099 (nginx on :8098 proxies to it).
Data:
  /api/stats?hours=N&events=M   -> via ssh to VPS run /opt/rdp-gate/stats.py
  /api/status                   -> local services + VPS gate service + tunnels (via ssh)
  /api/events?n=M               -> last M notable events (from same stats call)
Actions (POST JSON {"token": "...", "action": "..."}):
  restart_proxy, restart_gate (VPS), whitelist_get, whitelist_add, whitelist_remove
Auth: token in header X-Admin-Token or ?token=. Token read from /opt/rdp-admin/token (600).
"""
import json, os, re, subprocess, sys, time, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE = os.path.dirname(os.path.abspath(__file__))
TOKEN_FILE = os.path.join(BASE, "token")
STATIC = os.path.join(BASE, "static")
VPS_KEY = "/root/.ssh/id_ed25519"
VPS = os.environ.get("PORT_GATE_VPS", "root@127.0.0.1")
VPS_PORT = os.environ.get("PORT_GATE_VPS_PORT", "22")
SSH = ["ssh", "-i", VPS_KEY, "-o", "BatchMode=yes", "-o", "ConnectTimeout=6", "-o", "StrictHostKeyChecking=no", "-p", VPS_PORT, VPS]


def token():
    try:
        return open(TOKEN_FILE).read().strip()
    except Exception:
        return ""


def run(cmd, timeout=20):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except Exception as e:
        return -1, "", str(e)


def vps_run(shell_cmd, timeout=25):
    return run(SSH + [shell_cmd], timeout=timeout)


def local_state():
    st = {}
    for svc in ("freerdp-proxy", "frpc", "credengine"):
        rc, out, _ = run(["systemctl", "is-active", svc])
        st[svc] = out.strip() or "unknown"
    # ports
    rc, out, _ = run(["ss", "-tlnp"], timeout=10)
    st["ports"] = {}
    for port, name in ((3390, "freerdp-proxy"), (9900, "credengine")):
        st["ports"][name] = (":%d " % port) in out
    st["sam_users"] = []
    try:
        for line in open("/opt/freerdp335/etc/sam"):
            u = line.split(":")[0].strip()
            if u:
                st["sam_users"].append(u)
    except Exception:
        pass
    return st


def vps_state():
    shell = "systemctl is-active rdp-gate; echo ---; ss -tln | awk 'NR>1{print $4}' | grep -E ':(3389|13390|13389)$' | sort | tr '\\n' ' '"
    rc, out, err = vps_run(shell)
    parts = out.split("---")
    gate = parts[0].strip() if parts else "unknown"
    ports = parts[1].strip() if len(parts) > 1 else ""
    return {"reachable": rc == 0, "rdp-gate": gate, "listening": ports, "err": err.strip()[:200]}


def whitelist_get():
    rc, out, err = vps_run("cat /opt/rdp-gate/config.json")
    if rc != 0:
        return {"ok": False, "error": err[:200]}
    try:
        cfg = json.loads(out)
        return {"ok": True, "whitelist": cfg.get("whitelist", []), "mode": cfg.get("mode"),
                "upstream": cfg.get("upstream")}
    except Exception as e:
        return {"ok": False, "error": str(e)}


def whitelist_change(op, user):
    user = re.sub(r"[^A-Za-z0-9@._+-]", "", user or "")
    if not user:
        return {"ok": False, "error": "bad username"}
    rc, out, err = vps_run("python3 /opt/rdp-gate/wl_change.py %s '%s'" % (op, user))
    return {"ok": rc == 0, "out": out.strip()[:200], "err": err.strip()[:200]}


class H(BaseHTTPRequestHandler):
    server_version = "rdp-admin/1"

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (time.strftime("%H:%M:%S"), fmt % args))

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        elif isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _authed(self, q):
        t = self.headers.get("X-Admin-Token") or q.get("token", [""])[0]
        return bool(token()) and t == token()

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        if u.path in ("/", "/index.html"):
            try:
                return self._send(200, open(os.path.join(STATIC, "index.html"), "rb").read(), "text/html; charset=utf-8")
            except Exception as e:
                return self._send(500, "missing ui: %s" % e, "text/plain")
        if u.path == "/api/stats":
            hours = q.get("hours", ["24"])[0]
            events = q.get("events", ["40"])[0]
            try:
                hours = min(720, max(0.05, float(hours))); events = min(500, max(1, int(events)))
            except Exception:
                return self._send(400, {"ok": False, "error": "bad params"})
            rc, out, err = vps_run("python3 /opt/rdp-gate/stats.py --hours %s --events %d" % (hours, events), timeout=30)
            if rc != 0:
                return self._send(502, {"ok": False, "error": "vps ssh/stats failed: " + (err or out)[:200]})
            try:
                return self._send(200, json.loads(out))
            except Exception as e:
                return self._send(502, {"ok": False, "error": "bad stats json: %s" % e})
        if u.path == "/api/status":
            st = {"ok": True, "at": time.strftime("%Y-%m-%d %H:%M:%S"), "hinas": local_state(), "vps": vps_state()}
            if self._authed(q):
                st["whitelist"] = whitelist_get()
            else:
                st["whitelist"] = "(login required)"
            return self._send(200, st)
        if u.path == "/api/events":
            n = q.get("n", ["100"])[0]
            try: n = min(500, max(1, int(n)))
            except Exception: n = 100
            rc, out, err = vps_run("python3 /opt/rdp-gate/stats.py --hours 24 --events %d" % n, timeout=30)
            if rc != 0:
                return self._send(502, {"ok": False, "error": "vps ssh/stats failed"})
            try:
                j = json.loads(out); return self._send(200, {"ok": True, "recent": j.get("recent", [])})
            except Exception as e:
                return self._send(502, {"ok": False, "error": str(e)})
        return self._send(404, {"ok": False, "error": "not found"})

    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        n = int(self.headers.get("Content-Length", "0") or 0)
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return self._send(400, {"ok": False, "error": "bad json"})
        if not self._authed(q) and body.get("token") != token():
            return self._send(401, {"ok": False, "error": "unauthorized"})
        if u.path == "/api/action":
            action = body.get("action", "")
            if action == "restart_proxy":
                rc, out, err = run(["systemctl", "restart", "freerdp-proxy"], timeout=20)
                time.sleep(1)
                rc2, o2, _ = run(["systemctl", "is-active", "freerdp-proxy"])
                return self._send(200, {"ok": rc == 0, "state": o2.strip(), "err": err[:200]})
            if action == "restart_gate":
                rc, out, err = vps_run("systemctl restart rdp-gate; sleep 1; systemctl is-active rdp-gate")
                return self._send(200, {"ok": rc == 0, "out": out.strip(), "err": err[:200]})
            if action == "whitelist_get":
                return self._send(200, whitelist_get())
            if action in ("whitelist_add", "whitelist_remove"):
                return self._send(200, whitelist_change("add" if action == "whitelist_add" else "remove", body.get("username", "")))
            return self._send(400, {"ok": False, "error": "unknown action"})
        return self._send(404, {"ok": False, "error": "not found"})


if __name__ == "__main__":
    srv = ThreadingHTTPServer(("127.0.0.1", 8099), H)
    sys.stderr.write("rdp-admin on 127.0.0.1:8099\n")
    srv.serve_forever()
