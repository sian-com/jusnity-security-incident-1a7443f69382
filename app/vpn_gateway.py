"""社外から社内へ入る VPN 装置に相当する教材用ゲートウェイ（ホストに公開する唯一の入口）。

- POST /vpn/login           : 社外からの接続（VPN のログイン）。判定は vpn_auth.py
- ANY  /tunnel/<host>/<path>: ログイン後の社内への通り道。通してよいかは tunnel_policy.py、
                              通った・止めた記録を見て異常に気づくのは detection.py
- GET  /soc/alerts, /soc/events : 監視担当（SOC に相当）が見る画面。X-Soc-Token が要る

この土台（セッション、記録、転送、隔離されたセッションを止める処理）は main と solution で同じ。
演習で直すのは vpn_auth.py / tunnel_policy.py / detection.py / directory_service.py / host_service.py と構成。
"""
import hashlib
import hmac
import os
import secrets
import threading
import time

import detection
import tunnel_policy
import vpn_auth
from lab_common import (
    DIRECTORY_URL, HOSTS_URL, App, call_json, forward, html_response, json_response, serve, target_key,
)
from lab_variant import VARIANT

SERVICE = "jusnity-lab-d203-vpn"
# 安全のため、どの版でも転送先はこの2つの内部サービスだけ（外部への中継はしない）
FORWARDABLE = {"directory": DIRECTORY_URL, "servers": HOSTS_URL}
SOC_TOKEN = os.environ.get("LAB_SOC_TOKEN", "")


class Store:
    def __init__(self):
        self.lock = threading.RLock()
        self.sessions: dict[str, dict] = {}
        self.events: list[dict] = []
        self.alerts: list[dict] = []
        self.auth_state: dict = {}

    def record_event(self, event: dict) -> None:
        with self.lock:
            self.events.append(dict(event))
            del self.events[:-5000]

    def add_alert(self, alert: dict) -> dict:
        with self.lock:
            a = dict(alert)
            a["alert_id"] = len(self.alerts) + 1
            self.alerts.append(a)
            return a


STORE = Store()
app = App()

PORTAL_HTML = """<!doctype html>
<html lang="ja"><head><meta charset="utf-8"><title>社内リモート接続ポータル（教材）</title></head>
<body>
<h1>社内リモート接続ポータル（教材・架空）</h1>
<p>これは Jusnity の学習用ラボです。実在の組織・製品とは関係ありません。</p>
<p>API: <code>POST /vpn/login</code>（JSON: username, password, otp）→ <code>X-Vpn-Session</code> ヘッダーで
<code>/tunnel/servers/hosts/srv-file01/...</code> などへ接続します。</p>
</body></html>
"""


@app.route({"GET"}, r"/")
def portal(req):
    return html_response(200, PORTAL_HTML)


@app.route({"GET"}, r"/ready")
def ready(req):
    d_st, d_body = call_json("GET", f"{DIRECTORY_URL}/ready", timeout=2)
    h_st, h_body = call_json("GET", f"{HOSTS_URL}/ready", timeout=2)
    return json_response(200, {
        "service": SERVICE,
        "variant": VARIANT,
        "directory_ok": d_st == 200 and d_body.get("service") == "jusnity-lab-d203-directory",
        "hosts_ok": h_st == 200 and h_body.get("service") == "jusnity-lab-d203-hosts",
    })


@app.route({"POST"}, r"/vpn/login")
def vpn_login(req):
    d = req.json()
    if d is None:
        return json_response(400, {"detail": "invalid_json"})
    username = str(d.get("username", ""))
    password = str(d.get("password", ""))
    otp = str(d.get("otp", "") or "")
    ok, status, detail = vpn_auth.authenticate(STORE, username, password, otp)
    if not ok:
        return json_response(status if status >= 400 else 401, {"detail": detail or "login_failed"})
    token = secrets.token_urlsafe(32)
    with STORE.lock:
        STORE.sessions[token] = {
            "user": username,
            "ref": hashlib.sha256(token.encode()).hexdigest()[:12],
            "created": time.time(),
            "isolated": False,
        }
    return json_response(200, {"session": token, "user": username})


@app.route({"POST"}, r"/vpn/logout")
def vpn_logout(req):
    with STORE.lock:
        STORE.sessions.pop(req.headers.get("X-Vpn-Session", "") or "", None)
    return json_response(200, {"detail": "logged_out"})


@app.route({"GET", "POST"}, r"/tunnel/([a-z]+)(/.*)?")
def tunnel(req, host, rest):
    token = req.headers.get("X-Vpn-Session", "") or ""
    with STORE.lock:
        session = STORE.sessions.get(token)
    if not session:
        return json_response(401, {"detail": "vpn_session_required"})
    if host not in FORWARDABLE:
        return json_response(404, {"detail": "unknown_destination"})
    rest = rest or "/"
    event = {
        "ts": time.time(),
        "user": session["user"],
        "session_ref": session["ref"],
        "method": req.method,
        "target": target_key(host, rest),
        "path": rest,
    }
    with STORE.lock:
        if session["isolated"]:
            event.update(decision="blocked_isolated", reason="session_isolated")
            STORE.record_event(event)
            return json_response(403, {"detail": "session_isolated"})

        allowed, reason = tunnel_policy.decide(session, host, rest, req.method)
        event.update(decision="allowed" if allowed else "denied", reason=reason)
        STORE.record_event(event)
        if detection.on_tunnel_event(STORE, session, event) == "isolate":
            session["isolated"] = True
            return json_response(403, {"detail": "session_isolated"})
    if not allowed:
        return json_response(403, {"detail": "tunnel_destination_not_allowed", "reason": reason})

    url = FORWARDABLE[host] + rest + (f"?{req.raw_query}" if req.raw_query else "")
    headers = {k: req.headers[k] for k in ("Authorization", "Content-Type") if req.headers.get(k)}
    return forward(req.method, url, req.body, headers)


def _soc_ok(req) -> bool:
    given = req.headers.get("X-Soc-Token", "") or ""
    return bool(SOC_TOKEN) and hmac.compare_digest(given, SOC_TOKEN)


@app.route({"GET"}, r"/soc/alerts")
def soc_alerts(req):
    if not _soc_ok(req):
        return json_response(401, {"detail": "soc_token_required"})
    with STORE.lock:
        return json_response(200, {"alerts": list(STORE.alerts)})


@app.route({"GET"}, r"/soc/events")
def soc_events(req):
    if not _soc_ok(req):
        return json_response(401, {"detail": "soc_token_required"})
    with STORE.lock:
        return json_response(200, {"events": STORE.events[-500:]})


def main():
    serve(app)
