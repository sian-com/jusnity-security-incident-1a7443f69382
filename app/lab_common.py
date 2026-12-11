"""教材用の共通部品。

標準ライブラリだけで動く小さな HTTP サーバー、TOTP（RFC 6238）、パスワードのハッシュ、
内部サービスへの HTTP 呼び出しをまとめている。演習で直す対象ではない。
"""
import base64
import hashlib
import hmac
import json
import os
import re
import struct
import sys
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DIRECTORY_URL = os.environ.get("LAB_DIRECTORY_URL", "http://directory:8000")
HOSTS_URL = os.environ.get("LAB_HOSTS_URL", "http://servers:8000")
MAX_BODY = 64 * 1024


# ---------------------------------------------------------------- TOTP / password

def totp(seed_b32: str, at: float | None = None, step: int = 30, digits: int = 6) -> str:
    key = base64.b32decode(seed_b32.upper() + "=" * (-len(seed_b32) % 8))
    counter = int((time.time() if at is None else at) // step)
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return f"{code:0{digits}d}"


def totp_matches(seed_b32: str, otp: str, window: int = 1) -> bool:
    if not isinstance(otp, str) or len(otp) != 6 or not otp.isdigit():
        return False
    now = time.time()
    return any(hmac.compare_digest(totp(seed_b32, now + i * 30), otp) for i in range(-window, window + 1))


def hash_password(password: str, salt: str) -> str:
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 60000).hex()
    return f"pbkdf2_sha256${salt}${digest}"


def check_password(password, stored: str) -> bool:
    if not isinstance(password, str):
        return False
    parts = stored.split("$", 2)
    if len(parts) != 3 or parts[0] != "pbkdf2_sha256":
        return False
    return hmac.compare_digest(hash_password(password, parts[1]), stored)


# ---------------------------------------------------------------- HTTP server

class Request:
    def __init__(self, method: str, raw_path: str, headers, body: bytes):
        parsed = urllib.parse.urlsplit(raw_path)
        self.method = method
        self.path = parsed.path
        self.raw_query = parsed.query
        self.query = {k: v[-1] for k, v in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()}
        self.headers = headers
        self.body = body

    def json(self):
        if not self.body:
            return {}
        try:
            data = json.loads(self.body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
        return data if isinstance(data, dict) else None

    def bearer(self) -> str | None:
        h = self.headers.get("Authorization", "") or ""
        return h[7:].strip() or None if h.startswith("Bearer ") else None

    def basic(self) -> tuple[str, str] | None:
        h = self.headers.get("Authorization", "") or ""
        if not h.startswith("Basic "):
            return None
        try:
            user, _, pw = base64.b64decode(h[6:].strip()).decode("utf-8").partition(":")
        except Exception:
            return None
        return (user, pw) if user else None


class Response:
    def __init__(self, status: int, body: bytes, content_type: str = "application/json; charset=utf-8"):
        self.status = status
        self.body = body
        self.content_type = content_type


def json_response(status: int, obj) -> Response:
    return Response(status, json.dumps(obj, ensure_ascii=False).encode("utf-8"))


def html_response(status: int, text: str) -> Response:
    return Response(status, text.encode("utf-8"), "text/html; charset=utf-8")


class App:
    def __init__(self):
        self.routes = []

    def route(self, methods, pattern: str):
        rx = re.compile(pattern)

        def deco(fn):
            self.routes.append((set(methods), rx, fn))
            return fn

        return deco

    def dispatch(self, req: Request) -> Response:
        for methods, rx, fn in self.routes:
            m = rx.fullmatch(req.path)
            if m:
                if req.method not in methods:
                    return json_response(405, {"detail": "method_not_allowed"})
                return fn(req, *m.groups())
        return json_response(404, {"detail": "not_found"})


def serve(app: App, port: int | None = None) -> None:
    port = port or int(os.environ.get("LAB_LISTEN_PORT", "8000"))
    class Handler(BaseHTTPRequestHandler):
        server_version = "lab"
        sys_version = ""

        def _handle(self):
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            if length < 0 or length > MAX_BODY:
                resp = json_response(413, {"detail": "body_too_large"})
            else:
                body = self.rfile.read(length) if length else b""
                try:
                    resp = app.dispatch(Request(self.command, self.path, self.headers, body))
                except Exception:
                    traceback.print_exc(file=sys.stderr)
                    resp = json_response(500, {"detail": "internal_error"})
            self.send_response(resp.status)
            self.send_header("Content-Type", resp.content_type)
            self.send_header("Content-Length", str(len(resp.body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(resp.body)

        do_GET = _handle
        do_POST = _handle

        def log_message(self, fmt, *args):
            sys.stderr.write("%s %s\n" % (self.command, self.path.split("?", 1)[0]))

    ThreadingHTTPServer.daemon_threads = True
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()


# ---------------------------------------------------------------- HTTP client

def _parse(raw: bytes):
    try:
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else {"_raw": data}
    except Exception:
        return {}


def call_json(method: str, url: str, payload=None, headers=None, timeout: float = 5) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, _parse(r.read())
    except urllib.error.HTTPError as e:
        return e.code, _parse(e.read())
    except Exception:
        return -1, {}


def forward(method: str, url: str, body: bytes, headers: dict, timeout: float = 5) -> Response:
    req = urllib.request.Request(url, data=body if method == "POST" else None, method=method)
    for k, v in headers.items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return Response(r.status, r.read(), r.headers.get("Content-Type", "application/octet-stream"))
    except urllib.error.HTTPError as e:
        return Response(e.code, e.read(), e.headers.get("Content-Type", "application/octet-stream"))
    except Exception:
        return json_response(502, {"detail": "upstream_unreachable"})


def directory_verify(username: str, password: str) -> tuple[int, dict]:
    return call_json("POST", f"{DIRECTORY_URL}/auth/verify", {"username": username, "password": password})


def directory_otp_check(username: str, otp: str) -> tuple[int, dict]:
    return call_json("POST", f"{DIRECTORY_URL}/auth/otp_check", {"username": username, "otp": otp})


def target_key(host: str, path: str) -> str:
    """トンネルの宛先を「どの機器か」の単位にまとめる（servers は仮想ホスト名まで見る）。"""
    if host == "servers":
        parts = [p for p in path.split("/") if p]
        if len(parts) >= 2 and parts[0] == "hosts":
            return f"servers/{parts[1]}"
        return "servers"
    return host
