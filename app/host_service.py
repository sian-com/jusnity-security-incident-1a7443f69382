"""社内の複数のサーバ・パソコン（教材用の仮想ホスト）。

1つのコンテナの中で srv-file01 / srv-erp01 / srv-backup01 / pc-sales01 の4台を模している。
ログインはディレクトリへの問い合わせで確かめる。`admin/mark_tampered` は暗号化被害の「模擬」で、
ファイルの中身には触れず、教材用の印（tampered=True）を付けるだけ。

修正後：ホストごとのログイン許可表を置く。一般社員は業務のホストだけ、
サービスアカウントはバックアップサーバだけの管理者にする。
"""
import secrets
import threading

from lab_common import App, directory_verify, json_response, serve

SERVICE = "jusnity-lab-d203-hosts"

HOSTS = {
    "srv-file01": {"label": "ファイルサーバ（教材）", "files": {
        "営業日報_サンプル.txt": "2026-04-01 東京都サンプル区のお客様を訪問（担当：山田 太郎）",
    }},
    "srv-erp01": {"label": "基幹システム（見積・受発注・生産・出荷の教材用ダミー）", "files": {
        "受注一覧_サンプル.csv": "注文番号,顧客,担当\nLAB-0001,サンプル商事,伊藤 美咲",
    }},
    "srv-backup01": {"label": "バックアップサーバ（教材）", "files": {
        "backup_manifest.txt": "対象: srv-file01, srv-erp01（教材用の一覧）",
    }},
    "pc-sales01": {"label": "営業部のパソコン（教材）", "files": {
        "見積下書き_サンプル.txt": "見積番号 Q-LAB-001 東京都サンプル区 サンプル工業 御中",
    }},
}
FILES = {h: {name: {"content": body, "tampered": False} for name, body in v["files"].items()} for h, v in HOSTS.items()}
TOKENS: dict[str, dict] = {}
LOCK = threading.Lock()


# ホストごとのログイン許可表。admins は名前で個別に指定し、グループ1つで全台の管理者にならないようにする
HOST_ACL = {
    "srv-file01": {"user_groups": {"lab_staff"}, "users": set(), "admins": {"adm.lab"}},
    "srv-erp01": {"user_groups": {"lab_erp_users"}, "users": set(), "admins": {"adm.lab"}},
    "srv-backup01": {"user_groups": set(), "users": set(), "admins": {"svc_lab_backup", "adm.lab"}},
    "pc-sales01": {"user_groups": set(), "users": {"yamada.taro"}, "admins": set()},
}


def login_role(host: str, user: dict) -> str | None:
    """このホストへのログインを許すか。許すなら "admin" か "user"、許さないなら None。"""
    acl = HOST_ACL.get(host)
    name = user.get("username")
    if not acl or user.get("status") != "active":
        return None
    if name in acl["admins"]:
        return "admin"
    if name in acl["users"] or acl["user_groups"] & set(user.get("groups") or []):
        return "user"
    return None


app = App()


@app.route({"GET"}, r"/ready")
def ready(req):
    return json_response(200, {"service": SERVICE, "hosts": len(HOSTS)})


@app.route({"GET"}, r"/hosts")
def list_hosts(req):
    return json_response(200, {"hosts": [{"host": h, "label": v["label"]} for h, v in HOSTS.items()]})


@app.route({"GET"}, r"/hosts/([a-z0-9-]+)/ping")
def ping(req, host):
    if host not in HOSTS:
        return json_response(404, {"detail": "unknown_host"})
    return json_response(200, {"host": host, "alive": True})


@app.route({"POST"}, r"/hosts/([a-z0-9-]+)/login")
def login(req, host):
    if host not in HOSTS:
        return json_response(404, {"detail": "unknown_host"})
    d = req.json() or {}
    st, body = directory_verify(str(d.get("username", "")), str(d.get("password", "")))
    if st != 200 or body.get("ok") is not True:
        return json_response(401, {"detail": "invalid_credentials"})
    user = body.get("user") or {}
    role = login_role(host, user)
    if role not in ("admin", "user"):
        return json_response(403, {"detail": "host_login_not_permitted"})
    token = secrets.token_urlsafe(24)
    with LOCK:
        TOKENS[token] = {"host": host, "username": user.get("username"), "role": role}
    return json_response(200, {"token": token, "host": host, "role": role})


def _session(req, host):
    tok = req.bearer()
    with LOCK:
        s = TOKENS.get(tok or "")
    return s if s and s["host"] == host else None


@app.route({"GET"}, r"/hosts/([a-z0-9-]+)/files")
def files(req, host):
    s = _session(req, host)
    if not s:
        return json_response(401, {"detail": "host_login_required"})
    with LOCK:
        items = [{"name": n, "content": f["content"], "tampered": f["tampered"]} for n, f in FILES[host].items()]
    return json_response(200, {"host": host, "files": items})


@app.route({"POST"}, r"/hosts/([a-z0-9-]+)/admin/mark_tampered")
def mark_tampered(req, host):
    s = _session(req, host)
    if not s:
        return json_response(401, {"detail": "host_login_required"})
    if s["role"] != "admin":
        return json_response(403, {"detail": "admin_required"})
    with LOCK:
        for f in FILES[host].values():
            f["tampered"] = True
        n = len(FILES[host])
    return json_response(200, {"host": host, "tampered": n, "note": "教材用の印だけを付けた（中身は変えていない）"})


def main():
    serve(app)
