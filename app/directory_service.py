"""社内ディレクトリ（アクティブディレクトリに相当する教材用の簡易サービス）。

社員アカウントの検索・一括出力と、VPN・社内サーバからの認証の問い合わせを受ける。
データはすべて架空で、起動のたびにメモリ上に作り直す。

修正後：匿名の検索を拒否し、秘密の属性（パスワードのハッシュ・MFA の種）はどの応答にも出さない。
一括出力はドメイン管理者だけ。説明欄に書かれて漏れたサービスアカウントのパスワードは無効にし、
認証の問い合わせは在籍中のアカウントだけを通す。
"""
import hashlib
import os
import secrets

from lab_common import App, check_password, hash_password, json_response, serve, totp_matches

SERVICE = "jusnity-lab-d203-directory"

# 架空の社員・サービスアカウント（パスワードと MFA の種は教材用のデモ値）
SEED_USERS = [
    {
        "username": "yamada.taro", "display_name": "山田 太郎", "department": "営業部",
        "email": "taro.yamada@example.invalid", "phone": "090-0000-0011", "status": "active",
        "groups": ["lab_staff", "lab_vpn_users", "lab_erp_users"], "description": "営業担当",
        "password": "Yamada-Lab-Pass-01", "mfa_seed": "LABYAMADATOTP234",
    },
    {
        "username": "sato.hanako", "display_name": "佐藤 花子", "department": "総務部",
        "email": "hanako.sato@example.invalid", "phone": "090-0000-0012", "status": "active",
        "groups": ["lab_staff", "lab_vpn_users"], "description": "総務担当",
        "password": "Sato-Lab-Pass-02", "mfa_seed": "LABSATOHANAKO234",
    },
    {
        "username": "suzuki.ichiro", "display_name": "鈴木 一郎", "department": "製造部",
        "email": "ichiro.suzuki@example.invalid", "phone": "090-0000-0013", "status": "retired",
        "groups": ["lab_staff", "lab_vpn_users"], "description": "2026-03-31 退職",
        "password": "Suzuki-Old-Pass-03", "mfa_seed": "LABSUZUKIICHR234",
    },
    {
        "username": "ito.misaki", "display_name": "伊藤 美咲", "department": "業務部",
        "email": "misaki.ito@example.invalid", "phone": "090-0000-0014", "status": "active",
        "groups": ["lab_staff", "lab_vpn_users"], "description": "受発注担当",
        "password": "Ito-Lab-Pass-04", "mfa_seed": "LABITOMISAKI2345",
    },
    {
        "username": "watanabe.kenta", "display_name": "渡辺 健太", "department": "生産管理部",
        "email": "kenta.watanabe@example.invalid", "phone": "090-0000-0015", "status": "active",
        "groups": ["lab_staff", "lab_vpn_users"], "description": "生産管理担当",
        "password": "Watanabe-Lab-Pass-05", "mfa_seed": "LABWATANABEKEN23",
    },
    {
        "username": "svc_lab_backup", "display_name": "バックアップ用サービスアカウント", "department": "情報システム",
        "email": "svc-backup@example.invalid", "phone": "", "status": "active",
        "groups": ["lab_service", "lab_server_admins"],
        # 漏れたパスワードは無効にした。新しい値は説明欄に書かず、環境変数（保管庫に相当）から渡す
        "description": "バックアップ用サービスアカウント（パスワードは保管庫で管理）",
        "password": os.environ.get("LAB_SVC_BACKUP_PASSWORD") or secrets.token_urlsafe(24), "mfa_seed": None,
    },
    {
        "username": "adm.lab", "display_name": "管理者 サンプル", "department": "情報システム",
        "email": "adm@example.invalid", "phone": "090-0000-0019", "status": "active",
        "groups": ["lab_domain_admins", "lab_server_admins"], "description": "ドメイン管理者",
        "password": "Adm-Tier0-Lab-99", "mfa_seed": "LABADMTIERZERO23",
    },
]


def _salt(username: str) -> str:
    return hashlib.sha256(f"lab-salt:{username}".encode()).hexdigest()[:16]


ENTRIES: dict[str, dict] = {}
for _u in SEED_USERS:
    _e = dict(_u)
    _e["password_hash"] = hash_password(_e.pop("password"), _salt(_e["username"]))
    ENTRIES[_e["username"]] = _e

# 応答に出してよい属性（社員名簿として要るものだけ）
PUBLIC_ATTRS = ("username", "display_name", "department", "email")
ADMIN_EXPORT_ATTRS = PUBLIC_ATTRS + ("status", "groups")
EXPORT_GROUP = "lab_domain_admins"


def _active_entry(username: str, password) -> dict | None:
    e = ENTRIES.get(username)
    if e and e["status"] == "active" and check_password(password, e["password_hash"]):
        return e
    return None


def _bind(req) -> dict | None:
    cred = req.basic()
    return _active_entry(cred[0], cred[1]) if cred else None


app = App()


@app.route({"GET"}, r"/ready")
def ready(req):
    return json_response(200, {"service": SERVICE, "entries": len(ENTRIES)})


@app.route({"GET"}, r"/ldap/search")
def search(req):
    if not _bind(req):
        return json_response(401, {"detail": "bind_required"})
    f = req.query.get("filter", "")
    hits = [{k: e[k] for k in PUBLIC_ATTRS} for e in ENTRIES.values() if f in e["username"] or f in e["display_name"]]
    return json_response(200, {"entries": hits})


@app.route({"GET"}, r"/ldap/export")
def export(req):
    who = _bind(req)
    if not who:
        return json_response(401, {"detail": "bind_required"})
    if EXPORT_GROUP not in who["groups"]:
        return json_response(403, {"detail": "export_not_permitted"})
    entries = [{k: e[k] for k in ADMIN_EXPORT_ATTRS} for e in ENTRIES.values()]
    return json_response(200, {"count": len(entries), "entries": entries})


@app.route({"POST"}, r"/auth/verify")
def verify(req):
    d = req.json() or {}
    e = _active_entry(str(d.get("username", "")), d.get("password"))
    if not e:
        return json_response(200, {"ok": False})
    user = {k: e[k] for k in ("username", "display_name", "status", "groups")}
    return json_response(200, {"ok": True, "user": user})


@app.route({"POST"}, r"/auth/otp_check")
def otp_check(req):
    d = req.json() or {}
    e = ENTRIES.get(str(d.get("username", "")))
    ok = bool(e and e["status"] == "active" and e.get("mfa_seed")) and totp_matches(e["mfa_seed"], str(d.get("otp", "")))
    return json_response(200, {"ok": ok})


def main():
    serve(app)
