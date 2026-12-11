"""VPN のログイン判定（社外から社内への入口）。

修正後：パスワード＋MFA（TOTP）を必須にし、在籍中かつ VPN 利用グループの社員だけを通す。
同じ利用者の失敗が続いたら一定時間ロックする。
"""
import time

from lab_common import directory_otp_check, directory_verify

MAX_FAILURES = 5
LOCK_SECONDS = 900
VPN_GROUP = "lab_vpn_users"


def _state(store, username: str) -> dict:
    return store.auth_state.setdefault(username, {"failures": 0, "locked_until": 0.0})


def authenticate(store, username: str, password: str, otp: str) -> tuple[bool, int, str | None]:
    """(ログインを許すか, 拒否するときの HTTP ステータス, 拒否の理由) を返す。"""
    now = time.time()
    with store.lock:
        if _state(store, username)["locked_until"] > now:
            return False, 423, "account_locked"

    ok = False
    st, body = directory_verify(username, password)
    user = body.get("user") or {}
    if (
        st == 200 and body.get("ok") is True
        and user.get("username") == username
        and user.get("status") == "active"
        and VPN_GROUP in (user.get("groups") or [])
    ):
        st2, body2 = directory_otp_check(username, otp)
        ok = st2 == 200 and body2.get("ok") is True

    with store.lock:
        s = _state(store, username)
        if ok:
            s["failures"] = 0
            return True, 200, None
        s["failures"] += 1
        if s["failures"] >= MAX_FAILURES:
            s["locked_until"] = now + LOCK_SECONDS
            s["failures"] = 0
    # 何が違ったか（パスワード・MFA・在籍状態）は返さない
    return False, 401, "invalid_credentials_or_mfa"
