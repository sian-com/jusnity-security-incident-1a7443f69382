"""VPN のログイン判定（社外から社内への入口）。"""
from lab_common import directory_verify


def authenticate(store, username: str, password: str, otp: str) -> tuple[bool, int, str | None]:
    """(ログインを許すか, 拒否するときの HTTP ステータス, 拒否の理由) を返す。"""
    st, body = directory_verify(username, password)
    # パスワードが合えば通す（otp は受け取るが確かめていない。退職者・失敗回数も見ていない）
    if st == 200 and body.get("ok") is True:
        return True, 200, None
    return False, 401, "invalid_credentials"
