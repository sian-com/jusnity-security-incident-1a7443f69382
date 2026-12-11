"""VPN でログインした利用者を、社内のどこまで通すか。

修正後：業務に要る宛先（srv-file01 と srv-erp01）だけを許可する一覧方式。
ディレクトリ・バックアップサーバ・パソコン・ホスト一覧・管理用の操作には届かない。
"""
from lab_common import target_key

ALLOWED_TARGETS = {"servers/srv-file01", "servers/srv-erp01"}


def decide(session: dict, host: str, path: str, method: str) -> tuple[bool, str]:
    """(通すか, 理由) を返す。"""
    if ".." in path or "//" in path or "%" in path or "\\" in path:
        return False, "invalid_path"
    if target_key(host, path) not in ALLOWED_TARGETS:
        return False, "destination_not_allowed"
    if "/admin/" in f"{path}/":
        return False, "admin_operation_not_allowed_via_vpn"
    return True, "allowed"
