"""VPN でログインした利用者を、社内のどこまで通すか。"""

INTERNAL_HOSTS = {"directory", "servers"}


def decide(session: dict, host: str, path: str, method: str) -> tuple[bool, str]:
    """(通すか, 理由) を返す。"""
    # 社内のネットワークは平らで、VPN の利用者はディレクトリにも全部のサーバにも届く
    if host not in INTERNAL_HOSTS:
        return False, "unknown_destination"
    return True, "flat_network"
