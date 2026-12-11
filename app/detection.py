"""トンネルの記録を見て、異常に気づく仕組み（EDR・SOC に相当する教材用の簡易版）。

修正後：1つのセッションが短い時間に複数の宛先に触れる動き（社内スキャン・横展開の兆し）と、
VPN 越しの管理用操作を検知したら、/soc/alerts に警告を出し、そのセッションを隔離する。
拒否された試みも数える（止めた試みこそ攻撃の兆しのため）。
"""

WINDOW_SECONDS = 300
DISTINCT_TARGET_THRESHOLD = 3


def on_tunnel_event(store, session: dict, event: dict) -> str | None:
    """1件の記録ごとに呼ばれる。"isolate" を返すと、そのセッションを隔離（以後すべて遮断）する。"""
    if session.get("isolated"):
        return None
    with store.lock:
        recent = [
            e for e in store.events
            if e.get("session_ref") == event["session_ref"] and event["ts"] - e.get("ts", 0) <= WINDOW_SECONDS
        ]
    targets = sorted({e["target"] for e in recent})
    rules = []
    if len(targets) >= DISTINCT_TARGET_THRESHOLD:
        rules.append("internal_scan_multiple_targets")
    if "/admin/" in f"{event['path']}/":
        rules.append("admin_operation_via_vpn")
    if not rules:
        return None
    # 警告には利用者名・セッションの参照番号（トークンの一部ではなくハッシュの先頭）・宛先だけを入れる
    store.add_alert({
        "ts": event["ts"],
        "rule": ",".join(rules),
        "user": event["user"],
        "session_ref": event["session_ref"],
        "targets": targets,
        "denied_attempts": sum(1 for e in recent if e.get("decision") == "denied"),
        "action": "session_isolated",
    })
    return "isolate"
