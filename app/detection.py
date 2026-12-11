"""トンネルの記録を見て、異常に気づく仕組み（EDR・SOC に相当する教材用の簡易版）。"""


def on_tunnel_event(store, session: dict, event: dict) -> str | None:
    """1件の記録ごとに呼ばれる。"isolate" を返すと、そのセッションを隔離（以後すべて遮断）する。

    store.events に通った・止めた記録が、store.add_alert() で /soc/alerts に出る警告が残せる。
    """
    # 記録は残っているが、誰も見ておらず、検知のルールも無い
    return None
