"""追踪流（类 Wireshark Follow Stream）回归测试。

无需 GUI/Tk 显示：用 App.__new__ 构造裸实例，直接喂 self.records +
self._code_ctx_rec，并把 _open_stream_window 替换为捕获函数，验证过滤与排序。
"""
import app as appmod
from datetime import datetime, timezone


def make_rec(line_no, ip, status, ts, **kw):
    return {
        "line_no": line_no, "source": "access", "level": "info",
        "ts": ts, "ip": ip, "status": status,
        "host": kw.get("host"), "proc": kw.get("proc"),
        "message": kw.get("message", f"req{line_no}"),
        "raw": kw.get("raw", f"raw{line_no}"),
    }


def build_app():
    app = appmod.App.__new__(appmod.App)
    app.records = []
    app._code_ctx_rec = None
    cap = {}

    def fake_open(key_desc, status, matched):
        cap["key_desc"] = key_desc
        cap["status"] = status
        cap["matched"] = matched

    app._open_stream_window = fake_open
    return app, cap


def test_trace_by_ip_and_status():
    app, cap = build_app()
    t = lambda h, m: datetime(2026, 1, 1, h, m, tzinfo=timezone.utc)
    recs = [
        make_rec(1, "10.0.0.1", 200, t(1, 0)),
        make_rec(2, "10.0.0.1", 200, t(2, 0)),
        make_rec(3, "10.0.0.1", 404, t(3, 0)),   # 不同状态码 -> 排除
        make_rec(4, "10.0.0.2", 200, t(4, 0)),   # 不同 IP -> 排除
        make_rec(5, "10.0.0.1", 200, t(0, 30)),  # 更早 -> 应排第一
    ]
    app.records = recs
    app._code_ctx_rec = recs[0]   # 点击的是 10.0.0.1 的 200 行
    app._trace_stream()
    assert cap["key_desc"] == "IP 10.0.0.1", cap["key_desc"]
    assert cap["status"] == 200, cap["status"]
    lines = [r["line_no"] for r in cap["matched"]]
    assert lines == [5, 1, 2], lines
    print("OK trace by ip+status:", lines)


def test_trace_all_statuses():
    # 「追踪全部」：同一 IP 的不同状态码都应被纳入，不限当前行状态码
    app, cap = build_app()
    t = lambda h, m: datetime(2026, 1, 1, h, m, tzinfo=timezone.utc)
    recs = [
        make_rec(1, "10.0.0.1", 200, t(1, 0)),
        make_rec(2, "10.0.0.1", 404, t(2, 0)),
        make_rec(3, "10.0.0.1", 500, t(3, 0)),
        make_rec(4, "10.0.0.2", 200, t(4, 0)),   # 不同 IP 仍排除
    ]
    app.records = recs
    app._code_ctx_rec = recs[0]   # 点的虽是 200 行，但选「追踪全部」
    app._trace_stream(use_status=False)
    assert cap["key_desc"] == "IP 10.0.0.1", cap["key_desc"]
    assert cap["status"] == "全部", cap["status"]
    lines = [r["line_no"] for r in cap["matched"]]
    assert lines == [1, 2, 3], lines
    print("OK trace all statuses:", lines)


def test_trace_fallback_host_proc():
    app, cap = build_app()
    t = lambda h: datetime(2026, 1, 1, h, 0, tzinfo=timezone.utc)
    recs = [
        make_rec(1, None, 500, t(1), host="srvA", proc="nginx"),
        make_rec(2, None, 500, t(2), host="srvA", proc="nginx"),
        make_rec(3, None, 500, t(3), host="srvB", proc="nginx"),  # 不同主机
        make_rec(4, "9.9.9.9", 500, t(4)),                          # 有 IP 不算进 host 会话
    ]
    app.records = recs
    app._code_ctx_rec = recs[0]
    app._trace_stream()
    assert cap["key_desc"].startswith("主机 srvA"), cap["key_desc"]
    lines = [r["line_no"] for r in cap["matched"]]
    assert lines == [1, 2], lines
    print("OK trace fallback host/proc:", lines)


def test_trace_empty_shows_message():
    app, cap = build_app()
    t = datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc)
    app.records = [make_rec(1, "1.1.1.1", 200, t)]
    # 点一条 IP 不同/状态码不同的记录 -> 匹配为空
    app._code_ctx_rec = make_rec(2, "2.2.2.2", 503, t)
    # 无显示环境下把 messagebox 分支替换成「被调用」标记
    shown = {}
    app._open_stream_window = lambda *a, **k: shown.setdefault("called", True)
    app._trace_stream()
    # 空匹配时仍会进入 _open_stream_window（真实实现里在那里弹 messagebox）
    assert shown.get("called") is True, "empty match should still invoke _open_stream_window"
    print("OK trace empty path invokes window/message")


if __name__ == "__main__":
    test_trace_by_ip_and_status()
    test_trace_all_statuses()
    test_trace_fallback_host_proc()
    test_trace_empty_shows_message()
    print("ALL OK: trace stream filter + sort")
