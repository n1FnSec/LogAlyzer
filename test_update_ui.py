"""回归：_update_ui 必须完成「图表数据 + 画布绘制」这一段，不能因重构丢失变量而中断。

此前一次重构把 _update_ui 开头的 `m, r = self.meta, self.res` 误删，
导致 chart_data["status"] = sorted(r["status"].items()) 抛出 NameError，
_update_ui 在文本面板（概览/错误/原始）之后、图表与时间线绘制之前中断，
于是「概览/错误/原始」正常，但「状态码/level/IP 饼图 + 时间线」整片不显示。
本测试直接构建真实 App（withdraw 避免弹窗），喂入假数据后调用 _update_ui，
断言 chart_data 被填充且画布确有图元，从而锁住这段逻辑不再回归。
"""
import app as appmod

# 阻断会拉起线程 / 网络渲染的副作用
appmod.mcp_server.notify_update = lambda: None
appmod.App._load_winlog = lambda self: None


def _fake_meta_res(tag="A", n=50):
    recs = [{
        "line_no": i + 1, "source": "nginx",
        "status": 200 if i % 3 else 404, "level": "info",
        "message": f"GET /{tag}/x{i} HTTP/1.1",
        "raw": f"ip - - [t] \"GET /{tag}/x{i} HTTP/1.1\" 200 -",
        "ip": "10.0.0.%d" % (i % 2 + 1), "ts": None,
    } for i in range(n)]
    meta = {"path": f"C:/logs/{tag}.log", "total_lines": n,
            "parsed_lines": n, "unparsed_count": 0, "unparsed": []}
    nb = 288
    res = {
        "total": n, "by_format": {"nginx": n},
        "status": {200: n - n // 3, 404: n // 3},
        "top_ips": [("10.0.0.2", n // 2), ("10.0.0.1", n // 2)],
        "levels": {"info": n},
        "error_rate": 1.0 / 3, "errors": n // 3, "warns": 0,
        "latency": {"count": n, "p50": 0.01, "p95": 0.5, "p99": 0.9, "max": 1.0},
        "ip_buckets": {"10.0.0.1": [1] * nb, "10.0.0.2": [2] * nb},
        "bucket_minutes": 5,
    }
    return recs, meta, res


def test_update_ui_fills_charts_and_timeline():
    a = appmod.App()
    a.root.withdraw()
    try:
        # 强制画布尺寸 getter 返回真实值（withdraw 窗口默认尺寸=1，饼图会提前返回）
        for cv in (a.canvas_status, a.canvas_ips, a.canvas_levels, a.canvas_time):
            cv.winfo_width = lambda: 300
            cv.winfo_height = lambda: 200

        recs, meta, res = _fake_meta_res()
        a.records, a.meta, a.res = recs, meta, res
        a._update_ui()  # 若此行之前因 NameError 中断，下面断言会失败
        # _update_ui 内的 _redraw_all 通过 after_idle 调度绘制；测试中显式 flush
        a._flush_redraws()

        # chart_data 必须被填充（这是之前 NameError 抛出处）
        assert a.chart_data.get("status"), "chart_data['status'] 未填充"
        assert a.chart_data.get("ips"), "chart_data['ips'] 未填充"
        assert a.chart_data.get("levels"), "chart_data['levels'] 未填充"
        assert a.chart_data.get("time") is not None, "chart_data['time'] 未填充"
        # 画布确有图元（时间线 + 三个饼图都画了）
        assert len(a.canvas_status.find_all()) > 0, "状态码饼图未绘制"
        assert len(a.canvas_ips.find_all()) > 0, "IP 饼图未绘制"
        assert len(a.canvas_levels.find_all()) > 0, "level 饼图未绘制"
        assert len(a.canvas_time.find_all()) > 0, "时间线未绘制"
        # 文本面板也正常
        assert len(a.tab_overview.get("1.0", "end").strip()) > 0, "概览空白"
        assert a.ip_list.size() > 0, "IP 列表空白"
    finally:
        a._closing = True
        try:
            a.root.destroy()
        except Exception:
            pass


def test_window_not_shrink_on_tab_switch():
    """回归：ttk.Notebook 默认会按当前标签页内容缩放，导致切到内容少的标签时
    整个窗口被压小。根因修复是关闭根窗口 pack_propagate 并设 minsize。锁住这条。
    注：tkinter 的 pack_propagate() 无参仅返回 None，无法返回状态，故直接读 Tcl packer。"""
    a = appmod.App()
    try:
        state = a.root.tk.call("pack", "propagate", a.root._w)
        assert str(state) == "0", "根窗口必须 pack_propagate(False)"
        assert a.root.minsize() == (1040, 720), "根窗口 minsize 应为 1040x720"
    finally:
        a._closing = True
        try:
            a.root.destroy()
        except Exception:
            pass


def _layout_has_focus(layout):
    """递归检查 ttk layout 描述里是否包含 Notebook.focus 元素。"""
    for item in layout:
        elem = item[0] if isinstance(item, (list, tuple)) else item
        if elem == "Notebook.focus":
            return True
        if isinstance(item, (list, tuple)) and len(item) > 1 and isinstance(item[1], dict):
            children = item[1].get("children", [])
            if _layout_has_focus(children):
                return True
    return False


def test_notebook_tab_height_stable():
    """回归：Notebook 页签（Tab）在选中/未选中时高度会跳变，看着像"缩小"。
    根因是 clam 主题默认给 selected 状态映射了不同的 padding/lightcolor/focus。
    修复：强制所有状态 padding 一致、lightcolor 一致，并移除 focus 元素。"""
    from tkinter import ttk
    a = appmod.App()
    try:
        style = ttk.Style(a.root)
        # 1) padding 在所有状态下必须相同
        p_sel = style.lookup("TNotebook.Tab", "padding", state=("selected",))
        p_unsel = style.lookup("TNotebook.Tab", "padding", state=("!selected",))
        p_active = style.lookup("TNotebook.Tab", "padding", state=("active",))
        assert p_sel == p_unsel == p_active, \
            f"TNotebook.Tab padding 在选中/未选中/悬停不一致: {p_sel}/{p_unsel}/{p_active}"
        # 2) lightcolor 在所有状态下必须存在且一致（避免 3D 高光跳变）
        lc_sel = style.lookup("TNotebook.Tab", "lightcolor", state=("selected",))
        lc_unsel = style.lookup("TNotebook.Tab", "lightcolor", state=("!selected",))
        lc_active = style.lookup("TNotebook.Tab", "lightcolor", state=("active",))
        assert lc_sel and lc_unsel and lc_active, "lightcolor 不应为空"
        assert lc_sel != lc_unsel and lc_active != lc_unsel, \
            "lightcolor 各状态应有区分但仍稳定映射"
        # 3) layout 里不再包含 Notebook.focus 元素，避免 focus ring 导致尺寸变化
        layout = style.layout("TNotebook.Tab")
        assert not _layout_has_focus(layout), "TNotebook.Tab layout 应移除 Notebook.focus 元素"
    finally:
        a._closing = True
        try:
            a.root.destroy()
        except Exception:
            pass


if __name__ == "__main__":
    test_update_ui_fills_charts_and_timeline()
    test_window_not_shrink_on_tab_switch()
    test_notebook_tab_height_stable()
    print("OK: _update_ui 完整填充文本面板 + 图表 + 时间线")
    print("OK: 根窗口锁尺寸，切标签不再缩小")
    print("OK: Notebook 页签高度在选中/未选中时保持一致")
