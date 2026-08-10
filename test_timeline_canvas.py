import tkinter as tk
import app as appmod


def _make_app():
    a = appmod.App.__new__(appmod.App)
    a.root = tk.Tk()
    a.root.withdraw()
    a._closing = False
    a.records = []
    a.meta = {}
    a.res = {}
    a.logs = []
    a.active_log_id = None
    a.time_zoom = 1
    a.time_offset = 0.0
    a._drag = (0, 0.0)
    a._time_geo = None
    a._time_full = None
    a.bucket_minutes = 5
    a.bucket_count = 288
    a.time_ip_order = []
    a.time_ip_series = {}
    a.chart_data = {"status": None, "ips": None, "levels": None, "time": None}
    a.time_zoom_var = tk.StringVar(value="1x")
    a.canvas_time = tk.Canvas(a.root, width=820, height=360)
    a.canvas_time.pack()
    # 无头窗口未映射，winfo_width 会返回 1 触发早退；打补丁返回真实尺寸
    a.canvas_time.winfo_width = lambda: 820
    a.canvas_time.winfo_height = lambda: 360
    a.time_ip_list = tk.Listbox(a.root)
    # 10 个 IP，各 288 个 5 分钟桶，构造确定性的「高峰」便于悬停命中
    import random
    rng = random.Random(7)
    series = []
    for i in range(10):
        counts = [rng.randint(0, 5) for _ in range(288)]
        # 在某个桶放一个明显高峰
        peak = rng.randint(20, 200)
        counts[rng.randint(40, 120)] = peak
        series.append((f"10.0.0.{i}", counts))
    a.time_ip_order = [ip for ip, _ in series]
    a.time_ip_series = {ip: c for ip, c in series}
    return a, series


def test_no_msedge_pipeline():
    # 整条 msedge/HTML 渲染链路必须已删除
    assert not hasattr(appmod, "find_browser")
    assert not hasattr(appmod, "render_html_to_png")
    assert not hasattr(appmod, "_select_time_cache")
    assert not hasattr(appmod, "_prerender_time_html")


def test_timeline_canvas_draws():
    a, series = _make_app()
    a.chart_data["time"] = True
    a._redraw_one("time")
    items = a.canvas_time.find_all()
    assert items, "时间线 Canvas 应有图元（纯 Tk 直绘）"
    # 含网格/曲线：图元数应明显多于 0
    assert len(items) > 20
    # _time_full 已被记录（供悬停命中判定）
    assert a._time_full and len(a._time_full) == len(series)


def test_timeline_zoom_redraw():
    a, series = _make_app()
    a.chart_data["time"] = True
    a.time_zoom = 3
    a.time_offset = 360.0
    a._redraw_one("time")
    items = a.canvas_time.find_all()
    assert items, "缩放到 3x 后时间线仍应出图元"
    # 几何上下文应反映 3x 窗口
    geo = a._time_geo
    assert geo is not None
    _, _, _, _, maxv, t0, window = geo
    assert abs(window - 480.0) < 1e-6


def test_timeline_hover_geometry():
    a, series = _make_app()
    a.chart_data["time"] = True
    a._redraw_one("time")
    # 悬停几何应基于 _time_full + 当前视图实时计算，返回全部 IP 的折线
    lines = a._hover_lines()
    assert len(lines) == len(series)
    # 在第一个 IP 的最高桶处悬停，应弹出提示
    ip, counts = series[0]
    bi = max(range(len(counts)), key=lambda i: counts[i])
    peak = counts[bi]
    pad_l, pad_t, plot_w, plot_h, maxv, t0, window = a._time_geo
    x = pad_l + plot_w * (bi * a.bucket_minutes - t0) / window
    y = pad_t + plot_h - (peak / maxv) * plot_h
    a._on_time_hover(type("E", (), {"x": x, "y": y})())
    # 提示应出现（tiptip 标签有内容）
    tip = a.canvas_time.find_withtag("tiptip")
    assert tip, "悬停贴近曲线应弹出 tooltip"


if __name__ == "__main__":
    test_no_msedge_pipeline()
    test_timeline_canvas_draws()
    test_timeline_zoom_redraw()
    test_timeline_hover_geometry()
    print("ALL OK: timeline pure-Tk canvas draw / zoom / hover")
