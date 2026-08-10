"""饼图悬停回归测试：略缩小 + 鼠标滑过扇区放大并描边。

无头运行：用 App.__new__ + test_gui.FakeCanvas，验证 _draw_pie 记录几何、
命中测试、高亮绘制 polygon/描边、以及 motion/leave 状态切换。
"""
import math
import app as appmod
from test_gui import FakeCanvas


def build():
    app = appmod.App.__new__(appmod.App)
    app.chart_data = {}
    items = [(200, 12), (404, 4), (500, 2)]   # total 18
    app.chart_data["status"] = items
    cv = FakeCanvas(w=400, h=300)
    app._draw_pie(cv, items, key="status")
    return app, cv, items


def test_draw_pie_stores_geometry_and_shrinks():
    app, cv, items = build()
    assert cv._chart_key == "status"
    assert hasattr(cv, "_geo") and cv._geo, "pie geo not stored"
    assert hasattr(cv, "_slices") and len(cv._slices) == 3
    assert cv._slices[0][0] == 90.0          # 第一块从顶点 12 点钟起
    # 半径应比“未缩小”的旧公式略小
    pie_w = 400 - min(max(196, int(400 * 0.46)), 400 - 48)
    r_old = max(10, min(pie_w, 300) / 2 - 16)
    assert cv._geo[2] < r_old, f"pie not shrunk: r={cv._geo[2]} old={r_old}"
    print("OK pie stores geo/slices and is smaller (r=%d)" % cv._geo[2])


def test_hit_test():
    app, cv, items = build()
    cx, cy, r, inner = cv._geo

    def pt(ang_deg, frac=0.8):
        # 与 _draw_pie 同一约定：x=cx+R·cos, y=cy−R·sin，保证 hit 角度=ang_deg
        a = math.radians(ang_deg)
        R = r * frac
        return cx + R * math.cos(a), cy - R * math.sin(a)

    # 三块范围：0→[90,330)  1→[330,410)  2→[410,450)即[50,90)
    x, y = pt(180);  assert appmod.App._pie_hit_test(cv._geo, cv._slices, x, y) == 0
    x, y = pt(350);  assert appmod.App._pie_hit_test(cv._geo, cv._slices, x, y) == 1
    x, y = pt(70);   assert appmod.App._pie_hit_test(cv._geo, cv._slices, x, y) == 2
    # 内孔中心不应命中；外圈之外不应命中
    assert appmod.App._pie_hit_test(cv._geo, cv._slices, cx, cy) is None
    assert appmod.App._pie_hit_test(cv._geo, cv._slices, cx, cy - (r + 30)) is None
    print("OK pie hit-test (slice + inner hole + outside)")


def test_highlight_draws_polygon_and_seams():
    app, cv, items = build()
    before = len(cv.calls)
    app._draw_pie_slice_highlight(cv, 0)
    kinds = [c[0] for c in cv.calls[before:]]
    assert "polygon" in kinds, "highlight must draw an enlarged polygon"
    assert "line" in kinds, "highlight must redraw the white seams"
    print("OK pie highlight draws polygon + seams")


def test_motion_sets_hover_and_leave_clears():
    app, cv, items = build()
    cx, cy, r, inner = cv._geo
    cv._hover_idx = None

    class Ev:
        widget = cv
    ev = Ev()
    ev.x, ev.y = cx - r * 0.8, cy          # 命中第 0 块（环带内，角度 180）
    app._on_pie_motion(ev)
    assert cv._hover_idx == 0, cv._hover_idx
    # 同一块再移动：状态不变，不重复重绘
    n_poly_before = sum(1 for c in cv.calls if c[0] == "polygon")
    app._on_pie_motion(ev)
    assert cv._hover_idx == 0
    assert sum(1 for c in cv.calls if c[0] == "polygon") == n_poly_before
    # 离开：清空 hover
    app._on_pie_leave(ev)
    assert cv._hover_idx is None
    print("OK pie motion sets hover; leave clears it")


def _legend_centers(cv):
    ys = []
    for call in cv.calls:
        if len(call) < 3:
            continue
        kind, a, k = call
        if kind == "text" and k.get("anchor") == "w":
            t = k.get("text", "")
            if "%" in t and t.rstrip().endswith(")"):
                ys.append(a[1])
    return ys


def _max_legend_font(cv):
    mx = 0
    for call in cv.calls:
        if len(call) < 3:
            continue
        kind, a, k = call
        if kind == "text" and k.get("anchor") == "w":
            t = k.get("text", "")
            if "%" in t and t.rstrip().endswith(")"):
                f = k.get("font")
                if isinstance(f, tuple) and len(f) >= 2:
                    mx = max(mx, f[1])
    return mx


def test_all_slices_get_percentage_label():
    # 无头走 Tk 回退路径；验证每个扇区都有环内/环外百分比文字（不再有小占比不显示）
    items = [(200, 12), (404, 4), (500, 2), (301, 1), (418, 1)]  # total 20
    cv = FakeCanvas(w=400, h=300)
    appmod.App._draw_pie(cv, items, key="status")
    pcts = [c[2].get("text", "") for c in cv.calls
            if c[0] == "text" and "%" in c[2].get("text", "")]
    # 主导块 200 = 60% 应有环内标签 "60%"
    assert "60%" in pcts, f"dominant slice % missing: {pcts}"
    # 小占比块 301/418 = 5% 也应出现在饼图（环内或环外），图例之外
    ring_pcts = [t for t in pcts if t.endswith("%") and "(" not in t]
    assert "5%" in ring_pcts, f"small slice ring % missing: {ring_pcts}"
    print("OK every slice shows a ring/outside percentage label")


def test_percentage_visible_during_hover():
    # 悬停高亮在百分比之前绘制 → 放大后百分比不被覆盖
    items = [(200, 12), (404, 4), (500, 2)]
    cv = FakeCanvas(w=400, h=300)
    appmod.App._draw_pie(cv, items, key="status", hover_idx=0)
    pcts = [c[2].get("text", "") for c in cv.calls
            if c[0] == "text" and "%" in c[2].get("text", "")]
    ring_pcts = [t for t in pcts if t.endswith("%") and "(" not in t]
    assert "67%" in ring_pcts, f"hovered slice % hidden by highlight: {ring_pcts}"
    print("OK percentage stays visible while hovering (drawn after highlight)")


def test_legend_push_one_sided_and_font_grows():
    items = [(200, 12), (404, 4), (500, 2), (301, 1), (418, 1)]
    n = len(items)

    def draw(hover):
        cv = FakeCanvas(w=400, h=320)
        appmod.App._draw_pie(cv, items, key="status", hover_idx=hover)
        return cv

    base = _legend_centers(draw(None))
    top = _legend_centers(draw(0))
    bot = _legend_centers(draw(n - 1))
    # 无悬停：行间距均匀
    assert abs((base[1] - base[0]) - (base[2] - base[1])) < 1e-6
    # 顶部悬停：下方所有行被挤下去，顶行中心也随“向下扩”下移
    assert top[0] > base[0]
    assert top[-1] > base[-1]
    # 底部悬停：上方所有行被挤上去，底行中心随“向上扩”上移
    assert bot[-1] < base[-1]
    assert bot[0] < base[0]
    # 悬停行字体更大（挤开 + 放大感）；无悬停时统一 10
    assert _max_legend_font(draw(None)) == 10
    assert _max_legend_font(draw(0)) > 10
    assert _max_legend_font(draw(n - 1)) > 10
    print("OK legend push (top down / bottom up) + hovered row font grows")


if __name__ == "__main__":
    test_draw_pie_stores_geometry_and_shrinks()
    test_hit_test()
    test_highlight_draws_polygon_and_seams()
    test_motion_sets_hover_and_leave_clears()
    test_all_slices_get_percentage_label()
    test_percentage_visible_during_hover()
    test_legend_push_one_sided_and_font_grows()
    print("ALL OK: pie hover (shrink + enlarge/outline + legend push + % labels)")
