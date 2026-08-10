"""Headless test for the chart-drawing logic: a fake Canvas records calls so we
can confirm the drawing math runs without a display."""
import sys
import queue

import app as appmod


class DummyApp:
    def __init__(self):
        self.time_zoom = 1
        self.time_offset = 0.0
        self._time_full = None
        self._time_geo = None

        # 静态方法直接绑定（无 self）
        def bind_static(name):
            setattr(self, name, getattr(appmod.App, name))
        for name in ("_smooth_points", "_clip_polyline", "_lighten", "_flat", "_dist_to_polyline"):
            bind_static(name)

        # 实例方法需把 self 显式传入（DummyApp 不继承 App）
        def wrap(fn):
            return lambda *a, **kw: fn(self, *a, **kw)
        for name in ("_nice_ticks", "_view_poly"):
            setattr(self, name, wrap(getattr(appmod.App, name)))

    def _clear_time_tip(self):
        pass

    def _update_scrollbar(self):
        pass


class FakeCanvas:
    def __init__(self, w=600, h=300):
        self.w = w
        self.h = h
        self.calls = []

    def winfo_width(self):
        return self.w

    def winfo_height(self):
        return self.h

    def delete(self, *a):
        self.calls.append(("delete", a))

    def create_image(self, *a, **k):
        self.calls.append(("image", a, k))
        return len(self.calls)

    def create_oval(self, *a, **k):
        self.calls.append(("oval", a, k))
        return len(self.calls)

    def create_polygon(self, *a, **k):
        self.calls.append(("polygon", a, k))
        return len(self.calls)

    def create_arc(self, *a, **k):
        self.calls.append(("arc", a, k))
        return len(self.calls)

    def create_line(self, *a, **k):
        self.calls.append(("line", a, k))
        return len(self.calls)

    def create_text(self, *a, **k):
        self.calls.append(("text", a, k))
        return len(self.calls)

    def tag_lower(self, *a):
        self.calls.append(("tag_lower", a))


def main():
    cv = FakeCanvas()
    # pie chart for status codes
    appmod.App._draw_pie(
        cv,
        [(200, 12), (404, 4), (500, 2), (401, 1), (503, 1)],
        color_by_key=appmod.App._status_color,
    )
    n_status = len(cv.calls)
    # top ip pie chart
    appmod.App._draw_pie(cv, [("192.168.1.10", 5), ("10.0.0.5", 4)], color=appmod.C_BLUE)
    # levels pie chart
    appmod.App._draw_pie(
        cv, [("error", 3), ("warn", 5), ("info", 12)], color_by_key=lambda v: appmod.LEVEL_COLORS.get(v, appmod.C_GRAY)
    )
    # timeline with IP series
    dummy = DummyApp()
    appmod.App._draw_lines.__get__(dummy, DummyApp)(cv, [("10.0.0.1", [2, 5, 0, 8, 3, 1, 6, 4])], 8, 5)
    # single-bucket edge case (fallback draws a simple plot)
    appmod.App._draw_lines.__get__(dummy, DummyApp)(cv, [("10.0.0.1", [1])], 1, 5)

    assert n_status > 0, "status pie produced no draw calls"
    print(f"OK: chart drawing produced {len(cv.calls)} canvas calls (status pie={n_status})")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # noqa: BLE001
        print("FAILED:", e)
        sys.exit(1)
