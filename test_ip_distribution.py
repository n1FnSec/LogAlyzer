"""IP 分布板块回归测试（无需 GUI/Tk 显示）。

用 App.__new__ 构造裸实例，喂 self.records，并替换窗口相关 widget 为桩，
验证：状态码筛选整合、IP 统计与排序、「全部显示」项、按 IP/状态码筛选记录、
记录行点选选中态 + 右键追踪流（复用 _trace_stream）。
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


class FakeList:
    def __init__(self):
        self.items = []
        self.selected = ()

    def delete(self, a, b):
        self.items = []

    def insert(self, where, text):
        self.items.append(text)

    def curselection(self):
        return self.selected

    def selection_set(self, idx):
        self.selected = (idx,)

    def selection_anchor(self, idx):
        pass

    def selection_clear(self, a, b):
        self.selected = ()

    def focus_set(self):
        pass

    def nearest(self, y):
        if not self.items:
            return -1
        return max(0, min(len(self.items) - 1, int(y) // 16))

    def bbox(self, idx):
        if idx < 0 or idx >= len(self.items):
            return ""
        return (0, idx * 16, 100, 16)

    def bind(self, *a, **k):
        pass

    def config(self, **kw):
        pass


class FakeText:
    def __init__(self):
        self.content = ""
        self._tags = {}          # tag_name -> [(start, end), ...]
        self._index_line = "1.0"

    def delete(self, a, b):
        self.content = ""

    def insert(self, where, text):
        if where == "end":
            self.content = self.content + text
        else:
            self.content = text

    def get(self, a, b):
        return self.content

    def index(self, where):
        return self._index_line

    def tag_config(self, name, **kw):
        pass

    def tag_add(self, name, start, end):
        self._tags.setdefault(name, []).append((start, end))

    def tag_remove(self, name, start, end):
        self._tags.pop(name, None)

    def yview(self, *a, **k):
        pass

    def configure(self, **kw):
        pass


class FakeCombo:
    def __init__(self):
        self.values = []
        self._val = "全部"

    def __setitem__(self, k, v):
        if k == "values":
            self.values = list(v)

    def get(self):
        return self._val

    def set(self, v):
        self._val = v

    def bind(self, *a, **k):
        pass


class FakeMenu:
    def __init__(self):
        self.labels = {}
        self.commands = []

    def add_command(self, **kw):
        self.commands.append(kw.get("label"))

    def entryconfig(self, idx, label=None):
        self.labels[idx] = label

    def tk_popup(self, x, y):
        pass

    def grab_release(self):
        pass

    def delete(self, a, b):
        self.commands = []


def build_app():
    app = appmod.App.__new__(appmod.App)
    app.records = []
    app.ip_list = FakeList()
    app.ip_raw = FakeText()
    app.ip_status_filter = FakeCombo()
    app.ip_list_items = []
    app._ip_counter = {}
    app._code_ctx_rec = None
    app._ip_ctx_ip = None
    app.ip_menu = FakeMenu()
    app.ip_raw_menu = FakeMenu()
    app._ip_raw_line_map = {}
    app._ip_raw_sel_line = None
    app._ip_raw_sel_rec = None
    app._ip_view_ip = None
    app._ip_status_opts = []
    app._ip_status_filter_prev = "全部"
    return app


def test_fill_groups_and_sorts_ips():
    app = build_app()
    t = lambda h: datetime(2026, 1, 1, h, 0, tzinfo=timezone.utc)
    app.records = [
        make_rec(1, "10.0.0.2", 200, t(1)),
        make_rec(2, "10.0.0.1", 200, t(2)),
        make_rec(3, "10.0.0.1", 200, t(3)),   # 10.0.0.1 出现 2 次
        make_rec(4, "10.0.0.2", 200, t(4)),   # 10.0.0.2 出现 2 次
        make_rec(5, "10.0.0.3", 200, t(5)),   # 10.0.0.3 出现 1 次
        make_rec(6, None, 500, t(6)),         # 无 IP 不计入
    ]
    app._fill_ip_distribution()
    # 列表首行为「全部显示」，其后按访问量降序；同量按 IP 升序
    assert app.ip_list.items[0].strip().startswith("全部显示"), app.ip_list.items[0]
    assert app.ip_list_items == ["10.0.0.1", "10.0.0.2", "10.0.0.3"], app.ip_list_items
    assert app._ip_counter["10.0.0.1"] == 2
    assert app._ip_counter["10.0.0.3"] == 1
    assert any("10.0.0.1" in s and "2 条" in s for s in app.ip_list.items)
    # 默认选中「全部显示」-> 右侧展示全部记录（含范围头）
    assert "范围: 全部 IP" in app.ip_raw.content, app.ip_raw.content
    print("OK IP fill: 全部显示 + groups by count:", app.ip_list_items)


def test_select_all_shows_all_records():
    app = build_app()
    t = lambda h, m: datetime(2026, 1, 1, h, m, tzinfo=timezone.utc)
    app.records = [
        make_rec(1, "10.0.0.1", 200, t(1, 0)),
        make_rec(2, "10.0.0.2", 404, t(2, 0)),
    ]
    app._fill_ip_distribution()
    # 选中「全部显示」(index 0)
    app.ip_list.selected = (0,)
    app._on_ip_select(None)
    content = app.ip_raw.content
    assert "范围: 全部 IP" in content
    assert "10.0.0.1" in content and "10.0.0.2" in content
    print("OK select 全部显示 shows all records")


def test_select_shows_ip_records_sorted():
    app = build_app()
    t = lambda h, m: datetime(2026, 1, 1, h, m, tzinfo=timezone.utc)
    app.records = [
        make_rec(1, "10.0.0.1", 200, t(2, 0)),
        make_rec(2, "10.0.0.2", 404, t(2, 1)),
        make_rec(3, "10.0.0.1", 500, t(1, 0)),   # 更早 -> 应排第一
        make_rec(4, "10.0.0.1", 200, t(3, 0)),
    ]
    app._fill_ip_distribution()
    # 「全部显示」占 index 0，10.0.0.1 在 index 1
    app.ip_list.selected = (1,)
    app._on_ip_select(None)
    # 右侧仅包含 10.0.0.1 的 3 条，按时间升序
    content = app.ip_raw.content
    assert "范围: IP 10.0.0.1" in content
    assert "访问记录: 3 条" in content
    body = content.split("=" * 60, 1)[1]
    pos_1 = body.index("01:00:00")
    pos_2 = body.index("02:00:00")
    pos_3 = body.index("03:00:00")
    assert pos_1 < pos_2 < pos_3, (pos_1, pos_2, pos_3)
    assert body.count("── 2026-01-01 ──") == 1, body
    assert "10.0.0.2" not in content
    print("OK select IP shows its records grouped by date, sorted by time")


def test_ip_status_filter_narrows():
    app = build_app()
    t = lambda h: datetime(2026, 1, 1, h, 0, tzinfo=timezone.utc)
    app.records = [
        make_rec(1, "10.0.0.1", 200, t(1)),
        make_rec(2, "10.0.0.2", 404, t(2)),
        make_rec(3, "10.0.0.1", 500, t(3)),
    ]
    app._fill_ip_distribution()
    # 下拉含 全部 / 200 / 404 / 500
    assert app.ip_status_filter.values[0] == "全部"
    assert any(v.startswith("404") for v in app.ip_status_filter.values), app.ip_status_filter.values
    # 选 404
    app.ip_status_filter.set("404（1 条）")
    app._on_ip_status_filter()
    # 「全部显示」计数应为 1
    assert "1 条" in app.ip_list.items[0], app.ip_list.items[0]
    # 右侧仅含 404 那条（10.0.0.2），且不含 10.0.0.1
    content = app.ip_raw.content
    assert "10.0.0.2" in content
    assert "10.0.0.1" not in content
    print("OK status filter narrows IP list + records")


def test_rightclick_trace_ip_all():
    app = build_app()
    t = lambda h: datetime(2026, 1, 1, h, 0, tzinfo=timezone.utc)
    app.records = [
        make_rec(1, "10.0.0.1", 200, t(1)),
        make_rec(2, "10.0.0.1", 404, t(2)),
        make_rec(3, "10.0.0.2", 200, t(3)),
    ]
    app._fill_ip_distribution()
    cap = {}
    app._open_stream_window = lambda kd, st, mt: cap.update(
        key_desc=kd, status=st, matched=mt)
    # 右键第 1 行（index 0 是「全部显示」，10.0.0.1 在 index 1）
    ev = type("E", (), {"y": 16, "x_root": 0, "y_root": 0})()
    app._on_ip_list_rightclick(ev)
    assert app._ip_ctx_ip == "10.0.0.1", app._ip_ctx_ip
    assert app._code_ctx_rec["ip"] == "10.0.0.1"
    assert "追踪该 IP 全部" in app.ip_menu.labels[0]
    app._trace_stream(use_status=False)
    assert cap["key_desc"] == "IP 10.0.0.1", cap["key_desc"]
    assert cap["status"] == "全部"
    lines = [r["line_no"] for r in cap["matched"]]
    assert lines == [1, 2], lines   # 仅 10.0.0.1 的两条，不限状态码
    print("OK right-click trace IP all (follow stream):", lines)


def test_ip_raw_rightclick_trace():
    app = build_app()
    t = lambda h, m: datetime(2026, 1, 1, h, m, tzinfo=timezone.utc)
    app.records = [
        make_rec(1, "10.0.0.1", 200, t(2, 0)),
        make_rec(2, "10.0.0.1", 404, t(1, 0)),   # 01:00 -> 排第一
        make_rec(3, "10.0.0.1", 500, t(3, 0)),   # 03:00
    ]
    app._fill_ip_distribution()
    # 默认「全部显示」已选中（index 0），展示全部记录
    target_line = next(ln for ln, r in app._ip_raw_line_map.items()
                       if r.get("status") == 200)
    cap = {}
    app._open_stream_window = lambda kd, st, mt: cap.update(
        key_desc=kd, status=st, matched=mt)
    ev = type("E", (), {"x": 0, "y": 0, "x_root": 0, "y_root": 0})()
    app.ip_raw.index = lambda where: f"{target_line}.0"
    app._on_ip_raw_rightclick(ev)
    assert app._code_ctx_rec["ip"] == "10.0.0.1"
    assert app._code_ctx_rec["status"] == 200
    assert "追踪流" in app.ip_raw_menu.commands[0]
    assert "追踪全部" in app.ip_raw_menu.commands[1]
    app._trace_stream(use_status=True)
    lines = [r["line_no"] for r in cap["matched"]]
    assert lines == [1], lines
    print("OK detail right-click trace by status:", lines)


def test_ip_raw_line_select_then_rightclick_trace():
    app = build_app()
    t = lambda h, m: datetime(2026, 1, 1, h, m, tzinfo=timezone.utc)
    app.records = [
        make_rec(1, "10.0.0.1", 200, t(2, 0)),
        make_rec(2, "10.0.0.1", 404, t(1, 0)),
        make_rec(3, "10.0.0.1", 500, t(3, 0)),
    ]
    app._fill_ip_distribution()
    target_line = next(ln for ln, r in app._ip_raw_line_map.items()
                       if r.get("status") == 200)
    # 左键点选该记录行 -> 选中态
    app.ip_raw._index_line = f"{target_line}.0"
    app._on_ip_raw_click(type("E", (), {"x": 0, "y": 0})())
    assert app._ip_raw_sel_rec is not None
    assert app._ip_raw_sel_rec.get("status") == 200
    assert "selrec" in app.ip_raw._tags, "点选应高亮该行（selrec 标签）"
    # 右键（不再定位光标）-> 使用已选中记录追踪
    cap = {}
    app._open_stream_window = lambda kd, st, mt: cap.update(
        key_desc=kd, status=st, matched=mt)
    rev = type("E", (), {"x": 0, "y": 0, "x_root": 0, "y_root": 0})()
    app._on_ip_raw_rightclick(rev)
    assert app._code_ctx_rec["status"] == 200
    app._trace_stream(use_status=True)
    lines = [r["line_no"] for r in cap["matched"]]
    assert lines == [1], lines
    # 点选日期分隔头/空白 -> 清除选中
    app.ip_raw._index_line = "1.0"   # 标题行（非记录）
    app._on_ip_raw_click(type("E", (), {"x": 0, "y": 0})())
    assert app._ip_raw_sel_rec is None
    assert "selrec" not in app.ip_raw._tags
    print("OK line-select then right-click trace by status")


def test_ip_click_empty_space_ignored():
    app = build_app()
    t = lambda h: datetime(2026, 1, 1, h, 0, tzinfo=timezone.utc)
    app.records = [
        make_rec(1, "10.0.0.1", 200, t(1)),
        make_rec(2, "10.0.0.2", 200, t(2)),
    ]
    app._fill_ip_distribution()
    # 列表有 3 项（全部显示 + 2 IP）；模拟点击最后一项之下
    last = len(app.ip_list.items) - 1
    ev = type("E", (), {"widget": app.ip_list, "y": (last + 1) * 16 + 4})()
    ret = app._on_ip_click(ev)
    assert ret == "break", ret
    assert app.ip_list.selected == (), app.ip_list.selected
    print("OK IP list click on empty space ignored (no auto-select bottom)")


def test_ip_rightclick_empty_space_no_trace():
    app = build_app()
    t = lambda h: datetime(2026, 1, 1, h, 0, tzinfo=timezone.utc)
    app.records = [
        make_rec(1, "10.0.0.1", 200, t(1)),
        make_rec(2, "10.0.0.2", 200, t(2)),
    ]
    app._fill_ip_distribution()
    last = len(app.ip_list.items) - 1
    ev = type("E", (), {"widget": app.ip_list, "y": (last + 1) * 16 + 4,
                        "x_root": 0, "y_root": 0})()
    app._code_ctx_rec = None
    app._on_ip_list_rightclick(ev)
    assert app._code_ctx_rec is None, "right-click on empty must not set ctx"
    assert app.ip_menu.labels == {}, app.ip_menu.labels
    print("OK IP list right-click on empty space shows no trace menu")


def test_all_display_row_aligns_with_ips():
    app = build_app()
    app.records = [
        {"ip": "10.0.0.1", "status": 200, "ts": datetime(2026, 1, 1, 1, 0, 0),
         "level": "info", "line_no": 1, "raw": "x"},
        {"ip": "192.168.1.55", "status": 200, "ts": datetime(2026, 1, 1, 2, 0, 0),
         "level": "info", "line_no": 2, "raw": "x"},
        {"ip": "172.16.0.9", "status": 404, "ts": datetime(2026, 1, 1, 3, 0, 0),
         "level": "info", "line_no": 3, "raw": "x"},
    ]
    app._fill_ip_distribution()
    rows = app.ip_list.items
    # 每一行（含首行「全部显示」）的显示宽度必须完全一致，否则「条」列会错位
    widths = [appmod._display_width(r) for r in rows]
    assert len(set(widths)) == 1, widths
    # 且「条」字落在同一列：每行最右端都是「条」
    assert all(r.rstrip().endswith("条") for r in rows), rows
    print("OK 全部显示 与 IP 行对齐 (display width):", widths)


if __name__ == "__main__":
    test_fill_groups_and_sorts_ips()
    test_select_all_shows_all_records()
    test_select_shows_ip_records_sorted()
    test_ip_status_filter_narrows()
    test_rightclick_trace_ip_all()
    test_ip_raw_rightclick_trace()
    test_ip_raw_line_select_then_rightclick_trace()
    test_ip_click_empty_space_ignored()
    test_ip_rightclick_empty_space_no_trace()
    test_all_display_row_aligns_with_ips()
    print("ALL OK: IP distribution (status filter + 全部显示 + select + trace)")
