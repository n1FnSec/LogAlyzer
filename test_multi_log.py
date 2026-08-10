"""多日志导入 / 切换 / 移除 的逻辑回归测试（无界面，复用真实方法）。

用轻量 FakeApp 绑定 app.App 的真实方法，把 Tk/Widget/MCP 依赖打桩，
只验证「数据集合 + 选中状态 + 面板刷新调用 + 时间线缓存重置」这一层逻辑。
"""
import threading
import types

import app as appmod

# 让 MCP 实时推送不触发真实副作用
appmod.mcp_server.notify_update = lambda: None

# 保存 analyzer 原始实现，供测试中临时替换并还原
analyzer_ingest_orig = appmod.analyzer.ingest
analyzer_analyze_orig = appmod.analyzer.analyze


class FakeSel:
    """模拟 ttk.Combobox：用内部列表记录 values，set/current 围绕 _log_ids。"""
    def __init__(self):
        self.values = ()
        self._text = ""
        self.state = "disabled"

    def configure(self, **kw):
        if "values" in kw:
            self.values = tuple(kw["values"])
        if "state" in kw:
            self.state = kw["state"]

    def set(self, text):
        self._text = text

    def current(self):
        # 返回与 _log_ids 对齐的索引：这里直接由测试用 self._sel_idx 控制
        return getattr(self._owner, "_sel_idx", -1)


class FakeVar:
    def __init__(self, v=""):
        self._v = v

    def set(self, v):
        self._v = v

    def get(self):
        return self._v


class FakeBtn:
    def __init__(self):
        self.state = "normal"

    def configure(self, **kw):
        if "state" in kw:
            self.state = kw["state"]


class FakeCanvas:
    def delete(self, *tags):
        self.deleted = getattr(self, "deleted", []) + list(tags)


class FakeApp:
    def __init__(self):
        self._closing = False
        self._state_lock = threading.Lock()
        self.logs = []
        self.active_log_id = None
        self._next_log_id = 1
        self._log_ids = []
        self._sel_idx = -1
        self.records = []
        self.meta = {}
        self.res = {}
        self.chart_data = {}
        self.file_var = FakeVar("未导入日志")
        self.stat_var = FakeVar("")
        # 控件桩
        self.log_selector = FakeSel()
        self.log_selector._owner = self
        self.log_remove_btn = FakeBtn()
        self.canvas_time = FakeCanvas()
        # 时间线几何缓存（_reset_time_cache 会重置它们为 None 并 delete("all")）
        self._time_full = None
        self._time_geo = None
        # _update_ui 打桩：只记录被调用
        self._update_ui_n = 0
        self._update_ui = lambda: setattr(self, "_update_ui_n",
                                          self._update_ui_n + 1)
        self._set_busy = lambda busy=False, msg="": None
        # root.after 立即执行（无界面环境下模拟主线程调度）
        self.root = types.SimpleNamespace(after=lambda d, fn: fn())
        self._on_error = lambda msg: setattr(self, "_err", msg)
        self._show_no_parse = lambda meta: setattr(self, "_no_parse", meta)

        def bind_instance(names):
            for n in names:
                setattr(self, n, getattr(appmod.App, n).__get__(self))
        bind_instance(["_apply_result", "_switch_log", "_remove_active_log",
                       "_refresh_log_selector", "_on_log_selected",
                       "_reset_time_cache", "_mcp_write_last_log",
                       "_ingest_many_worker"])

    # 构造假日志数据
    def _mk(self, path, n_rec):
        meta = {"path": path, "unparsed_count": 0, "unparsed": []}
        res = {"total": n_rec, "by_format": {}, "status": {}}
        return [{}, meta, res]


def test_import_two_logs_and_switch():
    a = FakeApp()
    a._apply_result(*a._mk("C:/logs/a.log", 100))   # 首次导入
    assert a.active_log_id == 1, a.active_log_id
    assert len(a.logs) == 1
    assert a.records is a.logs[0]["records"]
    assert a._update_ui_n == 1, "首次导入应刷新面板"

    a._apply_result(*a._mk("C:/logs/b.log", 200))   # 第二次导入（非首次）
    assert len(a.logs) == 2, len(a.logs)
    assert a.active_log_id == 1, "非首次导入应保持当前查看的日志"
    assert a._update_ui_n == 1, "非首次导入不应刷新面板（保留当前视图）"

    # 切到第二条
    a._sel_idx = 1
    a._on_log_selected()
    assert a.active_log_id == 2
    assert a.records is a.logs[1]["records"]
    assert a._update_ui_n == 2, "切换应刷新面板"
    # 时间线几何缓存必须被清空（否则会显示上一个日志的图）
    assert a._time_full is None and a._time_geo is None
    assert a.canvas_time.deleted == ["all"]


def test_dedup_same_path():
    a = FakeApp()
    a._apply_result(*a._mk("C:/logs/a.log", 100))
    a._apply_result(*a._mk("C:/logs/a.log", 999))   # 同路径再次导入
    assert len(a.logs) == 1, "相同路径不应重复添加"
    assert a.active_log_id == 1


def test_remove_active_then_switch_and_clear():
    a = FakeApp()
    a._apply_result(*a._mk("C:/logs/a.log", 100))
    a._apply_result(*a._mk("C:/logs/b.log", 200))
    a._apply_result(*a._mk("C:/logs/c.log", 300))
    assert a.active_log_id == 1  # 首次后保持 a
    # 切到 b 再移除：应自动切到相邻（c）
    a._sel_idx = 1
    a._on_log_selected()
    assert a.active_log_id == 2
    a._remove_active_log()
    assert len(a.logs) == 2
    assert a.active_log_id in (1, 3), a.active_log_id
    # 再移除到空
    a._remove_active_log()
    a._remove_active_log()
    assert a.logs == []
    assert a.active_log_id is None
    assert a.records == [] and a.res == {}
    assert a.log_selector.state == "disabled"


def test_ingest_many_worker_imports_all():
    """多选批量导入：_ingest_many_worker 应把每个文件并入下拉，首条成为激活日志。"""
    calls = []

    def fake_ingest(path):
        calls.append(path)
        return [{"line": 1}, {"path": path, "unparsed_count": 0, "unparsed": []}]
    fake_res = {"total": 5, "by_format": {}, "status": {}}

    appmod.analyzer.ingest = fake_ingest
    appmod.analyzer.analyze = lambda recs: fake_res

    a = FakeApp()
    a._ingest_many_worker(["C:/logs/a.log", "C:/logs/b.log", "C:/logs/c.log"])
    assert len(a.logs) == 3, len(a.logs)
    assert set(lg["path"] for lg in a.logs) == {
        "C:/logs/a.log", "C:/logs/b.log", "C:/logs/c.log"}
    assert a.active_log_id == 1, "批量导入首个文件应成为激活日志"
    assert a.records is a.logs[0]["records"]
    # 下拉框被刷新（values 列出了三个日志）
    assert len(a.log_selector.values) == 3, a.log_selector.values
    assert a._update_ui_n == 1, "仅首次导入刷新面板"
    # 恢复原 analyzer，避免污染其它测试
    appmod.analyzer.ingest = analyzer_ingest_orig
    appmod.analyzer.analyze = analyzer_analyze_orig


def test_multi_import_status_cleared_after_finish():
    """回归：多选批量导入结束后状态栏应恢复为统计文案，不再残留「批量导入中…」。"""
    def fake_ingest(path):
        meta = {"path": path, "total_lines": 10, "parsed_lines": 10,
                "unparsed_count": 0, "unparsed": []}
        return [{"line": 1}, meta]
    fake_res = {"total": 5, "by_format": ["nginx"], "status": {},
                "error_rate": 0.0}

    appmod.analyzer.ingest = fake_ingest
    appmod.analyzer.analyze = lambda recs: fake_res

    a = FakeApp()
    # 用真实 _set_busy / _refresh_status，验证结束时状态栏被恢复
    a._set_busy = appmod.App._set_busy.__get__(a)
    a._refresh_status = appmod.App._refresh_status.__get__(a)
    a._ingest_many_worker(["C:/logs/a.log", "C:/logs/b.log"])
    assert "导入中" not in a.stat_var.get(), a.stat_var.get()
    assert "总行数" in a.stat_var.get(), a.stat_var.get()
    # 恢复原 analyzer，避免污染其它测试
    appmod.analyzer.ingest = analyzer_ingest_orig
    appmod.analyzer.analyze = analyzer_analyze_orig


if __name__ == "__main__":
    test_import_two_logs_and_switch()
    test_dedup_same_path()
    test_remove_active_then_switch_and_clear()
    test_ingest_many_worker_imports_all()
    test_multi_import_status_cleared_after_finish()
    print("ALL OK: multi-log import / switch / remove")
