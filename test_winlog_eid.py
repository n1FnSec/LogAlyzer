import tkinter as tk
import app as A

# 不实际调用 wevtutil（枚举通道），避免外部依赖
A.App._list_winlog_channels = staticmethod(lambda: ["System", "Application", "Security"])

root = tk.Tk()
root.withdraw()
a = A.App()

# 1) 快捷栏按钮数量 = WIN_EVENTID_QUICK 长度
canvas = None
for w in root.winfo_children():
    pass
# 找到 canvas 内部按钮数：遍历 quickbar 的 inner frame
inner = None
def find_inner(node):
    global inner
    for c in node.winfo_children():
        cls = c.winfo_class()
        if cls == "Canvas":
            # canvas 内部窗口
            for cc in c.winfo_children():
                find_inner(cc)
        if cls == "TFrame" and c.winfo_children() and \
           all(x.winfo_class() == "TButton" for x in c.winfo_children() if x.winfo_children() or x.winfo_class() == "TButton"):
            inner = c
        find_inner(c)
find_inner(a.winlog_frame)
btns = [b for b in (inner.winfo_children() if inner else []) if b.winfo_class() == "TButton"]
print("QUICKBAR_BUTTONS", len(btns), "EXPECT", len(A.WIN_EVENTID_QUICK))
assert len(btns) == len(A.WIN_EVENTID_QUICK)

# 2) 事件 ID 输入框存在
assert hasattr(a, "winlog_eid")
print("EID_ENTRY_OK")

# 3) XPath 构建逻辑
assert A.App._build_win_query(None, "") == ""
assert A.App._build_win_query("2", "") == "*[System[(Level=2)]]"
assert A.App._build_win_query(None, "4624") == "*[System[(EventID=4624)]]"
assert A.App._build_win_query("2", "4625") == "*[System[(Level=2 and EventID=4625)]]"
print("QUERY_BUILD_OK")

# 4) 快捷点击：填入 ID + 切到对应通道（mock 真实查询避免线程）
called = {}
def fake_load():
    called["eid"] = a.winlog_eid.get()
    called["chan"] = a.winlog_channel.get()
a._load_winlog = fake_load
# 模拟点击 4624（Security 通道）
a._quick_query_eid("4624", "Security")
print("QUICK_FILL", called)
assert called["eid"] == "4624"
assert called["chan"] == "Security"

# 5) 提示气泡：直接调用 _show 验证能创建 Toplevel
tip = A.WinTooltip(a.winlog_eid, "测试提示")
tip._show()
print("TOOLTIP_TOPLEVEL", tip.tip is not None)
assert tip.tip is not None
tip._hide()
assert tip.tip is None
print("TOOLTIP_HIDE_OK")

print("ALL_TESTS_PASSED")
