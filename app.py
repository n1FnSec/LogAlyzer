"""LogAlyzer - a local desktop log analysis tool (Tkinter, zero 3rd-party deps).

Supports: Nginx/Apache access logs, Syslog RFC 3164 & 5424.
Run with a Python that has tkinter, e.g.:  python app.py
"""
from __future__ import annotations

import math
import threading
import sys
import os
import json
import platform
import subprocess
import tempfile
import queue
import unicodedata
import datetime
import xml.etree.ElementTree as ET

# 让事件 XML 序列化时保留默认命名空间（不出现 ns0: 前缀），显示更干净
ET.register_namespace("", "http://schemas.microsoft.com/win/2004/08/events/event")

import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext

import analyzer
import parsers
import winlog  # 与 GUI 无关的 Windows 事件日志逻辑（纯标准库，供 MCP server 复用）
import mcp_server  # 内嵌 MCP 服务：GUI 直接在其进程内拉起并实时读取分析结果
import ai_assistant  # AI 排查助手：OpenAI 兼容聊天客户端，复用 mcp_server 工具读取实时数据

# 抗锯齿离屏渲染：优先用 Pillow 在 N 倍缓冲绘制再缩回，彻底消除 Tk Canvas 的锯齿。
# 无 Pillow 时自动回退到 Tk 直绘（仍能跑，只是不够平滑）。
try:
    from PIL import Image, ImageDraw, ImageTk, ImageChops, ImageFont
    HAS_PILLOW = True
except Exception:
    HAS_PILLOW = False

FONT = ("Microsoft YaHei", 10)
FONT_SM = ("Microsoft YaHei", 9)
FONT_XS = ("Microsoft YaHei", 8)
FONT_MONO = ("Consolas", 9)   # 等宽字体：概览里的表格靠它对整齐


def _display_width(s):
    """字符串的显示宽度：东亚全角/宽字符（如中文）算 2，其余算 1。
    Listbox 用等宽字体时中文占两格，但 Python 的 len()/ljust 把中文当 1，
    会导致含中文的表头（如「全部显示」）与 ASCII 内容对不齐，故用此函数。"""
    return sum(2 if unicodedata.east_asian_width(c) in ("W", "F") else 1 for c in s)


def _ljust_dw(s, width):
    """按显示宽度左对齐（尾部补空格），中文字符按 2 格计算。"""
    return s + " " * max(0, width - _display_width(s))


def _rjust_dw(s, width):
    """按显示宽度右对齐（头部补空格），中文字符按 2 格计算。"""
    return " " * max(0, width - _display_width(s)) + s

C_BLUE = "#378ADD"
C_RED = "#E24B4A"
C_AMBER = "#BA7517"
C_GREEN = "#639922"
C_GRAY = "#888780"

# bright palette (no brown/dark colors), shared by pie charts and timeline lines
PALETTE = ["#3B82F6", "#EF4444", "#F59E0B", "#10B981",
           "#8B5CF6", "#06B6D4", "#EC4899", "#64748B",
           "#84CC16", "#F97316", "#14B8A6", "#A855F7"]

LEVEL_COLORS = {"error": C_RED, "warn": C_AMBER, "info": C_BLUE, "debug": C_GRAY}

# ---- 现代浅色界面主题 ----
THEME_BG = "#F4F6FA"          # 应用整体背景（浅灰蓝）
THEME_PANEL = "#FFFFFF"       # 面板 / 输入框 / 卡片背景
THEME_HEADER = "#2563EB"      # 品牌主色
THEME_HEADER_HI = "#1D4ED8"   # 主色按下 / 悬停
THEME_TEXT = "#1F2933"        # 主文字
THEME_MUTED = "#6B7280"       # 次要文字
THEME_BORDER = "#E3E6EC"      # 边框 / 分隔线
THEME_SELECT = "#DCE7FB"      # 列表 / 文本选中背景
THEME_SELECT_FG = "#102A6B"   # 选中文字

# cap on how many IP lines we draw (listbox still shows all, use it to filter)
MAX_TIMELINE_LINES = 80

# 时间线「好看」策略：按总请求量取前 N 个 IP 以面积突出，其余长尾只画细线（分布云）。
TIME_TOPN_AREA = 6

# timeline aggregation granularity options (label -> step in minutes)
GRAN_STEPS = {"1 分钟": 1, "5 分钟": 5, "15 分钟": 15, "1 小时": 60}

# 悬停时鼠标离曲线多近才弹出提示（像素）；超过即视为空白处，不提示
HOVER_THRESHOLD = 10

# 缓存图里每条线最多绘制的段数；超过则做 min/max 抽稀（保尖峰、限成本）。
# 设备宽度约 940*SS≈1880，取 1600 足够密且把 1 分钟(1440 桶)等极端情况压在可控范围。
# 抽稀安全上限（单条 IP 折线点数）。默认粒度（5 分钟=288 桶、1 分钟=1440 桶）都远小于此，
# 不会触发抽稀，曲线保持全分辨率平滑；仅当单条线点数超过此值时才 min/max 抽稀兜底。





# Windows 事件日志相关常量改由 winlog 模块统一管理（GUI 与 MCP server 共用）
from winlog import (WIN_LEVELS, WIN_LEVEL_FILTER, DEFAULT_WIN_CHANNELS)

# 网络安全蓝队常见查询事件 ID：(事件ID, 含义说明, 常驻日志通道)
# 点击按钮可快速筛选；鼠标悬停显示「ID 对应事件」提示。
WIN_EVENTID_QUICK = [
    ("4624", "账户成功登录（常规登录，4624 为最常见审计事件）", "Security"),
    ("4625", "账户登录失败（暴力破解 / 撞库重点关注）", "Security"),
    ("4634", "账户注销", "Security"),
    ("4647", "用户主动发起注销", "Security"),
    ("4648", "使用显式凭据尝试登录（如 runas / 计划任务）", "Security"),
    ("4672", "分配特殊权限（管理员登录、SeDebug 等）", "Security"),
    ("4688", "新建进程（含命令行，EDR/取证关键）", "Security"),
    ("4689", "进程退出", "Security"),
    ("4697", "安装系统服务（可疑服务 / 持久化）", "Security"),
    ("4698", "创建计划任务（持久化）", "Security"),
    ("4699", "删除计划任务", "Security"),
    ("4700", "启用计划任务", "Security"),
    ("4701", "禁用计划任务", "Security"),
    ("4702", "修改计划任务", "Security"),
    ("4719", "系统审计策略被更改", "Security"),
    ("4720", "创建用户账户", "Security"),
    ("4722", "启用用户账户", "Security"),
    ("4724", "重置账户密码", "Security"),
    ("4726", "删除用户账户", "Security"),
    ("4728", "向特权全局组添加成员（如 Domain Admins）", "Security"),
    ("4732", "向特权本地组添加成员（如 Administrators）", "Security"),
    ("4738", "修改用户账户", "Security"),
    ("4740", "用户账户被锁定（撞库告警）", "Security"),
    ("4767", "解锁用户账户", "Security"),
    ("4768", "Kerberos TGT 请求（AS-REQ，黄金票据起点）", "Security"),
    ("4769", "Kerberos 服务票据请求（TGS，银/金票据关注）", "Security"),
    ("4771", "Kerberos 预身份验证失败（AS-REP 爆破）", "Security"),
    ("4776", "NTLM 凭据验证（网络登录）", "Security"),
    ("4778", "RDP 会话重连", "Security"),
    ("4779", "RDP 会话断开", "Security"),
    ("4800", "工作站被锁定", "Security"),
    ("4801", "工作站被解锁", "Security"),
    ("4798", "枚举本地安全组", "Security"),
    ("4799", "枚举特权本地组成员", "Security"),
    ("5156", "Windows 筛选平台允许连接（防火墙）", "Security"),
    ("5157", "Windows 筛选平台阻止连接（防火墙）", "Security"),
    ("1102", "清理安全审计日志（攻击者抹除痕迹）", "Security"),
    ("7045", "安装新服务（系统日志，持久化）", "System"),
    ("7040", "服务启动类型被更改", "System"),
    ("7044", "服务以非正常状态启动", "System"),
]


class WinTooltip:
    """轻量悬停提示：在控件上方显示一段说明文字（用于蓝队事件 ID 含义）。"""

    def __init__(self, widget, text):
        self.widget = widget
        self.text = text
        self.tip = None
        widget.bind("<Enter>", self._show)
        widget.bind("<Leave>", self._hide)

    def _show(self, _ev=None):
        if self.tip or not self.text:
            return
        x = self.widget.winfo_rootx() + 10
        y = self.widget.winfo_rooty() + self.widget.winfo_height() + 4
        tw = tk.Toplevel(self.widget)
        tw.wm_overrideredirect(True)
        tw.attributes("-topmost", True)
        tk.Label(tw, text=self.text, justify="left",
                 background="#FFFBE6", foreground="#333333",
                 relief="solid", borderwidth=1,
                 font=FONT_XS, padx=6, pady=3, wraplength=340).pack()
        tw.geometry("+%d+%d" % (x, y))
        self.tip = tw

    def _hide(self, _ev=None):
        if self.tip:
            self.tip.destroy()
            self.tip = None


class App:
    def __init__(self):
        # 高分屏 DPI 感知：让 Tk 按物理像素渲染，避免线条发虚/锯齿感
        try:
            from ctypes import windll
            windll.shcore.SetProcessDpiAwareness(2)  # 2 = PROCESS_PER_MONITOR_DPI_AWARE
        except Exception:
            pass

        self.root = tk.Tk()
        self.root.title("LogAlyzer - 日志分析工具")
        self.root.geometry("1040x720")

        self.records = []
        self.meta = {}
        self.res = {}
        self.chart_data = {}  # canvas_key -> data
        self._closing = False
        self._state_lock = threading.Lock()   # 保护 records/meta/res 的原子快照
        self._mcp_running = False             # 内嵌 MCP 服务是否在跑

        # 多日志管理：已「导入」的日志（文件）集合 + 当前选中的日志
        # records/meta/res 仍是「当前正在查看的日志」的镜像，所有面板照旧读它们；
        # 切换日志时把选中日志的数据拷回这三处并刷新面板即可，无需改每个面板。
        self.logs = []                # [{"id","path","name","records","meta","res"}]
        self.active_log_id = None
        self._next_log_id = 1
        self._log_ids = []            # 下拉框当前项对应的 id 列表（与 values 对齐）

        # timeline tab state
        self.time_ip_order = []      # IPs sorted by total requests (desc)
        self.time_ip_series = {}     # ip -> [nb minute-bucket counts]
        self.bucket_minutes = 5
        self.bucket_count = 288
        self._time_geo = None        # (pad_l, pad_t, plot_w, plot_h, maxv, t0, window)
        self._time_full = None       # 全天折线几何（1x 全天空坐标），悬停命中判定用
        self.time_zoom = 1           # 视图缩放 1x..3x
        self.time_offset = 0.0       # 视图左边缘对应的分钟数（用于平移）
        self._drag = (0, 0.0)        # (start_x, start_offset) 拖动平移用

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._apply_theme()
        self._build_ui()

    # ---------- UI construction ----------
    def _build_ui(self):
        menubar = tk.Menu(self.root)
        filemenu = tk.Menu(menubar, tearoff=0)
        filemenu.add_command(label="导入日志文件...", command=self.open_file)
        filemenu.add_separator()
        filemenu.add_command(label="退出", command=self.root.quit)
        menubar.add_cascade(label="文件", menu=filemenu)
        self.root.config(menu=menubar)

        # brand header
        hdr = ttk.Frame(self.root, style="Header.TFrame")
        hdr.pack(fill="x")
        ttk.Label(hdr, text="LogAlyzer", style="HeaderTitle.TLabel").pack(
            side="left", padx=(14, 8), pady=8)
        ttk.Label(hdr, text="日志分析工具", style="HeaderSub.TLabel").pack(
            side="left", pady=8)

        # toolbar
        bar = ttk.Frame(self.root, style="Bar.TFrame")
        bar.pack(fill="x", padx=6, pady=4)
        self.open_btn = ttk.Button(bar, text="导入日志文件",
                                   command=self.open_file,
                                   style="Accent.TButton")
        self.open_btn.pack(side="left")
        ttk.Label(bar, text="已导入：", font=FONT_SM).pack(side="left", padx=(8, 2))
        self.log_selector = ttk.Combobox(bar, font=FONT_SM, state="disabled",
                                         width=42)
        self.log_selector.pack(side="left")
        self.log_selector.bind("<<ComboboxSelected>>", self._on_log_selected)
        self.log_remove_btn = ttk.Button(bar, text="移除", width=6,
                                         command=self._remove_active_log,
                                         state="disabled")
        self.log_remove_btn.pack(side="left", padx=(4, 0))
        self.file_var = tk.StringVar(value="未导入日志")
        ttk.Label(bar, textvariable=self.file_var, font=FONT_SM).pack(side="left", padx=10)

        # stat strip
        stat = ttk.Frame(self.root, style="Bar.TFrame")
        stat.pack(fill="x", padx=6, pady=2)
        self.stat_var = tk.StringVar(value="请打开一个日志文件开始分析")
        ttk.Label(stat, textvariable=self.stat_var, font=FONT).pack(side="left")

        # notebook
        nb = ttk.Notebook(self.root)
        nb.pack(fill="both", expand=True, padx=6, pady=6)
        self.nb = nb
        self._tab_key_by_frame = {}   # 标签页框架 -> 图表 key（用于切标签时只重绘当前图）

        self._make_raw_tab(nb, "原始日志")
        self.tab_overview = self._make_text_tab(nb, "概览")
        self._configure_overview_tags()
        self.c_status = self._make_chart_tab(nb, "状态码分布", "status")
        self.c_ips = self._make_chart_tab(nb, "Top IP", "ips")
        self.c_time = self._make_timeline_tab(nb)
        self.c_levels = self._make_chart_tab(nb, "级别占比", "levels")
        self._make_winlog_tab(nb, "系统日志")
        self._make_ip_tab(nb, "IP 分布")
        self._make_mcp_tab(nb, "MCP")
        self._make_ai_tab(nb, "AI 排查")

        # 切标签时只(延迟)重绘当前可见图表：先让面板立即显示，图表在空闲时渲染，
        # 避免同步重绘卡住主线程导致「点了要等一下才打开」。
        nb.bind("<<NotebookTabChanged>>", self._on_tab_changed)

        # 关键修复：ttk.Notebook 默认会按「当前选中标签页」的内容尺寸来设定自身大小，
        # 导致点击内容较少的标签页时整个窗口/内容被压小。关闭根窗口的内容自适应后，
        # 笔记本始终填满窗口、切换标签页不再缩放。minsize 同时兜底用户手动拖小。
        self.root.pack_propagate(False)
        self.root.minsize(1040, 720)

    def _apply_theme(self):
        """集中配置 ttk 主题与 tk 控件外观，让界面告别默认灰主题。"""
        try:
            self.root.configure(bg=THEME_BG)
        except Exception:
            pass
        try:
            style = ttk.Style()
            if "clam" in style.theme_names():
                style.theme_use("clam")
            style.configure(".", font=FONT, foreground=THEME_TEXT)
            style.configure("TFrame", background=THEME_BG)
            style.configure("TLabel", foreground=THEME_TEXT)
            style.configure("TButton", background=THEME_PANEL,
                            foreground=THEME_TEXT, font=FONT_SM,
                            borderwidth=1, relief="solid",
                            bordercolor=THEME_BORDER, padding=(10, 5))
            style.map("TButton",
                      background=[("active", "#EAF0FE"),
                                  ("pressed", THEME_HEADER),
                                  ("disabled", THEME_BG)],
                      foreground=[("pressed", "white"),
                                  ("disabled", THEME_MUTED)])
            style.configure("Accent.TButton", background=THEME_HEADER,
                            foreground="white", font=FONT_SM,
                            borderwidth=0, padding=(12, 5))
            style.map("Accent.TButton",
                      background=[("active", THEME_HEADER_HI),
                                  ("pressed", THEME_HEADER_HI),
                                  ("disabled", THEME_BORDER)],
                      foreground=[("disabled", THEME_MUTED)])
            style.configure("Bar.TFrame", background=THEME_PANEL,
                            relief="solid", borderwidth=1,
                            bordercolor=THEME_BORDER)
            style.configure("Header.TFrame", background=THEME_HEADER,
                            relief="flat", borderwidth=0)
            style.configure("HeaderTitle.TLabel", background=THEME_HEADER,
                            foreground="white",
                            font=("Microsoft YaHei", 14, "bold"))
            style.configure("HeaderSub.TLabel", background=THEME_HEADER,
                            foreground="#DCE7FB",
                            font=("Microsoft YaHei", 10))
            style.configure("TNotebook", background=THEME_BG, borderwidth=0)
            style.configure("TNotebook.Tab", background=THEME_BG,
                            foreground=THEME_MUTED, font=FONT_SM,
                            padding=(14, 7), borderwidth=0)
            # 简化 tab 布局：去掉默认 focus 元素，避免选中/未选中时 focus ring
            # 导致 padding/尺寸跳变；只保留 padding + label，所有状态尺寸完全一致。
            style.layout("TNotebook.Tab", [
                ("Notebook.tab", {"sticky": "nswe", "children": [
                    ("Notebook.padding", {"side": "top", "sticky": "nswe",
                                         "children": [
                        ("Notebook.label", {"side": "top", "sticky": ""})
                    ]})
                ]})
            ])
            style.map("TNotebook.Tab",
                      background=[("selected", THEME_PANEL),
                                  ("active", "#E9EDF3")],
                      foreground=[("selected", THEME_HEADER)],
                      padding=[("selected", (14, 7)),
                               ("active", (14, 7)),
                               ("!selected", (14, 7))],
                      lightcolor=[("selected", THEME_PANEL),
                                  ("active", "#E9EDF3"),
                                  ("!selected", THEME_BG)])
            style.configure("TCombobox", background=THEME_PANEL,
                            fieldbackground=THEME_PANEL,
                            foreground=THEME_TEXT, font=FONT_SM,
                            bordercolor=THEME_BORDER, arrowcolor=THEME_MUTED)
            style.map("TCombobox",
                      fieldbackground=[("readonly", THEME_PANEL),
                                       ("disabled", THEME_BG)],
                      foreground=[("disabled", THEME_MUTED)])
            style.configure("TEntry", background=THEME_PANEL,
                            fieldbackground=THEME_PANEL,
                            foreground=THEME_TEXT, font=FONT_SM,
                            bordercolor=THEME_BORDER)
            style.configure("TScrollbar", background=THEME_BORDER,
                            troughcolor=THEME_BG, borderwidth=0,
                            arrowcolor=THEME_MUTED)
            style.map("TScrollbar", background=[("active", THEME_MUTED)])
        except Exception:
            pass
        try:
            self.root.option_add("*Listbox.background", THEME_PANEL)
            self.root.option_add("*Listbox.foreground", THEME_TEXT)
            self.root.option_add("*Listbox.selectBackground", THEME_SELECT)
            self.root.option_add("*Listbox.selectForeground", THEME_SELECT_FG)
            self.root.option_add("*Listbox.font", FONT_SM)
            self.root.option_add("*Text.background", THEME_PANEL)
            self.root.option_add("*Text.foreground", THEME_TEXT)
            self.root.option_add("*Text.selectBackground", THEME_SELECT)
            self.root.option_add("*Text.selectForeground", THEME_SELECT_FG)
            self.root.option_add("*Canvas.background", THEME_PANEL)
            self.root.option_add("*Menu.background", THEME_PANEL)
            self.root.option_add("*Menu.foreground", THEME_TEXT)
            self.root.option_add("*Menu.activeBackground", THEME_HEADER)
            self.root.option_add("*Menu.activeForeground", "white")
            self.root.option_add("*TCombobox*Listbox.background", THEME_PANEL)
            self.root.option_add("*TCombobox*Listbox.foreground", THEME_TEXT)
            self.root.option_add("*TCombobox*Listbox.selectBackground", THEME_SELECT)
            self.root.option_add("*TCombobox*Listbox.selectForeground", THEME_SELECT_FG)
        except Exception:
            pass

    def _make_text_tab(self, nb, title):
        f = ttk.Frame(nb)
        nb.add(f, text=title)
        txt = scrolledtext.ScrolledText(f, font=FONT, wrap="word")
        txt.pack(fill="both", expand=True, padx=4, pady=4)
        return txt

    def _make_chart_tab(self, nb, title, key):
        f = ttk.Frame(nb)
        nb.add(f, text=title)
        self._tab_key_by_frame[f] = key
        cv = tk.Canvas(f, bg="white", highlightthickness=0)
        cv.pack(fill="both", expand=True, padx=4, pady=4)
        cv.bind("<Configure>", lambda e: self._req_redraw(key))
        cv.bind("<Motion>", self._on_pie_motion)
        cv.bind("<Leave>", self._on_pie_leave)
        self.chart_data[key] = None
        setattr(self, f"canvas_{key}", cv)
        return cv

    def _configure_overview_tags(self):
        """给概览 Text 配置排版样式：分节标题、彩色指标、等宽表格、分隔线。"""
        w = self.tab_overview
        try:
            w.tag_config("ov_h", font=("Microsoft YaHei", 10, "bold"),
                         foreground=C_BLUE, spacing1=9, spacing3=3)
            w.tag_config("ov_k", foreground=C_BLUE)
            w.tag_config("ov_err", foreground=C_RED,
                         font=("Microsoft YaHei", 9, "bold"))
            w.tag_config("ov_warnv", foreground=C_AMBER,
                         font=("Microsoft YaHei", 9, "bold"))
            w.tag_config("ov_warn", foreground=C_RED)
            w.tag_config("ov_dim", foreground=C_GRAY)
            w.tag_config("ov_mono", font=FONT_MONO)
            w.tag_config("ov_bar", foreground="#D5D5D5")
        except Exception:
            pass

    def _make_timeline_tab(self, nb):
        f = ttk.Frame(nb)
        nb.add(f, text="时间线")
        self._tab_key_by_frame[f] = "time"
        f.rowconfigure(0, weight=1)
        f.columnconfigure(1, weight=1)

        # left: granularity selector + IP list
        left = ttk.Frame(f)
        left.grid(row=0, column=0, sticky="ns")
        left.rowconfigure(2, weight=1)
        left.columnconfigure(0, weight=1)

        ttk.Label(left, text="聚合粒度：", font=FONT_SM).grid(
            row=0, column=0, sticky="w", padx=4, pady=(4, 0))
        self.time_gran = ttk.Combobox(
            left, values=list(GRAN_STEPS.keys()), state="readonly",
            width=9, font=FONT_SM)
        self.time_gran.set("5 分钟")
        self.time_gran.grid(row=0, column=1, sticky="w", padx=4, pady=(4, 0))
        self.time_gran.bind("<<ComboboxSelected>>", self._on_gran_change)

        ttk.Label(left, text="IP 列表（点击筛选）", font=FONT_SM).grid(
            row=1, column=0, columnspan=2, sticky="w", padx=4, pady=(4, 0))
        self.time_ip_list = tk.Listbox(
            left, font=FONT_SM, selectmode="multiple", width=26,
            exportselection=False, highlightthickness=0, takefocus=1,
            activestyle="none")
        self.time_ip_list.grid(row=2, column=0, sticky="nsew", padx=(4, 0), pady=4)
        sc = ttk.Scrollbar(left, orient="vertical", command=self.time_ip_list.yview)
        sc.grid(row=2, column=1, sticky="ns", padx=(0, 4), pady=4)
        self.time_ip_list.config(yscrollcommand=sc.set)
        # 让列表框在选中后保持键盘焦点：Windows 原生 Listbox 在「失焦但有选中」
        # 时会把选中项画成点状下划线，保持焦点即可显示为实心高亮（无下划线）。
        self.time_ip_list.bind("<<ListboxSelect>>", self._on_ip_list_select)
        self.time_ip_list.bind("<Button-1>", self._on_ip_list_click)
        self.time_ip_list.bind("<ButtonRelease-1>", self._on_ip_list_click)
        ttk.Button(left, text="✕ 显示全部 IP", command=self._reset_ip_filter,
                   takefocus=0).grid(
            row=3, column=0, columnspan=2, sticky="ew", padx=4, pady=(0, 4))

        # right: canvas container (canvas on top, zoom bar pinned bottom-right)
        right = ttk.Frame(f)
        right.grid(row=0, column=1, sticky="nsew", padx=4, pady=4)
        right.rowconfigure(0, weight=1)
        right.columnconfigure(0, weight=1)

        cv = tk.Canvas(right, bg="white", highlightthickness=0)
        cv.grid(row=0, column=0, sticky="nsew")
        cv.bind("<Configure>", lambda e: self._req_redraw("time"))
        cv.bind("<Motion>", self._on_time_hover)
        cv.bind("<Leave>", lambda e: self._clear_time_tip())
        cv.bind("<ButtonPress-1>", self._on_time_press)
        cv.bind("<B1-Motion>", self._on_time_drag)
        setattr(self, "canvas_time", cv)

        # zoom controls (bottom-right corner)
        zbar = ttk.Frame(right)
        zbar.grid(row=1, column=0, sticky="e", pady=(2, 0))
        self.time_zoom_var = tk.StringVar(value="1x")
        ttk.Button(zbar, text="－", width=3, command=lambda: self._zoom(-1),
                   takefocus=0).pack(side="left", padx=2)
        ttk.Label(zbar, textvariable=self.time_zoom_var, font=FONT_SM, width=4,
                  anchor="center").pack(side="left")
        ttk.Button(zbar, text="＋", width=3, command=lambda: self._zoom(1),
                   takefocus=0).pack(side="left", padx=2)

        # 底部横向滚动条：把「全天 0–1440 分钟」作为滚动范围，滑块表示当前可见窗口，
        # 拖动即可平移浏览放大后的视图；1x（全天）时禁用。
        self.time_hsb = ttk.Scrollbar(right, orient="horizontal",
                                      command=self._on_time_scroll)
        self.time_hsb.grid(row=2, column=0, sticky="ew", pady=(2, 4))
        self.time_hsb.set(0.0, 1.0)

        self.chart_data["time"] = None
        return cv

    def _make_ip_tab(self, nb, title):
        """IP 分布（已整合状态码筛选）：
        - 顶栏：状态码筛选下拉（全部 / 各状态码），可叠加在 IP 选择之上
        - 左侧：IP 列表，顶部「全部显示」= 不限 IP（受状态码筛选约束），其余按访问量排序
        - 右侧：访问记录（按所选 IP 或「全部」+ 状态码筛选）；每条可点选选中、右键追踪流
        """
        f = ttk.Frame(nb)
        nb.add(f, text=title)
        f.rowconfigure(2, weight=1)
        f.columnconfigure(0, weight=0)   # 左侧 IP 列表（定宽）
        f.columnconfigure(1, weight=1)   # 右侧记录框（撑满）
        f.columnconfigure(2, weight=0)   # 右侧纵向滚动条

        # 顶部：状态码筛选下拉框（整合自原「状态码」板块）
        bar = ttk.Frame(f)
        bar.grid(row=0, column=0, columnspan=3, sticky="ew",
                  padx=4, pady=(4, 2))
        ttk.Label(bar, text="状态码筛选：", font=FONT_SM).pack(side="left")
        self.ip_status_filter = ttk.Combobox(bar, state="readonly", width=28)
        self.ip_status_filter.pack(side="left", padx=(4, 0))
        self.ip_status_filter.bind("<<ComboboxSelected>>", self._on_ip_status_filter)

        ttk.Label(f, text="IP 列表（点「全部显示」看所有记录，或选单个 IP；可叠加状态码筛选）：",
                  font=FONT_SM).grid(row=1, column=0, columnspan=3,
                                     sticky="w", padx=4, pady=(2, 2))

        # 左侧：IP 列表 + 滚动条
        left = ttk.Frame(f)
        left.grid(row=2, column=0, sticky="nsew", padx=(4, 2), pady=(2, 4))
        left.rowconfigure(0, weight=1)
        left.columnconfigure(0, weight=1)
        self.ip_list = tk.Listbox(left, font=FONT_MONO, width=30,
                                  highlightthickness=0, activestyle="none")
        self.ip_list.grid(row=0, column=0, sticky="nsew")
        self.ip_list.bind("<<ListboxSelect>>", self._on_ip_select)
        self.ip_list.bind("<Button-1>", self._on_ip_click)
        lip_vsb = ttk.Scrollbar(left, orient="vertical", command=self.ip_list.yview)
        lip_vsb.grid(row=0, column=1, sticky="ns")
        self.ip_list.configure(yscrollcommand=lip_vsb.set)

        # 右键菜单：追踪该 IP（类 Wireshark Follow Stream）
        self._ip_ctx_ip = None
        self.ip_menu = tk.Menu(self.ip_list, tearoff=0)
        self.ip_menu.add_command(
            label="追踪该 IP 全部", command=lambda: self._trace_stream(use_status=False))
        self.ip_list.bind("<Button-3>", self._on_ip_list_rightclick)
        self.ip_list.bind("<Button-2>", self._on_ip_list_rightclick)

        # 右侧：访问记录（不换行，保留原始长行）
        self.ip_raw = tk.Text(f, font=FONT_MONO, wrap="none", bg="white",
                              fg="#222222", insertwidth=0, cursor="arrow")
        self.ip_raw.grid(row=2, column=1, sticky="nsew", padx=(2, 4), pady=(2, 4))
        # 选中记录行的高亮（点选某条 -> 视觉选中态）
        try:
            self.ip_raw.tag_config("selrec", background="#CDE5FF")
        except Exception:
            pass
        ir_vsb = ttk.Scrollbar(f, orient="vertical", command=self.ip_raw.yview)
        ir_vsb.grid(row=2, column=2, sticky="ns", pady=(2, 4))
        ir_hsb = ttk.Scrollbar(f, orient="horizontal", command=self.ip_raw.xview)
        ir_hsb.grid(row=3, column=1, sticky="ew", padx=(2, 4), pady=(0, 2))
        self.ip_raw.configure(yscrollcommand=ir_vsb.set,
                              xscrollcommand=ir_hsb.set)
        # 右侧详情框：点选记录行 -> 选中态；右键 -> 追踪流（类 Wireshark Follow Stream）
        self._ip_raw_line_map = {}     # 详情行号 -> 记录（供右键追踪）
        self._ip_raw_sel_line = None   # 当前选中记录行
        self._ip_raw_sel_rec = None    # 当前选中记录
        self.ip_raw.bind("<Button-1>", self._on_ip_raw_click)
        self.ip_raw_menu = tk.Menu(self.ip_raw, tearoff=0)
        self.ip_raw.bind("<Button-3>", self._on_ip_raw_rightclick)
        self.ip_raw.bind("<Button-2>", self._on_ip_raw_rightclick)
        self.ip_list_items = []        # 列表行序(不含「全部显示」) -> IP
        self._ip_counter = {}          # IP -> 访问量
        self._ip_view_ip = None        # None = 全部显示
        self._ip_status_filter_prev = "全部"

    def _make_raw_tab(self, nb, title):
        f = ttk.Frame(nb)
        nb.add(f, text=title)
        f.rowconfigure(0, weight=1)
        f.columnconfigure(0, weight=1)
        # 等宽字体 + 不换行（保留原始行），带横纵滚动
        txt = tk.Text(f, font=FONT_MONO,
                      wrap="none", bg="white", fg="#222222",
                      insertwidth=0, state="disabled",
                      cursor="arrow")
        vsb = ttk.Scrollbar(f, orient="vertical", command=txt.yview)
        hsb = ttk.Scrollbar(f, orient="horizontal", command=txt.xview)
        txt.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        txt.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        self.raw_text = txt
        return txt

    def _fill_raw(self):
        txt = getattr(self, "raw_text", None)
        if txt is None:
            return
        txt.configure(state="normal")
        txt.delete("1.0", "end")
        records = self.records
        total = len(records)
        normal_stat = self.stat_var.get()
        if total == 0:
            txt.insert("end", "（无记录）")
            txt.configure(state="disabled")
            return
        # 单次最多显示行数，避免超大规模日志拖垮界面（可按需调大）
        CAP = 500_000
        truncated = total > CAP
        show = total if not truncated else CAP
        # 加载令牌：打开新文件时旧的增量加载会自行中止
        self._raw_load_id = getattr(self, "_raw_load_id", 0) + 1
        my_id = self._raw_load_id
        chunk = 4000

        def feed(i):
            if self._closing or my_id != self._raw_load_id:
                return
            end = min(i + chunk, show)
            buf = "\n".join(rec["raw"] for rec in records[i:end])
            if i > 0:
                buf = "\n" + buf
            txt.insert("end", buf)
            if end < show:
                self.stat_var.set(f"正在加载原始日志… {end:,}/{total:,} 行")
                self.root.after(2, lambda: feed(end))
            else:
                if truncated:
                    txt.insert(
                        "end",
                        f"\n\n… 已省略剩余 {total - CAP:,} 行"
                        f"（共 {total:,} 行，单次最多显示 {CAP:,} 行）",
                    )
                txt.configure(state="disabled")
                self.stat_var.set(normal_stat)

        feed(0)

    # ---------- actions ----------
    def open_file(self):
        paths = filedialog.askopenfilenames(
            title="选择日志文件（可框选/多选，任意后缀均可）",
            filetypes=[
                ("日志/文本", "*.log *.txt *.out *.log.* *.txt.*"),
                ("JSON 日志", "*.json"),
                ("所有文件", "*.*"),
            ],
        )
        if not paths:
            return
        if len(paths) == 1:
            self._set_busy(True, "解析中…（大文件请在后台耐心等待）")
            threading.Thread(target=self._ingest_worker, args=(paths[0],),
                             daemon=True).start()
        else:
            # 多选：后台顺序批量导入，避免逐个弹窗
            threading.Thread(target=self._ingest_many_worker,
                             args=(list(paths),), daemon=True).start()

    def _ingest_worker(self, path):
        try:
            records, meta = analyzer.ingest(path)
        except Exception as exc:  # noqa: BLE001
            self.root.after(0, lambda: self._on_error(str(exc)))
            return
        if not records:
            self.root.after(0, lambda: self._show_no_parse(meta))
            return
        try:
            res = analyzer.analyze(records)
        except Exception as exc:  # noqa: BLE001
            self.root.after(0, lambda: self._on_error(str(exc)))
            return
        self.root.after(0, lambda: self._apply_result(records, meta, res))

    def _ingest_many_worker(self, paths):
        """批量导入：后台顺序解析每个文件，逐个并入下拉列表。

        用 keep_busy=True 让每条 _apply_result 不清空 busy，最后统一清空，
        避免中间状态闪烁；UI 进度实时显示「N/总数」。
        """
        total = len(paths)
        self.root.after(0, lambda: self._set_busy(
            True, "批量导入中… 0/%d" % total))
        for i, p in enumerate(paths, 1):
            if self._closing:
                break
            try:
                records, meta = analyzer.ingest(p)
            except Exception as exc:  # noqa: BLE001
                self.root.after(0, lambda e=exc: self._on_error(str(e)))
                continue
            if not records:
                self.root.after(0, lambda m=meta: self._show_no_parse(m))
                continue
            try:
                res = analyzer.analyze(records)
            except Exception as exc:  # noqa: BLE001
                self.root.after(0, lambda e=exc: self._on_error(str(e)))
                continue
            name = os.path.basename(p)
            self.root.after(
                0, lambda i=i, total=total, n=name: self._set_busy(
                    True, "批量导入中… %d/%d  %s" % (i, total, n)))
            self.root.after(
                0, lambda r=records, m=meta, rr=res: self._apply_result(
                    r, m, rr, keep_busy=True))
        self.root.after(0, lambda: self._set_busy(False))

    def _apply_result(self, records, meta, res, keep_busy=False):
        if self._closing:
            return
        path = meta["path"]
        # 已导入过同一文件：直接切到它，不重复添加
        existing = next((x for x in self.logs if x["path"] == path), None)
        if existing is not None:
            if not keep_busy:
                self._set_busy(False)
            self._switch_log(existing["id"])
            return
        log = {"id": self._next_log_id, "path": path,
               "name": os.path.basename(path),
               "records": records, "meta": meta, "res": res}
        self._next_log_id += 1
        first = (self.active_log_id is None)
        # 原子写入，保证内嵌 MCP 服务的实时快照一致性
        with self._state_lock:
            self.logs.append(log)
            if first:
                self.active_log_id = log["id"]
                self.records, self.meta, self.res = records, meta, res
        self._refresh_log_selector()
        if not keep_busy:
            self._set_busy(False)
        if first:
            self._update_ui()
            # 把当前日志路径持久化到 .mcp_last_log：即便此进程没起 MCP 服务（或外部
            # supervisor 在跑），其下次调用任意 get_* 工具也会懒加载到这里记录的日志。
            self._mcp_write_last_log(path)
            # 内嵌 MCP 服务实时推送：通知已连接的 AI 客户端「数据已更新」，无需手动同步。
            mcp_server.notify_update()
        else:
            # 非首次导入：保留当前正在查看的日志，新日志仅进入下拉列表；
            # 通知 MCP 服务「又有新日志可用」（AI 可经 list_logs/load_log 切换）。
            mcp_server.notify_update()

    # ---------- 多日志切换 ----------
    def _refresh_log_selector(self):
        """刷新下拉框内容并使其选中当前 active 日志。"""
        vals = []
        self._log_ids = []
        for i, lg in enumerate(self.logs):
            vals.append(f"{i + 1}. {lg['name']}")
            self._log_ids.append(lg["id"])
        try:
            self.log_selector.configure(values=vals)
            if self.active_log_id is not None:
                idx = next((i for i, lg in enumerate(self.logs)
                           if lg["id"] == self.active_log_id), 0)
                self.log_selector.set(vals[idx] if vals else "")
            self.log_selector.configure(
                state="readonly" if self.logs else "disabled")
            if getattr(self, "log_remove_btn", None) is not None:
                self.log_remove_btn.configure(
                    state="normal" if self.logs else "disabled")
        except Exception:
            pass

    def _on_log_selected(self, event=None):
        idx = self.log_selector.current()
        if idx < 0 or idx >= len(self._log_ids):
            return
        lid = self._log_ids[idx]
        if lid == self.active_log_id:
            return
        self._switch_log(lid)

    def _switch_log(self, log_id):
        """切到指定日志：把其数据拷回 records/meta/res，重置时间线缓存并刷新全部面板。"""
        if self._closing:
            return
        log = next((x for x in self.logs if x["id"] == log_id), None)
        if log is None:
            return
        self.active_log_id = log_id
        with self._state_lock:
            self.records, self.meta, self.res = (
                log["records"], log["meta"], log["res"])
        # 时间线高清图是按「数据签名」缓存的，换日志必须彻底清掉，否则会显示上一个日志的图
        self._reset_time_cache()
        self.file_var.set(log["path"])
        self._refresh_log_selector()
        self._update_ui()
        # 让 MCP / AI 实时快照同步到新选中的日志
        self._mcp_write_last_log(log["meta"]["path"])
        mcp_server.notify_update()

    def _reset_time_cache(self):
        """清空时间线几何缓存（换日志 / 移除日志时调用），避免显示上一个日志的图。"""
        self._time_full = None
        self._time_geo = None
        cv = getattr(self, "canvas_time", None)
        if cv is not None:
            try:
                cv.delete("all")
            except Exception:
                pass

    def _remove_active_log(self):
        """从列表移除当前正在查看的日志；若还有其它日志则自动切到相邻的那条。"""
        if self.active_log_id is None:
            return
        idx = next((i for i, lg in enumerate(self.logs)
                   if lg["id"] == self.active_log_id), None)
        if idx is None:
            return
        del self.logs[idx]
        if not self.logs:
            # 全部清空：重置为初始空态
            self.active_log_id = None
            with self._state_lock:
                self.records, self.meta, self.res = [], {}, {}
            self.file_var.set("未导入日志")
            self._reset_time_cache()
            # 清空各面板显示
            try:
                self._fill_overview()
            except Exception:
                pass
            try:
                self._fill_ip_distribution()
            except Exception:
                pass
            try:
                self._fill_raw()
            except Exception:
                pass
            for key in ("status", "ips", "time", "levels"):
                cv = getattr(self, f"canvas_{key}", None)
                if cv is not None:
                    try:
                        cv.delete("all")
                    except Exception:
                        pass
                self.chart_data[key] = None
            self.stat_var.set("请导入日志文件开始分析")
            self._refresh_log_selector()
            return
        # 切到删除位置相邻的日志（删前则前一个，否则后一个）
        new_idx = min(idx, len(self.logs) - 1)
        self._switch_log(self.logs[new_idx]["id"])

    def _on_error(self, msg):
        if self._closing:
            return
        self._set_busy(False)
        messagebox.showerror("读取失败", msg)

    def _show_no_parse(self, meta):
        if self._closing:
            return
        self._set_busy(False)
        sample = "\n".join(
            f"  L{ln}: {txt[:140]}" for ln, txt in meta["unparsed"][:12]
        ) or "  （无未解析样本）"
        messagebox.showwarning(
            "未能识别任何日志格式",
            f"文件共 {meta['total_lines']} 行，但未解析出任何记录。\n"
            f"当前支持的格式：Nginx/Apache 访问日志、Syslog 3164/5424。\n\n"
            f"前若干行原始内容（供你确认格式）：\n{sample}",
        )

    def _refresh_status(self):
        """状态栏恢复到当前激活日志的统计文案；无日志则提示导入。

        供导入结束、出错等场景复用，避免残留「批量导入中…」这类中间状态文案。
        """
        if not self.logs:
            self.stat_var.set("请导入日志文件开始分析")
            return
        m, r = self.meta, self.res
        if not m:
            return
        fmt = "、".join(parsers.format_label(k) for k in r["by_format"])
        self.stat_var.set(
            f"总行数 {m['total_lines']} | 已解析 {m['parsed_lines']} "
            f"| 未解析 {m['unparsed_count']} | 错误率 {r['error_rate']*100:.1f}% "
            f"| 格式: {fmt}"
        )

    def _set_busy(self, busy, msg=""):
        try:
            self.open_btn.configure(state="disabled" if busy else "normal")
            if getattr(self, "log_remove_btn", None) is not None:
                self.log_remove_btn.configure(
                    state="disabled" if busy else
                    ("normal" if self.logs else "disabled"))
        except Exception:
            pass
        if busy:
            self.stat_var.set(msg)
        else:
            # 结束忙碌：恢复状态栏（已有日志→当前日志统计；无日志→导入提示），
            # 避免残留「批量导入中…」这类中间文案。
            self._refresh_status()

    def _update_ui(self):
        m, r = self.meta, self.res
        self._refresh_status()
        self._fill_overview()
        self._fill_raw()
        self._fill_ip_distribution()
        # chart data
        self.chart_data["status"] = sorted(r["status"].items())
        self.chart_data["ips"] = r["top_ips"][:12]
        self.chart_data["levels"] = list(r["levels"].items())

        # timeline: per-IP fine-grained (minute-bucket) series + IP list
        ip_buckets = r.get("ip_buckets", {})
        self.bucket_minutes = r.get("bucket_minutes", 5)
        self.bucket_count = 1440 // self.bucket_minutes
        ordered = sorted(ip_buckets.items(), key=lambda kv: sum(kv[1]), reverse=True)
        self.time_ip_order = [ip for ip, _ in ordered]
        self.time_ip_series = {ip: counts for ip, counts in ordered}
        self.time_ip_list.delete(0, "end")
        for ip in self.time_ip_order:
            total = sum(self.time_ip_series[ip])
            self.time_ip_list.insert("end", f"{ip}  ({total})")
        if hasattr(self, "time_gran"):
            self.time_gran.set(f"{self.bucket_minutes} 分钟" if self.bucket_minutes < 60
                               else "1 小时")
        # 新数据：视图重置为全天、1x
        self.time_zoom = 1
        self.time_offset = 0.0
        if hasattr(self, "time_zoom_var"):
            self.time_zoom_var.set("1x")
        self.chart_data["time"] = True
        self._redraw_all()

    def _fill_overview(self):
        w = self.tab_overview
        w.configure(state="normal")
        w.delete("1.0", "end")
        r = self.res
        if not r:
            try:
                w.insert("end", "（未导入日志）", "ov_dim")
                w.configure(state="disabled")
            except Exception:
                pass
            return

        def H(t):
            w.insert("end", t + "\n", "ov_h")

        def L(t, tag=None):
            w.insert("end", (t + "\n"), tag) if tag else w.insert("end", t + "\n")

        def M(t):
            w.insert("end", t + "\n", "ov_mono")

        def bar():
            w.insert("end", "─" * 46 + "\n", "ov_bar")

        # ---- 日志格式 ----
        H("日志格式")
        for k, v in r["by_format"].items():
            L(f"  • {parsers.format_label(k)}：{v} 行")
        bar()

        # ---- 基本指标 ----
        H("基本指标")
        L(f"  总记录数：{r['total']}")
        w.insert("end", "  错误(error)：", "ov_k")
        w.insert("end", f"{r['errors']}    ", "ov_err")
        w.insert("end", "警告(warn)：", "ov_k")
        w.insert("end", f"{r['warns']}    ", "ov_warnv")
        w.insert("end", "错误率：", "ov_k")
        w.insert("end", f"{r['error_rate']*100:.1f}%\n")
        lat = r["latency"]
        if lat:
            L("  延迟（request_time，秒）：")
            M(f"    p50={lat['p50']:.3f}   p95={lat['p95']:.3f}   "
              f"p99={lat['p99']:.3f}   max={lat['max']:.3f}   (n={lat['count']})")
        bar()

        # ---- 状态码分布 ----
        H("状态码分布")
        M("  " + self._disp_pad("码", 5) + " " + self._disp_pad("次数", 9))
        for code, cnt in sorted(r["status"].items()):
            M(f"  {code:<5} {cnt:>9}")
        bar()

        # ---- IP 分布 ----
        step_min = r.get("bucket_minutes", 5)
        H(f"IP 分布（Top 10，每桶 {step_min} 分钟，含各自高峰）")
        ip_buckets = r.get("ip_buckets", {})
        ip_total = sum(sum(v) for v in ip_buckets.values())
        if ip_total:
            head = ("  " + self._disp_pad("IP", 16) + self._disp_pad("次数", 8)
                    + "  " + self._disp_pad("占比", 7)
                    + "   " + "高峰时刻")
            M(head)
            for ip, cnt in r["top_ips"][:10]:
                pct = cnt / ip_total * 100
                bk = ip_buckets.get(ip)
                if bk:
                    peak_b = max(range(len(bk)), key=lambda b: bk[b])
                    peak = f"{self._fmt_bucket(peak_b, step_min)} ({bk[peak_b]})"
                else:
                    peak = "--"
                M(f"  {ip:<16}{cnt:>8}  {pct:>6.1f}%   {peak}")
            shown = sum(c for _, c in r["top_ips"][:10])
            others = ip_total - shown
            if others > 0:
                M(f"  {self._disp_pad('其他', 16)}{others:>8}  "
                  f"{others / ip_total * 100:>6.1f}%   --")
            M(f"  -- 共 {len(ip_buckets)} 个 IP，{ip_total} 条带 IP 记录")
        elif r["top_ips"]:
            L("  （有 IP 但缺少时间字段，无法定位各自高峰）")
        else:
            L("  （无 IP 字段，常见于 Syslog 日志）")
        bar()

        # ---- 全局高峰时间 ----
        H("全局高峰时间（所有 IP 汇总）")
        peaks = self._find_peaks(ip_buckets, step_min)
        if peaks:
            M(f"  最高峰：{peaks[0][0]}    共 {peaks[0][1]} 次/{step_min} 分钟")
            for t, c in peaks[1:]:
                M(f"          {t}    共 {c} 次/{step_min} 分钟")
        else:
            L("  （无时间数据）")
        bar()

        # ---- Top 路径 / 进程 ----
        top_paths = r.get("top_paths", [])
        if top_paths:
            H("Top 访问路径")
            for p, c in top_paths[:8]:
                L(f"  • {p}：{c}")
            bar()
        top_procs = r.get("top_procs", [])
        if top_procs:
            H("Top 进程（Syslog）")
            for p, c in top_procs[:8]:
                L(f"  • {p}：{c}")
            bar()

        # ---- 未解析 ----
        if self.meta["unparsed_count"]:
            w.insert("end", f"⚠ 未解析 {self.meta['unparsed_count']} 行，样例：\n",
                     "ov_warn")
            for ln, txt in self.meta["unparsed"][:5]:
                L(f"    L{ln}: {txt[:90]}", "ov_dim")

        w.configure(state="disabled")

    @staticmethod
    def _fmt_bucket(b, step_min):
        """桶序号 -> HH:MM（一天内的时刻）。"""
        m = b * step_min
        return f"{m // 60:02d}:{m % 60:02d}"

    @staticmethod
    def _disp_pad(s, n):
        """按「显示宽度」左对齐到 n：CJK/全角算 2 宽，ASCII 算 1 宽。

        等宽字体下用它能让含中文的表头与纯 ASCII 数据行列对齐。
        """
        width = 0
        out = []
        for ch in s:
            w = 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
            if width + w > n:
                break
            width += w
            out.append(ch)
        return "".join(out) + " " * max(0, n - width)

    def _find_peaks(self, ip_buckets, step_min):
        """从 per-IP 分桶数据汇总出「全天总请求量」的显著高峰时刻。

        返回 [(HH:MM, count), ...]，按请求量降序，最多 5 个。
        判定：先找局部极大值；再筛掉低于「全局峰 50%」且未明显高于基线
        (mean + 2σ) 的噪声峰；若筛后为空则回退到全局最高峰。
        """
        if not ip_buckets:
            return []
        nb = 1440 // step_min
        total = [0] * nb
        for counts in ip_buckets.values():
            for b in range(min(nb, len(counts))):
                total[b] += counts[b]
        if not any(total):
            return []
        gmax = max(total)
        mean = sum(total) / nb
        std = (sum((x - mean) ** 2 for x in total) / nb) ** 0.5
        cands = []
        for b in range(nb):
            c = total[b]
            if c <= 0:
                continue
            left = total[b - 1] if b > 0 else -1
            right = total[b + 1] if b < nb - 1 else -1
            is_peak = (b == 0 and c >= right) or \
                      (b == nb - 1 and c > left) or \
                      (0 < b < nb - 1 and c > left and c >= right)
            if is_peak:
                cands.append((b, c))
        thr = max(gmax * 0.2, mean + 1.0 * std, 3.0)
        peaks = [(b, c) for (b, c) in cands if c >= thr]
        if not peaks:
            bm = total.index(gmax)
            peaks = [(bm, gmax)]
        peaks.sort(key=lambda x: x[1], reverse=True)
        return [(self._fmt_bucket(b, step_min), c) for (b, c) in peaks[:5]]

    # ---------- IP 分布（含状态码筛选） ----------
    def _build_ip_status_options(self):
        """构建状态码下拉选项：全部 / 每个出现的状态码(含计数)。整合自原「状态码」板块。"""
        cb = getattr(self, "ip_status_filter", None)
        if cb is None:
            return
        codes = sorted({rec["status"] for rec in self.records
                        if rec.get("status") is not None})
        opts = ["全部"]
        for c in codes:
            n = sum(1 for r in self.records if r.get("status") == c)
            opts.append(f"{c}（{n} 条）")
        self._ip_status_opts = opts
        cb["values"] = opts
        # 记忆上次选择（新文件里不存在则回退「全部」）
        prev = getattr(self, "_ip_status_filter_prev", "全部")
        cb.set(prev if prev in opts else "全部")

    def _ip_status_filter_value(self):
        """返回当前状态码筛选值：\"全部\" 或状态码数字字符串。"""
        cb = getattr(self, "ip_status_filter", None)
        if cb is None:
            return "全部"
        sel = cb.get()
        if not sel or sel == "全部":
            return "全部"
        code = sel.split("（")[0].strip()
        return code

    def _fill_ip_distribution(self):
        """构建状态码下拉 + 统计所有 IP 访问量，填充左侧列表（顶部「全部显示」），
        并默认展示「全部显示」的访问记录（受状态码筛选约束）。"""
        lst = getattr(self, "ip_list", None)
        if lst is None:
            return
        # 状态码下拉选项（整合自原「状态码」板块）
        self._build_ip_status_options()
        # 记住当前查看的 IP，刷新后尽量保留选择
        prev_ip = getattr(self, "_ip_view_ip", None)
        lst.delete(0, "end")
        self.ip_list_items = []
        self._ip_counter = {}
        txt = getattr(self, "ip_raw", None)
        if txt is not None:
            txt.delete("1.0", "end")
        if not self.records:
            if txt is not None:
                txt.insert("1.0", "（无记录）")
            return
        # 当前状态码筛选
        sf = self._ip_status_filter_value()
        base = [r for r in self.records
                if sf == "全部" or str(r.get("status")) == sf]
        total_all = len(base)
        counter = {}
        for r in base:
            ip = r.get("ip")
            if ip:
                counter[ip] = counter.get(ip, 0) + 1
        items = sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))
        self._ip_counter = dict(items)
        self.ip_list_items = [ip for ip, _ in items]
        # 等宽字体下列表才能对齐：IP 左对齐固定宽度，「n 条」整体右对齐，
        # 让所有「条」落在同一列、数字彼此对齐。
        # 注意：用显示宽度（中文算 2 格）而非 len()，否则「全部显示」会错位。
        max_ip_w = max((_display_width(ip) for ip, _ in items), default=0)
        all_tail = f"{total_all:,} 条"
        max_tail_w = _display_width(all_tail)
        rows = [("全部显示", all_tail)]
        for ip, n in items:
            tail = f"{n:,} 条"
            rows.append((ip, tail))
            max_tail_w = max(max_tail_w, _display_width(tail))
        for label, tail in rows:
            lst.insert("end", "  " + _ljust_dw(label, max_ip_w)
                       + "  " + _rjust_dw(tail, max_tail_w))
        # 自适应列表宽度，避免尾部「条」被裁切
        needed = 2 + max_ip_w + 2 + max_tail_w
        try:
            lst.config(width=min(max(needed, 24), 60))
        except Exception:
            pass
        # 重新选中此前查看的 IP（仍存在则定位）；否则默认「全部显示」(index 0)
        try:
            lst.selection_clear(0, "end")
            if prev_ip is None or prev_ip not in self.ip_list_items:
                sel_idx = 0
                self._ip_view_ip = None
            else:
                sel_idx = self.ip_list_items.index(prev_ip) + 1
                self._ip_view_ip = prev_ip
            lst.selection_set(sel_idx)
            lst.selection_anchor(sel_idx)
        except Exception:
            sel_idx = 0
            self._ip_view_ip = None
        self._show_ip_records(self._ip_view_ip)

    def _on_ip_select(self, event):
        sel = self.ip_list.curselection()
        if not sel:
            return
        # 保持列表框焦点，避免原生「失焦选中」点状下划线
        try:
            self.ip_list.focus_set()
        except Exception:
            pass
        idx = sel[0]
        if idx == 0:
            # 「全部显示」：不限 IP，展示全部（受状态码筛选约束）
            self._ip_view_ip = None
            self._show_ip_records(None)
            return
        real_idx = idx - 1   # 列表含「全部显示」占位行，真实 IP 从 index 1 起
        if real_idx < 0 or real_idx >= len(self.ip_list_items):
            return
        ip = self.ip_list_items[real_idx]
        self._ip_view_ip = ip
        self._show_ip_records(ip)

    def _on_ip_click(self, event):
        """IP 分布列表左键：点最后一项之下的空白不选中（阻止 Tk 默认选最近项）。"""
        lb = event.widget
        try:
            idx = lb.nearest(event.y)
            bb = lb.bbox(idx)
        except Exception:
            return
        # bbox 为空（项不可见）或点击落在项矩形之外 -> 视为空白，清空选择并吞掉事件
        if not bb or not (bb[1] <= event.y <= bb[1] + bb[3]):
            try:
                lb.selection_clear(0, "end")
            except Exception:
                pass
            return "break"
        return None

    def _on_ip_status_filter(self, event=None):
        """状态码筛选变化：记忆选择，重算 IP 列表（含「全部显示」计数）并刷新右侧。"""
        cb = getattr(self, "ip_status_filter", None)
        if cb is not None:
            self._ip_status_filter_prev = cb.get()
        self._fill_ip_distribution()

    def _show_ip_records(self, ip):
        """右侧框列出记录：ip=None 为「全部显示」（所有 IP），否则该 IP；
        同时受当前状态码筛选约束。按时间升序、按日期分组展示。"""
        txt = getattr(self, "ip_raw", None)
        if txt is None:
            return
        txt.delete("1.0", "end")
        # 清除上一次选中态
        self._ip_raw_sel_line = None
        self._ip_raw_sel_rec = None
        sf = self._ip_status_filter_value()
        if ip is None:
            recs = [r for r in self.records
                    if sf == "全部" or str(r.get("status")) == sf]
            scope = "全部 IP"
        else:
            recs = [r for r in self.records if r.get("ip") == ip
                    and (sf == "全部" or str(r.get("status")) == sf)]
            scope = f"IP {ip}"
        recs.sort(key=self._safe_ts_key)
        total = len(recs)
        CAP = 20000
        shown = recs[:CAP]
        ts_fmt = lambda t: t.strftime("%Y-%m-%d %H:%M:%S") if t else "—"
        header = [
            f"范围: {scope}",
            f"状态码筛选: {sf}",
            f"访问记录: {total:,} 条",
            f"时间范围: {ts_fmt(shown[0]['ts'] if shown else None)} "
            f"→ {ts_fmt(shown[-1]['ts'] if shown else None)}  (UTC)",
            "=" * 60,
        ]
        # 按日期分组：同一天只标一次日期，行内只显示时分秒，
        # 避免每条记录都重复一长串 ISO 时间导致「日期挤在一起」。
        groups = {}
        for rec in shown:
            t = rec.get("ts")
            if t:
                dkey = t.strftime("%Y-%m-%d")
                tstr = t.strftime("%H:%M:%S")
            else:
                dkey = "（无时间）"
                tstr = "—"
            groups.setdefault(dkey, []).append((tstr, rec))
        lines = []
        self._ip_raw_line_map = {}
        ln = len(header) + 2   # 标题行 + 1 空行后，正文起始行号（Text 行号从1开始）
        for dkey, recs_g in groups.items():
            lines.append(f"── {dkey} ──")
            ln += 1
            for tstr, rec in recs_g:
                st = "" if rec.get("status") is None else f" {rec['status']}"
                method = rec.get("method") or ""
                url = rec.get("url") or rec.get("message") or rec.get("raw") or ""
                if len(url) > 120:
                    url = url[:119] + "…"
                if ip is None:
                    # 「全部显示」模式：行内标注 IP，便于区分不同来源
                    lines.append(
                        f"  {tstr}  {rec.get('ip') or '-':<15}  "
                        f"[{rec.get('level', 'INFO')}{st}]  "
                        f"{method} {url}".rstrip())
                else:
                    lines.append(
                        f"  {tstr}  [{rec.get('level', 'INFO')}{st}]  "
                        f"{method} {url}".rstrip())
                self._ip_raw_line_map[ln] = rec
                ln += 1
        body = "\n".join(lines)
        if total > CAP:
            body += f"\n\n… 仅显示前 {CAP:,} 条（共 {total:,} 条）"
        txt.insert("1.0", "\n".join(header) + "\n\n" + body)
        # 记录当前查看的 IP 与「行号 -> 记录」映射，供右侧详情右键追踪流
        self._ip_view_ip = ip

    def _on_ip_list_rightclick(self, event):
        # 直接右键也能追踪：取鼠标最近的一行，无需先左键点选
        idx = self.ip_list.nearest(event.y)
        # 命中区域在最后一项之外（点到了列表下方空白）-> 忽略，不弹追踪菜单
        # 列表含「全部显示」占位行，行数 = len(ip_list_items) + 1
        try:
            bb = self.ip_list.bbox(idx)
        except Exception:
            bb = None
        if (idx < 0 or idx >= len(self.ip_list_items) + 1
                or not bb or not (bb[1] <= event.y <= bb[1] + bb[3])):
            return
        self.ip_list.selection_clear(0, "end")
        self.ip_list.selection_set(idx)
        self.ip_list.focus_set()
        if idx == 0:
            # 「全部显示」：追踪当前状态码筛选下的全部记录（不限 IP）
            sf = self._ip_status_filter_value()
            st = None if sf == "全部" or not sf.isdigit() else int(sf)
            self._ip_ctx_ip = None
            self._code_ctx_rec = {"ip": None, "status": st,
                                  "host": None, "proc": None}
            self.ip_menu.entryconfig(0, label="追踪全部  (所有 IP)")
            try:
                self.ip_menu.tk_popup(event.x_root, event.y_root)
            finally:
                self.ip_menu.grab_release()
            return
        ip = self.ip_list_items[idx - 1]
        self._ip_ctx_ip = ip
        self._code_ctx_rec = {"ip": ip, "status": None, "host": None, "proc": None}
        self.ip_menu.entryconfig(0, label=f"追踪该 IP 全部  (IP {ip})")
        try:
            self.ip_menu.tk_popup(event.x_root, event.y_root)
        finally:
            self.ip_menu.grab_release()

    def _on_ip_raw_click(self, event):
        """右侧记录框左键：点选某条记录 -> 高亮选中态（供右键追踪流使用）。"""
        txt = getattr(self, "ip_raw", None)
        if txt is None:
            return
        try:
            line = txt.index(f"@{event.x},{event.y}")
            ln = int(str(line).split(".")[0])
        except Exception:
            return
        rec = getattr(self, "_ip_raw_line_map", {}).get(ln)
        if rec is None:
            # 点在日期分隔头 / 空白 / 截断提示 -> 清除选中态
            self._ip_raw_sel_line = None
            self._ip_raw_sel_rec = None
            try:
                txt.tag_remove("selrec", "1.0", "end")
            except Exception:
                pass
            return
        # 高亮该行（选中态）
        try:
            txt.tag_remove("selrec", "1.0", "end")
            txt.tag_add("selrec", f"{ln}.0", f"{ln}.end")
        except Exception:
            pass
        self._ip_raw_sel_line = ln
        self._ip_raw_sel_rec = rec

    def _on_ip_raw_rightclick(self, event):
        """右侧访问详情框右键：优先用「已选中」记录，否则取右键所在行的记录，提供「追踪流」。"""
        txt = getattr(self, "ip_raw", None)
        if txt is None:
            return
        # 优先使用已选中的记录（左键点选后的选中态）；否则回退到右键所在行
        rec = getattr(self, "_ip_raw_sel_rec", None)
        if rec is None:
            try:
                line = txt.index(f"@{event.x},{event.y}")
                ln = int(str(line).split(".")[0])
            except Exception:
                return
            rec = getattr(self, "_ip_raw_line_map", {}).get(ln)
        if rec is None:
            return
        ip = rec.get("ip")
        self._ip_ctx_ip = ip
        self._code_ctx_rec = {
            "ip": ip, "status": rec.get("status"),
            "host": rec.get("host"), "proc": rec.get("proc"),
            "line_no": rec.get("line_no"),
        }
        menu = self.ip_raw_menu
        menu.delete(0, "end")
        st = rec.get("status")
        if st is not None:
            menu.add_command(
                label=f"追踪流  (IP {ip} · {st})",
                command=lambda: self._trace_stream(use_status=True))
        menu.add_command(
            label=f"追踪全部  (IP {ip})",
            command=lambda: self._trace_stream(use_status=False))
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()

    @staticmethod
    def _safe_ts_key(r):
        """时间升序排序 key：naive→UTC，None 时间排到最后。"""
        ts = r.get("ts")
        if ts is None:
            return (1, 0.0)
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=datetime.timezone.utc)
        return (0, ts.timestamp())

    def _trace_stream(self, use_status=True):
        """类 Wireshark Follow Stream：以点击记录为会话起点，聚合该 IP(±状态码)
        的全部操作，按时间升序展示。
        - use_status=True：仅追踪当前状态码（如该 IP 的 200 操作）
        - use_status=False：追踪该 IP 的全部操作（不限状态码）
        IP 为空时回退到 host/proc 会话，再回退仅状态码（同样受 use_status 控制）。"""
        rec = getattr(self, "_code_ctx_rec", None)
        if rec is None:
            return
        ip, st = rec.get("ip"), rec.get("status")
        if ip:
            key_desc = f"IP {ip}"
            matched = [r for r in self.records
                       if r.get("ip") == ip
                       and (r.get("status") == st if use_status else True)]
        elif rec.get("host") or rec.get("proc"):
            h, p = rec.get("host"), rec.get("proc")
            key_desc = f"主机 {h or '-'} / 进程 {p or '-'}"
            matched = [r for r in self.records
                       if r.get("host") == h and r.get("proc") == p
                       and (r.get("status") == st if use_status else True)]
        else:
            key_desc = "（无 IP/主机）"
            matched = [r for r in self.records
                       if (r.get("status") == st if use_status else True)]
        matched.sort(key=self._safe_ts_key)
        self._open_stream_window(key_desc, st if use_status else "全部", matched)

    def _open_stream_window(self, key_desc, status, matched):
        if not matched:
            messagebox.showinfo("追踪流", f"未找到匹配记录：\n{key_desc} · 状态码 {status}")
            return
        win = tk.Toplevel(self.root)
        win.title(f"追踪流 · {key_desc} · 状态码 {status} · {len(matched)} 条")
        win.geometry("780x540")
        win.transient(self.root)
        ttk.Label(
            win,
            text=f"追踪流：{key_desc}    状态码 {status}    共 {len(matched):,} 条（按时间升序）",
            font=FONT_SM, anchor="w").pack(side="top", fill="x", padx=6, pady=(4, 2))
        txt = scrolledtext.ScrolledText(
            win, font=FONT_MONO, wrap="none", bg="white", fg="#222222")
        txt.pack(side="top", fill="both", expand=True, padx=6, pady=(0, 6))
        buf = []
        for i, r in enumerate(matched, 1):
            ts = r.get("ts")
            tstr = ts.isoformat() if ts else "(无时间)"
            head = f"── 第 {i} 条 · 行 L{r['line_no']} · {tstr} ──"
            meta = []
            if r.get("level"):
                meta.append(f"级别 {r['level']}")
            if r.get("status") is not None:
                meta.append(f"状态码 {r['status']}")
            if r.get("ip"):
                meta.append(f"IP {r['ip']}")
            if r.get("host"):
                meta.append(f"主机 {r['host']}")
            if r.get("proc"):
                meta.append(f"进程 {r['proc']}")
            body = r.get("message") or r.get("raw") or ""
            lines = [head]
            if meta:
                lines.append("  ".join(meta))
            lines.append(body)
            buf.append("\n".join(lines))
        txt.insert("1.0", "\n\n".join(buf))
        txt.configure(state="disabled")  # 只读

    # ---------- 系统日志（Windows 事件日志，直接读取本机） ----------
    def _make_winlog_tab(self, nb, title):
        f = ttk.Frame(nb)
        nb.add(f, text=title)
        self.winlog_frame = f
        self._winlog_loaded = False
        self._winlog_q = queue.Queue()   # 后台线程 -> 主线程的结果通道（Tk 非线程安全）
        self._winlog_filter_eid = ""     # 当前事件 ID 筛选（"" 表示不过滤）
        f.rowconfigure(2, weight=1)
        f.rowconfigure(3, weight=1)
        f.columnconfigure(0, weight=1)

        # 顶部控制栏
        bar = ttk.Frame(f)
        bar.grid(row=0, column=0, columnspan=2, sticky="ew", padx=4, pady=(4, 2))
        ttk.Label(bar, text="日志通道：", font=FONT_SM).pack(side="left")
        self.winlog_channel = ttk.Combobox(bar, state="readonly", width=26)
        chans = self._list_winlog_channels()
        self.winlog_channel["values"] = chans
        self.winlog_channel.set("System" if "System" in chans else (chans[0] if chans else ""))
        self.winlog_channel.pack(side="left", padx=(4, 0))

        ttk.Label(bar, text="  级别：", font=FONT_SM).pack(side="left")
        self.winlog_level = ttk.Combobox(bar, state="readonly", width=8,
                                         values=list(WIN_LEVEL_FILTER.keys()))
        self.winlog_level.set("全部")
        self.winlog_level.pack(side="left", padx=(4, 0))

        ttk.Label(bar, text="  条数：", font=FONT_SM).pack(side="left")
        self.winlog_max = ttk.Combobox(bar, state="readonly", width=7,
                                       values=["50", "100", "200", "500",
                                               "1000", "2000"])
        self.winlog_max.set("200")
        self.winlog_max.pack(side="left", padx=(4, 0))

        ttk.Label(bar, text="  事件ID：", font=FONT_SM).pack(side="left")
        self.winlog_eid = ttk.Entry(bar, width=8, font=FONT_SM)
        self.winlog_eid.pack(side="left", padx=(4, 0))
        self._attach_tooltip(self.winlog_eid,
                             "按事件 ID 精确筛选（如 4624=登录）。留空表示不过滤。")

        self.winlog_load_btn = ttk.Button(bar, text="查询",
                                          command=self._load_winlog)
        self.winlog_load_btn.pack(side="left", padx=(8, 0))

        # 访问被拒（Security 通道需管理员）时出现的提权重启按钮，默认隐藏
        self.winlog_elevate_btn = ttk.Button(bar, text="以管理员身份重新运行",
                                             command=self._restart_as_admin)
        self.winlog_elevate_btn.pack_forget()

        # 蓝队常见事件 ID 快捷查询栏（横向滚动，悬停显示事件含义）
        self._make_winlog_quickbar(f)

        # 列表框 + 垂直滚动条
        self.winlog_list = tk.Listbox(f, font=FONT_SM, highlightthickness=0, activestyle="none")
        self.winlog_list.grid(row=2, column=0, sticky="nsew", padx=(4, 2), pady=(2, 4))
        self.winlog_list.bind("<<ListboxSelect>>", self._on_winlog_select)
        list_vsb = ttk.Scrollbar(f, orient="vertical", command=self.winlog_list.yview)
        list_vsb.grid(row=2, column=1, sticky="ns", pady=(2, 4))
        self.winlog_list.configure(yscrollcommand=list_vsb.set)

        # 详情框：Text + 垂直/水平滚动条（wrap=none 保留原始长行）
        self.winlog_raw = tk.Text(f, font=FONT_SM, wrap="none", bg="white",
                                  fg="#222222", insertwidth=0, cursor="arrow")
        self.winlog_raw.grid(row=3, column=0, sticky="nsew", padx=(4, 2), pady=(0, 2))
        raw_vsb = ttk.Scrollbar(f, orient="vertical", command=self.winlog_raw.yview)
        raw_vsb.grid(row=3, column=1, sticky="ns", pady=(0, 2))
        raw_hsb = ttk.Scrollbar(f, orient="horizontal", command=self.winlog_raw.xview)
        raw_hsb.grid(row=4, column=0, sticky="ew", padx=(4, 2), pady=(0, 2))
        self.winlog_raw.configure(yscrollcommand=raw_vsb.set,
                                  xscrollcommand=raw_hsb.set)

        # 底部状态栏（显示当前系统信息与读取状态）
        self.winlog_status = tk.StringVar(value=self._winlog_os_info())
        ttk.Label(f, textvariable=self.winlog_status, font=FONT_XS,
                  foreground=C_GRAY).grid(row=5, column=0, columnspan=2,
                                          sticky="w", padx=6, pady=(0, 4))

    def _make_winlog_quickbar(self, f):
        """蓝队常见事件 ID 快捷栏：按钮点击即按该 ID 筛选，悬停显示含义。"""
        hbar = ttk.Frame(f)
        hbar.grid(row=1, column=0, columnspan=2, sticky="ew", padx=6, pady=(2, 4))
        hbar.columnconfigure(1, weight=1)
        ttk.Label(hbar, text="蓝队快捷：", font=FONT_XS).grid(
            row=0, column=0, sticky="w", padx=(0, 6))
        box = ttk.Frame(hbar)
        box.grid(row=0, column=1, sticky="ew")
        box.rowconfigure(0, weight=1)
        box.columnconfigure(0, weight=1)
        canvas = tk.Canvas(box, height=30, highlightthickness=0)
        canvas.grid(row=0, column=0, sticky="ew")
        hscroll = ttk.Scrollbar(box, orient="horizontal", command=canvas.xview)
        hscroll.grid(row=1, column=0, sticky="ew")
        canvas.configure(xscrollcommand=hscroll.set)
        inner = ttk.Frame(canvas)
        canvas.create_window((0, 0), window=inner, anchor="nw")
        for qid, qdesc, qchan in WIN_EVENTID_QUICK:
            b = ttk.Button(inner, text=qid, width=8,
                           command=lambda i=qid, c=qchan: self._quick_query_eid(i, c))
            b.pack(side="left", padx=2, pady=2)
            self._attach_tooltip(b, f"{qid} — {qdesc}")
        inner.bind("<Configure>",
                   lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        # 鼠标滚轮横向滚动快捷栏
        canvas.bind("<MouseWheel>",
                    lambda e: canvas.xview_scroll(int(-e.delta / 120), "units"))

    def _quick_query_eid(self, eid, chan):
        """点击蓝队快捷 ID：填入事件 ID 并切到该事件常见的日志通道后查询。"""
        self.winlog_eid.delete(0, "end")
        self.winlog_eid.insert(0, eid)
        vals = list(self.winlog_channel["values"])
        if chan and chan not in vals:
            vals.insert(0, chan)
            self.winlog_channel["values"] = vals
        if chan:
            self.winlog_channel.set(chan)
        self._load_winlog()

    def _restart_as_admin(self):
        """以管理员身份重新启动本程序（蓝队按钮多查 Security 通道，需提权）。"""
        if sys.platform != "win32":
            messagebox.showerror("不支持", "提权重启仅 Windows 可用。")
            return
        try:
            import ctypes
            import subprocess as _sp
            # 用 runas 动词重新拉起：python 解释器 + 原脚本与参数（正确转义空格）
            exe = sys.executable
            params = _sp.list2cmdline(sys.argv)
            ret = ctypes.windll.shell32.ShellExecuteW(
                None, "runas", exe, params, None, 1)
            if ret <= 32:
                messagebox.showerror(
                    "提权失败",
                    f"无法以管理员身份启动（错误码 {ret}）。\n"
                    "请手动右键本程序或 run.bat，选择「以管理员身份运行」。")
                return
            # 提权启动成功，关闭当前实例
            try:
                self._closing = True
                self.root.destroy()
            except Exception:
                pass
            sys.exit(0)
        except Exception as ex:
            messagebox.showerror("提权失败", f"无法以管理员身份重启：{ex}")

    @staticmethod
    def _attach_tooltip(widget, text):
        WinTooltip(widget, text)

    def _list_winlog_channels(self):
        """枚举本机 Windows 事件通道；非 Windows 或失败时回退到常见通道。"""
        return winlog.list_winlog_channels()

    # ------------------------------------------------------------------
    # MCP 板块：把各板块分析结果以 MCP 服务暴露给外部 AI
    # ------------------------------------------------------------------
    # 自测用的示例访问日志（Nginx combined 格式）；当 GUI 尚未加载任何日志时，
    # 自测会生成此临时文件喂给 load_log，确保自测总能完整跑通并真正验证该工具。
    _MCP_TEST_SAMPLE = (
        '192.168.1.10 - - [05/Aug/2026:08:00:01 +0800] "GET /index.html HTTP/1.1" 200 1024 "-" "Mozilla/5.0"\n'
        '192.168.1.10 - - [05/Aug/2026:08:00:02 +0800] "GET /api/login HTTP/1.1" 200 512 "-" "Mozilla/5.0"\n'
        '10.0.0.5 - - [05/Aug/2026:08:00:03 +0800] "POST /api/login HTTP/1.1" 404 200 "-" "curl/8.0"\n'
        '10.0.0.5 - - [05/Aug/2026:08:00:04 +0800] "GET /admin HTTP/1.1" 500 100 "-" "curl/8.0"\n'
        '203.0.113.7 - - [05/Aug/2026:09:00:00 +0800] "GET /home HTTP/1.1" 200 800 "-" "Mozilla/5.0"\n'
    )

    def _make_mcp_tab(self, nb, title):
        f = ttk.Frame(nb)
        nb.add(f, text=title)
        f.columnconfigure(0, weight=1)
        f.rowconfigure(5, weight=1)

        # 按钮区：复制配置 / 自测 / 启动服务 / 停止服务 + 端口
        btns = ttk.Frame(f)
        btns.grid(row=0, column=0, columnspan=2, sticky="w", padx=6, pady=2)
        ttk.Button(btns, text="复制 mcp.json 配置",
                   command=self._mcp_copy_config).pack(side="left", padx=(0, 6))
        self.mcp_test_btn = ttk.Button(btns, text="自测 MCP 服务",
                                       command=self._mcp_self_test)
        self.mcp_test_btn.pack(side="left", padx=(0, 6))
        ttk.Label(btns, text="端口:", font=FONT_SM).pack(side="left", padx=(6, 2))
        self.mcp_port_var = tk.StringVar(value="12307")
        self.mcp_port_var.trace_add("write", lambda *a: self._mcp_refresh_cfg())
        ttk.Entry(btns, textvariable=self.mcp_port_var, width=7).pack(side="left")
        self.mcp_start_btn = ttk.Button(btns, text="启动服务",
                                        command=self._mcp_start_server)
        self.mcp_start_btn.pack(side="left", padx=(6, 0))
        self.mcp_stop_btn = ttk.Button(btns, text="停止服务",
                                       command=self._mcp_stop_server,
                                       state="disabled")
        self.mcp_stop_btn.pack(side="left", padx=(6, 0))
        self.mcp_sync_btn = ttk.Button(
            btns, text="重启服务",
            command=self._mcp_restart_server)
        self.mcp_sync_btn.pack(side="left", padx=(6, 0))
        self.mcp_status = tk.StringVar(value="空闲")
        ttk.Label(btns, textvariable=self.mcp_status, font=FONT_SM,
                  foreground=C_GRAY).pack(side="left", padx=(8, 0))

        # 服务运行状态
        self.mcp_server_status = tk.StringVar(value="服务未启动")
        ttk.Label(f, textvariable=self.mcp_server_status, font=FONT_SM,
                  foreground="#1565c0").grid(row=1, column=0, columnspan=2,
                                             sticky="w", padx=6, pady=(0, 2))

        # 配置预览（只读）
        ttk.Label(f, text="mcp.json 配置（填入 AI 客户端的 MCP 设置即可连接）：",
                  font=FONT_SM).grid(row=2, column=0, columnspan=2, sticky="w",
                                     padx=6, pady=(4, 0))
        self.mcp_cfg = scrolledtext.ScrolledText(f, font=FONT_XS, wrap="word",
                                                 height=9, bg="#fafafa")
        self.mcp_cfg.grid(row=3, column=0, columnspan=2, sticky="nsew",
                          padx=6, pady=(2, 4))
        self.mcp_cfg.insert("1.0", self._mcp_config_text())
        self.mcp_cfg.configure(state="disabled")

        # 自测结果
        ttk.Label(f, text="自测结果：", font=FONT_SM).grid(
            row=4, column=0, columnspan=2, sticky="w", padx=6, pady=(2, 0))
        self.mcp_result = scrolledtext.ScrolledText(f, font=FONT_XS, wrap="word",
                                                    bg="white")
        self.mcp_result.grid(row=5, column=0, columnspan=2, sticky="nsew",
                             padx=6, pady=(2, 4))

    # ------------------------------------------------------------------
    # AI 排查标签页：OpenAI 兼容聊天框，AI 可实时读取整个工具的分析结果
    # ------------------------------------------------------------------
    def _make_ai_tab(self, nb, title):
        f = ttk.Frame(nb)
        nb.add(f, text=title)
        f.columnconfigure(0, weight=1)
        f.rowconfigure(2, weight=1)

        # ---- 配置栏：API 地址 / Key / 模型 ----
        cfg = ttk.Frame(f)
        cfg.grid(row=0, column=0, sticky="ew", padx=6, pady=(4, 2))
        cfg.columnconfigure(1, weight=1)
        cfg.columnconfigure(3, weight=1)
        ttk.Label(cfg, text="API 地址:", font=FONT_SM).grid(row=0, column=0, sticky="w")
        self.ai_url = ttk.Entry(cfg, font=FONT_SM)
        self.ai_url.grid(row=0, column=1, sticky="ew", padx=(2, 6))
        ttk.Label(cfg, text="Key:", font=FONT_SM).grid(row=0, column=2, sticky="w")
        self.ai_key = ttk.Entry(cfg, font=FONT_SM, show="*")
        self.ai_key.grid(row=0, column=3, sticky="ew", padx=(2, 6))
        ttk.Label(cfg, text="模型:", font=FONT_SM).grid(row=0, column=4, sticky="w")
        self.ai_model = ttk.Combobox(cfg, font=FONT_SM, width=14, values=[])
        self.ai_model.grid(row=0, column=5, sticky="w", padx=(2, 4))
        self.ai_model.set("deepseek-chat")
        self.ai_fetch_btn = ttk.Button(
            cfg, text="查询模型", command=self._ai_fetch_models)
        self.ai_fetch_btn.grid(row=0, column=6, sticky="w", padx=(2, 4))
        ttk.Label(cfg, text="后端:", font=FONT_SM).grid(
            row=0, column=7, sticky="w", padx=(6, 2))
        self.ai_backend = ttk.Combobox(
            cfg, font=FONT_SM, width=10, values=["openai", "anthropic"])
        self.ai_backend.grid(row=0, column=8, sticky="w", padx=(2, 4))
        self.ai_backend.set("openai")

        # ---- 按钮栏：保存配置 / 清除对话 ----
        btns = ttk.Frame(f)
        btns.grid(row=1, column=0, sticky="ew", padx=6, pady=(0, 2))
        ttk.Button(btns, text="保存配置", command=self._ai_save_cfg).pack(
            side="left", padx=(0, 4))
        self.ai_cfg_status = tk.StringVar(value="")
        ttk.Label(btns, textvariable=self.ai_cfg_status, font=FONT_XS,
                  foreground=C_GREEN).pack(side="left")
        ttk.Button(btns, text="清除对话", command=self._ai_clear).pack(
            side="right", padx=(4, 0))

        # ---- 聊天显示区 ----
        self.ai_chat = scrolledtext.ScrolledText(
            f, font=FONT, wrap="word", state="disabled", bg="white")
        self.ai_chat.grid(row=2, column=0, sticky="nsew", padx=6, pady=4)
        self.ai_chat.tag_config("you", foreground="#1565C0",
                                font=("Microsoft YaHei", 10, "bold"))
        self.ai_chat.tag_config("ai", foreground="#222222")
        self.ai_chat.tag_config("aihead", foreground="#1565C0",
                                font=("Microsoft YaHei", 9, "bold"))
        self.ai_chat.tag_config("tool", foreground="#7A7A7A",
                                font=("Microsoft YaHei", 8, "italic"))
        self.ai_chat.tag_config("sys", foreground=C_RED, font=FONT_SM)
        self.ai_chat.tag_config("toolbody", foreground="#555555",
                                font=("Courier New", 8))

        # ---- 输入区：文本框 + 发送 / 停止 ----
        inp = ttk.Frame(f)
        inp.grid(row=3, column=0, sticky="ew", padx=6, pady=(0, 6))
        inp.columnconfigure(0, weight=1)
        self.ai_input = tk.Text(inp, font=FONT, wrap="word", height=3,
                                bg="white", fg="#222222")
        self.ai_input.grid(row=0, column=0, sticky="nsew")
        self.ai_input.bind("<Return>", self._ai_on_enter)
        self.ai_send = ttk.Button(inp, text="发送", width=8, command=self._ai_send)
        self.ai_send.grid(row=0, column=1, sticky="ns", padx=(4, 0))
        self.ai_stop = ttk.Button(inp, text="停止", width=8, state="disabled",
                                  command=self._ai_stop)
        self.ai_stop.grid(row=0, column=2, sticky="ns", padx=(4, 0))

        # ---- 状态 ----
        self.ai_history = []
        self.ai_busy = False
        self.ai_stop_event = None
        self.ai_cfg_path = os.path.join(
            mcp_server._base_dir(), "ai_config.json")
        self._ai_load_cfg()
        self._ai_append(
            "sys",
            "在上方填入 API 地址 / Key / 模型，点「保存配置」后即可排查当前日志。\n"
            "「后端」选 OpenAI 兼容（DeepSeek/智谱 GLM/通义千问/Ollama 等）或 Anthropic"
            "（各类 Anthropic 网关，会转发到如 deepseek-v4-pro 等模型）。\n"
            "提示：提问时 AI 会自动读取本工具已分析好的全部内容（概览/状态码/错误/"
            "时间线/延迟/系统日志等）。回车发送，Shift+回车换行。\n")

    def _ai_load_cfg(self):
        try:
            with open(self.ai_cfg_path, encoding="utf-8") as fh:
                d = json.load(fh)
            self.ai_url.delete(0, "end")
            self.ai_url.insert(0, d.get("base_url", ""))
            self.ai_key.delete(0, "end")
            self.ai_key.insert(0, d.get("api_key", ""))
            self.ai_model.set(d.get("model", "") or "deepseek-chat")
            self.ai_backend.set(d.get("backend", "openai") or "openai")
        except Exception:
            pass

    def _ai_save_cfg(self):
        d = {
            "base_url": self.ai_url.get().strip(),
            "api_key": self.ai_key.get().strip(),
            "model": self.ai_model.get().strip() or "deepseek-chat",
            "backend": self.ai_backend.get().strip() or "openai",
        }
        # 注意：api_key 以明文存于本地 ai_config.json（仅本机可读，便于复用）。
        try:
            with open(self.ai_cfg_path, "w", encoding="utf-8") as fh:
                json.dump(d, fh, ensure_ascii=False, indent=2)
            self.ai_cfg_status.set("已保存 ✓")
        except Exception as ex:
            self.ai_cfg_status.set(f"保存失败：{ex}")
        self.root.after(2500, lambda: self.ai_cfg_status.set(""))

    def _ai_fetch_models(self):
        """从 API 拉取可用模型列表，填充到模型下拉框（后台线程，避免卡 UI）。"""
        base = self.ai_url.get().strip()
        key = self.ai_key.get().strip()
        if not base:
            self.ai_cfg_status.set("请先填 API 地址")
            self.root.after(2500, lambda: self.ai_cfg_status.set(""))
            return
        self.ai_fetch_btn.config(state="disabled")
        self.ai_cfg_status.set("正在查询模型列表…")
        threading.Thread(
            target=self._ai_fetch_models_worker, args=(base, key),
            daemon=True).start()

    def _ai_fetch_models_worker(self, base, key):
        backend = self.ai_backend.get().strip() or "openai"
        try:
            models = ai_assistant.list_models(base, key, backend=backend)
        except Exception as ex:
            self.root.after(0, self._ai_fetch_models_failed, str(ex))
            return
        self.root.after(0, self._ai_apply_models, models)

    def _ai_fetch_models_failed(self, err):
        self.ai_fetch_btn.config(state="normal")
        self.ai_cfg_status.set(f"查询失败：{err}")
        self.root.after(3500, lambda: self.ai_cfg_status.set(""))

    def _ai_apply_models(self, models):
        self.ai_fetch_btn.config(state="normal")
        if not models:
            self.ai_cfg_status.set("未返回模型（该接口可能不支持 /models，请手填）")
            self.root.after(3500, lambda: self.ai_cfg_status.set(""))
            return
        cur = (self.ai_model.get() or "").strip()
        self.ai_model.configure(values=models)
        if cur and cur in models:
            pass            # 保持用户当前选择
        else:
            self.ai_model.set(models[0])
        self.ai_cfg_status.set(f"已获取 {len(models)} 个模型 ✓")
        self.root.after(3000, lambda: self.ai_cfg_status.set(""))

    def _ai_clear(self):
        self.ai_history = []
        self.ai_chat.config(state="normal")
        self.ai_chat.delete("1.0", "end")
        self.ai_chat.config(state="disabled")

    def _ai_on_enter(self, event):
        if event.state & 0x1:       # Shift+Enter：换行
            return
        self._ai_send()
        return "break"              # 阻止 Enter 自己插入换行

    def _ai_append(self, tag, text):
        self.ai_chat.config(state="normal")
        self.ai_chat.insert("end", text, tag)
        self.ai_chat.config(state="disabled")
        self.ai_chat.see("end")

    def _ai_ensure_nl(self):
        """保证聊天末尾正好以一个换行结尾。

        AI 最后一段流式文本（或「✓ 完成」行）是否带换行取决于模型输出，
        会导致下一条用户消息被「挤」到上一行（无换行）或被上方空行推开（多换行）。
        这里统一规整为「末尾恰一个换行」，两种问题都消除。
        """
        self.ai_chat.config(state="normal")
        try:
            last = self.ai_chat.get("end-2c", "end-1c")
        except Exception:
            last = ""
        if last and not last.endswith("\n"):
            self.ai_chat.insert("end", "\n")
        self.ai_chat.config(state="disabled")

    def _ai_append_token(self, text):
        self.ai_chat.config(state="normal")
        self.ai_chat.insert("end", text, "ai")
        self.ai_chat.config(state="disabled")
        self.ai_chat.see("end")

    def _ai_append_tool(self, name, args):
        try:
            a = json.dumps(args, ensure_ascii=False)
        except Exception:
            a = str(args)
        if len(a) > 200:
            a = a[:200] + "…"
        self.ai_chat.config(state="normal")
        self.ai_chat.insert("end", f"\n⚙ 调用 {name}({a})", "tool")
        self.ai_chat.config(state="disabled")
        self.ai_chat.see("end")

    def _ai_append_tool_result(self, name, result):
        r = result or ""
        shown = r.replace("\t", "    ")
        if len(shown) > 3000:
            shown = shown[:3000] + "\n…（结果过长，已截断显示前 3000 字；可让 AI 继续分析）"
        self.ai_chat.config(state="normal")
        self.ai_chat.insert("end", f"\n  ── {name} 返回 ──", "tool")
        if shown.strip():
            self.ai_chat.insert("end", "\n" + shown, "toolbody")
        self.ai_chat.insert("end", f"\n  ✓ {name} 完成（{len(r)} 字）", "tool")
        self.ai_chat.config(state="disabled")
        self.ai_chat.see("end")

    def _ai_send(self):
        if self.ai_busy:
            return
        text = self.ai_input.get("1.0", "end").strip()
        if not text:
            return
        self.ai_input.delete("1.0", "end")
        self._ai_ensure_nl()
        self._ai_append("you", "你：" + text + "\n")
        self.ai_history.append({"role": "user", "content": text})

        base = self.ai_url.get().strip()
        key = self.ai_key.get().strip()
        model = self.ai_model.get().strip() or "deepseek-chat"
        backend = self.ai_backend.get().strip() or "openai"
        if not base or not key:
            self._ai_append(
                "sys", "（请先在上方填写 API 地址与 Key，并点「保存配置」）\n")
            return

        self.ai_busy = True
        self.ai_send.config(state="disabled")
        self.ai_stop.config(state="normal")
        self.ai_stop_event = threading.Event()
        self._ai_append("aihead", "\nAI：")
        t = threading.Thread(
            target=self._ai_worker,
            args=(list(self.ai_history), base, key, model, backend),
            daemon=True)
        t.start()

    def _ai_worker(self, messages, base, key, model, backend):
        try:
            chat = ai_assistant.AIChat(base, key, model, backend)
            transcript = [{"role": "system",
                           "content": ai_assistant.SYSTEM_PROMPT}] + messages
            final = chat.run(
                transcript,
                on_token=lambda s: self.root.after(0, self._ai_append_token, s),
                on_tool_call=lambda n, a: self.root.after(
                    0, self._ai_append_tool, n, a),
                on_tool_result=lambda n, r: self.root.after(
                    0, self._ai_append_tool_result, n, r),
                stop_event=self.ai_stop_event,
            )
            self.root.after(0, self._ai_finish, final)
        except Exception as ex:
            self.root.after(0, self._ai_error, str(ex))

    def _ai_finish(self, final_messages):
        # 去掉开头的 system 提示，避免下一轮重复
        if final_messages and final_messages[0].get("role") == "system":
            self.ai_history = final_messages[1:]
        else:
            self.ai_history = final_messages
        self._ai_ensure_nl()
        self.ai_busy = False
        self.ai_send.config(state="normal")
        self.ai_stop.config(state="disabled")

    def _ai_error(self, msg):
        self._ai_append("sys", f"\n[出错了] {msg}\n")
        self.ai_busy = False
        self.ai_send.config(state="normal")
        self.ai_stop.config(state="disabled")

    def _ai_stop(self):
        if self.ai_stop_event is not None:
            self.ai_stop_event.set()
        self._ai_append("sys", "\n[已停止]\n")

    def _mcp_config_text(self):
        # 默认给 HTTP(streamable-http) 配置：URL 连接、不写死本地路径，
        # 端口跟随上方输入框；把这段填进 AI 客户端的 MCP 设置即可连接。
        # 备选 stdio：把下方对象换成
        #   {"command": py, "args": [server, "--stdio"],
        #    "env": {"LOGANALYZER_FILE": "日志绝对路径"}} 即可自启动并预加载日志。
        port = "12307"
        try:
            pv = self.mcp_port_var.get() if getattr(self, "mcp_port_var", None) else ""
            if pv:
                port = str(int(pv))
        except ValueError:
            pass
        cfg = {
            "mcpServers": {
                "logalyzer": {
                    "type": "streamable-http",
                    "url": f"http://127.0.0.1:{port}/mcp",
                }
            }
        }
        return json.dumps(cfg, ensure_ascii=False, indent=2)

    def _mcp_copy_config(self):
        text = self._mcp_config_text()
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(text)
            self.mcp_status.set("✅ 配置已复制到剪贴板")
        except Exception as ex:
            self.mcp_status.set(f"复制失败：{ex}")

    def _mcp_gui_snapshot(self):
        """实时数据 getter：供内嵌 MCP 服务读取 GUI「此刻」的全部分析结果。

        返回 (records, meta, res, path)；未加载日志时返回 None。在锁内读取，
        保证与 _apply_result 的写入互不干扰、快照一致。
        """
        with self._state_lock:
            if not self.records:
                return None
            return (self.records, self.meta, self.res, self.meta.get("path"))

    def _mcp_gui_winlog_snapshot(self):
        """系统日志实时 getter：供内嵌 MCP 服务读取 GUI 已加载的 Windows 事件缓存。

        与「系统日志」标签页完全同步、秒回。若用户还没打开过该标签页（缓存为空），
        则借这次调用在主线程后台触发一次加载（仅一次），后续调用即可从缓存直读；
        本次调用仍会落到 wevtutil 查询，保证不返回空。
        """
        events = list(getattr(self, "winlog_events", []) or [])
        if not events and not getattr(self, "_mcp_winlog_autoloaded", False):
            self._mcp_winlog_autoloaded = True
            try:
                # 必须在主线程触发 Tk 操作，避免从 MCP 线程直接写 UI 导致崩溃
                self.root.after(0, self._load_winlog)
            except Exception:
                pass
        return events

    def _mcp_start_server(self):
        """在 LogAlyzer 进程内启动内嵌的 HTTP(streamable-http) MCP 服务。

        服务直接读取 GUI 当前内存里的分析结果（_mcp_gui_snapshot），AI 调用任
        意 get_* 工具看到的都是实时内容，无需同步或重启；数据更新时会主动推送
        给已连接的客户端。
        """
        if self._mcp_running:
            self.mcp_server_status.set("服务已在运行")
            return
        try:
            port = int(self.mcp_port_var.get() or "12307")
        except ValueError:
            port = 12307
        mcp_server.attach_gui(self._mcp_gui_snapshot)
        mcp_server.attach_gui_winlog(self._mcp_gui_winlog_snapshot)
        ok = mcp_server.run_http_in_thread("127.0.0.1", port)
        if not ok:
            self.mcp_server_status.set(
                f"启动失败：端口 {port} 被占用（可能已有 LogAlyzer MCP 进程在跑）。"
                f"请先停止占用该端口的进程，或更换端口后重试。")
            self.mcp_status.set("⚠ 端口被占用")
            return
        self._mcp_running = True
        cur = self.meta.get("path") if getattr(self, "meta", None) else None
        load_note = (f" · 实时同步：{os.path.basename(cur)}"
                     if cur else "（实时同步，导入日志后立即可见）")
        self.mcp_server_status.set(
            f"运行中（内嵌）· http://127.0.0.1:{port}/mcp{load_note}")
        self.mcp_status.set("✅ 内嵌 MCP 服务已启动")
        self._mcp_update_server_buttons()

    def _mcp_stop_server(self):
        if not self._mcp_running:
            self.mcp_server_status.set("服务未启动")
            return
        mcp_server.stop_http()
        self._mcp_running = False
        self.mcp_server_status.set("已停止")
        self.mcp_status.set("服务已停止")
        self._mcp_update_server_buttons()

    def _mcp_restart_server(self):
        """重启内嵌 MCP 服务（顺序无关：先导入或先启动都行）。"""
        if self._mcp_running:
            mcp_server.stop_http()
            self._mcp_running = False
        self._mcp_start_server()

    def _mcp_write_last_log(self, path):
        """把当前日志路径写入 .mcp_last_log，作为服务懒加载的持久化信号。
        即使 MCP 服务此刻未运行或推送失败，服务（含被外部重启后）也会在 AI
        下次调用工具时自动加载这里记录的日志。"""
        if not path or not os.path.isfile(path):
            return
        try:
            lp = os.path.join(mcp_server._base_dir(), ".mcp_last_log")
            with open(lp, "w", encoding="utf-8") as fh:
                fh.write(path)
        except Exception:
            pass


    def _mcp_update_server_buttons(self):
        running = self._mcp_running
        self.mcp_start_btn.configure(state="disabled" if running else "normal")
        self.mcp_stop_btn.configure(state="normal" if running else "disabled")

    def _mcp_refresh_cfg(self):
        try:
            self.mcp_cfg.configure(state="normal")
            self.mcp_cfg.delete("1.0", "end")
            self.mcp_cfg.insert("1.0", self._mcp_config_text())
            self.mcp_cfg.configure(state="disabled")
        except Exception:
            pass

    def _mcp_self_test(self):
        """拉起 mcp_server.py 作为子进程，模拟 AI 客户端跑一遍，验证可被调用。"""
        self.mcp_test_btn.configure(state="disabled")
        self.mcp_status.set("自测中…")
        self.mcp_result.delete("1.0", "end")
        threading.Thread(target=self._mcp_test_worker, daemon=True).start()

    def _mcp_test_worker(self):
        # 冻结成 exe 后没有独立的 mcp_server.py 文件，改为直接用 exe 自身的
        # --stdio 模式运行 MCP 服务端；开发态仍用 python mcp_server.py。
        frozen = getattr(sys, "frozen", False)
        if frozen:
            cmd = [sys.executable, "--stdio"]
        else:
            py = sys.executable
            server = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                  "mcp_server.py")
            cmd = [py, server, "--stdio"]
        cur = self.meta.get("path") if getattr(self, "meta", None) else None
        tmp = None
        if cur and os.path.isfile(cur):
            test_path = cur
        else:
            # 尚未加载日志时，生成一份临时示例日志，让自测仍能完整跑通，
            # 同时真正验证 load_log 工具（而不是退化为无效占位路径）。
            tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".log",
                                              delete=False, encoding="utf-8")
            tmp.write(self._MCP_TEST_SAMPLE)
            tmp.close()
            test_path = tmp.name
        msgs = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                        "clientInfo": {"name": "logalyzer-gui", "version": "1"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
             "params": {"name": "load_log",
                        "arguments": {"path": test_path}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
             "params": {"name": "get_overview", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
             "params": {"name": "get_status_codes", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call",
             "params": {"name": "get_records",
                        "arguments": {"limit": 3}}},
            {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
             "params": {"name": "get_errors", "arguments": {"limit": 3}}},
            {"jsonrpc": "2.0", "id": 8, "method": "tools/call",
             "params": {"name": "get_timeline", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 9, "method": "tools/call",
             "params": {"name": "get_latency", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 10, "method": "tools/call",
             "params": {"name": "get_levels", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 11, "method": "tools/call",
             "params": {"name": "get_top_paths", "arguments": {}}},
        ]
        stdin_data = "".join(json.dumps(m, ensure_ascii=False) + "\n"
                             for m in msgs).encode("utf-8")
        try:
            p = subprocess.run(cmd, input=stdin_data,
                               capture_output=True, timeout=60,
                               creationflags=getattr(subprocess,
                                                     "CREATE_NO_WINDOW", 0),
                               env=dict(os.environ, LOGANALYZER_NO_PERSIST="1"))
            out = p.stdout.decode("utf-8", "replace")
            err = p.stderr.decode("utf-8", "replace")
        except Exception as ex:
            self.root.after(0, lambda: self._mcp_test_show(f"自测失败：{ex}"))
            return
        finally:
            if tmp is not None and os.path.exists(tmp.name):
                try:
                    os.remove(tmp.name)
                except OSError:
                    pass

        lines_out, ok = [], True
        for line in out.splitlines():
            if not line.strip():
                continue
            try:
                r = json.loads(line)
            except Exception:
                lines_out.append("非JSON: " + line[:100])
                continue
            rid = r.get("id")
            if "result" in r:
                res = r["result"]
                if "tools" in res:
                    names = [t["name"] for t in res["tools"]]
                    lines_out.append(f"[{rid}] tools/list -> {len(names)} 个工具: "
                                     f"{', '.join(names)}")
                elif "content" in res:
                    txt = res["content"][0]["text"]
                    if res.get("isError"):
                        ok = False
                        lines_out.append(f"[{rid}] 工具返回错误: {txt[:200]}")
                    else:
                        try:
                            obj = json.loads(txt)
                            if isinstance(obj, dict) and "ip_distribution" in obj:
                                lines_out.append(
                                    f"[{rid}] get_overview 成功：总记录 {obj['total']}，"
                                    f"状态 {list(obj['status_codes'])}，"
                                    f"IP {len(obj['ip_distribution'])} 个，"
                                    f"高峰 {obj['global_peaks']}"
                                    f"{'，延迟=' + str(obj['latency']) if obj.get('latency') else ''}")
                            elif isinstance(obj, dict) and "status_codes" in obj:
                                lines_out.append(f"[{rid}] get_status_codes: "
                                                 f"{obj['status_codes']}")
                            elif isinstance(obj, dict) and "records" in obj:
                                kind = ("get_records" if "total" in obj
                                        and isinstance(obj.get("records"), list)
                                        and obj.get("records") and "time" in obj["records"][0]
                                        else ("get_errors" if obj.get("level") else "get_records"))
                                lines_out.append(
                                    f"[{rid}] {kind}: 匹配 {obj['total']} 条，"
                                    f"返回 {obj['returned']} 条"
                                    f"{'（过滤器：' + str(obj.get('filters')) + '）' if obj.get('filters') else ''}")
                            elif isinstance(obj, dict) and "series" in obj:
                                lines_out.append(
                                    f"[{rid}] get_timeline: {obj['bucket_count']} 个时间桶"
                                    f"（粒度 {obj.get('step_seconds')}s）")
                            elif isinstance(obj, dict) and "latency" in obj:
                                lat = obj.get("latency")
                                lines_out.append(
                                    f"[{rid}] get_latency: "
                                    f"{lat if isinstance(lat, dict) else obj}")
                            elif isinstance(obj, dict) and "levels" in obj:
                                lines_out.append(
                                    f"[{rid}] get_levels: "
                                    f"{[ (l['level'], l['count']) for l in obj['levels'] ]}")
                            elif isinstance(obj, dict) and "top_paths" in obj:
                                lines_out.append(
                                    f"[{rid}] get_top_paths: "
                                    f"{[ (p['path'], p['count']) for p in obj['top_paths'][:5] ]}")
                            else:
                                lines_out.append(f"[{rid}] OK: {txt[:160]}")
                        except json.JSONDecodeError:
                            lines_out.append(f"[{rid}] OK: {txt[:160]}")
            elif "error" in r:
                ok = False
                lines_out.append(f"[{rid}] ERROR: {r['error']}")
        if err.strip():
            lines_out.append("—— stderr ——")
            lines_out.append(err.strip()[:400])
        summary = ("✅ 自测通过：MCP 服务可正常被 AI 调用。\n"
                   if ok else "⚠ 自测存在问题，见下方详情。\n")
        self.root.after(0, lambda: self._mcp_test_show(summary + "\n".join(lines_out)))

    def _mcp_test_show(self, text):
        self.mcp_result.delete("1.0", "end")
        self.mcp_result.insert("1.0", text)
        self.mcp_status.set("✅ 自测通过" if text.startswith("✅") else "自测完成（见详情）")
        self.mcp_test_btn.configure(state="normal")

    def _winlog_os_info(self):
        if sys.platform == "win32":
            try:
                v = sys.getwindowsversion()
                return (f"当前系统：Windows {v.major}.{v.minor} "
                        f"(build {v.build})　·　直接读取本机事件日志")
            except Exception:
                return f"当前系统：{platform.platform()}"
        return (f"当前系统：{platform.system()} {platform.release()}"
                f"（系统日志功能仅 Windows 可用）")

    def _load_winlog(self):
        """点击「加载 / 刷新」或首次进入标签页时调用；后台线程读取，避免卡界面。"""
        if sys.platform != "win32":
            self._winlog_loaded = True
            self.winlog_list.delete(0, "end")
            self.winlog_list.insert(
                "end", "系统日志功能仅在 Windows 系统上可用（请在 Windows 上运行本程序）。")
            self.winlog_status.set("非 Windows 环境，无法读取系统日志")
            return
        channel = self.winlog_channel.get() or "System"
        try:
            max_n = int(self.winlog_max.get() or "200")
        except ValueError:
            max_n = 200
        max_n = max(1, min(5000, max_n))
        level_num = WIN_LEVEL_FILTER.get(self.winlog_level.get(), None)
        # 事件 ID 筛选：仅接受纯数字，留空表示不过滤
        eid = (getattr(self, "winlog_eid", None) and self.winlog_eid.get() or "").strip()
        self._winlog_filter_eid = eid
        if eid and not eid.isdigit():
            self.winlog_status.set("事件 ID 必须为数字。")
            self.winlog_list.delete(0, "end")
            self.winlog_list.insert("end", "事件 ID 必须为数字，请重新输入。")
            return
        eid_tag = f"（事件ID={eid}）" if eid else ""
        self.winlog_status.set(f"正在读取「{channel}」{eid_tag}…")
        self.winlog_elevate_btn.pack_forget()  # 发起新查询时先隐藏提权按钮
        self.winlog_list.delete(0, "end")
        self.winlog_list.insert("end", "（正在读取 Windows 日志，请稍候…）")
        self.winlog_raw.delete("1.0", "end")
        threading.Thread(target=self._winlog_worker,
                         args=(channel, max_n, level_num, eid), daemon=True).start()
        # 主线程轮询结果队列（Tk 必须在主线程操作，不能从工作线程直接 after）
        self.root.after(120, self._winlog_poll)

    def _winlog_worker(self, channel, max_n, level_num, eventid=""):
        events, error = [], None
        try:
            xml_text, err = winlog.query_events(channel, max_n, level_num, eventid)
            if err:
                error = err
            else:
                events = winlog.parse_wevtutil_xml(xml_text)
                if not events and not error:
                    error = "该日志中没有匹配的记录。"
        except Exception as ex:
            error = f"读取失败：{ex}"
        # 只把结果放进队列；由主线程的 _winlog_poll 取出并刷新 UI（Tk 非线程安全）
        self._winlog_q.put((events, error, channel))

    def _winlog_poll(self):
        """主线程轮询结果队列，取出后台线程读到的 Windows 日志并刷新界面。"""
        try:
            item = self._winlog_q.get_nowait()
        except queue.Empty:
            if getattr(self, "_closing", False):
                return
            self.root.after(150, self._winlog_poll)
            return
        events, error, channel = item
        self._winlog_populate(events, error, channel)

    @staticmethod
    def _build_win_query(level_num, eventid):
        """拼接 Windows 事件 XPath 筛选：级别 + 事件 ID（AND）。空串表示不过滤。"""
        return winlog.build_win_query(level_num, eventid)

    def _winlog_populate(self, events, error, channel):
        self.winlog_events = events
        eid_tag = f" · 事件ID={self._winlog_filter_eid}" if self._winlog_filter_eid else ""
        self.winlog_list.delete(0, "end")
        if error:
            self.winlog_list.insert("end", f"⚠ {error}")
            self.winlog_status.set(f"读取失败：{channel}{eid_tag}")
            # 权限不足时给出「以管理员身份重新运行」按钮
            if "管理员" in error:
                self.winlog_elevate_btn.pack(side="left", padx=(8, 0))
            else:
                self.winlog_elevate_btn.pack_forget()
            return
        self.winlog_elevate_btn.pack_forget()
        if not events:
            self.winlog_list.insert("end", "（无记录）")
            self.winlog_status.set(f"{channel}：0 条{eid_tag}")
            return
        for i, ev in enumerate(events):
            label = WIN_LEVELS.get(ev["level"], "") or "—"
            summary = (ev["message"] or (ev["data"][0][1] if ev["data"] else ""))[:90]
            line = (f"{ev['time'][:19]}  {label:>3}  "
                    f"{ev['provider'][:24]:24}  ID:{ev['eventid']:>6}  {summary}")
            self.winlog_list.insert("end", line)
            col = {"1": C_RED, "2": C_RED, "3": C_AMBER,
                   "4": C_BLUE, "5": C_GRAY}.get(ev["level"], "#222222")
            self.winlog_list.itemconfigure(i, fg=col)
        self.winlog_status.set(f"{channel}：共 {len(events)} 条（最新在前）{eid_tag}")
        self.winlog_raw.delete("1.0", "end")

    def _on_winlog_select(self, event):
        sel = self.winlog_list.curselection()
        if not sel:
            return
        # 保持列表框焦点，避免原生「失焦选中」点状下划线
        try:
            self.winlog_list.focus_set()
        except Exception:
            pass
        idx = sel[0]
        if idx >= len(getattr(self, "winlog_events", [])):
            return  # 命中「空 / 错误」占位行
        ev = self.winlog_events[idx]
        lines = []
        lines.append(f"时间:     {ev['time']}")
        lines.append(f"级别:     {WIN_LEVELS.get(ev['level'], '—')} ({ev['level']})")
        lines.append(f"来源:     {ev['provider']}")
        lines.append(f"事件 ID:  {ev['eventid']}")
        lines.append(f"计算机:   {ev['computer']}")
        lines.append(f"通道:     {ev['channel']}")
        lines.append("-" * 48)
        if ev["message"]:
            lines.append("描述:")
            lines.append(ev["message"])
            lines.append("-" * 48)
        if ev["data"]:
            lines.append("数据:")
            for name, val in ev["data"]:
                nm = name if name else "(无名称)"
                lines.append(f"  {nm} = {val}")
            lines.append("-" * 48)
        lines.append("原始 XML:")
        lines.append(ev["xml"])
        self.winlog_raw.delete("1.0", "end")
        self.winlog_raw.insert("1.0", "\n".join(lines))

    # ---------- chart drawing ----------
    def _redraw_all(self):
        # 延迟批量重绘（去重 + 空闲时执行），避免一次性同步重绘卡界面
        for key in ("status", "ips", "time", "levels"):
            self._req_redraw(key)

    # ---------- 延迟/去重重绘（避免切标签或缩放窗口时卡住主线程） ----------
    def _on_tab_changed(self, event=None):
        """切到某个标签页时，只(延迟)重绘该页面对应的图表。"""
        if getattr(self, "_closing", False):
            return
        try:
            sel = self.nb.select()
        except Exception:
            return
        for f, key in getattr(self, "_tab_key_by_frame", {}).items():
            if str(f) == sel:
                self._req_redraw(key)
                # 切回时间线页时让 IP 列表重新获得焦点，避免选中项显示成点状下划线
                if key == "time":
                    try:
                        self.time_ip_list.focus_set()
                    except Exception:
                        pass
                break
        else:
            # 非图表页：首次进入「系统日志」时自动读取本机 Windows 事件日志
            wf = getattr(self, "winlog_frame", None)
            if wf is not None and str(wf) == sel \
                    and not getattr(self, "_winlog_loaded", False):
                self._winlog_loaded = True
                try:
                    self._load_winlog()
                except Exception:
                    pass

    def _req_redraw(self, key):
        """把一次重绘请求放进待办集合，统一在空闲时执行（同一 key 只画一次）。"""
        if getattr(self, "_closing", False) or not key:
            return
        pend = getattr(self, "_redraw_pending", None)
        if pend is None:
            pend = set()
            self._redraw_pending = pend
        pend.add(key)
        if not getattr(self, "_redraw_scheduled", False):
            self._redraw_scheduled = True
            self.root.after_idle(self._flush_redraws)

    def _flush_redraws(self):
        self._redraw_scheduled = False
        if getattr(self, "_closing", False):
            return
        pend = getattr(self, "_redraw_pending", set())
        self._redraw_pending = set()
        for key in pend:
            try:
                self._redraw_one(key)
            except Exception:
                pass

    def _redraw_one(self, key):
        cv = getattr(self, f"canvas_{key}", None)
        data = self.chart_data.get(key)
        if cv is None or data is None:
            return
        if key == "time":
            self._draw_lines(cv, self._selected_ip_series(),
                             self.bucket_count, self.bucket_minutes)
        else:
            # 所有饼图：每个数据项一种不同颜色（调色板），便于区分
            self._draw_pie(cv, data, key=key)

    # ---------- 时间线交互用的轻量节流（避免拖拽/缩放时重绘排队卡死） ----------
    def _req_time_redraw(self):
        """把一次时间线重绘合并到 ~30ms 后执行，期间多次请求只渲染最新状态。

        由于缩放/平移只裁缓存图（O(1)），渲染本身已很快；此节流只是保险，
        保证连续鼠标事件下最多 ~33fps，不会因事件洪流而排队变卡。
        """
        if getattr(self, "_closing", False):
            return
        self._time_redraw_pending = True
        if not getattr(self, "_time_redraw_scheduled", False):
            self._time_redraw_scheduled = True
            self.root.after(30, self._flush_time_redraw)

    def _flush_time_redraw(self):
        self._time_redraw_scheduled = False
        if getattr(self, "_closing", False) or not getattr(self, "_time_redraw_pending", False):
            return
        self._time_redraw_pending = False
        self._redraw_one("time")
        if getattr(self, "_time_redraw_pending", False):
            self._time_redraw_scheduled = True
            self.root.after(30, self._flush_time_redraw)

    @staticmethod
    def _status_color(code):
        if code >= 500:
            return C_RED
        if code >= 400:
            return C_AMBER
        return C_GREEN

    def _selected_ip_series(self):
        """IPs to plot: selected ones, or ALL when nothing is selected."""
        chosen = self.time_ip_order
        sel = self.time_ip_list.curselection() if self.time_ip_order else ()
        if sel:
            chosen = [self.time_ip_order[i] for i in sel]
        series = [(ip, self.time_ip_series[ip]) for ip in chosen]
        return series[:MAX_TIMELINE_LINES]

    @staticmethod
    @staticmethod
    def _slice_color(i, label, color, color_by_key):
        if color_by_key is not None:
            return color_by_key(label)
        if color is not None and color != C_BLUE:
            return color
        return PALETTE[i % len(PALETTE)]

    @staticmethod
    def _text_on(col):
        # 按背景亮度自动选黑/白字，保证百分比清晰可读
        r_ = int(col[1:3], 16); g_ = int(col[3:5], 16); b_ = int(col[5:7], 16)
        lum = 0.299 * r_ + 0.587 * g_ + 0.114 * b_
        return "white" if lum < 150 else "#373737"

    # 饼图抗锯齿字体缓存（按像素尺寸缓存，避免每次重绘重复打开 ttc）
    _PIE_FONT_CACHE = {}

    @staticmethod
    def _draw_pie(canvas, items, color=C_BLUE, color_by_key=None, key=None, hover_idx=None):
        canvas.delete("all")
        w = canvas.winfo_width()
        h = canvas.winfo_height()
        # 尺寸变化则失效缓存的底图，避免 hover 叠加错位
        if getattr(canvas, "_pie_w", None) != w or getattr(canvas, "_pie_h", None) != h:
            canvas._pie_base = None
        canvas._pie_w, canvas._pie_h = w, h
        if key is not None:
            canvas._chart_key = key
        if not items or w < 20 or h < 20:
            return
        total = sum(v for _, v in items)
        if total <= 0:
            return
        legend_w = min(max(196, int(w * 0.46)), w - 48)   # 图例更宽，饼图更小
        pie_w = w - legend_w
        cx, cy = pie_w / 2, h / 2
        r = max(10, int((min(pie_w, h) / 2 - 16) * 0.78))  # 比上一版再缩小
        inner = r * 0.60            # 圆环内孔半径
        n = len(items)
        # 计算每块角度区间（供命中测试 + 高亮）
        angle = 90.0
        slices = []
        for i, (label, val) in enumerate(items):
            frac = val / total
            extent = frac * 360.0
            s_a0 = angle
            angle += extent
            slices.append((s_a0, angle, App._slice_color(i, label, color, color_by_key), label))
        canvas._geo = (cx, cy, r, inner)
        canvas._slices = slices
        # 优先 Pillow 离屏 3x 超采样抗锯齿；失败（如纯 Tk 环境/无显示）回退
        if HAS_PILLOW:
            try:
                App._draw_pie_pil(canvas, items, total, cx, cy, r, inner,
                                  slices, w, h, pie_w, color, color_by_key, hover_idx)
                return
            except Exception:
                pass
        App._draw_pie_tk(canvas, items, total, cx, cy, r, inner,
                         slices, w, h, pie_w, color, color_by_key, hover_idx)

    @staticmethod
    def _draw_pie_tk(canvas, items, total, cx, cy, r, inner, slices,
                     w, h, pie_w, color, color_by_key, hover_idx):
        n = len(items)
        # 柔和投影
        sx, sy = 2.5, 3.5
        canvas.create_oval(cx - r + sx, cy - r + sy, cx + r + sx, cy + r + sy,
                           fill="#F0F2F5", outline="")
        # 扇区
        for i, (a0, a1, col, _l) in enumerate(slices):
            if n == 1:
                canvas.create_oval(cx - r, cy - r, cx + r, cy + r, fill=col, outline="")
            else:
                canvas.create_arc(cx - r, cy - r, cx + r, cy + r, start=a0,
                                  extent=a1 - a0, fill=col, outline="", style="pieslice")
        # 外圈细描边，甜甜圈边缘更利落
        canvas.create_oval(cx - r, cy - r, cx + r, cy + r, outline="#E3E6EC", width=1)
        # 挖中心孔
        canvas.create_oval(cx - inner, cy - inner, cx + inner, cy + inner,
                           fill="white", outline="")
        canvas.create_oval(cx - inner, cy - inner, cx + inner, cy + inner,
                           outline="#E3E6EC", width=1)
        # 白色分隔缝
        for a0, a1, _c, _l in slices:
            if (a1 - a0) <= 0:
                continue
            rad = math.radians(a0)
            x1 = cx + inner * math.cos(rad); y1 = cy - inner * math.sin(rad)
            x2 = cx + r * math.cos(rad);     y2 = cy - r * math.sin(rad)
            canvas.create_line(x1, y1, x2, y2, fill="white", width=2)
        # 悬停高亮（先画，百分比随后覆盖，保证放大后百分比仍在）
        if hover_idx is not None and 0 <= hover_idx < n:
            App._draw_pie_slice_highlight(canvas, hover_idx)
        # 环带内百分比：所有块都标（≥5% 环内，其余环外）；悬停后依旧可见
        angle = 90.0
        for i, (label, val) in enumerate(items):
            frac = val / total
            extent = frac * 360.0
            mid = math.radians(angle + extent / 2)
            if frac >= 0.05:
                rr = (inner + r) / 2
                lx = cx + rr * math.cos(mid); ly = cy - rr * math.sin(mid)
            else:
                lx = cx + (r + 12) * math.cos(mid); ly = cy - (r + 12) * math.sin(mid)
                lx = max(4, min(pie_w - 4, lx)); ly = max(8, min(h - 4, ly))
            canvas.create_text(lx, ly, text=f"{frac*100:.0f}%", font=FONT_XS,
                               fill=App._text_on(slices[i][2]), anchor="center")
            angle += extent
        # 中心总量（去掉“总计”字样，数字居中）
        canvas.create_text(cx, cy, text=f"{total}",
                           font=("Microsoft YaHei", max(12, int(r * 0.20))),
                           fill="#444444", anchor="center")
        App._draw_pie_legend(canvas, items, total, pie_w, w, h, color, color_by_key, hover_idx)

    @staticmethod
    def _draw_pie_pil(canvas, items, total, cx, cy, r, inner, slices,
                      w, h, pie_w, color, color_by_key, hover_idx):
        """离屏 3x 超采样 + LANCZOS 下采样，彻底消除 Tk 原生 GDI 锯齿。
        非 hover 的底图只渲染一次并缓存到 canvas._pie_base；hover 时直接复用该
        缓存 + Tk 矢量叠加放大扇区，避免每次鼠标移动都重做 PIL 重采样（卡顿根因）。
        所有图形用与 Tk 一致的角度约定（x=cx+R·cos, y=cy−R·sin）以多边形绘制，
        下采样后得到抗锯齿的甜甜圈。仅在有 Tk 显示时调用（ImageTk 需要）。"""
        # hover 且底图已缓存：零 PIL 重采样，瞬时叠加放大扇区 + 高亮图例
        if hover_idx is not None:
            base = getattr(canvas, "_pie_base", None)
            if base is not None:
                canvas.create_image(0, 0, image=base, anchor="nw")
                App._draw_pie_slice_highlight(canvas, hover_idx)
                App._draw_pie_hover_pct(canvas, items, total, slices, hover_idx)
                App._draw_pie_legend(canvas, items, total, pie_w, w, h,
                                     color, color_by_key, hover_idx)
                return
        SS = 3
        bw, bh = w * SS, h * SS
        img = Image.new("RGBA", (bw, bh), (255, 255, 255, 0))
        d = ImageDraw.Draw(img)
        # 字体（缓存按像素尺寸）
        try:
            fp = "C:/Windows/Fonts/msyh.ttc"
            _ = ImageFont.truetype(fp, 10)

            def font(sz):
                kk = int(sz * SS)
                if kk not in App._PIE_FONT_CACHE:
                    App._PIE_FONT_CACHE[kk] = ImageFont.truetype(fp, kk)
                return App._PIE_FONT_CACHE[kk]
        except Exception:
            def font(sz):
                return ImageFont.load_default()
        cxS, cyS, rS, innerS = cx * SS, cy * SS, r * SS, inner * SS

        def arc_pts(a0, a1, R, nsteps=None):
            sweep = a1 - a0
            if nsteps is None:
                nsteps = max(8, int(sweep / 1.0) + 1)
            pts = []
            for kk in range(nsteps + 1):
                a = math.radians(a0 + sweep * kk / nsteps)
                pts.append((cxS + R * math.cos(a), cyS - R * math.sin(a)))
            return pts

        # 投影
        sx, sy = 2.5 * SS, 3.5 * SS
        d.ellipse([cxS - rS + sx, cyS - rS + sy, cxS + rS + sx, cyS + rS + sy],
                  fill=(236, 236, 236, 255))
        n = len(items)
        # 所有扇区正常绘制（不放大的基准底图）
        for i, (a0, a1, col, _l) in enumerate(slices):
            pts = [(cxS, cyS)] + arc_pts(a0, a1, rS)
            d.polygon(pts, fill=col)
        # 外圈细描边（必须在放大块之前画，否则会被压在放大块内部露出）
        d.ellipse([cxS - rS, cyS - rS, cxS + rS, cyS + rS],
                  outline=(215, 215, 215, 255), width=max(1, int(1 * SS)))
        # 中心孔
        d.ellipse([cxS - innerS, cyS - innerS, cxS + innerS, cyS + innerS],
                  fill=(255, 255, 255, 255))
        d.ellipse([cxS - innerS, cyS - innerS, cxS + innerS, cyS + innerS],
                  outline=(237, 237, 237, 255), width=max(1, int(1 * SS)))
        # 白色分隔缝（普通块到 rS）
        for a0, a1, _c, _l in slices:
            if (a1 - a0) <= 0:
                continue
            rad = math.radians(a0)
            x1 = cxS + innerS * math.cos(rad); y1 = cyS - innerS * math.sin(rad)
            x2 = cxS + rS * math.cos(rad);    y2 = cyS - rS * math.sin(rad)
            d.line([(x1, y1), (x2, y2)], fill=(255, 255, 255, 255), width=max(1, int(2 * SS)))
        # 百分比：所有块都标（≥5% 环内，其余环外）；高亮后依旧可见
        angle = 90.0
        for i, (label, val) in enumerate(items):
            frac = val / total
            extent = frac * 360.0
            mid = math.radians(angle + extent / 2)
            on = App._text_on(slices[i][2])
            fill_rgb = (255, 255, 255) if on == "white" else (55, 55, 55)
            if frac >= 0.05:
                rr = (inner + r) / 2 * SS
                lx = cxS + rr * math.cos(mid); ly = cyS - rr * math.sin(mid)
            else:
                rr = (r + 12) * SS
                lx = cxS + rr * math.cos(mid); ly = cyS - rr * math.sin(mid)
                lx = max(4 * SS, min(pie_w * SS - 4 * SS, lx))
                ly = max(8 * SS, min(h * SS - 4 * SS, ly))
            d.text((lx, ly), f"{frac*100:.0f}%", fill=fill_rgb, font=font(8), anchor="mm")
            angle += extent
        # 中心总量（去掉“总计”字样，数字居中）
        d.text((cxS, cyS), f"{total}", fill=(68, 68, 68, 255),
               font=font(max(12, r * 0.20)), anchor="mm")
        # 3x → 1x 抗锯齿下采样（兼容新旧 Pillow 的 LANCZOS 常量名）
        try:
            _LANCZOS = Image.Resampling.LANCZOS
        except Exception:
            _LANCZOS = Image.LANCZOS
        small = img.resize((w, h), _LANCZOS)
        rgb = Image.new("RGB", (w, h), (255, 255, 255))
        rgb.paste(small, (0, 0), small)
        ph = ImageTk.PhotoImage(rgb)
        canvas._pie_base = ph   # 缓存非 hover 底图
        canvas.create_image(0, 0, image=ph, anchor="nw")
        if hover_idx is not None:
            # 首帧无缓存时的降级路径：渲染后立即叠加放大扇区
            App._draw_pie_slice_highlight(canvas, hover_idx)
            App._draw_pie_hover_pct(canvas, items, total, slices, hover_idx)
        App._draw_pie_legend(canvas, items, total, pie_w, w, h, color, color_by_key,
                             hover_idx)

    @staticmethod
    def _draw_pie_hover_pct(canvas, items, total, slices, idx):
        """hover 放大扇区后，在该扇区环带中点用 Tk 重画百分比，盖住底图旧文字。"""
        geo = getattr(canvas, "_geo", None)
        if geo is None or not (0 <= idx < len(items)):
            return
        cx, cy, r, inner = geo
        _label, val = items[idx]
        a0, a1, col, _l = slices[idx]
        frac = val / total
        mid = math.radians((a0 + a1) / 2)
        rr = (inner + r) / 2
        lx = cx + rr * math.cos(mid); ly = cy - rr * math.sin(mid)
        on = App._text_on(col)
        fill = "white" if on == "white" else "#374151"
        canvas.create_text(lx, ly, text=f"{frac*100:.0f}%", font=FONT_XS,
                           fill=fill, anchor="center")

    @staticmethod
    def _draw_pie_legend(canvas, items, total, pie_w, w, h, color, color_by_key, hover_idx):
        n = len(items)
        lx0 = pie_w + 16
        base = 22
        extra = int(base * 0.7)
        top_m, bot_m = 10, h - 6
        avail = bot_m - top_m
        total_base = n * base
        start = top_m + max(0.0, (avail - total_base) / 2.0)
        orig = [start + (i + 0.5) * base for i in range(n)]
        centers = list(orig)
        heights = [base] * n
        scales = [1.0] * n
        k = hover_idx
        if k is not None and 0 <= k < n:
            # 顶行只向下扩、底行只向上扩、中间行双向对称扩
            if k == 0:
                eu, ed = 0.0, float(extra)
            elif k == n - 1:
                eu, ed = float(extra), 0.0
            else:
                eu = ed = extra / 2.0
            heights[k] = base + int(eu + ed)
            scales[k] = heights[k] / base
            centers[k] = orig[k] + (ed - eu) / 2.0
            for i in range(n):
                if i == k:
                    continue
                centers[i] = orig[i] - eu if i < k else orig[i] + ed
        for i, (label, val) in enumerate(items):
            c = centers[i]
            sc = scales[i]
            col = App._slice_color(i, label, color, color_by_key)
            sw = 9 * sc                              # 颜色块随比例放大
            canvas.create_oval(lx0, c - sw / 2.0, lx0 + sw, c + sw / 2.0,
                               fill=col, outline="")
            fs = max(8, int(10 * sc))                # 悬停行字体更大
            txt_col = "#222222" if (k is not None and i == k) else "#444444"
            lbl = str(label)
            if len(lbl) > 22:
                lbl = lbl[:21] + "…"
            canvas.create_text(lx0 + sw + 8, c,
                               text=f"{lbl}   {val/total*100:.1f}%  ({val})",
                               font=("Microsoft YaHei", fs), fill=txt_col, anchor="w")

    @staticmethod
    def _ring_sector_polygon(cx, cy, r_in, r_out, a0, a1):
        """生成环形扇区(甜甜圈一块)的多边形点：外弧 a0->a1，再内弧 a1->a0。
        与 _draw_pie 中 create_arc 的角度约定一致（x=cx+R·cos, y=cy−R·sin）。"""
        pts = []
        sweep = a1 - a0
        steps = max(8, int(sweep / 1.2) + 1)   # 更高分辨率，放大时边缘不粗糙
        for k in range(steps + 1):
            a = math.radians(a0 + sweep * k / steps)
            pts.append(cx + r_out * math.cos(a))
            pts.append(cy - r_out * math.sin(a))
        for k in range(steps, -1, -1):
            a = math.radians(a0 + sweep * k / steps)
            pts.append(cx + r_in * math.cos(a))
            pts.append(cy - r_in * math.sin(a))
        return pts

    @staticmethod
    def _pie_hit_test(geo, slices, x, y):
        """返回鼠标 (x,y) 命中的扇区索引；不在环带内或空白返回 None。"""
        if geo is None or not slices:
            return None
        cx, cy, r, inner = geo
        dx, dy = x - cx, y - cy
        if math.hypot(dx, dy) < inner or math.hypot(dx, dy) > r:
            return None
        ang = math.degrees(math.atan2(-dy, dx))
        if ang < 0:
            ang += 360.0
        for i, (a0, a1, _c, _l) in enumerate(slices):
            if a0 <= ang < a1 or (a1 > 360.0 and (ang >= a0 or ang < a1 - 360.0)):
                return i
        return None

    @staticmethod
    def _draw_pie_slice_highlight(cv, idx):
        """悬停高亮：把该扇区略微放大(外缘外扩 6%)并描深色边。"""
        geo = getattr(cv, "_geo", None)
        slices = getattr(cv, "_slices", None)
        if geo is None or not slices or not (0 <= idx < len(slices)):
            return
        cx, cy, r, inner = geo
        a0, a1, col, _label = slices[idx]
        r2 = r * 1.06
        poly = App._ring_sector_polygon(cx, cy, inner, r2, a0, a1)
        cv.create_polygon(poly, fill=col, outline="#2b2b2b", width=2)
        # 重描内孔淡描边，盖掉高亮在内缘的描边，保持甜甜圈内圈干净
        cv.create_oval(cx - inner, cy - inner, cx + inner, cy + inner,
                       outline="#EDEDED", width=1)
        # 重描该扇区两条白缝(inner..r2)，接缝连续
        for a in (a0, a1):
            rad = math.radians(a)
            x1 = cx + inner * math.cos(rad); y1 = cy - inner * math.sin(rad)
            x2 = cx + r2 * math.cos(rad);   y2 = cy - r2 * math.sin(rad)
            cv.create_line(x1, y1, x2, y2, fill="white", width=2)

    def _on_pie_motion(self, event):
        cv = event.widget
        geo = getattr(cv, "_geo", None)
        slices = getattr(cv, "_slices", None)
        if geo is None or not slices:
            return
        idx = self._pie_hit_test(geo, slices, event.x, event.y)
        if idx == getattr(cv, "_hover_idx", None):
            return
        cv._hover_idx = idx
        # 重绘底色(纯 Tk，很快)再叠加高亮 + 图例挤开，避免残影
        key = getattr(cv, "_chart_key", None)
        if key is not None:
            data = self.chart_data.get(key)
            if data is not None:
                self._draw_pie(cv, data, key=key, hover_idx=idx)

    def _on_pie_leave(self, event):
        cv = event.widget
        if getattr(cv, "_hover_idx", None) is None:
            return
        cv._hover_idx = None
        key = getattr(cv, "_chart_key", None)
        if key is not None:
            data = self.chart_data.get(key)
            if data is not None:
                self._draw_pie(cv, data, key=key)

    # ------------------------------------------------------------------
    # 时间线渲染（算法优化）
    #
    # 关键思路：缩放/平移只改变「看全天哪一段」，不改变数据。因此把"整天的图"
    # 只渲染【一次】缓存成离屏图；缩放、拖拽、拉横拉条时只做 crop+resize 复用
    # 这张缓存图（O(1)，不再重算曲线、不再反复绘制大量线段）。这样即使 80 个 IP
    # 也能在交互时保持流畅。
    #
    # 超采样 SS=3：与之前「平滑版」一致，真正抗锯齿、曲线圆润；
    # 缓存架构下仅影响一次性重建与裁图缩放，不影响拖拽/缩放实时性。
    # ------------------------------------------------------------------
    def _draw_lines(self, canvas, ip_series, bucket_count, step_min):
        canvas.delete("all")
        self._clear_time_tip()
        self._time_full = []
        w = canvas.winfo_width()
        h = canvas.winfo_height()
        if not ip_series or w < 20 or h < 20:
            return
        nb = bucket_count if bucket_count > 1 else 2
        pad_l, pad_r, pad_t, pad_b = 46, 14, 18, 30
        plot_w = w - pad_l - pad_r
        plot_h = h - pad_t - pad_b

        # y 轴比例
        maxv = 1
        for _, counts in ip_series:
            m = max(counts)
            if m > maxv:
                maxv = m

        zoom = self.time_zoom
        window = 1440.0 / zoom
        t0 = self.time_offset
        x_of_min = lambda minutes: pad_l + plot_w * (minutes - t0) / window
        y_of = lambda v: pad_t + plot_h - (v / maxv) * plot_h

        # 全天折线（1x 全天空坐标）：悬停命中判定与裁剪都基于它实时算。
        full_polys = []
        for idx, (ip, counts) in enumerate(ip_series):
            color = PALETTE[idx % len(PALETTE)]
            full = []
            for bi in range(nb):
                c = counts[bi] if bi < len(counts) else 0
                x = pad_l + plot_w * (bi * step_min) / 1440.0
                y = pad_t + plot_h - (c / maxv) * plot_h
                full.append((x, y))
            if len(full) >= 3 and nb < 120:
                full = self._smooth_points(full, max(6, min(24, int(420 / nb))))
            full_polys.append((ip, color, full, counts))
        self._time_full = full_polys

        # 按总请求量分 Top-N（面积突出）与长尾（细线云）
        ranked = sorted(full_polys, key=lambda t: sum(t[3]), reverse=True)
        topn = ranked[:TIME_TOPN_AREA]
        tail = ranked[TIME_TOPN_AREA:]

        # —— 网格（曲线之下）——
        for v in self._nice_ticks(maxv):
            gy = y_of(v)
            canvas.create_line(pad_l, gy, pad_l + plot_w, gy,
                               fill="#F0F2F5", width=1, tags="ov")
        label_step = 3 if zoom <= 2 else 2
        h0 = max(0, int(math.ceil(t0 / 60.0)))
        h1 = min(24, int(math.floor((t0 + window) / 60.0)))
        for hh in range(h0, h1 + 1):
            gx = x_of_min(hh * 60)
            col = "#E8ECF1" if hh % label_step == 0 else "#F2F5F9"
            canvas.create_line(gx, pad_t, gx, pad_t + plot_h,
                               fill=col, width=1, tags="ov")

        # —— 长尾 IP：低透明细线（分布云）——
        for (ip, color, full, counts) in tail:
            view = self._view_poly(full, pad_l, plot_w, t0, window)
            if len(view) < 2:
                continue
            canvas.create_line(*self._flat(view), fill=self._lighten(color, 0.55),
                               width=1.0, capstyle="round", joinstyle="round",
                               tags="ov")

        # —— Top-N IP：半透明面积 + 平滑亮线 + 数据点 ——
        base = pad_t + plot_h
        for (ip, color, full, counts) in topn:
            view = self._view_poly(full, pad_l, plot_w, t0, window)
            if len(view) < 2:
                continue
            area = [view[0][0], base] + self._flat(view) + [view[-1][0], base]
            canvas.create_polygon(*area, fill=self._lighten(color, 0.82),
                                  outline="", tags="ov")
            canvas.create_line(*self._flat(view), fill=color, width=1.8,
                               capstyle="round", joinstyle="round", tags="ov")
            if nb <= 144:
                for bi in range(nb):
                    c = counts[bi] if bi < len(counts) else 0
                    if c <= 0:
                        continue
                    px = x_of_min(bi * step_min)
                    py = y_of(c)
                    if pad_l <= px <= pad_l + plot_w:
                        canvas.create_oval(px - 1.6, py - 1.6, px + 1.6, py + 1.6,
                                           fill=color, outline="white", width=0.8,
                                           tags="ov")

        # 轴线 + y 轴刻度文字
        canvas.create_line(pad_l, pad_t, pad_l, pad_t + plot_h,
                           fill=C_GRAY, width=1, tags="ov")
        canvas.create_line(pad_l, pad_t + plot_h, pad_l + plot_w, pad_t + plot_h,
                           fill=C_GRAY, width=1, tags="ov")
        for v in self._nice_ticks(maxv):
            canvas.create_text(pad_l - 5, y_of(v), text=str(int(round(v))),
                               font=FONT_XS, anchor="e", fill=C_GRAY, tags="ov")
        # x 轴时间刻度
        for hh in range(h0, h1 + 1):
            if hh % label_step != 0:
                continue
            gx = x_of_min(hh * 60)
            lbl = "24:00" if hh == 24 else f"{hh:02d}:00"
            canvas.create_text(gx, pad_t + plot_h + 9, text=lbl,
                               font=FONT_XS, anchor="n", fill=C_GRAY, tags="ov")

        self._time_geo = (pad_l, pad_t, plot_w, plot_h, maxv, t0, window)
        n_ip = len(ip_series)
        top_hint = f"（Top {TIME_TOPN_AREA} 以面积突出）" if n_ip > TIME_TOPN_AREA else ""
        canvas.create_text(pad_l, 4,
                           text=f"每条线 = 一个 IP（{step_min} 分钟聚合 · 视图 {int(window)} 分钟 / {zoom}x）"
                                f"  共显示 {n_ip} 个 IP{top_hint}",
                           font=FONT_XS, anchor="nw", fill=C_GRAY, tags="ov")

    @staticmethod
    def _flat(pts):
        out = []
        for (x, y) in pts:
            out.append(x)
            out.append(y)
        return out

    @staticmethod
    def _clip_polyline(pts, x0, x1):
        """将折线裁剪到 [x0, x1] 区间，保留与边界的交点（保证缩放窗口外不溢出）。"""
        out = []
        for i in range(len(pts) - 1):
            ax, ay = pts[i]
            bx, by = pts[i + 1]
            a_in = x0 <= ax <= x1
            b_in = x0 <= bx <= x1
            if a_in:
                out.append((ax, ay))
            if a_in != b_in:
                if abs(bx - ax) < 1e-12:
                    ty = ay
                else:
                    tx = x0 if (not a_in and ax < x0) or (a_in and bx < ax) else x1
                    t = (tx - ax) / (bx - ax)
                    ty = ay + t * (by - ay)
                out.append((tx, ty))
        if pts and x0 <= pts[-1][0] <= x1:
            out.append(pts[-1])
        return out

    def _view_poly(self, full, pad_l, plot_w, t0, window):
        """把全天(1x)坐标系的折线映射到当前缩放/平移视图。"""
        scale = 1440.0 / window
        shift = plot_w * t0 / window
        view = [(pad_l + (fx - pad_l) * scale - shift, fy) for (fx, fy) in full]
        return self._clip_polyline(view, pad_l, pad_l + plot_w)

    @staticmethod
    def _lighten(hex_color, amount):
        """把颜色向白色混合 amount（0..1），得到更浅的版本，用于面积填充。"""
        h = hex_color.lstrip("#")
        r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
        r = int(r + (255 - r) * amount)
        g = int(g + (255 - g) * amount)
        b = int(b + (255 - b) * amount)
        return f"#{r:02X}{g:02X}{b:02X}"

    def _nice_ticks(self, maxv):
        if maxv <= 0:
            return [0]
        raw = maxv / 4.0
        mag = 10 ** math.floor(math.log10(raw)) if raw > 0 else 1
        step = max(1, int(round(raw / mag) * mag))
        ticks = []
        v = 0
        while v <= maxv + 1e-9:
            ticks.append(v)
            v += step
        if abs(ticks[-1] - maxv) > 1e-6:
            ticks.append(int(maxv))
        return ticks

    @staticmethod
    def _smooth_points(pts, samples=4):
        """Catmull-Rom 样条插值，生成经过所有原始点的平滑折线。

        每段插值出的 y 被钳到该段两端点 y 的范围内，因此不会像裸
        Catmull-Rom 那样在 0-尖峰-0 处向下过冲到横轴下方，同时保留
        锐利平滑的视觉外观（不像保形样条那样把尖峰磨钝）。
        """
        if len(pts) < 3:
            return list(pts)
        ext = [pts[0]] + list(pts) + [pts[-1]]
        out = []
        for i in range(1, len(ext) - 2):
            p0, p1, p2, p3 = ext[i - 1], ext[i], ext[i + 1], ext[i + 2]
            lo = min(p1[1], p2[1])
            hi = max(p1[1], p2[1])
            for s in range(samples):
                t = s / samples
                t2, t3 = t * t, t * t * t
                x = 0.5 * ((2 * p1[0]) + (-p0[0] + p2[0]) * t
                          + (2 * p0[0] - 5 * p1[0] + 4 * p2[0] - p3[0]) * t2
                          + (-p0[0] + 3 * p1[0] - 3 * p2[0] + p3[0]) * t3)
                y = 0.5 * ((2 * p1[1]) + (-p0[1] + p2[1]) * t
                          + (2 * p0[1] - 5 * p1[1] + 4 * p2[1] - p3[1]) * t2
                          + (-p0[1] + 3 * p1[1] - 3 * p2[1] + p3[1]) * t3)
                if y < lo:
                    y = lo
                elif y > hi:
                    y = hi
                out.append((x, y))
        out.append(pts[-1])
        return out

    @staticmethod
    def _dist_to_polyline(px, py, poly):
        """点到折线的最短距离：逐线段投影，取最小值。"""
        best = None
        for i in range(len(poly) - 1):
            ax, ay = poly[i]
            bx, by = poly[i + 1]
            dx, dy = bx - ax, by - ay
            seg2 = dx * dx + dy * dy
            if seg2 == 0:
                t = 0.0
            else:
                t = ((px - ax) * dx + (py - ay) * dy) / seg2
                t = 0.0 if t < 0.0 else (1.0 if t > 1.0 else t)
            cx, cy = ax + t * dx, ay + t * dy
            d = math.hypot(px - cx, py - cy)
            if best is None or d < best:
                best = d
        return best if best is not None else float("inf")

    def _zoom(self, delta):
        nz = max(1, min(3, self.time_zoom + delta))
        if nz == self.time_zoom:
            return
        # 保持当前视图中心不动
        window_old = 1440.0 / self.time_zoom
        center = self.time_offset + window_old / 2
        self.time_zoom = nz
        window = 1440.0 / nz
        off = center - window / 2
        off = max(0.0, min(1440.0 - window, off))
        if nz == 1:
            off = 0.0
        self.time_offset = off
        self.time_zoom_var.set(f"{nz}x")
        self._req_time_redraw()


    def _on_time_press(self, event):
        self._drag = (event.x, self.time_offset)

    def _on_time_drag(self, event):
        if not getattr(self, "_time_geo", None) or self.time_zoom <= 1:
            return
        pad_l, pad_t, plot_w, plot_h, maxv, t0, window = self._time_geo
        if plot_w <= 0:
            return
        window = 1440.0 / self.time_zoom
        start_x, start_off = self._drag
        dmin = (start_x - event.x) / plot_w * window
        off = max(0.0, min(1440.0 - window, start_off + dmin))
        self.time_offset = off
        self._req_time_redraw()

    def _on_time_scroll(self, *args):
        """底部横向滚动条：把全天(1440 分钟)映射到 0..1，滑块位置=可见窗口起点。"""
        if not getattr(self, "_time_geo", None):
            return
        window = 1440.0 / self.time_zoom
        if args and args[0] == "moveto":
            frac = max(0.0, min(1.0, float(args[1])))
            off = frac * 1440.0
            off = max(0.0, min(1440.0 - window, off))
            if self.time_zoom <= 1:
                off = 0.0
            self.time_offset = off
            self._req_time_redraw()
        elif args and args[0] == "scroll":
            num = float(args[1])
            unit = args[2] if len(args) > 2 else "units"
            step = (window if unit == "pages" else window / 10.0) * num
            off = max(0.0, min(1440.0 - window, self.time_offset + step))
            self.time_offset = off
            self._req_time_redraw()

    def _update_scrollbar(self):
        hsb = getattr(self, "time_hsb", None)
        if hsb is None:
            return
        if self.time_zoom <= 1:
            hsb.set(0.0, 1.0)
            hsb.state(["disabled"])          # 已是全天，无需滚动
        else:
            window = 1440.0 / self.time_zoom
            first = self.time_offset / 1440.0
            last = (self.time_offset + window) / 1440.0
            hsb.set(first, last)
            hsb.state(["!disabled"])

    def _hover_lines(self):
        """把「全天折线」按当前 zoom/offset 实时映射到当前视图，供悬停命中判定。

        关键改动：直接读 self._time_full + 当前 time_zoom/time_offset 计算，
        不再依赖 _draw_lines 写入的 _time_view_ctx。

        原因：缩放/平移后 _draw_lines 走 ~30ms 节流才执行，若 hover 依赖它写入的
        上下文，放大瞬间（或连续缩放时）hover 用的还是旧的 1x 视图几何，与已经
        切到 3x 的显示图错位 → 鼠标贴着线也不出提示。改为实时计算后，无论重绘
        是否跑过，悬停几何永远与当前视图一致。
        """
        full = getattr(self, "_time_full", None)
        geo = getattr(self, "_time_geo", None)
        if full is None or geo is None:
            return []
        # 只借 _time_geo 里的画布内边距/绘图区宽度（只随画布尺寸变，不随缩放变）
        pad_l, pad_t, plot_w, plot_h, maxv, _g0, _gw = geo
        zoom = max(1, self.time_zoom)
        window = 1440.0 / zoom
        t0 = self.time_offset
        scale = 1440.0 / window
        shift = plot_w * t0 / window
        out = []
        for (ip, color, fp, counts) in full:
            view = [(pad_l + (fx - pad_l) * scale - shift, fy)
                    for (fx, fy) in fp]
            view = self._clip_polyline(view, pad_l, pad_l + plot_w)
            if len(view) < 2:
                continue
            out.append({"ip": ip, "color": color, "poly": view,
                        "counts": counts, "step_min": self.bucket_minutes,
                        "nb": self.bucket_count})
        return out

    def _on_time_hover(self, event):
        lines = self._hover_lines()
        if not lines or self._time_geo is None:
            return
        pad_l, pad_t, plot_w, plot_h, maxv, t0, window = self._time_geo
        x, y = event.x, event.y
        # 绘图区外（边距/留白）一律不提示
        if x < pad_l or x > pad_l + plot_w or y < pad_t or y > pad_t + plot_h:
            self._clear_time_tip()
            return
        # 在「实际绘制出来的曲线」上，找离光标最近的线（逐线段投影求最短距离）。
        # 只有鼠标真正贴近某条线（距离 ≤ HOVER_THRESHOLD）才弹出提示，
        # 空白处绝不出提示；重叠时自然选最近的线。
        best, best_d = None, None
        for ln in lines:
            poly = ln["poly"]
            if len(poly) < 2:
                continue
            d = self._dist_to_polyline(x, y, poly)
            if best_d is None or d < best_d:
                best_d, best = d, ln
        if best is None or best_d > HOVER_THRESHOLD:
            self._clear_time_tip()
            return
        # 时间戳取「光标所在 x 对应的时间」，计数按最近桶线性插值
        minutes = t0 + (x - pad_l) / plot_w * window
        minutes = max(0.0, min(1440.0, minutes))
        hh, mm = divmod(int(round(minutes)), 60)
        bi_f = minutes / best["step_min"]
        nb = best["nb"]
        bi0 = max(0, min(nb - 1, int(math.floor(bi_f))))
        bi1 = min(nb - 1, bi0 + 1)
        frac = bi_f - bi0
        c0 = best["counts"][bi0] if bi0 < len(best["counts"]) else 0
        c1 = best["counts"][bi1] if bi1 < len(best["counts"]) else 0
        cnt = int(round(c0 + (c1 - c0) * frac))
        self._draw_time_tip(x, y, f"{best['ip']}  ·  {hh:02d}:{mm:02d}  ·  {cnt} 次",
                            best["color"])

    def _on_ip_list_select(self, event=None):
        """选中 IP 后让列表框保持键盘焦点：Windows 原生 Listbox 在「有选中但失焦」
        时会把选中项画成点状下划线，保持焦点即可显示为实心高亮（无下划线）。"""
        try:
            self.time_ip_list.focus_set()
        except Exception:
            pass
        self._redraw_one("time")

    def _on_ip_list_click(self, event):
        """点列表项 -> 交给默认行为切换选择；点项之间的空白 -> 清空选择，
        并用 return 'break' 阻止 Tk 默认把最近项也选上。"""
        lb = event.widget
        try:
            idx = lb.nearest(event.y)
            bb = lb.bbox(idx)
        except Exception:
            return
        on_item = bb is not None and bb[1] <= event.y <= bb[1] + bb[3]
        if not on_item:
            try:
                lb.selection_clear(0, "end")
            except Exception:
                pass
            self._redraw_one("time")
            return "break"
        # 点在项上：让默认行为切换选择，选择完成后再重绘
        lb.after(0, lambda: self._redraw_one("time"))
        return None

    def _reset_ip_filter(self):
        """清空 IP 筛选，时间线显示全部 IP。"""
        try:
            self.time_ip_list.selection_clear(0, "end")
        except Exception:
            pass
        self._redraw_one("time")

    def _on_gran_change(self, event=None):
        """切换聚合粒度（1/5/15 分钟 / 1 小时），重新聚合并重绘时间线。"""
        if not self.records:
            return
        label = self.time_gran.get()
        step = GRAN_STEPS.get(label, 5)
        buckets = analyzer.per_ip_buckets(self.records, step)
        self.bucket_minutes = step
        self.bucket_count = 1440 // step
        ordered = sorted(buckets.items(), key=lambda kv: sum(kv[1]), reverse=True)
        self.time_ip_order = [ip for ip, _ in ordered]
        self.time_ip_series = {ip: counts for ip, counts in ordered}
        self.time_ip_list.delete(0, "end")
        for ip in self.time_ip_order:
            self.time_ip_list.insert("end", f"{ip}  ({sum(self.time_ip_series[ip])})")
        # 切换粒度：视图重置为全天、1x
        self.time_zoom = 1
        self.time_offset = 0.0
        if hasattr(self, "time_zoom_var"):
            self.time_zoom_var.set("1x")
        self._redraw_one("time")

    def _draw_time_tip(self, x, y, text, color):
        self._clear_time_tip()
        cv = self.canvas_time
        try:
            t = cv.create_text(x + 10, y - 10, text=text, font=FONT_XS,
                               anchor="w", tags="tiptip")
            bb = cv.bbox(t)
            if bb:
                cv.delete(t)
                cv.create_rectangle(bb[0] - 4, bb[1] - 3, bb[2] + 4, bb[3] + 3,
                                    fill="#FFFBE6", outline=color, width=1.5, tags="tiptip")
                cv.create_text(x + 10, y - 10, text=text, font=FONT_XS,
                               anchor="w", fill="#222", tags="tiptip")
        except Exception:
            pass

    def _clear_time_tip(self):
        try:
            self.canvas_time.delete("tiptip")
        except Exception:
            pass

    def _on_close(self):
        self._closing = True
        # 关闭内嵌 MCP 服务，释放端口
        try:
            if getattr(self, "_mcp_running", False):
                mcp_server.stop_http()
                self._mcp_running = False
        except Exception:
            pass
        try:
            self.root.destroy()
        except Exception:
            pass

    def run(self):
        self.root.mainloop()
        import sys
        sys.exit(0)


if __name__ == "__main__":
    # 冻结成 exe 时支持以「MCP 服务端」模式运行：把自身（exe）当作 MCP 进程拉起，
    # 让没有 Python 环境的机器也能被 AI 客户端通过 stdio 调用 LogAlyzer 能力。
    if getattr(sys, "frozen", False) and len(sys.argv) > 1 \
            and sys.argv[1] in ("--stdio", "--mcp-stdio"):
        # --windowed 打包后 sys.stdin/stdout 被置为 None；而作为 MCP 子进程被
        # 拉起时父进程会传入管道，这里重新把标准流接回继承的句柄，保证 stdio 通信。
        try:
            import msvcrt
            if sys.stdin is None:
                sys.stdin = os.fdopen(
                    msvcrt.open_osfhandle(msvcrt.get_osfhandle(0), os.O_RDONLY),
                    "rb")
            if sys.stdout is None:
                sys.stdout = os.fdopen(
                    msvcrt.open_osfhandle(msvcrt.get_osfhandle(1), os.O_WRONLY),
                    "wb")
            if sys.stderr is None:
                sys.stderr = os.fdopen(
                    msvcrt.open_osfhandle(msvcrt.get_osfhandle(2), os.O_WRONLY),
                    "wb")
        except Exception:
            pass
        import argparse as _argparse
        _p = _argparse.ArgumentParser()
        _p.add_argument("--stdio", action="store_true")
        _p.add_argument("--file", default=None)
        _ns, _ = _p.parse_known_args()
        if _ns.file:
            mcp_server._do_load(_ns.file)
        else:
            mcp_server._load_last_log()
        mcp_server.run_stdio()
        sys.exit(0)
    try:
        App().run()
    except Exception as exc:  # noqa: BLE001
        import traceback
        tb = traceback.format_exc()
        try:
            import tkinter as tk
            from tkinter import messagebox
            root = tk.Tk()
            root.withdraw()
            messagebox.showerror("LogAlyzer 启动失败", tb)
        except Exception:
            print(tb, file=__import__("sys").stderr)
        raise
