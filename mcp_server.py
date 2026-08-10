"""LogAlyzer MCP 服务端（纯标准库，零第三方依赖）。

两种运行形态：
  1) 内嵌实时（GUI 使用）：LogAlyzer GUI 在进程内启动本服务并注入实时数据 getter，
     使 AI 调用的每个 get_* 工具都直接读取 GUI「此刻」已分析好的全部内容 —— 真正实时、
     且涵盖整个工具的所有板块。导入日志后无需任何同步或重启。
  2) 独立常驻（CLI / AI 拉起）：`python mcp_server.py` 以 HTTP(streamable-http)
     常驻；`--stdio` 改为 stdio 传输（由 AI 进程拉起）；`--file` 指定预载日志。
     客户端连 http://127.0.0.1:12307/mcp 即可。

提供的工具（覆盖整个日志工具的内容）：
  - load_log        加载并分析一个日志文件（path 必填）
  - get_overview    概览：格式、总数、错误率、状态码分布、IP 分布与各自高峰、全局高峰、延迟、时间线峰值
  - get_status_codes 状态码分布
  - get_top_ips     Top IP（含各自高峰时刻）
  - get_top_paths   热点请求路径
  - get_raw_log     原版日志（文件原始行，可限定条数）
  - get_records     解析记录（支持 status/ip/level/method/path/search 过滤 + 分页）—— 读取全部内容的主入口
  - get_errors      错误 / 警告记录（含原始消息）
  - get_timeline    时间线（每桶请求数 / 错误数）
  - get_latency     响应时间 p50/p95/p99/最大值
  - get_levels      级别分布
  - get_system_log  Windows 事件日志（通道/级别/事件ID 筛选）

说明：所有数据均来自 analyzer / parsers / winlog 三个纯标准库模块。
"""
from __future__ import annotations

import argparse
import json
import math
import os
import queue
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import analyzer
import parsers
import winlog

SERVER_NAME = "logalyzer"
SERVER_VERSION = "1.0.0"
PROTOCOL_VERSION = "2024-11-05"

# 文件后端内存状态：当前已加载并分析好的日志
# （standalone / 外部 supervisor / AI 显式 load_log 时使用）
_FILE_STATE = {"path": None, "records": None, "meta": None, "res": None}

# 实时后端：GUI 内嵌服务时，由 GUI 注入一个 getter，直接读取 GUI 当前内存里的
# 日志分析结果 —— 这样 AI 调用任意工具看到的都是 GUI「此刻」的内容，真正实时、
# 且涵盖整个工具的全部板块，无需任何文件同步 / 推送 / 重启。
_LIVE_GETTER = None   # callable() -> (records, meta, res, path) | None

# 系统日志实时后端：GUI 内嵌服务时，由 GUI 注入一个 getter，直接读取 GUI
# 「系统日志」标签页已经加载好的 Windows 事件缓存（self.winlog_events），
# 与界面完全同步、秒回，且无需再 fork 外部命令（wevtutil）。
_LIVE_WINLOG_GETTER = None   # callable() -> list[event] | None

# 服务端查询缓存：wevtutil 较慢且易被 AI 客户端超时断连，缓存结果避免反复慢查。
_SYSLOG_CACHE = {}            # (channel, level, eventid) -> (events, ts)
_SYSLOG_CACHE_TTL = 90       # 秒


def attach_gui(getter):
    """GUI 内嵌服务时调用：注入实时数据 getter，使 MCP 直接读 GUI 当前状态。

    getter 返回值必须形如 (records, meta, res, path)；无日志时返回 None。
    """
    global _LIVE_GETTER
    _LIVE_GETTER = getter


def attach_gui_winlog(getter):
    """GUI 内嵌服务时调用：注入系统日志实时 getter。

    getter 返回 GUI 已加载的 Windows 事件列表（winlog.parse_one_event 结构），
    或 None。这样 AI 读到的系统日志与 GUI「系统日志」标签页完全同步、秒回。
    """
    global _LIVE_WINLOG_GETTER
    _LIVE_WINLOG_GETTER = getter

def _base_dir():
    """数据/资源目录：冻结成 exe 时取 exe 所在目录（持久、可写），
    开发态取脚本所在目录。所有持久化文件（.mcp_last_log 等）都放这里。"""
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


# 记录「最近一次 load_log 推送的日志路径」，使服务重启（含外部 supervisor 反复拉起）
# 后仍能自动加载用户当前日志，而不是停留在过时的 LOGANALYZER_FILE 预载。
LAST_LOG_PATH = os.path.join(_base_dir(), ".mcp_last_log")


def _save_last_log(path):
    if os.environ.get("LOGANALYZER_NO_PERSIST"):  # 自测等场景不污染 .mcp_last_log
        return
    try:
        with open(LAST_LOG_PATH, "w", encoding="utf-8") as fh:
            fh.write(path)
    except Exception:
        pass


def _load_last_log():
    """启动预载：优先用最近一次 GUI/CLI 推送的日志，其次才用 LOGANALYZER_FILE 环境变量。"""
    cand = None
    if os.path.isfile(LAST_LOG_PATH):
        try:
            p = open(LAST_LOG_PATH, encoding="utf-8").read().strip()
            if p and os.path.isfile(p):
                cand = p
        except Exception:
            pass
    if not cand:
        env_file = os.environ.get("LOGANALYZER_FILE")
        if env_file and os.path.isfile(env_file):
            cand = env_file
    if cand:
        ok, _ = _do_load(cand)
        return cand if ok else None
    return None


def _read_last_log_path():
    """仅读取 .mcp_last_log 中记录的路径（不加载），供懒同步使用。"""
    try:
        if os.path.isfile(LAST_LOG_PATH):
            p = open(LAST_LOG_PATH, encoding="utf-8").read().strip()
            if p:
                return p
    except Exception:
        pass
    return None


def _sync_from_last_log():
    """懒同步：若 .mcp_last_log 指向与当前缓存不同的文件，则重新加载。

    这是「AI 连上即能看到 GUI 当前日志」的根本保障——不依赖 HTTP 推送是否成功、
    不依赖服务由谁启动、也不依赖服务是否被外部重启：只要 GUI 导入日志时把路径写进了
    .mcp_last_log，服务在 AI 下一次调用任意 get_* 工具时就会自动装载最新日志。
    """
    lp = _read_last_log_path()
    if lp and lp != _FILE_STATE["path"] and os.path.isfile(lp):
        _do_load(lp)


def _iso(dt):
    """datetime -> ISO 字符串（无时区则本地时间，AI 可读即可）。"""
    try:
        return dt.isoformat() if dt else None
    except Exception:
        return None


def _record_to_obj(r):
    """把一条归一化记录转成给 AI 的结构化对象（只含存在的字段，省 token）。"""
    obj = {"line": r.get("line"), "level": r.get("level"), "source": r.get("source")}
    if r.get("ts"):
        obj["time"] = _iso(r["ts"])
    for k in ("ip", "method", "path", "status", "size", "referer",
              "agent", "proc", "host", "message", "raw"):
        v = r.get(k)
        if v is not None and v != "":
            obj[k] = v
    return obj


def _series_step(series):
    """推断时间线桶的秒粒度（用于告诉 AI 每个点的时间跨度）。"""
    if len(series) >= 2:
        try:
            delta = (series[1]["bucket"] - series[0]["bucket"]).total_seconds()
            if delta > 0:
                return int(delta)
        except Exception:
            pass
    return None


def _get_state(path=None):
    """统一数据入口：返回当前可分析的数据 dict（含 path/records/meta/res）或 (None, 错误)。

    - 给定 path：临时加载该文件到文件后端（ad-hoc 分析，不影响 GUI 实时状态）。
    - 未给 path：优先读 GUI 实时 getter（若存在且已加载，则真正实时、覆盖整个工具）；
      否则回退到文件后端（standalone / 外部 supervisor，启动时预载或懒同步 .mcp_last_log）。
    """
    if path:
        ok, err = _do_load(path)
        if not ok:
            return None, err
        return _FILE_STATE, None
    if _LIVE_GETTER is not None:
        try:
            snap = _LIVE_GETTER()
        except Exception:
            snap = None
        if snap and snap[1] and snap[0]:   # (records, meta, res, path) 且确有记录
            records, meta, res, p = snap
            return {"path": p, "records": records, "meta": meta, "res": res}, None
    # 回退：文件后端（含 .mcp_last_log 懒同步）
    _sync_from_last_log()
    if _FILE_STATE["res"] is None:
        return None, ("尚未加载日志。请在 GUI 中导入日志（内嵌服务会自动实时同步），"
                      "或调用 load_log 指定日志文件路径，"
                      "或在启动本服务时设置环境变量 LOGANALYZER_FILE。")
    return _FILE_STATE, None


def _ensure_loaded(path=None):
    """兼容旧工具的入口：返回 (state_dict, err)。"""
    return _get_state(path)


# ---------------------------------------------------------------------------
# 分析辅助：复刻 GUI 概览里「IP 各自高峰 / 全局高峰」的计算
# ---------------------------------------------------------------------------
def _fmt_bucket(b, step_min):
    m = b * step_min
    return f"{m // 60:02d}:{m % 60:02d}"


def _find_peaks(ip_buckets, step_min):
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
    return [(_fmt_bucket(b, step_min), c) for (b, c) in peaks[:5]]


def _build_overview(res, meta):
    step_min = res.get("bucket_minutes", 5)
    ip_buckets = res.get("ip_buckets", {})
    ip_total = sum(sum(v) for v in ip_buckets.values())
    out = {
        "formats": {parsers.format_label(k): v
                    for k, v in res["by_format"].items()},
        "total": res["total"],
        "errors": res["errors"],
        "warns": res["warns"],
        "error_rate": res["error_rate"],
        "levels": res["levels"],
        "latency": res["latency"],
        "status_codes": dict(sorted(res["status"].items())),
        "ip_distribution": [],
        "global_peaks": _find_peaks(ip_buckets, step_min),
        "top_paths": [{"path": p, "count": c}
                      for p, c in res["top_paths"][:8]],
        "top_procs": [{"proc": p, "count": c}
                      for p, c in res["top_procs"][:8]],
        "unparsed_lines": meta.get("unparsed_count", 0),
    }
    if ip_total:
        for ip, cnt in res["top_ips"][:10]:
            pct = round(cnt / ip_total * 100, 1)
            bk = ip_buckets.get(ip)
            if bk:
                peak_b = max(range(len(bk)), key=lambda b: bk[b])
                peak_str = f"{_fmt_bucket(peak_b, step_min)}（{bk[peak_b]} 次）"
            else:
                peak_str = "—（无时间）"
            out["ip_distribution"].append(
                {"ip": ip, "count": cnt, "pct": pct, "peak": peak_str})
    elif res["top_ips"]:
        out["ip_distribution_note"] = "有 IP 但缺少时间字段，无法定位各自高峰"
    else:
        out["ip_distribution_note"] = "无 IP 字段（常见于 Syslog 日志）"
    return out


def _build_top_ips(res):
    step_min = res.get("bucket_minutes", 5)
    ip_buckets = res.get("ip_buckets", {})
    ip_total = sum(sum(v) for v in ip_buckets.values()) or 1
    out = []
    for ip, cnt in res["top_ips"][:15]:
        pct = round(cnt / ip_total * 100, 1)
        bk = ip_buckets.get(ip)
        peak = "—"
        if bk:
            peak_b = max(range(len(bk)), key=lambda b: bk[b])
            peak = f"{_fmt_bucket(peak_b, step_min)}（{bk[peak_b]} 次）"
        out.append({"ip": ip, "count": cnt, "pct": pct, "peak": peak})
    return out


# ---------------------------------------------------------------------------
# 工具实现
# ---------------------------------------------------------------------------
def _ensure_loaded(path=None):
    """兼容旧工具的入口：返回 (state_dict, err)。统一走 _get_state。"""
    return _get_state(path)


def _do_load(path, max_lines=None):
    if not os.path.isfile(path):
        return False, f"文件不存在：{path}"
    try:
        records, meta = analyzer.ingest(path, max_lines)
    except Exception as ex:
        return False, f"读取/解析失败：{ex}"
    if not records:
        return False, (f"未解析出任何记录（{meta['unparsed_count']} 行均无法识别格式）。"
                       f"请确认这是 Nginx/Apache 访问日志或 Syslog。")
    _FILE_STATE["path"] = path
    _FILE_STATE["records"] = records
    _FILE_STATE["meta"] = meta
    _FILE_STATE["res"] = analyzer.analyze(records)
    _save_last_log(path)
    return True, None


def tool_load_log(args):
    path = (args or {}).get("path")
    if not path:
        return _err("缺少必填参数 path（日志文件绝对路径）。")
    max_lines = (args or {}).get("max_lines")
    ok, err = _do_load(path, max_lines)
    if not ok:
        return _err(err)
    res, meta = _FILE_STATE["res"], _FILE_STATE["meta"]
    ts_list = [r["ts"] for r in _FILE_STATE["records"] if r.get("ts")]
    if ts_list:
        trange = f"{ts_list[0]} ~ {ts_list[-1]}"
    else:
        trange = "无时间戳"
    summary = (f"已加载并分析：{path}\n"
               f"总行数 {meta['total_lines']}，解析 {meta['parsed_lines']} 条记录"
               f"（{meta['unparsed_count']} 行未识别）。\n"
               f"时间范围：{trange}\n"
               f"错误率：{res['error_rate']*100:.1f}%（{res['errors']} 错误 / "
               f"{res['warns']} 警告）")
    return _ok(summary)


def tool_get_overview(args):
    st, err = _ensure_loaded((args or {}).get("path"))
    if err:
        return _err(err)
    ov = _build_overview(st["res"], st["meta"])
    # 暴露「服务器当前加载的是哪个文件、多少条」便于核对（避免连上却看不到预期日志）
    ov["source_file"] = st.get("path")
    ov["record_count"] = len(st["records"])
    ov["live"] = _LIVE_GETTER is not None
    ov["latency"] = st["res"].get("latency")
    series = st["res"].get("series") or []
    ov["timeline_points"] = len(series)
    if series:
        peak = max(series, key=lambda b: b["total"])
        ov["timeline_peak"] = {"time": _iso(peak["bucket"]),
                               "total": peak["total"], "errors": peak["errors"]}
    ov["html"] = build_overview_html(ov)
    return _ok_json(ov)


def tool_get_status_codes(args):
    st, err = _ensure_loaded((args or {}).get("path"))
    if err:
        return _err(err)
    codes = dict(sorted(st["res"]["status"].items()))
    items = [(c, n) for c, n in codes.items()]
    color_of = lambda code, v: "#E24B4A" if int(code) >= 500 else (
        "#BA7517" if int(code) >= 400 else "#639922")
    html = build_bar_html(items, width=600, height=320, orientation="vertical",
                          color_of=color_of, title="状态码分布（绿=2xx 蓝? 黄=4xx 红=5xx）")
    return _ok_json({"total": st["res"]["total"], "status_codes": codes, "html": html})


def tool_get_top_ips(args):
    st, err = _ensure_loaded((args or {}).get("path"))
    if err:
        return _err(err)
    top = _build_top_ips(st["res"])
    items = [(d["ip"], d["count"]) for d in top]
    html = build_bar_html(items, width=680, height=340, orientation="horizontal",
                          color_of=lambda ip, v: "#378ADD", title="Top IP（横向，按访问量）")
    return _ok_json({"top_ips": top, "html": html})


def tool_get_raw_log(args):
    args = args or {}
    st, err = _ensure_loaded(args.get("path"))
    if err:
        return _err(err)
    path = st.get("path")
    if not path:
        return _err("尚未加载日志，且无 path 参数；请先 load_log 或传入 path。")
    limit = int(args.get("limit", 50))
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            lines = [next(fh).rstrip("\n") for _ in range(limit)]
    except Exception as ex:
        return _err(f"读取原版日志失败：{ex}")
    return _ok_json({"path": path, "limit": limit, "lines": lines})


def tool_get_timeline(args):
    st, err = _ensure_loaded((args or {}).get("path"))
    if err:
        return _err(err)
    series = st["res"].get("series") or []
    out = {
        "bucket_count": len(series),
        "step_seconds": _series_step(series),
        "series": [{"time": _iso(b["bucket"]), "total": b["total"],
                    "errors": b["errors"]} for b in series],
    }
    if series:
        totals = [b["total"] for b in series]
        errors = [b["errors"] for b in series]
        step = max(1, _series_step(series) // 60)  # 秒→分钟
        out["html"] = build_timeline_html(
            [("总请求", totals), ("错误", errors)], bucket_count=len(series),
            width=900, height=320,
            title=f"时间线（每桶约 {step} 分钟 · 蓝=总请求 红=错误）")
    return _ok_json(out)


def tool_get_latency(args):
    st, err = _ensure_loaded((args or {}).get("path"))
    if err:
        return _err(err)
    lat = st["res"].get("latency")
    if not lat:
        return _ok_json({"available": False,
                         "note": "本日志无响应时间字段（req_time），无法计算延迟。"})
    return _ok_json({"available": True, **lat})


def tool_get_levels(args):
    st, err = _ensure_loaded((args or {}).get("path"))
    if err:
        return _err(err)
    desc = {"error": "错误", "warn": "警告", "info": "信息",
            "debug": "调试", "unknown": "未知"}
    levels = st["res"].get("levels", {})
    return _ok_json({
        "levels": [{"level": k, "label": desc.get(k, k), "count": v}
                   for k, v in levels.items()],
    })


def tool_get_top_paths(args):
    st, err = _ensure_loaded((args or {}).get("path"))
    if err:
        return _err(err)
    return _ok_json({
        "top_paths": [{"path": p, "count": c}
                      for p, c in st["res"].get("top_paths", [])[:15]],
    })


def tool_get_records(args):
    """读取（并筛选 / 分页）整个日志工具的解析记录 —— AI 获取「全部内容」的主入口。

    支持按 status / ip / level / method / path(子串) / search(全文) 过滤，
    配合 limit + offset 分页；返回 total_matched 便于 AI 知道整体规模。
    """
    args = args or {}
    st, err = _ensure_loaded(args.get("path"))
    if err:
        return _err(err)
    records = st["records"]

    status = args.get("status")
    if status is not None:
        status = str(status)
    ip = (args.get("ip") or "").strip() or None
    level = (args.get("level") or "").strip().lower() or None
    method = (args.get("method") or "").strip().upper() or None
    path_match = (args.get("path") or "").strip().lower() or None
    search = (args.get("search") or "").strip().lower() or None

    def match(r):
        if status is not None and str(r.get("status")) != status:
            return False
        if ip and r.get("ip") != ip:
            return False
        if level and (r.get("level") or "").lower() != level:
            return False
        if method and (r.get("method") or "").upper() != method:
            return False
        if path_match and path_match not in (r.get("path") or "").lower():
            return False
        if search:
            hay = " ".join(str(r.get(k, "")) for k in (
                "line", "raw", "message", "ip", "method", "path", "status",
                "referer", "agent", "proc", "host", "level")).lower()
            if search not in hay:
                return False
        return True

    filtered = [r for r in records if match(r)]
    total = len(filtered)
    try:
        limit = int(args.get("limit", 100))
    except (TypeError, ValueError):
        limit = 100
    try:
        offset = int(args.get("offset", 0))
    except (TypeError, ValueError):
        offset = 0
    limit = max(1, min(limit, 500))
    page = filtered[offset:offset + limit]
    return _ok_json({
        "total": total,
        "returned": len(page),
        "offset": offset,
        "limit": limit,
        "filters": {"status": status, "ip": ip, "level": level,
                    "method": method, "path": path_match, "search": search},
        "records": [_record_to_obj(r) for r in page],
    })


def tool_get_errors(args):
    """读取错误 / 警告记录（含原始 message），便于 AI 直接定位异常。"""
    args = args or {}
    st, err = _ensure_loaded(args.get("path"))
    if err:
        return _err(err)
    level = (args.get("level") or "all").strip().lower()
    recs = [r for r in st["records"]
            if (r.get("level") in ("error", "warn"))]
    if level in ("error", "warn"):
        recs = [r for r in recs if r.get("level") == level]
    try:
        limit = int(args.get("limit", 50))
    except (TypeError, ValueError):
        limit = 50
    limit = max(1, min(limit, 500))
    page = recs[:limit]
    return _ok_json({
        "level": level,
        "total": len(recs),
        "returned": len(page),
        "records": [_record_to_obj(r) for r in page],
    })


def _filter_winlog(events, channel, level_num, eventid):
    """按通道 / 级别 / 事件 ID 在 Python 侧筛选 GUI 缓存的事件。"""
    out = []
    for e in events:
        if channel and e.get("channel") and e["channel"] != channel:
            continue
        if level_num and str(e.get("level", "")) != str(level_num):
            continue
        if eventid and str(e.get("eventid", "")) != str(eventid):
            continue
        out.append(e)
    return out


def _slim_winlog(events):
    """精简字段，避免把整段原始 XML 全塞进返回（节省 token）。"""
    return [{
        "time": e.get("time"), "level": e.get("level"),
        "level_label": winlog.WIN_LEVELS.get(e.get("level", ""), ""),
        "channel": e.get("channel"),
        "provider": e.get("provider"), "eventid": e.get("eventid"),
        "computer": e.get("computer"), "message": e.get("message"),
        "data": e.get("data"),
    } for e in events]


# ---------------------------------------------------------------------------
# HTML / SVG 图表生成（纯标准库，零第三方依赖）
# ---------------------------------------------------------------------------
# 这些函数把分析结果渲染成「自包含 HTML（内联 SVG）」，供两类场景复用：
#   1) GUI 时间线：app.py 把 HTML 交给系统 Edge 无头截图成 PNG，再显示进 Tkinter
#      Canvas —— 重活交给浏览器 GPU，Tk 端只显示一张静态图，彻底解决 Canvas 直绘卡顿。
#   2) MCP：get_timeline / get_status_codes / get_top_ips / get_overview 在返回
#      JSON（保底、所有客户端可读）的同时附带 html 字段，支持的客户端可直接渲染成图。

PALETTE = ["#3498DB", "#FF6B6B", "#FFD93D", "#6BCB77",
           "#9B5DE5", "#00BBF9", "#F15BB5", "#FB5607",
           "#00F5D4", "#FF99C8", "#80ED99", "#FFB703"]
MAX_TIMELINE_LINES = 80


def _escape(s):
    return (str(s).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


def _wrap_html(svg):
    return ("<!doctype html><html><head><meta charset='utf-8'></head>"
            "<body style='margin:0;padding:0;background:#ffffff'>" +
            svg + "</body></html>")


def _lighten(hex_color, amount):
    """颜色向白色混合 amount(0..1)，得到更浅版本，用于面积填充。"""
    h = hex_color.lstrip("#")
    if len(h) < 6:
        h = h + "0" * (6 - len(h))
    r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    r = int(r + (255 - r) * amount)
    g = int(g + (255 - g) * amount)
    b = int(b + (255 - b) * amount)
    return f"#{r:02X}{g:02X}{b:02X}"


def _smooth_points(pts, samples=4):
    """Catmull-Rom 样条插值（钳 y 到两端点范围，避免过冲到横轴下），与 GUI 一致。"""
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
            out.append((x, min(hi, max(lo, y))))
    out.append(pts[-1])
    return out


def _clip_polyline(pts, x0, x1):
    """把折线裁剪到 [x0, x1] 区间，保留边界交点。"""
    out = []
    for i in range(len(pts) - 1):
        ax, ay = pts[i]
        bx, by = pts[i + 1]
        a_in = x0 <= ax <= x1
        b_in = x0 <= bx <= x1
        if a_in:
            out.append(pts[i])
        if a_in != b_in and (bx - ax) != 0:
            if not a_in:
                t = (x0 - ax) / (bx - ax)
                out.append((x0, ay + (by - ay) * t))
            else:
                t = (x1 - ax) / (bx - ax)
                out.append((x1, ay + (by - ay) * t))
    return out


def build_timeline_html(series, bucket_count, zoom=1, offset=0.0,
                        width=940, height=360, title=""):
    """多 IP / 多序列折线时间线，渲染成自包含 HTML。

    series: list of (label, counts_list)，counts_list 长度 = bucket_count。
    zoom/offset: 视图窗口（offset 单位分钟，window = 1440/zoom），用于 GUI 的缩放/平移。
    返回的 HTML 既能被 Edge 无头截图，也能被支持 HTML 的 MCP 客户端直接渲染。
    """
    pad_l, pad_r, pad_t, pad_b = 46, 14, 18, 30
    w, h = int(width), int(height)
    plot_w = max(1, w - pad_l - pad_r)
    plot_h = max(1, h - pad_t - pad_b)
    nb = max(2, int(bucket_count))
    base_y = pad_t + plot_h
    maxv = 1
    for _, counts in series:
        for c in counts:
            if c > maxv:
                maxv = c
    window = 1440.0 / max(1, zoom)
    t0 = float(offset)
    f0 = t0 / 1440.0
    f1 = (t0 + window) / 1440.0
    span = max(1e-9, f1 - f0)

    def x_view(bi):
        return pad_l + plot_w * ((bi / (nb - 1)) - f0) / span

    def y_of(v):
        return pad_t + plot_h - (v / maxv) * plot_h

    svg = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" '
           f'viewBox="0 0 {w} {h}" font-family="Segoe UI, Microsoft YaHei, sans-serif">',
           f'<rect width="{w}" height="{h}" fill="#ffffff"/>',
           f'<line x1="{pad_l}" y1="{pad_t}" x2="{pad_l}" y2="{base_y}" stroke="#888780"/>',
           f'<line x1="{pad_l}" y1="{base_y}" x2="{pad_l + plot_w}" y2="{base_y}" stroke="#888780"/>',
           f'<text x="{pad_l - 5}" y="{pad_t + 4}" text-anchor="end" fill="#888780" font-size="9">{maxv}</text>',
           f'<text x="{pad_l - 5}" y="{base_y + 3}" text-anchor="end" fill="#888780" font-size="9">0</text>']

    label_step = 3 if zoom <= 2 else 2
    h0 = max(0, int(math.ceil(t0 / 60.0)))
    h1 = min(24, int(math.floor((t0 + window) / 60.0)))
    for hh in range(h0, h1 + 1):
        gf = (hh * 60) / 1440.0
        if gf < f0 or gf > f1:
            continue
        gx = pad_l + plot_w * ((gf - f0) / span)
        col = "#ECECEC" if hh % label_step == 0 else "#F6F6F6"
        svg.append(f'<line x1="{gx:.1f}" y1="{pad_t}" x2="{gx:.1f}" y2="{base_y}" stroke="{col}"/>')
        if hh % label_step == 0:
            lbl = "24:00" if hh == 24 else f"{hh:02d}:00"
            svg.append(f'<text x="{gx:.1f}" y="{base_y + 11}" text-anchor="middle" '
                       f'fill="#888780" font-size="9">{lbl}</text>')

    for idx, (label, counts) in enumerate(series[:MAX_TIMELINE_LINES]):
        color = PALETTE[idx % len(PALETTE)]
        pts = [(x_view(bi), y_of(counts[bi] if bi < len(counts) else 0))
               for bi in range(nb)]
        if len(pts) >= 3 and nb < 120:
            pts = _smooth_points(pts, max(6, min(24, int(420 / nb))))
        clipped = _clip_polyline(pts, pad_l, pad_l + plot_w)
        if len(clipped) < 2:
            continue
        poly = " ".join(f"{x:.1f},{y:.1f}" for x, y in clipped)
        area = poly + f" {clipped[-1][0]:.1f},{base_y:.1f} {clipped[0][0]:.1f},{base_y:.1f}"
        svg.append(f'<polygon points="{area}" fill="{_lighten(color, 0.82)}" stroke="none"/>')
        svg.append(f'<polyline points="{poly}" fill="none" stroke="{color}" '
                   f'stroke-width="1.6" stroke-linejoin="round" stroke-linecap="round"/>')

    if title:
        svg.append(f'<text x="{pad_l}" y="12" fill="#888780" font-size="9">{_escape(title)}</text>')
    svg.append("</svg>")
    return _wrap_html("".join(svg))


def build_bar_html(items, width=560, height=300, orientation="vertical",
                   color_of=None, title="", ymax=None):
    """通用柱状图。items: list of (label, value)。orientation: vertical/horizontal。"""
    pad_l, pad_r, pad_t, pad_b = 52, 12, 18, 46
    w, h = int(width), int(height)
    plot_w = max(1, w - pad_l - pad_r)
    plot_h = max(1, h - pad_t - pad_b)
    n = max(1, len(items))
    maxv = float(ymax) if ymax else 1.0
    for _, v in items:
        if v > maxv:
            maxv = float(v)
    base_y = pad_t + plot_h
    svg = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" '
           f'viewBox="0 0 {w} {h}" font-family="Segoe UI, Microsoft YaHei, sans-serif">',
           f'<rect width="{w}" height="{h}" fill="#ffffff"/>',
           f'<line x1="{pad_l}" y1="{base_y}" x2="{pad_l + plot_w}" y2="{base_y}" stroke="#888780"/>',
           f'<line x1="{pad_l}" y1="{pad_t}" x2="{pad_l}" y2="{base_y}" stroke="#888780"/>',
           f'<text x="{pad_l - 5}" y="{pad_t + 4}" text-anchor="end" fill="#888780" font-size="9">{int(maxv)}</text>',
           f'<text x="{pad_l - 5}" y="{base_y + 3}" text-anchor="end" fill="#888780" font-size="9">0</text>']
    if orientation == "vertical":
        bw = plot_w / n
        for i, (label, v) in enumerate(items):
            x = pad_l + i * bw
            bh = (float(v) / maxv) * plot_h
            col = color_of(label, v) if color_of else "#378ADD"
            svg.append(f'<rect x="{x + 2:.1f}" y="{base_y - bh:.1f}" width="{bw - 4:.1f}" '
                       f'height="{bh:.1f}" fill="{col}"/>')
            svg.append(f'<text x="{x + bw / 2:.1f}" y="{base_y + 11}" text-anchor="middle" '
                       f'font-size="8" fill="#555">{_escape(label)}</text>')
            svg.append(f'<text x="{x + bw / 2:.1f}" y="{base_y - bh - 2:.1f}" text-anchor="middle" '
                       f'font-size="8" fill="#555">{v}</text>')
    else:
        bh = plot_h / n
        for i, (label, v) in enumerate(items):
            y = pad_t + i * bh
            bw_ = (float(v) / maxv) * plot_w
            col = color_of(label, v) if color_of else "#378ADD"
            svg.append(f'<rect x="{pad_l:.1f}" y="{y + 2:.1f}" width="{bw_:.1f}" '
                       f'height="{bh - 4:.1f}" fill="{col}"/>')
            svg.append(f'<text x="{pad_l - 5:.1f}" y="{y + bh / 2 + 3:.1f}" text-anchor="end" '
                       f'font-size="9" fill="#555">{_escape(label)}</text>')
            svg.append(f'<text x="{pad_l + bw_ + 4:.1f}" y="{y + bh / 2 + 3:.1f}" '
                       f'text-anchor="start" font-size="9" fill="#555">{v}</text>')
    if title:
        svg.append(f'<text x="{pad_l}" y="12" fill="#888780" font-size="9">{_escape(title)}</text>')
    svg.append("</svg>")
    return _wrap_html("".join(svg))


def build_overview_html(ov):
    """概览卡片（自包含 HTML），供 MCP 客户端直接渲染。"""
    rows = []
    fmt = ov.get("by_format") or {}
    if fmt:
        rows.append(("日志格式", "、".join(f"{k} ×{v}" for k, v in fmt.items())))
    rows.append(("总记录数", str(ov.get("total", "-"))))
    rows.append(("错误率", f"{ov.get('error_rate', 0) * 100:.1f}%"))
    lat = ov.get("latency")
    if lat:
        rows.append(("延迟 p50/p95/p99",
                     f"{lat.get('p50', 0):.3f} / {lat.get('p95', 0):.3f} / {lat.get('p99', 0):.3f} 秒"))
    st = ov.get("status_codes") or {}
    if st:
        top = sorted(st.items(), key=lambda kv: kv[1], reverse=True)[:5]
        rows.append(("主要状态码", "、".join(f"{c}:{n}" for c, n in top)))
    tr = "".join(
        f'<tr><td style="color:#888;padding:2px 10px 2px 0;white-space:nowrap">'
        f'{_escape(k)}</td><td style="font-weight:600">{_escape(v)}</td></tr>'
        for k, v in rows)
    html = (f'<div style="font-family:Segoe UI,Microsoft YaHei,sans-serif;'
            f'background:#fff;color:#222;padding:12px 14px;border:1px solid #eee;'
            f'border-radius:8px;display:inline-block">'
            f'<div style="font-size:13px;font-weight:700;margin-bottom:6px">'
            f'日志分析概览</div>'
            f'<table style="font-size:12px;border-collapse:collapse">{tr}</table></div>')
    return html


def tool_get_system_log(args):
    args = args or {}
    channel = args.get("channel") or "System"
    try:
        max_n = int(args.get("max", 200))
    except (TypeError, ValueError):
        max_n = 200
    max_n = max(1, min(2000, max_n))
    level = args.get("level") or "全部"
    level_num = winlog.WIN_LEVEL_FILTER.get(level, None)
    eventid = (args.get("eventid") or "").strip()

    # 1) 优先读 GUI 实时缓存（内嵌服务时）：与界面同步、秒回、不依赖外部命令。
    #    若缓存中筛选后为空，则落到 wevtutil 去查真正的目标通道（更稳妥）。
    if _LIVE_WINLOG_GETTER is not None:
        try:
            cached = _LIVE_WINLOG_GETTER()
        except Exception:
            cached = None
        if cached:
            evs = _filter_winlog(cached, channel, level_num, eventid)
            if evs:
                evs = evs[:max_n]
                slim = _slim_winlog(evs)
                return _ok_json({"channel": channel, "source": "gui",
                                 "count": len(slim), "events": slim})

    # 2) 回退：直接查询本机（standalone / GUI 尚未加载 / 缓存筛选为空）。
    #    结果缓存 90s，避免 AI 反复调用时反复慢查导致客户端超时断连。
    cache_key = (channel, level, eventid)
    now = time.time()
    hit = _SYSLOG_CACHE.get(cache_key)
    if hit and (now - hit[1]) < _SYSLOG_CACHE_TTL:
        evs = hit[0]
    else:
        xml_text, error = winlog.query_events(channel, max_n, level_num, eventid)
        if error:
            return _err(error)
        evs = winlog.parse_wevtutil_xml(xml_text)
        _SYSLOG_CACHE[cache_key] = (evs[:max_n], now)
    evs = evs[:max_n]
    slim = _slim_winlog(evs)
    return _ok_json({"channel": channel, "source": "wevtutil",
                     "count": len(slim), "events": slim})


TOOLS = [
    {
        "name": "load_log",
        "description": "加载并分析一个日志文件，供后续 get_* 工具读取各板块结果。"
                       "支持的格式：Nginx/Apache 访问日志、Syslog(RFC3164/5424)。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "日志文件绝对路径"},
                "max_lines": {"type": "integer",
                              "description": "可选，最多分析的行数（用于大文件抽样）"},
            },
            "required": ["path"],
        },
    },
    {
        "name": "get_overview",
        "description": "概览板块：日志格式、总记录数、错误率、状态码分布、"
                       "IP 分布（含各自高峰时刻）、全局高峰时间、Top 路径/进程。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string",
                         "description": "可选，未加载时临时指定日志路径并分析"},
            },
        },
    },
    {
        "name": "get_status_codes",
        "description": "状态码分布板块：各 HTTP 状态码及其出现次数。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "可选，临时指定日志路径"},
            },
        },
    },
    {
        "name": "get_top_ips",
        "description": "Top IP 板块：访问量最高的 IP、占比及其各自高峰时刻。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "可选，临时指定日志路径"},
            },
        },
    },
    {
        "name": "get_raw_log",
        "description": "原版日志板块：返回日志文件的原始文本行（默认前 50 行）。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "可选，日志路径（默认用已加载文件）"},
                "limit": {"type": "integer", "description": "返回行数，默认 50"},
            },
        },
    },
    {
        "name": "get_records",
        "description": "读取整个日志工具的解析记录（AI 获取全部内容的主入口）。"
                       "支持按 status/ip/level/method/path(子串)/search(全文) 过滤，"
                       "配合 limit+offset 分页；返回 total_matched 表示整体规模。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "status": {"type": "integer", "description": "按 HTTP 状态码过滤，如 500"},
                "ip": {"type": "string", "description": "按来源 IP 过滤"},
                "level": {"type": "string", "description": "按级别过滤：error/warn/info/debug"},
                "method": {"type": "string", "description": "按请求方法过滤，如 GET/POST"},
                "path": {"type": "string", "description": "按请求路径子串过滤"},
                "search": {"type": "string", "description": "全文关键字（匹配行/消息/IP/UA 等）"},
                "limit": {"type": "integer", "description": "返回条数，默认 100，最大 500"},
                "offset": {"type": "integer", "description": "分页偏移，默认 0"},
            },
        },
    },
    {
        "name": "get_errors",
        "description": "错误 / 警告板块：列出 level 为 error 或 warn 的记录及其原始消息，"
                       "便于 AI 直接定位异常。level 可指定 error / warn / all（默认 all）。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "可选，临时指定日志路径"},
                "level": {"type": "string", "description": "error / warn / all，默认 all"},
                "limit": {"type": "integer", "description": "返回条数，默认 50，最大 500"},
            },
        },
    },
    {
        "name": "get_timeline",
        "description": "时间线板块：按时间桶聚合的「每桶总请求数 / 错误数」，"
                       "用于观察流量与错误随时间的走势（含桶粒度秒数）。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "可选，临时指定日志路径"},
            },
        },
    },
    {
        "name": "get_latency",
        "description": "延迟板块：请求响应时间的 p50/p95/p99/最大值（仅当日志含 req_time 字段）。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "可选，临时指定日志路径"},
            },
        },
    },
    {
        "name": "get_levels",
        "description": "级别分布板块：error/warn/info/debug 等各级别的数量。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "可选，临时指定日志路径"},
            },
        },
    },
    {
        "name": "get_top_paths",
        "description": "热点路径板块：被访问最多的请求路径及其次数。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "可选，临时指定日志路径"},
            },
        },
    },
    {
        "name": "get_system_log",
        "description": "系统日志板块：读取本机 Windows 事件日志。"
                       "可按通道/级别/事件ID 筛选；非 Windows 会返回友好错误。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "channel": {"type": "string", "description": "事件通道，默认 System"},
                "max": {"type": "integer", "description": "最多条数，默认 200"},
                "level": {"type": "string",
                          "description": "级别：全部/关键/错误/警告/信息/详细"},
                "eventid": {"type": "string", "description": "可选，按事件 ID 筛选"},
            },
        },
    },
]

_TOOL_IMPL = {
    "load_log": tool_load_log,
    "get_overview": tool_get_overview,
    "get_status_codes": tool_get_status_codes,
    "get_top_ips": tool_get_top_ips,
    "get_raw_log": tool_get_raw_log,
    "get_records": tool_get_records,
    "get_errors": tool_get_errors,
    "get_timeline": tool_get_timeline,
    "get_latency": tool_get_latency,
    "get_levels": tool_get_levels,
    "get_top_paths": tool_get_top_paths,
    "get_system_log": tool_get_system_log,
}


# ---------------------------------------------------------------------------
# MCP 协议（stdio / JSON-RPC 2.0）
# ---------------------------------------------------------------------------
def _ok(text):
    return {"content": [{"type": "text", "text": text}], "isError": False}


def _ok_json(obj):
    return _ok(json.dumps(obj, ensure_ascii=False, indent=2))


def _err(text):
    return {"content": [{"type": "text", "text": text}], "isError": True}


def _send(obj):
    data = json.dumps(obj, ensure_ascii=False).encode("utf-8") + b"\n"
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()


def _handle(msg):
    method = msg.get("method")
    msg_id = msg.get("id")
    params = msg.get("params") or {}

    if method == "initialize":
        resp = {
            "protocolVersion": params.get("protocolVersion", PROTOCOL_VERSION),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
        }
        return {"jsonrpc": "2.0", "id": msg_id, "result": resp}

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        name = params.get("name")
        impl = _TOOL_IMPL.get(name)
        if impl is None:
            result = _err(f"未知工具：{name}")
        else:
            try:
                result = impl(params.get("arguments"))
            except Exception as ex:  # 工具内部异常不能让服务崩
                result = _err(f"工具执行异常：{ex}")
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"resources": []}}

    if method == "resources/read":
        return {"jsonrpc": "2.0", "id": msg_id,
                "error": {"code": -32601, "message": "no resources"}}

    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"prompts": []}}

    # 通知类（无 id）或未知方法：不回复
    if msg_id is None:
        return None
    return {"jsonrpc": "2.0", "id": msg_id,
            "error": {"code": -32601, "message": f"方法未实现：{method}"}}


def main():
    # 启动预载：优先最近推送的日志，其次 LOGANALYZER_FILE 环境变量
    _load_last_log()
    run_stdio()


# ---------------------------------------------------------------------------
# HTTP（streamable-http）传输：纯标准库 http.server 实现 MCP streamable HTTP
# 客户端配置示例（Claude Code / WorkBuddy）：
#   { "mcpServers": { "logalyzer": { "type": "streamable-http",
#       "url": "http://127.0.0.1:12307/mcp" } } }
# 默认启动：python mcp_server.py（即 HTTP 模式）[--host 0.0.0.0] [--port 12307]
# stdio 模式：python mcp_server.py --stdio
# 注意：HTTP 模式下服务是常驻进程，需先启动本服务，客户端再连 URL。
# ---------------------------------------------------------------------------
SESSIONS = {}                       # session_id -> {}（单用户，共享 _STATE）
_SESSIONS_LOCK = threading.Lock()
HTTP_DEFAULT_PORT = 12307

# SSE 实时推送：已连接的客户端各自持有一个队列；GUI 重新分析后调用 notify_update()
# 把更新通知广播出去，客户端（如 Claude Code）据此重新读取「此刻」的全部内容。
_SSE_CLIENTS = []
_SSE_LOCK = threading.Lock()
_HTTP_SERVER = None


def notify_update():
    """GUI 重新导入/分析日志后调用：向所有连着的 SSE 客户端广播「数据已更新」。"""
    payload = {"jsonrpc": "2.0", "method": "notifications/logalyzer/updated",
               "params": {"source": "gui", "hint": "call get_* tools for fresh data"}}
    with _SSE_LOCK:
        dead = []
        for q in _SSE_CLIENTS:
            try:
                q.put_nowait(payload)
            except Exception:
                dead.append(q)
        for q in dead:
            _SSE_CLIENTS.remove(q)


class _MCPRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"   # 支持 keep-alive（SSE 需要）

    # ---- 公共辅助 ----
    def _cors(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers",
                         "Content-Type, Mcp-Session-Id, Accept")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")

    def _send_json(self, obj, status=200, extra=None):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self._cors()
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_sse(self, items, status=200, extra=None):
        """按 MCP streamable-http 规范，用 SSE 帧回包（Claude Code 等客户端要求）。"""
        blocks = []
        for it in items:
            blocks.append("event: message")
            blocks.append("data: " + json.dumps(it, ensure_ascii=False))
            blocks.append("")           # 空行结束一个事件
        body = ("\n".join(blocks)).encode("utf-8") + b"\n"
        self.send_response(status)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Content-Length", str(len(body)))
        self._cors()
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _respond(self, resp, use_sse):
        """统一出口：把单条/批量响应按 SSE 或 JSON 写回，并抽取会话 ID。"""
        extra = {}
        items = resp if isinstance(resp, list) else [resp]
        for it in items:
            if isinstance(it, dict) and "_session" in it:
                extra["Mcp-Session-Id"] = it.pop("_session")
        if use_sse:
            self._send_sse(items, 200, extra)
        else:
            self._send_json(items[0] if not isinstance(resp, list) else items,
                            extra=extra)

    def _path_ok(self):
        return self.path.split("?")[0].rstrip("/") in ("/mcp", "")

    def handle_one_request(self):
        # 客户端（AI）在 keep-alive / SSE 流上超时断开时，基类会在读取请求行处
        # 抛 ConnectionResetError 并打一整屏 traceback；这里静默关闭即可，
        # 不影响其他连接，也不污染 stderr。
        try:
            super().handle_one_request()
        except (ConnectionResetError, BrokenPipeError,
                ConnectionAbortedError, OSError):
            self.close_connection = True

    # ---- 方法 ----
    def do_OPTIONS(self):
        if not self._path_ok():
            self.send_error(404)
            return
        self.send_response(204)
        self._cors()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        if not self._path_ok():
            self.send_error(404)
            return
        try:
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(length) if length else b"{}"
            msg = json.loads(raw or b"{}")
        except Exception:
            self._send_json(
                {"jsonrpc": "2.0", "id": None,
                 "error": {"code": -32700, "message": "Parse error"}},
                status=400)
            return

        sid = self.headers.get("Mcp-Session-Id")
        accept = self.headers.get("Accept", "")
        use_sse = "text/event-stream" in accept

        if isinstance(msg, list):   # 批量请求
            items = []
            for m in msg:
                r = _dispatch_http(m, sid)
                if r is not None:
                    items.append(r)
            if not items:
                self.send_response(202)
                self._cors()
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self._respond(items, use_sse)
            return

        resp = _dispatch_http(msg, sid)
        if resp is None:            # 通知类（无响应）
            self.send_response(202)
            self._cors()
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self._respond(resp, use_sse)

    def do_GET(self):
        """服务端→客户端 SSE 流：建立后持续保活，并在 GUI 数据更新时实时推送通知。"""
        if not self._path_ok():
            self.send_error(404)
            return
        sid = self.headers.get("Mcp-Session-Id")
        if not sid or sid not in SESSIONS:
            self._send_json(
                {"jsonrpc": "2.0", "id": None,
                 "error": {"code": -32000, "message": "未知或缺失的会话 ID"}},
                status=400)
            return
        q = queue.Queue()
        with _SSE_LOCK:
            _SSE_CLIENTS.append(q)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self._cors()
        self.end_headers()
        try:
            self.wfile.write(b": connected\n\n")   # 立即证明流已建立
            self.wfile.flush()
            while True:
                try:
                    item = q.get(timeout=15)
                    block = ("event: message\ndata: "
                             + json.dumps(item, ensure_ascii=False) + "\n\n")
                    self.wfile.write(block.encode("utf-8"))
                    self.wfile.flush()
                except queue.Empty:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            with _SSE_LOCK:
                if q in _SSE_CLIENTS:
                    _SSE_CLIENTS.remove(q)

    def do_DELETE(self):
        if not self._path_ok():
            self.send_error(404)
            return
        sid = self.headers.get("Mcp-Session-Id")
        with _SESSIONS_LOCK:
            SESSIONS.pop(sid, None)
        self.send_response(200)
        self._cors()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):   # 静默（诊断走 stderr 即可）
        pass


def _dispatch_http(msg, sid=None):
    """处理单条 JSON-RPC 消息，返回响应 dict（含 _session 标记）或 None（通知）。"""
    if not isinstance(msg, dict):
        return None
    method = msg.get("method")
    if method == "initialize":
        nsid = secrets.token_hex(16)
        with _SESSIONS_LOCK:
            SESSIONS[nsid] = {}
        out = _handle(msg)
        if out is not None:
            out["_session"] = nsid
        return out
    if msg.get("id") is None:          # 通知类，不需会话校验
        return None
    if not sid or sid not in SESSIONS:
        return {"jsonrpc": "2.0", "id": msg.get("id"),
                "error": {"code": -32000, "message": "无效或缺失的会话 ID"}}
    return _handle(msg)


def run_http(host, port):
    """CLI 常驻模式：阻塞运行 HTTP 服务（标准库进程入口用）。"""
    server = ThreadingHTTPServer((host, port), _MCPRequestHandler)
    global _HTTP_SERVER
    _HTTP_SERVER = server
    sys.stderr.write(
        f"[logalyzer MCP] streamable-http 监听于 http://{host}:{port}/mcp "
        f"（Ctrl+C 停止）\n")
    sys.stderr.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()


def run_http_in_thread(host, port):
    """GUI 内嵌模式：在后台线程启动 HTTP 服务，立即返回（不阻塞 GUI 主线程）。

    返回 True 表示成功绑定并已在运行；端口被占用（如已有其他 logalyzer MCP 进程）
    时返回 False，调用方应提示用户先停止占用进程。
    """
    global _HTTP_SERVER
    if _HTTP_SERVER is not None:
        return True
    try:
        server = ThreadingHTTPServer((host, port), _MCPRequestHandler)
    except OSError as ex:
        sys.stderr.write(f"[logalyzer MCP] 无法绑定 {host}:{port}：{ex}\n")
        sys.stderr.flush()
        return False
    _HTTP_SERVER = server
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    sys.stderr.write(
        f"[logalyzer MCP] 内嵌 streamable-http 监听于 http://{host}:{port}/mcp\n")
    sys.stderr.flush()
    return True


def stop_http():
    """停止内嵌（或 CLI）HTTP 服务，释放端口。"""
    global _HTTP_SERVER
    srv = _HTTP_SERVER
    _HTTP_SERVER = None
    if srv is None:
        return
    try:
        srv.shutdown()
        srv.server_close()
    except Exception:
        pass


def run_stdio():
    for line in sys.stdin.buffer:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(msg, dict):
            continue
        out = _handle(msg)
        if out is not None:
            _send(out)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="LogAlyzer MCP 服务端")
    parser.add_argument("--stdio", action="store_true",
                        help="使用 stdio 传输（默认 HTTP streamable-http 常驻进程）")
    parser.add_argument("--host", default="127.0.0.1",
                        help="HTTP 绑定地址，默认 127.0.0.1（跨网络用 0.0.0.0）")
    parser.add_argument("--port", type=int, default=HTTP_DEFAULT_PORT,
                        help=f"HTTP 端口，默认 {HTTP_DEFAULT_PORT}")
    parser.add_argument("--file", default=None,
                        help="预载并分析的日志文件（仅 HTTP 常驻模式；覆盖 LOGANALYZER_FILE）")
    args = parser.parse_args()

    # 启动预载：优先 --file / 最近推送的日志 / LOGANALYZER_FILE 环境变量
    if args.file:
        _do_load(args.file)
    else:
        _load_last_log()

    if args.stdio:
        run_stdio()
    else:
        run_http(args.host, args.port)
