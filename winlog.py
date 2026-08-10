"""Windows 事件日志读取（纯标准库，无 tkinter 依赖）。

把 app.py 里与 GUI 无关的 Windows 事件日志逻辑抽到这里，便于无界面的
场景复用（例如 MCP server、命令行工具）。wevtutil 优先，PowerShell
Get-WinEvent 回退；输出按 BOM 稳健解码，避免中文乱码。
"""
from __future__ import annotations

import re
import subprocess
import sys
import xml.etree.ElementTree as ET

# 在 Windows 上隐藏子进程（wevtutil / powershell）的控制台窗口，
# 否则 --windowed 打包的 exe 每次查询系统日志都会弹出黑框一闪而过。
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

# 级别数字 -> 中文标签（与事件 XML 的 System/Level 对应）
WIN_LEVELS = {"1": "关键", "2": "错误", "3": "警告", "4": "信息", "5": "详细"}
# 级别筛选下拉 -> XPath 的 Level 值（None = 全部）
WIN_LEVEL_FILTER = {"全部": None, "关键": "1", "错误": "2", "警告": "3",
                    "信息": "4", "详细": "5"}
# 常见 Windows 日志通道；枚举（wevtutil el）失败时的回退清单
DEFAULT_WIN_CHANNELS = ["System", "Application", "Security", "Setup",
                        "ForwardedEvents"]


def decode_win_bytes(b):
    """稳健解码 Windows 子进程输出，避免中文乱码。

    wevtutil 在管道中默认输出 **UTF-16LE（带 BOM）**；PowerShell 回退多为
    UTF-8；个别旧系统可能用 GBK。按 BOM 优先、再试 utf-8 / gbk 的顺序解码。
    直接写死 utf-8 会把 UTF-16LE 的中文双字节当成 utf-8 解，产生乱码。
    """
    if not b:
        return ""
    if b[:2] == b"\xff\xfe":
        return b.decode("utf-16", errors="replace")
    if b[:3] == b"\xef\xbb\xbf":
        return b.decode("utf-8-sig", errors="replace")
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        pass
    try:
        return b.decode("gbk")
    except UnicodeDecodeError:
        return b.decode("utf-8", "replace")


def build_win_query(level_num, eventid):
    """拼接 Windows 事件 XPath 筛选：级别 + 事件 ID（AND）。空串表示不过滤。"""
    conds = []
    if level_num:
        conds.append(f"Level={level_num}")
    if eventid:
        conds.append(f"EventID={eventid}")
    if not conds:
        return ""
    return "*[System[(" + " and ".join(conds) + ")]]"


def fmt_winlog_error(err, channel):
    e = (err or "").lower()
    if "access is denied" in e or "拒绝访问" in e:
        return f"无法访问日志「{channel}」，可能需要以管理员身份运行本程序。"
    if "was not found" in e or "找不到" in e or "no matching" in e:
        return f"未找到日志通道「{channel}」。"
    if "no events" in e or "没有任何事件" in e or "no event" in e:
        return (f"「{channel}」中没有匹配的记录"
                f"（可能该事件 ID 不在本通道，或近期未产生；可换通道或放宽筛选）。")
    if "timeout" in e:
        return "查询超时（日志过大），请减小条数或加上级别筛选后重试。"
    return f"读取「{channel}」失败：{(err or '未知错误')[:160]}"


def list_winlog_channels():
    """返回本机可用的事件日志通道列表（已去重、常见通道优先）。"""
    std = list(DEFAULT_WIN_CHANNELS)
    if sys.platform != "win32":
        return std
    try:
        raw = subprocess.run(["wevtutil", "el"], capture_output=True,
                             timeout=20, creationflags=CREATE_NO_WINDOW).stdout
        out = decode_win_bytes(raw)
        extra = [l.strip() for l in out.splitlines() if l.strip()]
    except Exception:
        extra = []
    seen, ordered = set(), []
    for c in std + extra:
        if c and c not in seen:
            seen.add(c)
            ordered.append(c)
    return ordered


def query_events(channel, max_n, level_num, eventid=""):
    """返回 (xml_text, error)。优先 wevtutil，缺失时回退 PowerShell Get-WinEvent。"""
    query = build_win_query(level_num, eventid)
    # 1) wevtutil（Vista / Server 2008 起所有 Windows 自带）
    try:
        cmd = ["wevtutil", "qe", channel, f"/c:{max_n}", "/rd:true",
               "/f:renderedxml"]
        if query:
            cmd.append(f"/q:{query}")
        # 注意：不能用 text=True + encoding="utf-8"，wevtutil 管道输出是
        # UTF-16LE（带 BOM），须先拿原始字节再按 BOM 稳健解码
        r = subprocess.run(cmd, capture_output=True, timeout=30,
                            creationflags=CREATE_NO_WINDOW)
        if r.returncode == 0:
            return decode_win_bytes(r.stdout), None
        err = decode_win_bytes(r.stderr).strip()
        # renderedxml 不支持的极旧系统 -> 退回原始 XML（无渲染消息）
        if "renderedxml" in err.lower() or "unrecognized" in err.lower():
            cmd2 = ["wevtutil", "qe", channel, f"/c:{max_n}", "/rd:true",
                    "/f:xml"]
            if query:
                cmd2.append(f"/q:{query}")
            r2 = subprocess.run(cmd2, capture_output=True, timeout=30,
                                creationflags=CREATE_NO_WINDOW)
            if r2.returncode == 0:
                return decode_win_bytes(r2.stdout), None
            err = decode_win_bytes(r2.stderr).strip()
        if err:
            return None, fmt_winlog_error(err, channel)
        return None, fmt_winlog_error("wevtutil 返回非零结果。", channel)
    except FileNotFoundError:
        pass  # 回退 PowerShell
    except subprocess.TimeoutExpired:
        return None, "查询超时（日志过大），请减小条数或加上级别筛选后重试。"
    except Exception as ex:
        return None, f"调用 wevtutil 失败：{ex}"

    # 2) PowerShell 回退（Get-WinEvent，输出与 wevtutil 同构的 XML）
    try:
        # 强制 PowerShell 以 UTF-8 输出，避免中文事件消息乱码
        ps = ("$OutputEncoding = [System.Text.Encoding]::UTF8; "
              "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
              f"Get-WinEvent -LogName '{channel}' -MaxEvents {max_n}")
        if query:
            ps += f" -FilterXPath '{query}'"
        ps += " | ForEach-Object { $_.ToXml() }"
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive",
                            "-Command", ps], capture_output=True, timeout=40,
                            creationflags=CREATE_NO_WINDOW)
        if r.returncode == 0:
            return decode_win_bytes(r.stdout), None
        return None, fmt_winlog_error(decode_win_bytes(r.stderr).strip(), channel)
    except subprocess.TimeoutExpired:
        return None, "查询超时（日志过大），请减小条数或加上级别筛选后重试。"
    except Exception as ex:
        return None, f"无法读取系统日志（wevtutil 与 PowerShell 均不可用）：{ex}"


def _xe(elem, local):
    if elem is None:
        return None
    for ch in elem:
        if isinstance(ch.tag, str) and ch.tag.split("}")[-1] == local:
            return ch
    return None


def _xe_all(elem, local):
    out = []
    if elem is None:
        return out
    for ch in elem:
        if isinstance(ch.tag, str) and ch.tag.split("}")[-1] == local:
            out.append(ch)
    return out


def parse_wevtutil_xml(xml_text):
    if not xml_text or not xml_text.strip():
        return []
    # wevtutil/PowerShell 输出可能带 <?xml ...?> 声明（PowerShell 的 ToXml()
    # 每个事件都带一份）。声明必须移除，否则包进 <Events> 后会报
    # “声明不在实体开头” 而解析失败。
    clean = re.sub(r"<\?xml\b[^>]*\?>", "", xml_text)
    wrapped = "<Events>" + clean + "</Events>"
    root = ET.fromstring(wrapped)
    out = []
    for e in root.iter():
        if isinstance(e.tag, str) and e.tag.split("}")[-1] == "Event":
            try:
                out.append(parse_one_event(e))
            except Exception:
                continue
    return out


def parse_one_event(e):
    sys_el = _xe(e, "System")
    provider = _xe(sys_el, "Provider")
    provider_name = provider.get("Name") if provider is not None else ""
    eventid_el = _xe(sys_el, "EventID")
    eventid = (eventid_el.text if eventid_el is not None else "") or ""
    level_el = _xe(sys_el, "Level")
    level = (level_el.text if level_el is not None else "") or ""
    time_el = _xe(sys_el, "TimeCreated")
    time = time_el.get("SystemTime") if time_el is not None else ""
    computer_el = _xe(sys_el, "Computer")
    computer = (computer_el.text if computer_el is not None else "") or ""
    channel_el = _xe(sys_el, "Channel")
    channel = (channel_el.text if channel_el is not None else "") or ""
    # 渲染后的可读消息（renderedxml 才有）
    msg = ""
    ri = _xe(e, "RenderingInfo")
    if ri is not None:
        m = _xe(ri, "Message")
        if m is not None:
            msg = (m.text or "").strip()
    # 事件数据
    data = []
    ed = _xe(e, "EventData")
    if ed is not None:
        for d in _xe_all(ed, "Data"):
            data.append((d.get("Name") or "", d.text or ""))
    if not data:
        ud = _xe(e, "UserData")
        if ud is not None:
            for d in _xe_all(ud, "Data"):
                data.append((d.get("Name") or "", d.text or ""))
    return {
        "time": time, "level": level, "provider": provider_name,
        "eventid": eventid, "computer": computer, "channel": channel,
        "message": msg, "data": data,
        "xml": ET.tostring(e, encoding="unicode"),
    }
