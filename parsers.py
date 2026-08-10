"""Log format parsers: auto-detect and normalize log lines into unified records.

Supported formats:
  - Nginx / Apache access logs (CLF, Combined, custom with request_time)
  - Syslog RFC 3164 (traditional) and RFC 5424

Every parsed record is a dict with a stable schema so the analyzer and UI
never need to know which raw format produced it.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta

# 无时区偏移的时间戳（如 syslog、无 %z 的 access 日志）按本机时区解析，
# 保证 ts 始终是 aware datetime，且 hour/minute 与日志墙钟一致（时间线才对得上）。
DEFAULT_TZ = datetime.now().astimezone().tzinfo

# --- Access log: [vhost] client_ip [-] [-] [time] "request" status bytes "ref" "agent" [req_time]
# client_ip may be an X-Forwarded-For list (we keep the first hop);
# vhost (%v) is optional; extra trailing fields are tolerated.
ACCESS_RE = re.compile(
    r'^(?:(?P<vhost>[A-Za-z][\w.:-]*)\s+)?'
    r'(?P<ip>[0-9A-Fa-f.:]+(?:,\s*[0-9A-Fa-f.:]+)*)\s+'
    r'(?P<ident>\S+)\s+(?P<auth>\S+)\s+'
    r'\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<request>[^"]*)"\s+'
    r'(?P<status>\d{3}|-)\s+(?P<bytes>\d+|-)'
    r'(?:\s+"(?P<referer>[^"]*)")?'
    r'(?:\s+"(?P<agent>[^"]*)")?'
    r'(?:\s+(?P<req_time>[\d.]+))?'
    r'\s*'
)

# --- Syslog RFC 3164: Mon DD HH:MM:SS host proc[pid]: message
SYSLOG3164_RE = re.compile(
    r'^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+'
    r'(?P<time>\d{2}:\d{2}:\d{2})\s+'
    r'(?P<host>\S+)\s+'
    r'(?P<proc>[\w.\-/]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$'
)

# --- Syslog RFC 5424: <pri>1 ts host app procid msgid [struct] msg
SYSLOG5424_RE = re.compile(
    r'^<(?P<pri>\d+)>1\s+'
    r'(?P<ts>\S+)\s+(?P<host>\S+)\s+(?P<app>\S+)\s+'
    r'(?P<proc>\S+)\s+(?P<msgid>\S+)\s+'
    r'(?P<struct>-|\[[^\]]*\])\s*(?P<msg>.*)$'
)

ACCESS_TIME_FMT = "%d/%b/%Y:%H:%M:%S %z"
SYSLOG_TIME_FMT = "%b %d %H:%M:%S"


def _parse_access_time(raw: str):
    # Apache %t 可带时区偏移（如 [...:36 -0700]）；保留原始时区，不转 UTC，
    # 这样时间线显示的时刻与日志墙钟一致。
    for fmt in (ACCESS_TIME_FMT, "%d/%b/%Y:%H:%M:%S.%f %z"):
        try:
            return datetime.strptime(raw, fmt)
        except ValueError:
            continue
    # 无偏移：按本机时区（DEFAULT_TZ）解析，hour/minute 仍与日志一致。
    for fmt in ("%d/%b/%Y:%H:%M:%S", "%d/%b/%Y:%H:%M:%S.%f"):
        try:
            return datetime.strptime(raw, fmt).replace(tzinfo=DEFAULT_TZ)
        except ValueError:
            continue
    return None


def _parse_syslog3164_time(month: str, day: str, t: str):
    try:
        year = datetime.now().year
        return datetime.strptime(
            f"{month} {day} {t} {year}", "%b %d %H:%M:%S %Y"
        ).replace(tzinfo=DEFAULT_TZ)
    except ValueError:
        return None


def _parse_iso(ts: str):
    try:
        s = ts.replace("Z", "+00:00")
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=DEFAULT_TZ)
        return dt  # 保留原始时区，不强制转 UTC
    except ValueError:
        return None


def _severity_from_pri(pri: int) -> str:
    sev = pri % 8  # RFC 5424: priority = facility*8 + severity
    return {0: "error", 1: "error", 2: "error", 3: "error",
            4: "warn", 5: "info", 6: "info", 7: "debug"}.get(sev, "info")


def _infer_text_level(text: str) -> str:
    low = text.lower()
    if any(k in low for k in ("error", "fail", "critical", "crit", "panic", "fatal")):
        return "error"
    if "warn" in low:
        return "warn"
    if "debug" in low:
        return "debug"
    return "info"


def parse_line(line: str, line_no: int = 0) -> dict | None:
    """Parse a single log line. Returns a normalized record or None if no
    known format matched."""
    raw = line.rstrip("\n")
    if not raw.strip():
        return None

    m = ACCESS_RE.match(raw)
    if m:
        request = m.group("request") or ""
        parts = request.split()
        method = parts[0] if len(parts) >= 1 else None
        path = parts[1] if len(parts) >= 2 else None
        proto = parts[2] if len(parts) >= 3 else None
        status_raw = m.group("status")
        status = int(status_raw) if status_raw and status_raw != "-" else None
        bytes_raw = m.group("bytes")
        nbytes = int(bytes_raw) if bytes_raw and bytes_raw != "-" else None
        req_time = m.group("req_time")
        xff = m.group("ip") or ""
        client = xff.split(",")[0].strip() if xff else None
        vhost = m.group("vhost")
        rec = {
            "line_no": line_no,
            "source": "access",
            "ts": _parse_access_time(m.group("time")),
            "ts_raw": m.group("time"),
            "ip": client,
            "xff": xff if "," in xff else None,
            "method": method,
            "path": path,
            "proto": proto,
            "status": status,
            "bytes": nbytes,
            "req_time": float(req_time) if req_time else None,
            "referer": m.group("referer"),
            "agent": m.group("agent"),
            "host": vhost,
            "proc": None,
            "pid": None,
            "message": request,
            "raw": raw,
        }
        if status is not None:
            rec["level"] = "error" if status >= 500 else ("warn" if status >= 400 else "info")
        else:
            rec["level"] = "info"
        return rec

    m = SYSLOG5424_RE.match(raw)
    if m:
        pri = int(m.group("pri"))
        return {
            "line_no": line_no,
            "source": "syslog5424",
            "ts": _parse_iso(m.group("ts")),
            "ts_raw": m.group("ts"),
            "ip": None,
            "method": None,
            "path": None,
            "proto": None,
            "status": None,
            "bytes": None,
            "req_time": None,
            "referer": None,
            "agent": None,
            "host": m.group("host"),
            "proc": m.group("proc") if m.group("proc") != "-" else None,
            "pid": None,
            "message": m.group("msg"),
            "level": _severity_from_pri(pri),
            "raw": raw,
        }

    m = SYSLOG3164_RE.match(raw)
    if m:
        return {
            "line_no": line_no,
            "source": "syslog3164",
            "ts": _parse_syslog3164_time(m.group("month"), m.group("day"), m.group("time")),
            "ts_raw": f"{m.group('month')} {m.group('day')} {m.group('time')}",
            "ip": None,
            "method": None,
            "path": None,
            "proto": None,
            "status": None,
            "bytes": None,
            "req_time": None,
            "referer": None,
            "agent": None,
            "host": m.group("host"),
            "proc": m.group("proc"),
            "pid": int(m.group("pid")) if m.group("pid") else None,
            "message": m.group("msg"),
            "level": _infer_text_level(m.group("msg")),
            "raw": raw,
        }

    return None


def format_label(source: str) -> str:
    return {
        "access": "Web 访问日志 (Nginx/Apache)",
        "syslog3164": "Syslog RFC 3164",
        "syslog5424": "Syslog RFC 5424",
    }.get(source, source)
