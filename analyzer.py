"""Analysis engine: turns normalized records into the metrics a log analysis
tool should surface. Pure standard library, no third-party dependencies."""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import timedelta

from parsers import parse_line


def percentile(data, p):
    if not data:
        return None
    s = sorted(data)
    if len(s) == 1:
        return s[0]
    k = (len(s) - 1) * (p / 100.0)
    f = int(k)
    c = min(f + 1, len(s) - 1)
    if f == c:
        return s[f]
    return s[f] + (s[c] - s[f]) * (k - f)


def time_series(records):
    pts = [(r["ts"], r["level"] == "error") for r in records if r.get("ts")]
    if not pts:
        return []
    pts.sort(key=lambda x: x[0])
    span = (pts[-1][0] - pts[0][0]).total_seconds()
    step = 60 if span <= 3 * 3600 else (15 * 60 if span <= 3 * 86400 else 3600)
    buckets = defaultdict(lambda: [0, 0])  # total, errors
    t0 = pts[0][0]
    for ts, is_err in pts:
        idx = int((ts - t0).total_seconds() // step)
        b = t0 + timedelta(seconds=idx * step)
        buckets[b][0] += 1
        if is_err:
            buckets[b][1] += 1
    return [{"bucket": b, "total": v[0], "errors": v[1]} for b, v in sorted(buckets.items())]


def per_ip_buckets(records, step_min=5):
    """Return {ip: [count per minute-bucket of a 24h day]}.

    Buckets are positioned by time-of-day: (hour*60 + minute) // step_min, so a
    full day spans 1440 // step_min buckets. Cross-day logs merge onto the same
    24h axis (hour-of-day). Finer step_min => finer timeline.
    """
    nb = 1440 // step_min
    out = defaultdict(lambda: [0] * nb)
    for r in records:
        ip = r.get("ip")
        ts = r.get("ts")
        if ip and ts:
            idx = (ts.hour * 60 + ts.minute) // step_min
            out[ip][idx] += 1
    return {ip: counts for ip, counts in out.items()}


def analyze(records):
    total = len(records)
    by_format = Counter(r["source"] for r in records)
    level_counter = Counter(r["level"] for r in records)

    status_counter = Counter()
    for r in records:
        if r.get("status") is not None:
            status_counter[r["status"]] += 1

    ip_counter = Counter(r["ip"] for r in records if r.get("ip"))
    path_counter = Counter(r["path"] for r in records if r.get("path"))
    agent_counter = Counter(r["agent"] for r in records if r.get("agent"))
    proc_counter = Counter(r["proc"] for r in records if r.get("proc"))
    host_counter = Counter(r["host"] for r in records if r.get("host"))

    req_times = [r["req_time"] for r in records if r.get("req_time") is not None]
    latency = None
    if req_times:
        latency = {
            "count": len(req_times),
            "p50": percentile(req_times, 50),
            "p95": percentile(req_times, 95),
            "p99": percentile(req_times, 99),
            "max": max(req_times),
        }

    errors = level_counter.get("error", 0)
    warns = level_counter.get("warn", 0)

    return {
        "total": total,
        "by_format": dict(by_format),
        "levels": dict(level_counter),
        "errors": errors,
        "warns": warns,
        "error_rate": (errors / total) if total else 0.0,
        "status": dict(status_counter),
        "top_ips": ip_counter.most_common(15),
        "top_paths": path_counter.most_common(15),
        "top_agents": agent_counter.most_common(10),
        "top_procs": proc_counter.most_common(15),
        "top_hosts": host_counter.most_common(15),
        "latency": latency,
        "series": time_series(records),
        "ip_buckets": per_ip_buckets(records, 5),
        "bucket_minutes": 5,
    }


def ingest(path, max_lines=None):
    """Read a log file, parse every line, return (records, meta).

    meta contains total_lines, parsed_lines and a few unparsed sample lines
    so the UI can show parse quality.
    """
    records = []
    total_lines = 0
    unparsed = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for i, line in enumerate(fh, 1):
            if max_lines and i > max_lines:
                break
            total_lines += 1
            rec = parse_line(line, i)
            if rec is not None:
                records.append(rec)
            else:
                if len(unparsed) < 50:
                    unparsed.append((i, line.rstrip("\n")))
    return records, {
        "path": path,
        "total_lines": total_lines,
        "parsed_lines": len(records),
        "unparsed": unparsed,
        "unparsed_count": total_lines - len(records),
    }
