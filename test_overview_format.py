"""概览板块格式化测试：用假 Text 记录插入内容，验证不抛异常、分节标题与表格对齐。

不依赖 Tk 显示，直接调用 App._fill_overview（绑定到轻量 Holder）。
"""
import app as appmod


class FakeText:
    def __init__(self):
        self.calls = []
        self.state = "normal"

    def configure(self, **kw):
        if "state" in kw:
            self.state = kw["state"]

    def delete(self, *a):
        self.calls.append(("delete", a))

    def insert(self, idx, text, tag=None):
        self.calls.append(("insert", idx, text, tag))

    def tag_config(self, *a, **k):
        pass


class Holder:
    def __init__(self, res, meta):
        self.tab_overview = FakeText()
        self.res = res
        self.meta = meta

    def _fill_overview(self):
        return appmod.App._fill_overview(self)

    def _fmt_bucket(self, b, step_min):
        return appmod.App._fmt_bucket(b, step_min)

    def _disp_pad(self, s, n):
        return appmod.App._disp_pad(s, n)

    def _find_peaks(self, ip_buckets, step_min):
        return appmod.App._find_peaks(self, ip_buckets, step_min)


def _sample_res():
    ip_buckets = {
        "10.0.0.1": [0] * 100 + [5, 0, 3] + [0] * 185,
        "10.0.0.2": [0] * 50 + [2, 2] + [0] * 236,
    }
    return {
        "by_format": {"nginx": 1000},
        "total": 1000,
        "errors": 12,
        "warns": 30,
        "error_rate": 0.012,
        "latency": {"p50": 0.012, "p95": 0.34, "p99": 0.8, "max": 1.2,
                    "count": 900},
        "status": {"200": 900, "404": 80, "500": 20},
        "ip_buckets": ip_buckets,
        "top_ips": [("10.0.0.1", 8), ("10.0.0.2", 4)],
        "bucket_minutes": 5,
        "top_paths": [("/api/login", 50), ("/static/app.js", 30)],
        "top_procs": [("sshd", 10), ("cron", 5)],
    }


def test_overview_formats_without_error():
    res = _sample_res()
    meta = {"unparsed_count": 2, "unparsed": [(1, "garbage line here")]}
    h = Holder(res, meta)
    h._fill_overview()  # 不应抛异常
    txt = h.tab_overview
    # 分节标题（ov_h 标签）应出现
    tags = [c[3] for c in txt.calls if c[0] == "insert"]
    assert "ov_h" in tags, "缺少分节标题样式"
    # 拼接所有插入文本，校验关键章节存在
    body = "\n".join(c[2] for c in txt.calls if c[0] == "insert")
    for sec in ("日志格式", "基本指标", "状态码分布", "IP 分布",
                "全局高峰时间", "Top 访问路径", "Top 进程（Syslog）"):
        assert sec in body, f"缺少章节：{sec}"
    # IP 表格行应左对齐到 16 显示宽（含 CJK 感知）
    ip_row = [c[2] for c in txt.calls
              if c[0] == "insert" and c[2].startswith("  10.0.0.1")]
    assert ip_row, "找不到 IP 表格行"
    # "  " + ip.ljust(16) -> 开头应为 "  10.0.0.1" 后跟若干空格
    assert ip_row[0].startswith("  10.0.0.1       "), repr(ip_row[0][:24])
    # 未解析警告用红色 ov_warn
    assert any(c[0] == "insert" and c[3] == "ov_warn" for c in txt.calls), \
        "未解析警告未用 ov_warn 红色标签"
    print("test_overview_formats_without_error OK")


def test_overview_empty_state():
    h = Holder(None, {"unparsed_count": 0, "unparsed": []})
    h._fill_overview()
    c = h.tab_overview.calls
    assert ("insert", "end", "（未导入日志）", "ov_dim") in c, c
    print("test_overview_empty_state OK")


if __name__ == "__main__":
    test_overview_formats_without_error()
    test_overview_empty_state()
    print("ALL OK: overview formatting")
