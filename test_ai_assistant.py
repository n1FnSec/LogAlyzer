"""验证 ai_assistant 的函数调用循环（不联网，用假 SSE 响应驱动）。

场景：用户问“整体情况如何” → 模型先调用 get_overview（一轮工具调用）
      → 工具返回后，模型给出最终文本回复。
断言：run() 返回的 transcript 包含 用户/助手(含tool_calls)/工具结果/最终助手文本；
      on_token / on_tool_call / on_tool_result 均被正确回调。
"""
import io
import json
import sys
import urllib.error

import ai_assistant as aa


class _FakeResp:
    """模拟 urllib 响应：read() 依次吐出预置的 SSE 字节块。"""

    def __init__(self, chunks):
        self._buf = b"".join(chunks)
        self.closed = False

    def read(self, n=4096):
        if not self._buf:
            return b""
        take = self._buf[:n]
        self._buf = self._buf[n:]
        return take

    def close(self):
        self.closed = True


def _sse(*events):
    out = []
    for ev in events:
        out.append(b"data: " + json.dumps(ev).encode("utf-8") + b"\n\n")
    out.append(b"data: [DONE]\n\n")
    return out


def _make_urlopen(rounds):
    """rounds: list of SSE 事件列表，每轮一个 _sse(...) 的 events。"""
    state = {"i": 0, "rounds": rounds}

    def fake_urlopen(req, timeout=120):
        ri = state["i"]
        state["i"] += 1
        return _FakeResp(_sse(*state["rounds"][ri]))

    return fake_urlopen


def test_tool_call_loop():
    # 第 1 轮：助手请求调用 get_overview（function call）
    round1 = [{
        "choices": [{
            "delta": {"role": "assistant",
                      "tool_calls": [{
                          "index": 0, "id": "call_1",
                          "function": {"name": "get_overview",
                                       "arguments": "{}"}}]},
            "finish_reason": None,
        }],
    }, {
        "choices": [{
            "delta": {"tool_calls": [{
                "index": 0,
                "function": {"arguments": ""}}]},
            "finish_reason": "tool_calls",
        }],
    }]
    # 第 2 轮：助手给出最终文本
    round2 = [{
        "choices": [{
            "delta": {"role": "assistant",
                      "content": "已读取概览：错误率 2.1%，详见下方。"},
            "finish_reason": None,
        }],
    }, {
        "choices": [{
            "delta": {},
            "finish_reason": "stop",
        }],
    }]

    fake = _make_urlopen([round1, round2])
    aa.urllib.request.urlopen = fake

    # 用假工具替换真实实现，避免依赖 mcp_server 实时状态
    captured = {}
    aa.call_tool = lambda name, args: captured.setdefault(
        "called", (name, args)) or json.dumps({"ok": True})

    tokens, tool_calls, tool_results = [], [], []

    chat = aa.AIChat("https://example.com/v1", "sk-test", "deepseek-chat")
    transcript = chat.run(
        [{"role": "user", "content": "整体情况如何？"}],
        on_token=lambda s: tokens.append(s),
        on_tool_call=lambda n, a: tool_calls.append((n, a)),
        on_tool_result=lambda n, r: tool_results.append((n, r)),
        stop_event=None,
    )

    # 断言
    roles = [m["role"] for m in transcript]
    assert roles == ["user", "assistant", "tool", "assistant"], roles
    assert transcript[1]["tool_calls"][0]["function"]["name"] == "get_overview"
    assert transcript[2]["role"] == "tool"
    assert transcript[2]["tool_call_id"] == "call_1"
    assert "".join(tokens) == "已读取概览：错误率 2.1%，详见下方。"
    assert tool_calls == [("get_overview", {})], tool_calls
    assert tool_results and tool_results[0][0] == "get_overview"
    print("test_tool_call_loop OK  ->", roles)


def test_stop_event_aborts():
    # 一轮里 stop_event 置位，应中途退出且不追加最终助手消息
    ev = __import__("threading").Event()
    ev.set()
    aa.urllib.request.urlopen = _make_urlopen([[]])  # 不会真正用到
    chat = aa.AIChat("https://x", "k", "m")
    out = chat.run([{"role": "user", "content": "hi"}],
                   on_token=lambda s: None, stop_event=ev)
    assert out == [{"role": "user", "content": "hi"}], out
    print("test_stop_event_aborts OK")


def test_404_fallback_to_v1():
    """base_url 漏写 /v1 时，首个候选 404，应自动回退到 /v1/chat/completions 成功。"""
    def fake(req, timeout=120):
        if req.full_url.endswith("/v1/chat/completions"):
            return _FakeResp(_sse({
                "choices": [{"delta": {"content": "hi"},
                             "finish_reason": "stop"}]}))
        raise urllib.error.HTTPError(
            req.full_url, 404, "nf", {}, io.BytesIO(b'{"error":"not found"}'))

    aa.urllib.request.urlopen = fake
    aa.call_tool = lambda n, a: json.dumps({"ok": True})
    chat = aa.AIChat("https://gw.example.com", "k", "m")  # 无 /v1
    out = chat.run([{"role": "user", "content": "hi"}],
                   on_token=lambda s: None, stop_event=None)
    txt = "".join(m.get("content") or "" for m in out if m["role"] == "assistant")
    assert txt == "hi", txt
    print("test_404_fallback_to_v1 OK")


def test_404_all_candidates_diagnostic():
    """所有候选都 404 时，应抛带诊断信息的 RuntimeError（提示检查 base_url）。"""
    def fake(req, timeout=120):
        raise urllib.error.HTTPError(
            req.full_url, 404, "nf", {}, io.BytesIO(b'{"error":"Gateway route missing"}'))

    aa.urllib.request.urlopen = fake
    chat = aa.AIChat("https://gw.example.com", "k", "m")
    try:
        chat.run([{"role": "user", "content": "hi"}], stop_event=None)
        assert False, "should raise"
    except RuntimeError as e:
        msg = str(e)
        assert "404" in msg and "API 地址" in msg and "chat/completions" in msg, msg
    print("test_404_all_candidates_diagnostic OK")


def test_anthropic_tool_call_loop():
    """Anthropic 后端：模型用 tool_use 内容块请求 get_overview，工具返回后给最终文本。"""
    round1 = [
        {"type": "message_start", "message": {"role": "assistant", "model": "x"}},
        {"type": "content_block_start", "index": 0,
         "content_block": {"type": "tool_use", "id": "tu_1",
                           "name": "get_overview", "input": {}}},
        {"type": "content_block_delta", "index": 0,
         "delta": {"type": "input_json_delta", "partial_json": "{}"}},
        {"type": "content_block_stop", "index": 0},
        {"type": "message_delta", "delta": {"stop_reason": "tool_use"}},
        {"type": "message_stop"},
    ]
    round2 = [
        {"type": "message_start", "message": {"role": "assistant", "model": "x"}},
        {"type": "content_block_start", "index": 0, "content_block": {"type": "text"}},
        {"type": "content_block_delta", "index": 0,
         "delta": {"type": "text_delta", "text": "已读取概览：错误率 2.1%。"}},
        {"type": "content_block_stop", "index": 0},
        {"type": "message_delta", "delta": {"stop_reason": "end_turn"}},
        {"type": "message_stop"},
    ]
    aa.urllib.request.urlopen = _make_urlopen([round1, round2])
    captured = {}
    aa.call_tool = lambda name, args: captured.setdefault(
        "called", (name, args)) or json.dumps({"ok": True})

    tokens, tool_calls = [], []
    chat = aa.AIChat("https://gw.example.com/api/anthropic", "k",
                     "deepseek-v4-pro", backend="anthropic")
    transcript = chat.run(
        [{"role": "user", "content": "整体情况如何？"}],
        on_token=lambda s: tokens.append(s),
        on_tool_call=lambda n, a: tool_calls.append((n, a)),
        stop_event=None,
    )
    roles = [m["role"] for m in transcript]
    assert roles == ["user", "assistant", "tool", "assistant"], roles
    assert transcript[1]["tool_calls"][0]["function"]["name"] == "get_overview"
    assert "".join(tokens) == "已读取概览：错误率 2.1%。"
    assert tool_calls == [("get_overview", {})], tool_calls
    print("test_anthropic_tool_call_loop OK")


if __name__ == "__main__":
    test_tool_call_loop()
    test_stop_event_aborts()
    test_404_fallback_to_v1()
    test_404_all_candidates_diagnostic()
    test_anthropic_tool_call_loop()
    print("ALL GOOD")
