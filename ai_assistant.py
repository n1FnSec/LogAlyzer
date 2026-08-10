"""LogAlyzer AI 排查助手（纯标准库，零第三方依赖）。

一个 OpenAI 兼容的聊天客户端，内置「函数调用」循环：把 mcp_server 里已经
实现好的 get_* 工具直接暴露给大模型，使 AI 能实时读取整个 LogAlyzer
「此刻」已分析好的全部内容（概览 / 状态码 / Top IP / 错误 / 时间线 /
延迟 / 级别 / 路径 / 原始日志 / 解析记录 / Windows 系统日志），从而帮用户排查问题。

支持任何 OpenAI 兼容服务：OpenAI、DeepSeek、智谱 GLM、通义千问、本地 Ollama 等。
只需在 GUI 里填 base_url / api_key / model。
"""
from __future__ import annotations

import json
import urllib.request
import urllib.error

import mcp_server

SYSTEM_PROMPT = """你是一个资深日志排查助手，内嵌在本地日志分析工具 LogAlyzer 中。
你可以调用一组工具，实时读取 LogAlyzer「当前」已分析好的全部内容，覆盖整个工具的所有板块：
- get_overview：整体概览（格式、总数、错误率、状态码、IP 分布与各自高峰、全局高峰、Top 路径）
- get_status_codes：HTTP 状态码分布
- get_top_ips：访问量最高的 IP（含各自高峰时刻）
- get_errors：错误 / 警告记录（含原始消息）
- get_timeline：按时间桶的「每桶请求数 / 错误数」
- get_latency：响应时间 p50/p95/p99
- get_levels：级别分布
- get_top_paths：热点请求路径
- get_raw_log：原始日志文本行
- get_records：全部解析记录（可按 status/ip/level/method/path/search 过滤 + 分页）
- get_system_log：本机 Windows 事件日志（可按通道/级别/事件ID 筛选）

工作守则：
1. 用户提问前，先用 get_overview 了解整体情况（是否已加载日志、错误率、主要问题）。
2. 排查具体问题时，主动调用对应工具获取真实数据，不要凭空猜测；必要时连续调用多个工具交叉验证。
3. 调用工具时不要传 path 参数——这样会读取 GUI「当前」已加载的日志（实时、与界面一致）。
   只有当用户明确给出日志文件路径并希望你分析那个文件时，才传 path。
4. 若尚未加载任何日志（工具返回「尚未加载日志」），请直接告诉用户在 LogAlyzer 顶部「打开日志文件」，
   不要尝试猜测。
5. 回答用简体中文，简洁、结构化（要点 + 证据 + 建议的下一步）。必要时给出数字与原始日志片段作为证据。
6. 工具返回的是 JSON 文本，请自行解析并提炼结论，不要大段复述原始 JSON。
"""


def _openai_tools():
    """把 mcp_server 的 MCP 工具描述转成 OpenAI 函数调用格式（parameters 而非 inputSchema）。"""
    out = []
    for t in mcp_server.TOOLS:
        out.append({
            "type": "function",
            "function": {
                "name": t["name"],
                "description": t["description"],
                "parameters": t["inputSchema"],
            },
        })
    return out


def _anthropic_tools():
    """把 mcp_server 的 MCP 工具描述转成 Anthropic tool 格式（input_schema 而非 parameters）。"""
    out = []
    for t in mcp_server.TOOLS:
        out.append({
            "name": t["name"],
            "description": t["description"],
            "input_schema": t["inputSchema"],
        })
    return out


def call_tool(name, args):
    """执行一个工具（直接复用 mcp_server 的实现，读取 GUI 实时状态），返回文本结果。"""
    impl = mcp_server._TOOL_IMPL.get(name)
    if impl is None:
        return json.dumps({"error": f"未知工具：{name}"}, ensure_ascii=False)
    try:
        res = impl(args or {})
    except Exception as ex:  # 工具内部异常不能让聊天崩
        return json.dumps({"error": f"工具执行异常：{ex}"}, ensure_ascii=False)
    text = ""
    for c in res.get("content", []):
        if isinstance(c, dict) and c.get("type") == "text":
            text += c.get("text", "")
    if res.get("isError"):
        return "[工具返回错误] " + text
    return text


def list_models(base_url, api_key="", timeout=25, backend="openai"):
    """查询可用模型列表，返回模型 id 字符串列表。

    - OpenAI 兼容（backend="openai"）：GET {base}/models -> {"data":[{"id":...}]}；
      失败兜底 GET {base}/api/tags（本地 Ollama）。
    - Anthropic（backend="anthropic"）：一般没有 /models 列表接口，直接返回空列表，
      由用户手填模型名。
    查询失败（网络错误 / 不支持）返回空列表，调用方据此提示用户改为手填。
    """
    base = (base_url or "").rstrip("/")
    if not base or backend == "anthropic":
        return []
    headers = {}
    if api_key:
        if backend == "anthropic":
            headers["x-api-key"] = api_key
        else:
            headers["Authorization"] = "Bearer " + api_key
    # 候选地址：OpenAI 兼容 /models；漏写 /v1 时补一个 /v1/models；再兜 Ollama 本地接口
    if base.endswith("/v1"):
        core = base[:-3]
        candidates = [base + "/models", core + "/api/tags"]
    else:
        candidates = [base + "/models", base + "/v1/models", base + "/api/tags"]
    data = None
    for path in candidates:
        try:
            req = urllib.request.Request(path, headers=headers, method="GET")
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
            break
        except Exception:
            continue
    if data is None:
        return []
    ids = []
    for item in (data.get("data") or []):
        if isinstance(item, dict) and item.get("id"):
            ids.append(item["id"])
    if not ids:
        for item in (data.get("models") or []):
            if isinstance(item, dict) and item.get("name"):
                ids.append(item["name"])
    seen, out = set(), []
    for m in ids:
        if m not in seen:
            seen.add(m)
            out.append(m)
    return out


def _iter_sse(resp, stop_event):
    """从 urllib 响应里逐块解析 SSE（data: JSON），遇到 [DONE] 或 stop 停止。"""
    buf = b""
    while True:
        if stop_event is not None and stop_event.is_set():
            return
        try:
            chunk = resp.read(4096)
        except Exception:
            return
        if not chunk:
            break
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            line = line.strip()
            if not line or not line.startswith(b"data:"):
                continue
            data = line[5:].strip()
            if data == b"[DONE]":
                return
            try:
                yield json.loads(data)
            except Exception:
                pass


class AIChat:
    """聊天客户端，内置函数调用循环，支持两种后端：

    - backend="openai"   ：POST {base}/chat/completions（OpenAI / DeepSeek / GLM / Qwen / Ollama 等）
    - backend="anthropic"：POST {base}/v1/messages 或 {base}/messages（Anthropic / 各类 Anthropic 网关，
      这些网关把请求转给其它模型，例如 deepseek-v4-pro）
    两种后端都复用 mcp_server 的 tool_get_* 实现，使 AI 能实时读取整个工具的分析结果。
    """

    def __init__(self, base_url, api_key, model, backend="openai",
                 system_prompt=SYSTEM_PROMPT):
        self.base_url = (base_url or "").rstrip("/")
        self.api_key = api_key or ""
        self.model = model or "deepseek-chat"
        self.backend = (backend or "openai").lower()
        self.system_prompt = system_prompt
        self.tools = _openai_tools()              # OpenAI function 格式
        self.tools_anthropic = _anthropic_tools()  # Anthropic tool 格式

    # ---------- URL 候选（含 404 兜底） ----------
    def _chat_urls(self):
        """OpenAI：先 base+/chat/completions，再补 /v1/chat/completions 兜底。"""
        base = self.base_url
        if base.endswith("/v1"):
            core = base[:-3]
            return [base + "/chat/completions", core + "/chat/completions"]
        return [base + "/chat/completions", base + "/v1/chat/completions"]

    def _messages_urls(self):
        """Anthropic：先 base+/v1/messages，再补 /messages 兜底。"""
        base = self.base_url
        if base.endswith("/v1"):
            core = base[:-3]
            return [base + "/messages", core + "/messages"]
        return [base + "/v1/messages", base + "/messages"]

    # ---------- 请求体 ----------
    def _build_openai_body(self, messages):
        return {
            "model": self.model,
            "messages": messages,
            "tools": self.tools,
            "stream": True,
            "temperature": 0.2,
        }

    def _anthropic_messages(self, messages):
        """把 OpenAI 风格 transcript 转成 Anthropic 的 messages 数组 + system 文本。"""
        system_text = ""
        out = []

        def last():
            return out[-1] if out else None

        for m in messages:
            role = m.get("role")
            if role == "system":
                system_text = m.get("content", "") or ""
                continue
            if role == "user":
                blk = {"type": "text", "text": m.get("content", "") or ""}
                lt = last()
                if lt and lt["role"] == "user" and isinstance(lt["content"], list):
                    lt["content"].append(blk)
                else:
                    out.append({"role": "user", "content": [blk]})
            elif role == "assistant":
                content = []
                if m.get("content"):
                    content.append({"type": "text", "text": m["content"]})
                for tc in (m.get("tool_calls") or []):
                    fn = tc.get("function", {}) or {}
                    try:
                        inp = json.loads(fn.get("arguments") or "{}")
                    except Exception:
                        inp = {}
                    content.append({"type": "tool_use", "id": tc.get("id"),
                                    "name": fn.get("name"), "input": inp})
                out.append({"role": "assistant", "content": content})
            elif role == "tool":
                tr = {"type": "tool_result",
                      "tool_use_id": m.get("tool_call_id"),
                      "content": m.get("content", "") or ""}
                lt = last()
                if (lt and lt["role"] == "user" and isinstance(lt["content"], list)
                        and lt["content"] and lt["content"][-1].get("type") == "tool_result"):
                    lt["content"].append(tr)
                else:
                    out.append({"role": "user", "content": [tr]})
        return system_text, out

    def _build_anthropic_body(self, messages):
        system_text, conv = self._anthropic_messages(messages)
        return {
            "model": self.model,
            "max_tokens": 2048,
            "system": system_text,
            "messages": conv,
            "tools": self.tools_anthropic,
            "stream": True,
        }

    # ---------- 发送 ----------
    def _post(self, payload, url):
        body = json.dumps(payload).encode("utf-8")
        if self.backend == "anthropic":
            headers = {
                "Content-Type": "application/json",
                "x-api-key": self.api_key,
                "anthropic-version": "2023-06-01",
                "Accept": "text/event-stream",
            }
        else:
            headers = {
                "Content-Type": "application/json",
                "Authorization": "Bearer " + self.api_key,
                "Accept": "text/event-stream",
            }
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        return urllib.request.urlopen(req, timeout=120)

    # ---------- 流式解析 ----------
    def _stream_openai(self, resp, stop_event, on_token):
        assistant = {"role": "assistant", "content": ""}
        tool_acc = {}
        for chunk in _iter_sse(resp, stop_event):
            if stop_event is not None and stop_event.is_set():
                try:
                    resp.close()
                except Exception:
                    pass
                return assistant
            try:
                c = chunk["choices"][0]
            except (KeyError, IndexError, TypeError):
                continue
            d = c.get("delta", {}) or {}
            if d.get("content"):
                assistant["content"] += d["content"]
                if on_token:
                    on_token(d["content"])
            for tc in d.get("tool_calls", []) or []:
                idx = tc.get("index", 0)
                slot = tool_acc.setdefault(idx, {"id": "", "name": "", "args": ""})
                if tc.get("id"):
                    slot["id"] = tc["id"]
                f = tc.get("function", {}) or {}
                if f.get("name"):
                    slot["name"] = f["name"]
                if f.get("arguments"):
                    slot["args"] += f["arguments"]
        tcs = []
        for idx in sorted(tool_acc):
            slot = tool_acc[idx]
            if slot["name"]:
                tcs.append({"id": slot["id"] or f"call_{idx}",
                            "type": "function",
                            "function": {"name": slot["name"],
                                         "arguments": slot["args"]}})
        if tcs:
            assistant["tool_calls"] = tcs
        return assistant

    def _stream_anthropic(self, resp, stop_event, on_token):
        text = ""
        blocks = {}
        for ev in _iter_sse(resp, stop_event):
            if stop_event is not None and stop_event.is_set():
                try:
                    resp.close()
                except Exception:
                    pass
                return {"role": "assistant", "content": text or None}
            t = ev.get("type")
            if t == "content_block_start":
                cb = ev.get("content_block", {}) or {}
                if cb.get("type") == "tool_use":
                    blocks[ev.get("index", 0)] = {
                        "id": cb.get("id"), "name": cb.get("name"), "args": ""}
            elif t == "content_block_delta":
                d = ev.get("delta", {}) or {}
                if d.get("type") == "text_delta":
                    text += d.get("text", "")
                    if on_token:
                        on_token(d.get("text", ""))
                elif d.get("type") == "input_json_delta":
                    idx = ev.get("index", 0)
                    slot = blocks.setdefault(idx, {"id": "", "name": "", "args": ""})
                    slot["args"] += d.get("partial_json", "")
            # message_delta / message_stop 等无需处理
        tcs = []
        for idx in sorted(blocks):
            b = blocks[idx]
            if b.get("name"):
                tcs.append({"id": b["id"] or f"call_{idx}",
                            "type": "function",
                            "function": {"name": b["name"],
                                         "arguments": b["args"]}})
        assistant = {"role": "assistant", "content": text or None}
        if tcs:
            assistant["tool_calls"] = tcs
        return assistant

    # ---------- 主循环 ----------
    def run(self, messages, on_token=None, on_tool_call=None,
            on_tool_result=None, stop_event=None, max_rounds=8):
        """运行完整对话循环（含函数调用）。messages 为初始 transcript，返回最终 transcript。

        on_token(text)        —— 每收到一段助手文本时回调（用于流式显示）
        on_tool_call(name,args)   —— 即将调用某工具时回调
        on_tool_result(name,text) —— 工具返回后回调
        stop_event            —— threading.Event，置位即中止
        """
        is_anthropic = (self.backend == "anthropic")
        parser = self._stream_anthropic if is_anthropic else self._stream_openai
        candidates = self._messages_urls() if is_anthropic else self._chat_urls()
        build = self._build_anthropic_body if is_anthropic else self._build_openai_body
        for _ in range(max_rounds):
            if stop_event is not None and stop_event.is_set():
                return messages
            ok = False
            tried = []
            for url in candidates:
                try:
                    resp = self._post(build(messages), url)
                    ok = True
                    break
                except urllib.error.HTTPError as e:
                    detail = ""
                    try:
                        detail = e.read().decode("utf-8", "replace")
                    except Exception:
                        pass
                    if e.code == 404:
                        tried.append((url, detail))   # 路径不对，试下一个候选
                        continue
                    raise RuntimeError(
                        f"API 错误 {e.code}：{detail[:600]}") from e
                except Exception:
                    raise
            if not ok:
                urls = "；".join(u for u, _ in tried)
                last = tried[-1][1][:400] if tried else ""
                hint = ("请检查「API 地址」填写是否正确："
                        "OpenAI 兼容应为 base_url（如 https://api.deepseek.com/v1），"
                        "末尾不要带 /chat/completions；"
                        "Anthropic 应为 base_url（如 https://api.anthropic.com 或你的网关地址），"
                        "末尾不要带 /v1/messages。")
                raise RuntimeError(
                    f"API 404：以下地址都返回「路由不存在」——{urls}。\n"
                    f"{hint}\n当前后端={self.backend!r}，模型={self.model!r}。\n"
                    f"原始错误：{last}")
            assistant = parser(resp, stop_event, on_token)
            if assistant.get("tool_calls"):
                tcs = assistant["tool_calls"]
                assistant["content"] = assistant.get("content") or None
                messages.append(assistant)
                for tc in tcs:
                    name = tc["function"]["name"]
                    try:
                        args = json.loads(tc["function"]["arguments"] or "{}")
                    except Exception:
                        args = {}
                    if on_tool_call:
                        on_tool_call(name, args)
                    result = call_tool(name, args)
                    if on_tool_result:
                        on_tool_result(name, result)
                    messages.append({"role": "tool",
                                     "tool_call_id": tc["id"],
                                     "content": result})
                continue
            if assistant.get("content"):
                messages.append(assistant)
            return messages
        return messages
