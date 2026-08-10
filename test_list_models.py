"""验证 ai_assistant.list_models：OpenAI 格式、Ollama 格式、失败回退。"""
import io
import json
import unittest
import urllib.request as urllib_request
import urllib.error
from unittest import mock

import ai_assistant as aa


class _FakeResp:
    def __init__(self, payload):
        self._b = json.dumps(payload).encode("utf-8")

    def read(self):
        return self._b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _resp(payload):
    return _FakeResp(payload)


class TestListModels(unittest.TestCase):
    def test_openai_format(self):
        payload = {"data": [
            {"id": "deepseek-chat"}, {"id": "deepseek-reasoner"},
            {"id": "deepseek-chat"},  # 重复应被去重
        ]}
        with mock.patch.object(urllib_request, "urlopen",
                               return_value=_resp(payload)) as m:
            models = aa.list_models("https://api.deepseek.com/v1", "sk-x")
            self.assertTrue(m.called)
        self.assertEqual(models, ["deepseek-chat", "deepseek-reasoner"])

    def test_ollama_fallback(self):
        def side_effect(req, *a, **k):
            if req.full_url.endswith("/models"):
                raise urllib.error.HTTPError(
                    req.full_url, 404, "nf", {}, io.BytesIO(b""))
            return _resp({"models": [{"name": "llama3"}, {"name": "qwen2.5"}]})

        with mock.patch.object(urllib_request, "urlopen",
                               side_effect=side_effect):
            models = aa.list_models("http://localhost:11434", "")
        self.assertEqual(models, ["llama3", "qwen2.5"])

    def test_failure_returns_empty(self):
        with mock.patch.object(urllib_request, "urlopen",
                               side_effect=OSError("conn refused")):
            models = aa.list_models("http://bad.example", "x")
        self.assertEqual(models, [])

    def test_empty_base(self):
        self.assertEqual(aa.list_models("", "x"), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
