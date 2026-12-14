import json

from aegis.research.mcp import McpClient


class _Resp:
    def __init__(self, payload):
        self.payload = json.dumps(payload).encode()
    def __enter__(self): return self
    def __exit__(self, *args): return False
    def read(self, n): return self.payload


def test_mcp_cve_lookup_uses_advertised_tool_only():
    calls = []
    def opener(req, timeout):
        body = json.loads(req.data)
        calls.append(body["method"])
        if body["method"] == "tools/list":
            return _Resp({"jsonrpc": "2.0", "result": {"tools": [{"name": "cve_lookup"}]}})
        return _Resp({"jsonrpc": "2.0", "result": {"content": [{"text": "CVE-2024-1"}]}})
    out = McpClient("https://example.test/mcp", opener=opener).research_cve("requests 2.31")
    assert out["tool"] == "cve_lookup" and calls == ["tools/list", "tools/call"]
