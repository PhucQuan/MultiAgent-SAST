"""MCP JSON-RPC tối giản cho nghiên cứu CVE có kiểm soát.

Mặc định không gọi mạng. Người dùng phải truyền endpoint rõ ràng; mọi phản hồi được giới hạn
kích thước và giữ nguyên nguồn để báo cáo có thể tái lập. Đây là lớp giao thức, không tự thực thi mã.
"""
from __future__ import annotations

import json
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any


class McpError(RuntimeError):
    """Lỗi giao thức hoặc dữ liệu MCP."""


@dataclass
class McpClient:
    endpoint: str
    timeout: float = 12.0
    max_bytes: int = 1_000_000
    opener: Callable[..., Any] | None = None

    def _call(self, method: str, params: dict[str, Any] | None = None) -> Any:
        if not self.endpoint.startswith(("http://", "https://")):
            raise McpError("MCP endpoint phải là HTTP(S)")
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}).encode()
        req = urllib.request.Request(self.endpoint, data=body, headers={"Content-Type": "application/json"}, method="POST")
        try:
            open_fn = self.opener or urllib.request.urlopen
            with open_fn(req, timeout=self.timeout) as resp:
                raw = resp.read(self.max_bytes + 1)
        except Exception as exc:  # không để nghiên cứu làm hỏng lượt quét chính
            raise McpError(f"không gọi được MCP: {exc}") from exc
        if len(raw) > self.max_bytes:
            raise McpError("phản hồi MCP vượt giới hạn")
        try:
            data = json.loads(raw.decode("utf-8", errors="replace"))
        except (TypeError, ValueError) as exc:
            raise McpError("MCP trả về JSON không hợp lệ") from exc
        if data.get("error"):
            raise McpError(str(data["error"]))
        return data.get("result")

    def list_tools(self) -> list[dict[str, Any]]:
        result = self._call("tools/list") or {}
        tools = result.get("tools", []) if isinstance(result, dict) else []
        return [t for t in tools if isinstance(t, dict) and isinstance(t.get("name"), str)]

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> Any:
        if not name or len(name) > 120:
            raise McpError("tên MCP tool không hợp lệ")
        return self._call("tools/call", {"name": name, "arguments": arguments or {}})

    def research_cve(self, query: str) -> dict[str, Any]:
        """Gọi đúng các tool CVE đã được máy chủ công bố, không đoán tên tùy ý."""
        query = str(query).strip()[:500]
        if not query:
            raise McpError("truy vấn CVE rỗng")
        names = {str(t["name"]) for t in self.list_tools()}
        for candidate in ("cve_lookup", "vulnerability_lookup", "search_cve"):
            if candidate in names:
                result = self.call_tool(candidate, {"query": query})
                return {"tool": candidate, "query": query, "result": result}
        raise McpError("MCP chưa công bố tool tra cứu CVE được phép")
