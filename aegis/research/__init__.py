"""Các bộ kết nối nghiên cứu bên ngoài, chỉ bật khi người dùng cấu hình."""

from .mcp import McpClient, McpError

__all__ = ["McpClient", "McpError"]
