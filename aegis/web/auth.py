"""Xác thực và phân quyền cho API.

Chế độ (AEGIS_AUTH): ``off`` cho máy cá nhân, ``required`` cho máy chủ dùng chung. ``aegis serve`` tự bật required khi lắng
nghe ngoài loopback. Người dùng đăng nhập bằng access key do admin cấp; pipeline CI dùng API token có scope.
Chỉ lưu mã băm của key. Vai trò đọc lại từ bảng người dùng ở mỗi yêu cầu, nên khóa tài khoản có hiệu lực ngay.
"""
from __future__ import annotations

import contextvars
import hashlib
import os
import re
import secrets

COOKIE = "aegis_session"
ROLES = {"viewer": 0, "developer": 1, "analyst": 2, "admin": 3}
_ACTOR: contextvars.ContextVar[dict | None] = contextvars.ContextVar("aegis_actor", default=None)

# Không cần đăng nhập: trạng thái dịch vụ, đăng nhập, webhook (tự kiểm chữ ký), trang tĩnh.
_PUBLIC = re.compile(r"^/(api/v1/status|api/v1/auth/(login|logout|me)|api/v1/ci/webhook/github)?$")
# Thứ tự có nghĩa: luật khớp đầu tiên quyết định vai trò tối thiểu.
_RULES: list[tuple[str, str, str]] = [
    (r".*", r"^/api/v1/admin/", "admin"),
    (r"PUT", r"^/api/v1/projects/[^/]+/gate$", "admin"),
    (r"POST|PATCH|DELETE", r"^/api/v1/ci/", "admin"),
    (r"DELETE", r".*", "admin"),
    (r"POST", r"^/api/v1/findings/|/evaluation(/labels)?$|^/api/v1/patches/", "analyst"),
    (r"GET|HEAD", r".*", "viewer"),
    (r".*", r".*", "developer"),
]
_TOKEN_SCOPES: list[tuple[str, str, str]] = [
    (r"POST", r"^/api/v1/scan(/git|/upload|/snippet)?$", "scan:write"),
    (r"POST", r"^/api/v1/scan/[^/]+/cancel$", "scan:write"),
    (r"GET|HEAD", r"^/api/v1/(scan/|projects)", "scan:write"),
    (r"GET|HEAD", r"^/api/v1/(scan/|projects)", "scan:read"),
]


def required() -> bool:
    return os.environ.get("AEGIS_AUTH", "off").strip().lower() in {"required", "on", "1", "true"}


def is_public(path: str) -> bool:
    return bool(_PUBLIC.match(path))


def new_key() -> str:
    return "aegis_" + secrets.token_hex(24)


def hash_key(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def minimum_role(method: str, path: str) -> str:
    return next(role for m, p, role in _RULES if re.fullmatch(m, method) and re.search(p, path))


def allowed(identity: dict, method: str, path: str) -> bool:
    if identity.get("kind") == "token":
        scopes = set(identity.get("scopes") or [])
        return any(s in scopes and re.fullmatch(m, method) and re.search(p, path) for m, p, s in _TOKEN_SCOPES)
    return ROLES.get(identity.get("role") or "", -1) >= ROLES[minimum_role(method, path)]


def key_from(headers, cookies) -> str | None:
    value = headers.get("authorization") or ""
    if value.lower().startswith("bearer "):
        return value[7:].strip() or None
    return cookies.get(COOKIE)


def identify(store, raw: str | None) -> dict | None:
    """Danh tính của một key, hoặc None nếu key sai, bị thu hồi, hay chủ sở hữu bị khóa."""
    if not raw:
        return None
    token = store.find_api_token(hash_key(raw))
    if token is None or token["revoked"]:
        return None
    scopes = [s.strip() for s in (token["scopes"] or "").split(",") if s.strip()]
    owner = next((s[5:] for s in scopes if s.startswith("user:")), None)
    if owner is None:
        return {"kind": "token", "name": token["name"], "email": None, "role": None, "scopes": scopes}
    user = store.get_user(owner)
    if user is None or user["status"] != "active":
        return None
    return {"kind": "user", "id": user["id"], "name": user["name"], "email": user["email"], "role": user["role"], "scopes": []}


def set_actor(identity: dict | None):
    return _ACTOR.set(identity)


def reset_actor(token) -> None:
    _ACTOR.reset(token)


def actor() -> str:
    """Tên ghi vào nhật ký. Khi không bật xác thực thì ghi thẳng là local, không giả làm admin."""
    who = _ACTOR.get()
    return "local" if who is None else (who.get("email") or f"token:{who.get('name')}")


def actor_role() -> str | None:
    who = _ACTOR.get()
    return None if who is None else who.get("role")
