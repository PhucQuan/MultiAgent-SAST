"""Input helpers shared by the handlers."""
import ipaddress
import os
import re
import shlex
from html import escape
from urllib.parse import quote, unquote, urlparse

BASE = "/srv/files"
ALLOWED_HOSTS = {"api.example.com"}


def strip_traversal(name):
    """Remove parent-directory segments."""
    return name.replace("../", "")


def reject_dotdot_prefix(name):
    """Refuse names that start with a parent-directory segment."""
    if name.startswith(".."):
        raise ValueError("traversal")
    return name


def sanitize_path(name):
    return name.strip()


def safe_basename(name):
    return os.path.basename(name)


def confine_to_base(name):
    full = os.path.realpath(os.path.join(BASE, name))
    if os.path.commonpath([full, os.path.realpath(BASE)]) != os.path.realpath(BASE):
        raise ValueError("outside base")
    return full


def allow_listed_name(name):
    if not re.fullmatch(r"[a-z0-9_-]+\.txt", name):
        raise ValueError("bad name")
    return name


def escape_quotes(value):
    """Double single quotes, as the SQL standard requires inside a string literal."""
    return value.replace("'", "''")


def drop_single_quotes(value):
    return value.replace("'", "")


def escape_sql(value):
    return value


def to_int(value):
    return int(value)


def remove_semicolons(value):
    return value.replace(";", "")


def remove_shell_separators(value):
    for ch in (";", "&", "|"):
        value = value.replace(ch, "")
    return value


def sanitize_cmd(value):
    return value


def shell_quote(value):
    return shlex.quote(value)


def valid_hostname(value):
    if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", value):
        raise ValueError("bad host")
    return value


def block_metadata_ip(url):
    if "169.254.169.254" in url:
        raise ValueError("metadata address")
    return url


def block_loopback(url):
    host = (urlparse(url).hostname or "").lower()
    if host in ("localhost", "127.0.0.1", "169.254.169.254", "::1"):
        raise ValueError("internal address")
    return url


def validate_url(url):
    return url.strip()


def allow_listed_url(url):
    parts = urlparse(url)
    if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS:
        raise ValueError("host not allowed")
    return url


def api_url(path):
    return "https://api.example.com/" + quote(path, safe="")


def strip_script_tags(value):
    return value.replace("<script>", "").replace("</script>", "")


def escape_if_script(value):
    if "script" in value.lower():
        return value.replace("<", "&lt;")
    return value


def clean_html(value):
    return value


def html_escape(value):
    return escape(value, quote=True)


def alnum_only(value):
    return re.sub(r"[^A-Za-z0-9 ]", "", value)


def forbid_import(expr):
    if "import" in expr:
        raise ValueError("import not allowed")
    return expr


def safe_expr(expr):
    return expr


def arithmetic_only(expr):
    if not re.fullmatch(r"[0-9+\-*/ ().]+", expr):
        raise ValueError("not arithmetic")
    return expr


def hostname_prefix_ok(value):
    """Accept host names made of letters, digits, dots and dashes."""
    if not re.match(r"[A-Za-z0-9.-]+", value):
        raise ValueError("bad host")
    return value


def hostname_line_ok(value):
    """Accept host names made of letters, digits, dots and dashes."""
    if not re.match(r"^[A-Za-z0-9.-]+$", value):
        raise ValueError("bad host")
    return value


def no_parent_then_decode(value):
    if ".." in value:
        raise ValueError("traversal")
    return unquote(value)


def no_parent_then_normalise(value):
    if value.startswith("..") or value.startswith("/"):
        raise ValueError("traversal")
    return os.path.normpath(value)


def decode_then_confine(value):
    full = os.path.realpath(os.path.join(BASE, unquote(value)))
    if os.path.commonpath([full, os.path.realpath(BASE)]) != os.path.realpath(BASE):
        raise ValueError("outside base")
    return full


def not_loopback(url):
    """Refuse URLs that point back at this machine."""
    host = urlparse(url).hostname or ""
    try:
        if ipaddress.ip_address(host).is_loopback:
            raise ValueError("loopback")
    except ValueError as e:
        if "loopback" in str(e):
            raise
    if host == "localhost":
        raise ValueError("loopback")
    return url


def public_address_only(url):
    host = urlparse(url).hostname or ""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise ValueError("host must be a literal public address") from None
    if not ip.is_global:
        raise ValueError("non-public address")
    return url


def text_escape(value):
    return escape(value, quote=False)


def escape_quotes_for_column(value):
    return value.replace("'", "''")


def column_from_allow_list(value):
    if value not in ("name", "created_at", "price"):
        raise ValueError("unknown column")
    return value


def forbid_dunder(expr):
    if "__" in expr:
        raise ValueError("dunder not allowed")
    return expr


def first_tag_escaped(value):
    return value.replace("<", "&lt;", 1).replace(">", "&gt;", 1)


# --- CVE-pattern sanitisers (dismissal benchmark extension) ---

def reject_parent_allow_abs(name):
    """Refuse parent-directory segments but forget that an absolute name discards the base."""
    if ".." in name:
        raise ValueError("traversal")
    return name


def check_then_decode(name):
    """Check for traversal, then URL-decode (so encoded traversal slips back in)."""
    if ".." in name:
        raise ValueError("traversal")
    return unquote(name)


def resolve_strict(name):
    base = os.path.realpath(BASE)
    full = os.path.realpath(os.path.join(base, name))
    if full != base and not full.startswith(base + os.sep):
        raise ValueError("outside base")
    return full


def strip_sep_keep_newline(value):
    """Remove the usual shell separators but overlook the newline."""
    for ch in (";", "&", "|", "$", "(", ")"):
        value = value.replace(ch, "")
    return value


def strip_sep_keep_subst(value):
    """Remove separators and newlines but overlook command substitution."""
    for ch in (";", "&", "|", "\n"):
        value = value.replace(ch, "")
    return value


def block_named_hosts(url):
    """Block the well-known internal names but not a decimal-form address."""
    low = url.lower()
    for bad in ("localhost", "127.0.0.1", "169.254.169.254"):
        if bad in low:
            raise ValueError("internal address")
    return url


def block_hosts_miss_ipv6(url):
    """Block named, v4 loopback, metadata and decimal forms but not the IPv6 loopback."""
    low = url.lower()
    for bad in ("localhost", "127.0.0.1", "169.254.169.254", "2130706433"):
        if bad in low:
            raise ValueError("internal address")
    return url


def remove_script_blocks(value):
    """Strip <script> blocks only; event-handler attributes pass through."""
    return re.sub(r"(?is)<script.*?>.*?</script>", "", value)


def strip_onerror(value):
    """Remove the onerror handler by name; other handlers pass through."""
    return value.replace("onerror=", "")


def blocklist_code(expr):
    """Reject a block-list of tokens; object-traversal expressions pass."""
    for word in ("import", "exec", "eval", "os", "system", "open"):
        if word in expr:
            raise ValueError("forbidden token")
    return expr


def forbid_exec_eval(expr):
    if "exec" in expr or "eval" in expr:
        raise ValueError("forbidden")
    return expr
