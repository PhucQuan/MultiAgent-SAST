"""Trích xuất PatchDelta và VariantSignature từ unified diff, bản vá CVE hoặc đặc tả seed."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..llm.client import LLM
from ..triage.base import ask_json
from .models import PatchDelta, VariantSignature

# Tri thức họ lỗ hổng thực tế cho Python / Java / PHP (sink, guard mạnh, guard yếu có thể vượt qua)
_FAMILY_PROFILES: list[dict[str, Any]] = [
    {
        "cwe": "CWE-22",
        "name": "Path Traversal / Arbitrary File Access",
        "sink_detect": re.compile(
            r"\b(?:new\s+File(?:InputStream|OutputStream|Reader|Writer)?|Files\.(?:read|write|copy|delete|newInputStream|newOutputStream)|"
            r"Paths\.get|Path\.of|transferTo|file_get_contents|file_put_contents|readfile|include|require|fopen|unlink|move_uploaded_file|"
            r"open|send_file|send_from_directory)\b",
            re.I,
        ),
        "guard_rules": [
            (r"\.(?:normalize|getCanonicalPath|toRealPath)\s*\(", r"\.(?:normalize|getCanonicalPath|toRealPath)\s*\("),
            (r"\.startsWith\s*\(", r"\.startsWith\s*\("),
            (r"\brealpath\s*\(", r"\brealpath\s*\("),
            (r"\b(?:strpos|str_starts_with)\s*\(", r"\b(?:strpos|str_starts_with)\s*\("),
            (r"\b(?:is_relative_to|commonpath)\s*\(", r"\b(?:is_relative_to|commonpath)\s*\("),
            (r"\bbasename\s*\(", r"\bbasename\s*\("),
        ],
        "weak_guards": [
            r"""(?:str_replace|replace)\s*\(\s*["']\.\./["']""",
            r"""contains\s*\(\s*["']\.\.["']\s*\)""",
        ],
    },
    {
        "cwe": "CWE-502",
        "name": "Insecure Deserialization",
        "sink_detect": re.compile(
            r"\b(?:ObjectInputStream|readObject|XMLDecoder|unserialize|pickle\.loads?|yaml\.load|JSON\.parseObject)\b",
            re.I,
        ),
        "guard_rules": [
            (r"allowed_classes['\"]?\s*=>\s*false", r"allowed_classes['\"]?\s*=>\s*false"),
            (r"\b(?:ObjectInputFilter|resolveClass|SafeLoader|safe_load|json_decode|SafeType|autoTypeSupport\s*=\s*false)\b",
             r"\b(?:ObjectInputFilter|resolveClass|SafeLoader|safe_load|json_decode)\b"),
        ],
        "weak_guards": [],
    },
    {
        "cwe": "CWE-89",
        "name": "SQL Injection",
        "sink_detect": re.compile(
            r"\b(?:executeQuery|executeUpdate|execute|createNativeQuery|mysqli_query|mysql_query|pg_query|DB::raw|DB::select)\b|->(?:query|exec)\s*\(",
            re.I,
        ),
        "guard_rules": [
            (r"\b(?:prepareStatement|setString|setInt|setLong|createQuery)\s*\(", r"\b(?:prepareStatement|setString|setInt|setLong)\s*\("),
            (r"->prepare\s*\(|bindParam\s*\(|bindValue\s*\(|bind_param\s*\(", r"(?:->prepare|bindParam|bindValue|bind_param)\s*\("),
            (r"\b(?:intval|int\s*\()", r"\bintval\s*\("),
        ],
        "weak_guards": [
            r"\b(?:addslashes|mysql_escape_string)\s*\(",
        ],
    },
    {
        "cwe": "CWE-78",
        "name": "OS Command Injection",
        "sink_detect": re.compile(
            r"\b(?:Runtime\.getRuntime\(\)\.exec|ProcessBuilder|os\.system|os\.popen|subprocess\.(?:Popen|run|call)|"
            r"system|exec|shell_exec|passthru|popen|proc_open)\b",
            re.I,
        ),
        "guard_rules": [
            (r"\b(?:escapeshellarg|escapeshellcmd|shlex\.quote|shlex\.split)\s*\(", r"\b(?:escapeshellarg|escapeshellcmd|shlex\.quote)\s*\("),
            (r"shell\s*=\s*False", r"shell\s*=\s*False"),
            (r"\b(?:ALLOWED_|WHITELIST|matches\s*\(\s*[\"']\^\[)", r"\b(?:ALLOWED_|WHITELIST|matches\s*\()"),
        ],
        "weak_guards": [],
    },
    {
        "cwe": "CWE-917",
        "name": "Expression / JNDI Injection",
        "sink_detect": re.compile(
            r"\b(?:InitialContext|lookup|parseExpression|Ognl\.getValue|ScriptEngine|eval)\b",
            re.I,
        ),
        "guard_rules": [
            (r"\b(?:SimpleEvaluationContext|ALLOWED_|isAllowed|whitelist|allowlist)\b",
             r"\b(?:SimpleEvaluationContext|ALLOWED_|isAllowed|whitelist|allowlist)\b"),
        ],
        "weak_guards": [],
    },
    {
        "cwe": "CWE-918",
        "name": "Server-Side Request Forgery (SSRF)",
        "sink_detect": re.compile(
            r"\b(?:openConnection|openStream|RestTemplate|WebClient|curl_exec|curl_setopt|file_get_contents|requests\.(?:get|post|request)|urlopen)\b",
            re.I,
        ),
        "guard_rules": [
            (r"\b(?:isSiteLocalAddress|isLoopbackAddress|isAnyLocalAddress|FILTER_FLAG_NO_PRIV_RANGE|ip_address|is_private|ALLOWED_HOSTS|isAllowedHost)\b",
             r"\b(?:isSiteLocalAddress|isLoopbackAddress|FILTER_FLAG_NO_PRIV_RANGE|is_private|ALLOWED_HOSTS|isAllowedHost)\b"),
        ],
        "weak_guards": [
            r"""startsWith\s*\(\s*["']https?://["']\s*\)""",
        ],
    },
    {
        "cwe": "CWE-611",
        "name": "XML External Entity (XXE)",
        "sink_detect": re.compile(
            r"\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|simplexml_load_string|loadXML|ET\.fromstring|lxml\.etree)\b",
            re.I,
        ),
        "guard_rules": [
            (r"disallow-doctype-decl|FEATURE_SECURE_PROCESSING|LIBXML_NOENT|libxml_disable_entity_loader|resolve_entities\s*=\s*False|defusedxml",
             r"disallow-doctype-decl|FEATURE_SECURE_PROCESSING|libxml_disable_entity_loader|resolve_entities\s*=\s*False|defusedxml"),
        ],
        "weak_guards": [],
    },
]

_EXT_TO_LANG = {".py": "python", ".java": "java", ".php": "php", ".phtml": "php"}
_CALL_TOKEN_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?)\s*\(")
_GENERIC_TOKENS = {"if", "for", "while", "switch", "catch", "return", "new", "function", "def", "class", "print", "len", "str"}


def _infer_language(files: list[str], fallback: str = "auto") -> str:
    if fallback != "auto":
        return fallback.lower()
    langs = {_EXT_TO_LANG.get(Path(f).suffix.lower()) for f in files} - {None}
    return next(iter(langs)) if len(langs) == 1 else "auto"


def parse_unified_diff(diff_text: str) -> PatchDelta:
    """Phân tích unified diff để tách tệp gốc, dòng bị xóa, dòng được thêm và các token sink/guard."""
    files: list[str] = []
    removed: list[str] = []
    added: list[str] = []
    context: list[str] = []

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("+++ "):
            p = raw_line[4:].strip()
            if p.startswith("b/"):
                p = p[2:]
            if p and p != "/dev/null" and p not in files:
                files.append(p)
        elif raw_line.startswith("--- "):
            continue
        elif raw_line.startswith("@@"):
            continue
        elif raw_line.startswith("-"):
            line = raw_line[1:].strip()
            if line:
                removed.append(line)
        elif raw_line.startswith("+"):
            line = raw_line[1:].strip()
            if line:
                added.append(line)
        elif raw_line.startswith(" "):
            line = raw_line[1:].strip()
            if line:
                context.append(line)

    vuln_blob = "\n".join(removed + context)
    added_blob = "\n".join(added)

    inferred_cwe = ""
    sink_tokens: list[str] = []
    guard_tokens: list[str] = []
    weak_tokens: list[str] = []

    for prof in _FAMILY_PROFILES:
        matches = [m.group(0) for m in prof["sink_detect"].finditer(vuln_blob + "\n" + added_blob)]
        if matches:
            inferred_cwe = prof["cwe"]
            for m in matches:
                if m not in sink_tokens:
                    sink_tokens.append(m)
            for detect_rx, guard_rx in prof["guard_rules"]:
                if re.search(detect_rx, added_blob, re.I) and guard_rx not in guard_tokens:
                    guard_tokens.append(guard_rx)
            weak_tokens.extend(prof["weak_guards"])
            break

    if not sink_tokens:
        for line in removed or context:
            for m in _CALL_TOKEN_RE.finditer(line):
                tok = m.group(1)
                if tok.split(".")[-1].lower() not in _GENERIC_TOKENS and tok not in sink_tokens:
                    sink_tokens.append(tok)
                    if len(sink_tokens) >= 4:
                        break

    return PatchDelta(
        source_files=files,
        removed_lines=removed,
        added_lines=added,
        inferred_language=_infer_language(files),
        inferred_cwe=inferred_cwe,
        sink_tokens=sink_tokens[:8],
        guard_tokens=guard_tokens[:8],
        bypassable_guard_tokens=weak_tokens[:6],
    )


def extract_signature_from_diff(
    diff_text: str,
    *,
    name: str = "",
    cwe: str = "",
    language: str = "auto",
    llm: LLM | None = None,
) -> VariantSignature:
    """Tạo VariantSignature có cấu trúc từ một unified git diff (tùy chọn làm giàu bằng LLM)."""
    delta = parse_unified_diff(diff_text)
    final_lang = language if language != "auto" else delta.inferred_language
    final_cwe = (cwe or delta.inferred_cwe).upper()

    sink_patterns: list[str] = []
    for tok in delta.sink_tokens:
        escaped = re.escape(tok)
        pat = rf"\b{escaped}\s*\(" if not tok.startswith("new ") else rf"\b{escaped}\b"
        if pat not in sink_patterns:
            sink_patterns.append(pat)

    # Nếu diff sửa CWE-22 mà thêm cả chuẩn hóa (normalize/realpath) và kiểm tra thư mục gốc (startsWith/strpos/is_relative_to)
    # thì đặt guard_mode="all" để bắt được các biến thể chỉ có normalize() mà quên kiểm tra containment!
    guard_mode = "all" if (final_cwe == "CWE-22" and len(delta.guard_tokens) >= 2) else "any"

    sig = VariantSignature(
        name=name or f"Variant-{final_cwe or 'Custom'}",
        cwe=final_cwe,
        language=final_lang,
        description=f"Extracted from patch diff ({', '.join(delta.source_files) or 'inline diff'}).",
        sink_patterns=sink_patterns,
        required_guards=list(delta.guard_tokens),
        guard_mode=guard_mode,  # type: ignore[arg-type]
        weak_guards=list(delta.bypassable_guard_tokens),
        seed_files=list(delta.source_files),
        origin="patch_diff",
        patch_delta=delta,
    )
    if llm is not None:
        sig = enrich_signature_with_llm(sig, diff_text, llm)
    return sig


def extract_signature_from_seed(seed: dict[str, Any]) -> VariantSignature:
    """Tạo VariantSignature từ tệp/dict đặc tả seed (ví dụ advisory hoặc mẫu nghiên cứu)."""
    return VariantSignature(
        name=str(seed.get("name") or f"Seed-{seed.get('cwe', 'Custom')}"),
        cwe=str(seed.get("cwe") or "").upper(),
        language=str(seed.get("language") or "auto").lower(),
        description=str(seed.get("description") or ""),
        sink_patterns=[str(x) for x in (seed.get("sink_patterns") or []) if str(x).strip()],
        required_guards=[str(x) for x in (seed.get("required_guards") or []) if str(x).strip()],
        guard_mode="all" if str(seed.get("guard_mode", "any")).lower() == "all" else "any",
        weak_guards=[str(x) for x in (seed.get("weak_guards") or []) if str(x).strip()],
        source_hints=[str(x) for x in (seed.get("source_hints") or []) if str(x).strip()],
        seed_files=[str(x) for x in (seed.get("seed_files") or []) if str(x).strip()],
        origin="seed_spec",
    )


_ENRICH_SYSTEM = (
    "Bạn là chuyên gia phân tích biến thể lỗ hổng (Variant Analysis) cho Python, Java và PHP. "
    "Từ bản vá (diff) và đặc trưng ban đầu, hãy đề xuất thêm các regex sink tương đương cùng họ và regex guard tương đương. "
    "Chỉ trả JSON hợp lệ: "
    '{"description":"...","extra_sink_patterns":["regex"],"extra_guards":["regex"],"weak_guards":["regex"]}. '
    "Mọi regex phải ngắn gọn, hợp lệ trong Python `re`, không quá rộng (tránh khớp mọi dòng)."
)


def enrich_signature_with_llm(sig: VariantSignature, diff_text: str, llm: LLM) -> VariantSignature:
    """Tùy chọn mở rộng đặc trưng biến thể bằng LLM; chỉ giữ các regex biên dịch được và không xóa neo tĩnh."""
    user = (
        f"Đặc trưng hiện tại: {sig.model_dump_json(exclude={'patch_delta'})}\n\n"
        f"Bản vá gốc:\n{diff_text[:4000]}"
    )
    try:
        data = ask_json(llm, _ENRICH_SYSTEM, user) or {}
    except Exception:  # noqa: BLE001
        return sig

    def _valid_regexes(items: Any, limit: int = 5) -> list[str]:
        out: list[str] = []
        if not isinstance(items, list):
            return out
        for raw in items[:limit]:
            s = str(raw).strip()
            if not s or len(s) > 160:
                continue
            try:
                re.compile(s)
            except re.error:
                continue
            out.append(s)
        return out

    sinks = list(sig.sink_patterns)
    for rx in _valid_regexes(data.get("extra_sink_patterns")):
        if rx not in sinks:
            sinks.append(rx)

    guards = list(sig.required_guards)
    for rx in _valid_regexes(data.get("extra_guards")):
        if rx not in guards:
            guards.append(rx)

    weaks = list(sig.weak_guards)
    for rx in _valid_regexes(data.get("weak_guards")):
        if rx not in weaks:
            weaks.append(rx)

    desc = str(data.get("description") or "").strip()[:300] or sig.description
    return sig.model_copy(update={
        "description": desc,
        "sink_patterns": sinks,
        "required_guards": guards,
        "weak_guards": weaks,
        "origin": "llm_enriched",
    })
