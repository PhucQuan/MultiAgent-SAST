"""Cross-engine finding normalization and consensus-based merging.

Each engine (Aegis core, Semgrep, AgentGG, Shannon, SkillSpector, entropy
discovery) reports findings in its own shape. This module normalizes them
into a unified dict and merges findings that point at the same code region:

    same file  AND  |line_a - line_b| <= 2  AND  same vulnerability family

Engine agreement is a deterministic false-positive-reduction signal:
independent engines rarely all hallucinate the same location. The merge
therefore exposes ``agreement`` (number of agreeing engines) and folds it
into ``confidence`` via a monotonic consensus curve.

This module is LLM-free and side-effect free so it can be unit tested
without any external tool installed.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

# ---------------------------------------------------------------------------
# Vulnerability family mapping
# ---------------------------------------------------------------------------

# Canonical families shared by the Aegis core and the benchmark scorer.
FAMILIES = (
    "SQL_INJECTION",
    "COMMAND_INJECTION",
    "CODE_INJECTION",
    "PATH_TRAVERSAL",
    "INSECURE_DESERIALIZATION",
    "SSRF",
    "OPEN_REDIRECT",
    "XSS",
    "XXE",
    "LDAP_INJECTION",
    "XPATH_INJECTION",
    "HARDCODED_SECRET",
    "WEAK_CRYPTO",
    "WEAK_HASH",
    "WEAK_RANDOMNESS",
    "INSECURE_COOKIE",
    "TRUST_BOUNDARY",
    "BROKEN_AUTHENTICATION",
    "BROKEN_ACCESS_CONTROL",
    "CSRF",
    "CORS_MISCONFIGURATION",
    "RACE_CONDITION",
    "PROMPT_INJECTION",
    "INFO_EXPOSURE",
    "RATE_LIMITING",
    "OTHER",
)

# Exact CWE -> family (checked first, most precise).
_CWE_TO_FAMILY = {
    "CWE-89": "SQL_INJECTION",
    "CWE-564": "SQL_INJECTION",
    "CWE-78": "COMMAND_INJECTION",
    "CWE-77": "COMMAND_INJECTION",
    "CWE-94": "CODE_INJECTION",
    "CWE-95": "CODE_INJECTION",
    "CWE-22": "PATH_TRAVERSAL",
    "CWE-502": "INSECURE_DESERIALIZATION",
    "CWE-918": "SSRF",
    "CWE-601": "OPEN_REDIRECT",
    "CWE-79": "XSS",
    "CWE-611": "XXE",
    "CWE-776": "XXE",
    "CWE-827": "XXE",
    "CWE-90": "LDAP_INJECTION",
    "CWE-643": "XPATH_INJECTION",
    "CWE-798": "HARDCODED_SECRET",
    "CWE-259": "HARDCODED_SECRET",
    "CWE-327": "WEAK_CRYPTO",
    "CWE-328": "WEAK_HASH",
    "CWE-330": "WEAK_RANDOMNESS",
    "CWE-331": "WEAK_RANDOMNESS",
    "CWE-338": "WEAK_RANDOMNESS",
    "CWE-614": "INSECURE_COOKIE",
    "CWE-501": "TRUST_BOUNDARY",
    "CWE-916": "TRUST_BOUNDARY",
    "CWE-287": "BROKEN_AUTHENTICATION",
    "CWE-306": "BROKEN_AUTHENTICATION",
    "CWE-284": "BROKEN_ACCESS_CONTROL",
    "CWE-862": "BROKEN_ACCESS_CONTROL",
    "CWE-863": "BROKEN_ACCESS_CONTROL",
    "CWE-639": "BROKEN_ACCESS_CONTROL",
    "CWE-942": "CORS_MISCONFIGURATION",
    "CWE-352": "CSRF",
    "CWE-362": "RACE_CONDITION",
    "CWE-1336": "CODE_INJECTION",
    "CWE-799": "RATE_LIMITING",
    "CWE-1384": "PROMPT_INJECTION",
    "CWE-209": "INFO_EXPOSURE",
    "CWE-522": "HARDCODED_SECRET",
}

# Keyword rules, evaluated in order (specific -> general). First hit wins,
# so e.g. "deserialization" must be checked before generic words.
_KEYWORD_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("SQL_INJECTION", ("sql_injection", "sql-injection", "sql injection",
                       "sqlalchemy", "sqlmap", "sql")),
    ("COMMAND_INJECTION", ("command_injection", "command-injection",
                           "command injection", "shell_injection",
                           "os_command", "shell injection", "rce")),
    ("INSECURE_DESERIALIZATION", ("deserializ", "pickle", "yaml_load",
                                  "marshal", "shelve", "jsonpickle")),
    ("PATH_TRAVERSAL", ("path_traversal", "path-traversal", "traversal",
                        "path_injection", "directory_traversal")),
    ("SSRF", ("ssrf", "server_side_request", "server-side-request")),
    ("OPEN_REDIRECT", ("open_redirect", "open-redirect",
                       "unvalidated_redirect", "redirect")),
    ("CODE_INJECTION", ("code_injection", "code-injection",
                        "expression_injection", "unsafe_eval",
                        "template_injection", "ssti")),
    ("HARDCODED_SECRET", ("hardcoded_secret", "hardcoded-password",
                          "hardcoded_password", "credentials", "api_key",
                          "secret", "token")),
    ("WEAK_CRYPTO", ("weak_crypto", "weak-crypto", "insecure_crypto",
                     "md5", "sha1", "weak_hash", "insecure_random",
                     "des_cbc", "rc4")),
    ("TRUST_BOUNDARY", ("trust_boundary", "trust-boundary")),
    ("XXE", ("xxe", "xml_external_entity", "entity_expansion")),
    ("BROKEN_AUTHENTICATION", ("missing_auth", "missing-auth", "authentication",
                               "broken_auth", "auth_bypass")),
    ("BROKEN_ACCESS_CONTROL", ("access_control", "authorization", "idor",
                               "privilege_escalation")),
    ("CSRF", ("csrf", "cross_site_request", "cross-site-request")),
    ("CORS_MISCONFIGURATION", ("cors", "cross_origin")),
    ("RACE_CONDITION", ("race_condition", "concurrency", "time_of_check")),
    ("PROMPT_INJECTION", ("prompt_injection", "jailbreak", "prompt_leak")),
    ("INFO_EXPOSURE", ("information_disclosure", "info_leak", "stack_trace")),
    ("RATE_LIMITING", ("rate_limit", "missing_rate_limit", "brute_force")),
)

_SEVERITY_ORDER = {"critical": 5, "high": 4, "medium": 3, "low": 2,
                   "info": 1, "unknown": 0}


def map_family(rule_id: str = "", title: str = "", cwe: str = "",
               vuln_type: str = "") -> str:
    """Map an engine-specific rule to a canonical Aegis family or dynamic family."""
    cwe_norm = (cwe or "").strip().upper()
    marker = cwe_norm.find("CWE-")
    if marker >= 0:
        code = cwe_norm[marker:].split()[0].rstrip(",:;)]")
        if code in _CWE_TO_FAMILY:
            return _CWE_TO_FAMILY[code]

    explicit = (vuln_type or "").strip().replace("-", "_").upper()
    if explicit in FAMILIES:
        return explicit

    text = " ".join(
        part.lower() for part in (rule_id, title, vuln_type) if part
    ).replace("-", "_")
    for family, needles in _KEYWORD_RULES:
        for needle in needles:
            if needle in text:
                return family
    if "xss" in text or "cross_site_script" in text:
        return "XSS"
    if "ldap" in text:
        return "LDAP_INJECTION"
    if "xpath" in text:
        return "XPATH_INJECTION"

    # Dynamic family preservation: if vuln_type is explicitly provided and not generic,
    # normalize into uppercase family slug instead of hiding under OTHER.
    if vuln_type:
        candidate = vuln_type.strip().replace("-", "_").upper()
        if candidate and candidate not in ("UNKNOWN", "RULE", "AGENT", "DEFAULT", "OTHER"):
            return candidate

    return "OTHER"


def normalize_file(path: str, root: Optional[Path] = None) -> str:
    """Stable file key: relative to root when possible, forward slashes."""
    value = (path or "").strip().replace("\\", "/")
    if not value:
        return ""
    if root is not None:
        try:
            p = Path(value)
            if p.is_absolute():
                p = p.resolve()
                root_res = Path(root).resolve()
                if root_res in p.parents or p == root_res:
                    value = p.relative_to(root_res).as_posix()
            else:
                value = p.as_posix()
        except (OSError, ValueError):
            pass
    return value


def consensus_confidence(agreement: int) -> float:
    """Confidence curve for N independent engines agreeing on one location."""
    if agreement >= 3:
        return 0.85
    if agreement == 2:
        return 0.7
    return 0.5


def _sev_rank(severity: str) -> int:
    return _SEVERITY_ORDER.get((severity or "").lower(), 0)


def normalize_finding(raw: Dict[str, Any], engine: str) -> Dict[str, Any]:
    """Normalize one raw engine finding into the unified schema."""
    rule_id = str(raw.get("rule_id") or raw.get("rule") or raw.get("id") or "")
    title = str(raw.get("title") or raw.get("message") or "")
    vuln_type = str(raw.get("vuln_type") or raw.get("type") or "")
    cwe = str(raw.get("cwe") or "")
    family = map_family(rule_id=rule_id, title=title, cwe=cwe,
                        vuln_type=vuln_type)
    if family == "OTHER" and vuln_type.upper() in FAMILIES:
        family = vuln_type.upper()
    try:
        confidence = float(raw.get("confidence") or 0.0)
    except (TypeError, ValueError):
        confidence = 0.0
    return {
        "engine": engine,
        "id": str(raw.get("id") or ""),
        "rule_id": rule_id,
        "family": family,
        "severity": (raw.get("severity") or "medium").lower(),
        "file": str(raw.get("file") or ""),
        "line": int(raw.get("line") or 0),
        "title": title or family.title(),
        "description": str(raw.get("description") or raw.get("message") or ""),
        "confidence": max(0.0, min(1.0, confidence)),
        "triage_status": raw.get("triage_status") or "",
    }


def _stable_id(file: str, line: int, family: str) -> str:
    # Stable dedup identifier only (not a security context).
    digest = hashlib.sha256(f"{file}|{line}|{family}".encode("utf-8"))
    return f"ENT-{digest.hexdigest()[:10]}"


def merge_findings(
    findings: Sequence[Dict[str, Any]],
    root: Optional[Path] = None,
    line_tolerance: int = 2,
) -> List[Dict[str, Any]]:
    """Merge cross-engine findings into unified, deduplicated findings.

    Returns the merged list sorted by severity (desc), then file, then line.
    """
    groups: List[Dict[str, Any]] = []
    for raw in findings:
        item = normalize_finding(raw, str(raw.get("engine") or "unknown"))
        item["file"] = normalize_file(item["file"], root)
        if not item["file"]:
            groups.append({**item, "merged": [item], "mergeable": False})
            continue
        target = None
        for group in groups:
            if not group.get("mergeable", True):
                continue
            if (
                group["family"] == item["family"]
                and group["_file_key"] == item["file"].lower()
                and any(
                    abs(g["line"] - item["line"]) <= line_tolerance
                    for g in group["merged"]
                )
            ):
                target = group
                break
        if target is None:
            groups.append({
                **item,
                "merged": [item],
                "_file_key": item["file"].lower(),
                "mergeable": True,
            })
        else:
            target["merged"].append(item)

    merged: List[Dict[str, Any]] = []
    unlocated_counts: Dict[str, int] = {}
    for group in groups:
        members = group["merged"]
        if not group.get("mergeable", True):
            row = {k: v for k, v in members[0].items() if k != "merged"}
            row["agreement"] = 1
            # Không có vị trí mã nguồn thì từng finding phải có định danh riêng;
            # nếu không, các kết quả cùng family đều trùng ID "|0|family".
            identity = json.dumps([row["engine"], row["id"], row["rule_id"],
                                   row["title"], row["description"]], ensure_ascii=False)
            occurrence = unlocated_counts.get(identity, 0)
            unlocated_counts[identity] = occurrence + 1
            source_id = row["id"]
            row["id"] = _stable_id(identity, occurrence, row["family"])
            row["engines"] = [row["engine"]]
            row["rule_ids"] = [row["rule_id"]] if row["rule_id"] else []
            row["core_engines"] = [row["engine"]] if row["engine"] == "aegis" else []
            row["provenance"] = [{"engine": row["engine"], "id": source_id,
                                  "rule_id": row["rule_id"], "severity": row["severity"],
                                  "line": row["line"]}]
            merged.append(row)
            continue
        by_sev = sorted(members, key=lambda m: _sev_rank(m["severity"]),
                        reverse=True)
        lead = by_sev[0]
        engines = sorted({m["engine"] for m in members})
        descriptions = []
        for m in by_sev:
            desc = m["description"].strip()
            if desc and desc not in descriptions:
                descriptions.append(desc)
        merged.append({
            "id": _stable_id(lead["file"], lead["line"], lead["family"]),
            "family": lead["family"],
            "severity": lead["severity"],
            "file": lead["file"],
            "line": lead["line"],
            "title": lead["title"],
            "description": " | ".join(descriptions[:3]),
            "engines": engines,
            "agreement": len(engines),
            "confidence": max(
                consensus_confidence(len(engines)),
                max(m["confidence"] for m in members),
            ),
            "rule_ids": sorted({m["rule_id"] for m in members
                                if m["rule_id"]}),
            "triage_status": next(
                (m["triage_status"] for m in members
                 if m["triage_status"]),
                "",
            ),
            "core_engines": [m["engine"] for m in members
                             if m["engine"] == "aegis"],
            "provenance": [
                {
                    "engine": m["engine"],
                    "id": m["id"],
                    "rule_id": m["rule_id"],
                    "severity": m["severity"],
                    "line": m["line"],
                }
                for m in by_sev
            ],
        })

    merged.sort(key=lambda r: (-_sev_rank(r["severity"]), r["file"], r["line"]))
    return merged


def agreement_stats(merged: Sequence[Dict[str, Any]]) -> Dict[str, int]:
    """Distribution of findings by number of agreeing engines."""
    stats = {"single_engine": 0, "two_engines": 0, "three_plus_engines": 0}
    for row in merged:
        n = int(row.get("agreement") or 1)
        if n >= 3:
            stats["three_plus_engines"] += 1
        elif n == 2:
            stats["two_engines"] += 1
        else:
            stats["single_engine"] += 1
    return stats
