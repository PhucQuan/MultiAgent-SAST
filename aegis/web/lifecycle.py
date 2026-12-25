"""Luật nghiệp vụ của finding, tách khỏi API: trạng thái hiệu lực, so sánh hai lượt quét, quality gate.

Mọi con số trên giao diện (tổng quan, danh sách, gate, SARIF) đều tính từ các hàm ở đây để không lệch nhau.
Hàm trong tệp này thuần túy: nhận dữ liệu, trả dữ liệu, không đọc đĩa hay cơ sở dữ liệu.

Một "row" là bản rút gọn của finding: fp, fp1, sev, osev, tier, status, cwe, file, line, lang, id.
"""
from __future__ import annotations

from collections import Counter

SEVERITIES = ("critical", "high", "medium", "low", "info")
_RANK = {s: i for i, s in enumerate(SEVERITIES)}

# Quyết định của reviewer -> kết luận nghiệp vụ. "suppressed" là tên cũ của accepted risk.
RESOLVING = {"false_positive": "false_positive", "accepted_risk": "accepted_risk", "suppressed": "accepted_risk"}
DISPOSITIONS = {"confirmed", "false_positive", "accepted_risk", "suppressed", "needs_review", "reopen"}
FP_REASONS = {"sanitized", "not_reachable", "trusted_input", "test_code", "wrong_rule", "other"}

DEFAULT_POLICY = {
    "enabled": True,
    "min_severity": "high",      # finding từ mức này trở lên mới được xét
    "scope": "new",              # new: chỉ finding mới so với lượt trước; all: mọi finding đang mở
    "max_findings": 0,           # số finding đã xác định là lỗi được phép còn mở
    "block_undecided": False,    # True: finding chưa có kết luận cũng làm gate trượt
}


def expired(feedback: dict | None, today: str) -> bool:
    """Chấp nhận rủi ro có thời hạn: quá hạn thì finding mở lại."""
    until = (feedback or {}).get("expires_at")
    return bool(until) and until[:10] < today[:10]


def resolution(status: str | None, feedback: dict | None, today: str) -> str:
    """open | dismissed | false_positive | accepted_risk. Quyết định của người luôn thắng kết luận của máy."""
    disposition = (feedback or {}).get("disposition")
    if disposition in RESOLVING and not expired(feedback, today):
        return RESOLVING[disposition]
    if disposition in ("confirmed", "needs_review", *RESOLVING):
        return "open"             # reviewer xác nhận, yêu cầu xem lại, hoặc chấp nhận rủi ro đã hết hạn
    return "dismissed" if status == "suppressed" else "open"


def verdict_of(status: str | None, feedback: dict | None) -> str:
    """Mức chắc chắn của một finding đang mở: actionable (người, AI hoặc thực thi nói là lỗi) hay undecided."""
    if (feedback or {}).get("disposition") == "confirmed" or status in ("confirmed", "likely"):
        return "actionable"
    return "undecided"


def compact(findings: list[dict]) -> list[dict]:
    rows = []
    for f in findings:
        meta = f.get("metadata") or {}
        labels = meta.get("cwe") or []
        rows.append({
            "id": f.get("id"), "fp": f.get("fingerprint"), "fp1": f.get("fingerprint_v1"),
            "sev": str(f.get("severity") or "info").lower(), "osev": str(meta.get("original_severity") or "").lower() or None,
            "tier": "hotspot" if f.get("tier") == "hotspot" else "vulnerability",
            "status": f.get("triage_status"), "cwe": str(labels[0]).split(":")[0].strip() if labels else "",
            "file": f.get("file") or "?", "line": f.get("line"), "rule": f.get("rule_id") or f.get("type"), "lang": f.get("language"),
        })
    return rows


def feedback_for(row: dict, dispositions: dict[str, dict]) -> dict | None:
    return dispositions.get((row.get("fp") or "")[:200]) or dispositions.get((row.get("fp1") or "")[:200])


def severity_of(row: dict, feedback: dict | None) -> str:
    """Hotspot bị hạ về LOW vì chưa có nguồn; khi reviewer xác nhận là lỗi thì trả về mức gốc."""
    if (feedback or {}).get("disposition") == "confirmed" and row.get("osev"):
        return row["osev"]
    return row["sev"]


def tier_of(row: dict, feedback: dict | None) -> str:
    return "vulnerability" if (feedback or {}).get("disposition") == "confirmed" else row["tier"]


def comparable(a: dict, b: dict) -> bool:
    """Hai lượt dùng cùng engine và cấu hình, nên finding biến mất là do mã đổi chứ không phải do công cụ đổi."""
    ea, eb = a.get("engine") or {}, b.get("engine") or {}
    if not ea.get("loaded_commit") or ea.get("loaded_dirty") or eb.get("loaded_dirty"):
        return False
    keys = ("loaded_commit", "semgrep", "model")
    return all(ea.get(k) == eb.get(k) for k in keys) and all(
        a.get(k) == b.get(k) for k in ("ai", "language", "depth", "health"))


def compare(rows: list[dict], baseline: list[dict] | None, dispositions: dict[str, dict], today: str) -> dict:
    """Đối chiếu theo fingerprint. Trả về trạng thái từng finding đang mở và các finding mở trước đây nay không còn.

    new: lượt trước không thấy; reopened: lượt trước có nhưng đã bị loại; recurring: lượt trước cũng đang mở."""
    if baseline is None:
        return {"state": {}, "new": 0, "reopened": 0, "recurring": 0, "gone": 0, "dismissed_since": 0}
    before = {r["fp"]: resolution(r["status"], feedback_for(r, dispositions), today) for r in baseline}
    was_machine_open = {r["fp"] for r in baseline if r["status"] != "suppressed"}
    state, present = {}, set()
    for r in rows:
        present.add(r["fp"])
        if resolution(r["status"], feedback_for(r, dispositions), today) != "open":
            continue
        if r["fp"] not in before:
            state[r["fp"]] = "new"
        elif before[r["fp"]] == "open" or r["fp"] in was_machine_open:
            state[r["fp"]] = "recurring"
        else:
            state[r["fp"]] = "reopened"
    n = Counter(state.values())
    open_before = {fp for fp, res in before.items() if res == "open"}
    return {"state": state, "new": n["new"], "reopened": n["reopened"], "recurring": n["recurring"],
            "gone": len(open_before - present), "dismissed_since": len({fp for fp in open_before & present if fp not in state})}


def evaluate_gate(policy: dict, rows: list[dict], state: dict[str, str], has_baseline: bool, dispositions: dict[str, dict],
                  today: str, partial: bool) -> dict:
    """passed | failed | review | incomplete | off.

    "review" nghĩa là không có lỗi đã xác định nào vượt ngưỡng nhưng còn finding chưa ai kết luận: không gọi đó là đạt.
    Lượt quét đầu tiên chưa có gì để so nên xét mọi finding đang mở."""
    policy = {**DEFAULT_POLICY, **(policy or {})}
    scope = policy["scope"] if has_baseline else "all"
    limit = _RANK[policy["min_severity"]]
    actionable, undecided, known = [], [], 0
    for r in rows:
        fb = feedback_for(r, dispositions)
        if resolution(r["status"], fb, today) != "open" or tier_of(r, fb) == "hotspot":
            continue
        if _RANK.get(severity_of(r, fb), 4) > limit:
            continue
        if scope == "new" and state.get(r["fp"]) == "recurring":
            known += 1
            continue
        (actionable if verdict_of(r["status"], fb) == "actionable" else undecided).append(r["id"])
    level = "critical severity" if policy["min_severity"] == "critical" else f"{policy['min_severity']} severity or above"
    what = f"{'new ' if scope == 'new' else ''}findings at {level}"
    reasons = []
    if not policy["enabled"]:
        status = "off"
    elif len(actionable) > policy["max_findings"]:
        status = "failed"
        reasons.append(f"{len(actionable)} confirmed or likely {what}; the policy allows {policy['max_findings']}.")
    elif policy["block_undecided"] and undecided:
        status = "failed"
        reasons.append(f"{len(undecided)} undecided {what}; the policy blocks undecided findings.")
    elif partial:
        status = "incomplete"
        reasons.append("The scan is partial, so a pass cannot be claimed.")
    elif undecided:
        status = "review"
        reasons.append(f"No confirmed or likely {what}, but {len(undecided)} still need a decision.")
    else:
        status = "passed"
        reasons.append(f"No open {what}.")
    if known and policy["enabled"]:
        # Đạt vì không có lỗi mới, không phải vì sạch: phải nói rõ phần đã biết từ trước vẫn còn đó.
        reasons.append(f"{known} known {'finding is' if known == 1 else 'findings are'} still open at that level and not counted.")
    return {"status": status, "scope": scope, "known": known, "policy": policy, "blocking": len(actionable), "undecided": len(undecided),
            "blocking_ids": actionable[:200], "reasons": reasons}


def posture(rows: list[dict], dispositions: dict[str, dict], today: str) -> dict:
    """Số liệu của một lượt quét sau khi áp quyết định của reviewer. Vulnerability và hotspot luôn đếm riêng."""
    sev, triage, verdicts, cwe, langs, files, reviewed = (Counter() for _ in range(7))
    file_sev: dict[str, str] = {}
    hotspots = resolved = 0
    for r in rows:
        fb = feedback_for(r, dispositions)
        res = resolution(r["status"], fb, today)
        if fb and fb.get("disposition") != "needs_review":
            reviewed["confirmed" if res == "open" and fb["disposition"] == "confirmed" else res] += 1
        triage["suppressed" if res != "open" else "needs-review" if r["status"] == "suppressed" else r["status"]] += 1
        if res != "open":
            resolved += 1
            continue
        if tier_of(r, fb) == "hotspot":
            hotspots += 1
            continue
        s = severity_of(r, fb)
        sev[s] += 1
        verdicts[verdict_of(r["status"], fb)] += 1
        if r["cwe"]:
            cwe[r["cwe"]] += 1
        if r["lang"]:
            langs[r["lang"]] += 1
        files[r["file"]] += 1
        if _RANK.get(s, 4) < _RANK.get(file_sev.get(r["file"], "info"), 4) or r["file"] not in file_sev:
            file_sev[r["file"]] = s
    top = sorted(files.items(), key=lambda kv: (_RANK.get(file_sev[kv[0]], 4), -kv[1]))[:8]
    return {
        "open": sum(sev.values()), "hotspots": hotspots, "resolved": resolved,
        "by_severity": {s: sev[s] for s in SEVERITIES if s != "info" or sev[s]},
        "actionable": verdicts["actionable"], "undecided": verdicts["undecided"],
        "by_triage": {k: triage[k] for k in ("confirmed", "likely", "needs-review", "untriaged", "suppressed")},
        "reviewed": {k: reviewed[k] for k in ("confirmed", "false_positive", "accepted_risk")},
        "insights": {"top_cwe": cwe.most_common(6), "languages": dict(langs),
                     "top_files": [{"path": k, "count": n, "severity": file_sev[k]} for k, n in top]},
    }
