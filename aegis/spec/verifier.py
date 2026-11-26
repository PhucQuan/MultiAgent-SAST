"""Kiểm chứng spec: sinh test dương/âm, spec chỉ được nhận nếu bắt dương và bỏ âm."""
from __future__ import annotations

import shutil
import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path

from ..ir.models import TaintSpec
from ..llm.client import LLM, extract_json
from .emitter import to_semgrep_rule

RuleRunner = Callable[[str, str], bool]  # (rule_yaml, code) -> có finding không

SYSTEM = ('Sinh 2 đoạn code Python ngắn cho spec taint đã cho. "positive": dữ liệu từ source chảy thẳng tới sink. '
          '"negative": qua sanitizer hoặc dùng hằng số. Trả JSON {"positive":"...","negative":"..."}.')


def semgrep_runner(rule_yaml: str, code: str) -> bool:
    exe = shutil.which("semgrep")
    if not exe:
        raise RuntimeError("semgrep không có trong PATH")
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "rule.yml").write_text(rule_yaml, encoding="utf-8")
        (Path(d) / "t.py").write_text(code, encoding="utf-8")
        p = subprocess.run([exe, "--config", str(Path(d) / "rule.yml"), "--json", "--quiet", "--metrics=off",
                            str(Path(d) / "t.py")], capture_output=True, text=True, encoding="utf-8")
        import json
        try:
            return bool(json.loads(p.stdout).get("results"))
        except json.JSONDecodeError:
            return False


def verify(llm: LLM, spec: TaintSpec, runner: RuleRunner = semgrep_runner) -> TaintSpec:
    if not (spec.sources and spec.sinks):
        return spec.model_copy(update={"verified": False, "verification_notes": "thiếu source hoặc sink"})
    data = extract_json(llm.chat(SYSTEM, spec.model_dump_json())) or {}
    pos, neg = data.get("positive", ""), data.get("negative", "")
    if not pos or not neg:
        return spec.model_copy(update={"verified": False, "verification_notes": "LLM không sinh được test"})
    rule = to_semgrep_rule(spec)
    hit_pos, hit_neg = runner(rule, pos), runner(rule, neg)
    ok = hit_pos and not hit_neg
    note = f"pos_hit={hit_pos} neg_hit={hit_neg}"
    return spec.model_copy(update={"verified": ok, "verification_notes": note})
