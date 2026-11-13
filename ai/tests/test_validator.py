"""Test validator tất định trên mã nguồn Python thật.

Các test ở đây cố tình KHÔNG mock tool: chúng chạy backend AST/flow-graph trên
file nguồn viết ra trong tmp_path. Mock hoá phần này sẽ làm mất đúng thứ cần
kiểm chứng — rằng bằng chứng validator đưa ra đến từ phân tích chương trình
thật, không phải từ một bảng tra cứu.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
for _p in (REPO_ROOT, REPO_ROOT / "scripts"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from ai.nodes.validator import validator_node  # noqa: E402
from ai.schemas.finding import (  # noqa: E402
    DataFlowStep,
    EvidenceBundle,
    Language,
    Location,
    NormalizedFinding,
)
from ai.schemas.state import GraphState  # noqa: E402

UNSAFE_SOURCE = '''import sqlite3
from flask import request


def unsafe_lookup():
    raw = request.args.get('name')
    conn = sqlite3.connect('db')
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE name = '" + raw + "'")
    return cur.fetchall()
'''

SAFE_SOURCE = '''import sqlite3
from flask import request


def safe_sort():
    choice = request.args.get('sort')
    if choice == 'name':
        column = 'name'
    elif choice == 'age':
        column = 'age'
    else:
        column = 'id'
    conn = sqlite3.connect('db')
    cur = conn.cursor()
    cur.execute("SELECT * FROM users ORDER BY " + column)
    return cur.fetchall()
'''


def _finding(file: str, source_line: int, sink_line: int) -> NormalizedFinding:
    return NormalizedFinding(
        finding_id="v-001",
        vuln_type="SQL_INJECTION",
        cwe="CWE-89",
        language=Language.PYTHON,
        severity="high",
        confidence=0.7,
        evidence=EvidenceBundle(
            source=Location(file=file, line=source_line, code_slice="request.args.get"),
            sink=Location(file=file, line=sink_line, code_slice="cur.execute"),
            data_flow_path=[
                DataFlowStep(file=file, line=source_line, kind="source", code="request.args.get"),
                DataFlowStep(file=file, line=sink_line, kind="sink", code="cur.execute"),
            ],
            evidence_quality=0.8,
        ),
    )


@pytest.fixture
def bound_backend(tmp_path, monkeypatch):
    """Gắn backend thật lên một cây mã nguồn tạm."""
    from python_code_tools_backend import PythonCodeToolsBackend
    from ai.tools.code_tools import CodeToolsInterface
    import ai.nodes.validator as validator_mod

    def _bind(files: dict[str, str]) -> Path:
        for name, text in files.items():
            (tmp_path / name).write_text(text, encoding="utf-8")
        backend = PythonCodeToolsBackend(tmp_path)
        tools = CodeToolsInterface()
        tools.bind(
            get_callers=backend.get_callers,
            get_callees=backend.get_callees,
            get_body=backend.get_function_body,
            get_dataflow_path=backend.get_dataflow_path,
            get_sanitizer_trace=backend.get_sanitizer_trace,
            get_backward_slice=backend.get_backward_slice,
            get_forward_slice=backend.get_forward_slice,
            get_control_flow_context=backend.get_control_flow_context,
            get_constant_propagation=backend.get_constant_propagation,
            get_sql_query_analysis=backend.get_sql_query_analysis,
            resolve_symbol=backend.resolve_symbol,
        )
        monkeypatch.setattr(validator_mod, "code_tools", tools)
        return tmp_path

    return _bind


def test_validator_confirms_real_dataflow(bound_backend):
    root = bound_backend({"unsafe.py": UNSAFE_SOURCE})
    file = str(root / "unsafe.py")
    state = GraphState(finding=_finding(file, 6, 9))

    out = validator_node(state)
    assessment = out.validator_assessment

    assert assessment.dataflow_confirmed is True
    assert assessment.constant_bound is False
    assert assessment.proved_safe_pattern is False
    assert assessment.evidence_ids
    artifact = out.evidence.get(assessment.evidence_ids[0])
    assert artifact.producer.startswith("validator/")
    assert artifact.content_hash.startswith("sha256:")


def test_dfg_predecessor_alone_does_not_confirm_a_different_source(bound_backend):
    root = bound_backend({"unsafe.py": UNSAFE_SOURCE})
    finding = _finding(str(root / "unsafe.py"), 1, 9)
    assessment = validator_node(GraphState(finding=finding)).validator_assessment
    assert assessment.dataflow_confirmed is False
    assert any("chưa nối được source" in note for note in assessment.notes)


@pytest.mark.parametrize(("body", "status"), [
    ("cur.execute('SELECT * FROM users WHERE name=?', (raw,))", "supported"),
    ("cur.execute(f'SELECT * FROM users WHERE name={raw}')", "refuted"),
    ("cur.execute('SELECT * FROM users WHERE name=' + raw)", "refuted"),
    ("query = 'SELECT * FROM users WHERE name=?'\n    if raw:\n        query = raw\n    cur.execute(query)", "unknown"),
    ("query = make_query(raw)\n    cur.execute(query)", "unknown"),
    ("query = 'SELECT * FROM users WHERE name=?'\n    cur.execute(query, (raw,))", "supported"),
    ("query = f'SELECT * FROM users WHERE name={raw}'\n    cur.execute(query)", "refuted"),
    ("query = 'a'\n    query = 'b'\n    cur.execute(query, (raw,))", "supported"),
    ("if raw:\n        query = 'a'\n    else:\n        query = 'b'\n    cur.execute(query, (raw,))", "supported"),
    ("query = 'safe'\n    if raw:\n        query = f'unsafe {raw}'\n    cur.execute(query, (raw,))", "unknown"),
    ("query = 'safe'\n    for x in raw:\n        query = x\n    cur.execute(query, (raw,))", "unknown"),
])
def test_sql_observations_preserve_uncertainty(bound_backend, body, status):
    source = "def lookup(cur, raw):\n    " + body + "\n"
    root = bound_backend({"case.py": source})
    line = len(source.splitlines())
    state = GraphState(finding=_finding(str(root / "case.py"), 1, line), commit_sha="abc123")
    out = validator_node(state)
    observation = out.evidence.assessments[0]
    assert observation.status == status
    assert observation.commit_sha == "abc123"
    assert observation.source_hash.startswith("sha256:")
    assert observation.line == line
    assert out.evidence.get(observation.artifact_id) is not None
    assert out.validator_assessment.proved_safe_pattern is False


def test_missing_locations_do_not_create_dataflow():
    from scripts.run_ai_multiagent_benchmark import to_ai_finding
    finding = to_ai_finding({"id": "x", "type": "SQL_INJECTION", "language": "python"})
    assert finding.evidence.data_flow_path == []
    from ai.nodes.evidence_inventory import evidence_inventory_node
    assert not evidence_inventory_node(GraphState(finding=finding)).evidence.artifacts


def test_sql_cross_file_return_is_not_guessed(bound_backend):
    root = bound_backend({
        "query.py": "def build(raw):\n    return f'SELECT {raw}'\n",
        "app.py": "from query import build\ndef lookup(cur, raw):\n    query = build(raw)\n    cur.execute(query)\n",
    })
    out = validator_node(GraphState(finding=_finding(str(root / "app.py"), 2, 4)))
    assert out.evidence.assessments[0].status == "unknown"
    assert out.validator_assessment.proved_safe_pattern is False


def test_validator_links_only_exact_supported_claim_to_evidence(bound_backend):
    from ai.schemas.hypothesis import Assumption, StructuredHypothesis
    source = "def lookup(cur, raw):\n    cur.execute('SELECT ?', (raw,))\n"
    root = bound_backend({"case.py": source})
    hypothesis = StructuredHypothesis(assumptions=[
        Assumption(id="sql", text="SQL dùng literal và đối số riêng", claim_key="sql_literal_or_local_literal_with_separate_argument"),
        Assumption(id="other", text="Toàn bộ ứng dụng an toàn"),
    ], trigger_path=[])
    out = validator_node(GraphState(finding=_finding(str(root / "case.py"), 1, 2), hypothesis=hypothesis))
    verified, other = out.hypothesis.assumptions
    assert verified.verification_status == "supported"
    assert out.evidence.get(verified.verified_evidence_ids[0]) is not None
    assert other.verification_status == "unknown"
    assert not other.verified_evidence_ids
    assert not out.validator_assessment.proved_safe_pattern


def test_equal_payloads_from_different_locations_keep_provenance():
    from ai.schemas.evidence import EvidenceLedger
    ledger = EvidenceLedger()
    first = ledger.add(artifact_type="source_snippet", producer="core", payload={}, file_path="a.py", line_start=1)
    second = ledger.add(artifact_type="source_snippet", producer="core", payload={}, file_path="b.py", line_start=1)
    assert first.artifact_id != second.artifact_id


def test_validator_keeps_constant_candidate_for_review(bound_backend):
    """Literal là gợi ý, chưa phải chứng minh đầy đủ mọi đường đi."""
    root = bound_backend({"safe.py": SAFE_SOURCE})
    file = str(root / "safe.py")
    state = GraphState(finding=_finding(file, 6, 15))

    out = validator_node(state)
    assessment = out.validator_assessment

    assert assessment.constant_bound is False
    assert assessment.proved_safe_pattern is False
    assert any("chưa chứng minh" in note for note in assessment.notes)
    # Sink nằm SAU khối if chứ không nằm trong nó, nên không có guard nào bao
    # quanh sink. Tính an toàn ở đây đến từ ràng buộc hằng số của biến, và
    # phân biệt này quan trọng: hai cơ chế cần hai loại bằng chứng khác nhau.
    assert assessment.guarded_by_control_flow is False


def test_validator_reports_unavailable_tools_instead_of_guessing():
    """Không có backend thì validator phải nói rõ, không được kết luận an toàn."""
    from ai.tools.code_tools import CodeToolsInterface
    import ai.nodes.validator as validator_mod

    original = validator_mod.code_tools
    validator_mod.code_tools = CodeToolsInterface()
    try:
        state = GraphState(finding=_finding("khong_ton_tai.py", 1, 2))
        out = validator_node(state)
    finally:
        validator_mod.code_tools = original

    assessment = out.validator_assessment
    assert assessment.proved_safe_pattern is False
    assert assessment.tools_unavailable
    assert any("chưa gắn backend" in note for note in assessment.notes)
    # Đường ứng viên không thay thế được việc kiểm chứng độc lập.
    assert assessment.dataflow_confirmed is False
    assert any("chưa xác nhận độc lập" in note for note in assessment.notes)
    assert out.evidence.assessments[0].status == "unknown"
    assert out.evidence.assessments[0].source_hash is None


# --- các mẫu mà validator từng kết luận sai ------------------------------
AUGMENTED_SOURCE = '''import subprocess
from flask import request


def build_command():
    bar = request.args.get('cmd')
    argStr = ""
    if True:
        argStr = "sh -c "
    argStr += f"echo {bar}"
    proc = subprocess.run(argStr, shell=True)
    return proc
'''

MUTATED_LIST_SOURCE = '''import subprocess
from flask import request


def build_args():
    bar = request.args.get('cmd')
    argList = []
    argList.append("sh")
    argList.append("-c")
    argList.append(f"echo {bar}")
    proc = subprocess.run(argList)
    return proc
'''

EARLY_RETURN_SOURCE = '''from flask import request


def guarded_exec():
    param = request.args.get('p')
    bar = param
    if not bar.startswith("'") or not bar.endswith("'"):
        return "Chỉ chấp nhận chuỗi literal."
    exec(bar)
    return "ok"
'''


def test_augmented_assignment_is_not_constant_bound(bound_backend):
    """`s = ""` rồi `s += f"...{bẩn}"` KHÔNG phải ràng buộc hằng số.

    Đây là ca validator từng kết luận sai: chỉ xét `ast.Assign` nên phép gán
    cộng dồn nuốt trọn dữ liệu người dùng mà không để lại dấu vết nào, và một
    command injection thật bị chứng nhận là an toàn.
    """
    root = bound_backend({"aug.py": AUGMENTED_SOURCE})
    file = str(root / "aug.py")
    state = GraphState(finding=_finding(file, 6, 11))

    assessment = validator_node(state).validator_assessment
    assert assessment.constant_bound is False
    assert assessment.proved_safe_pattern is False


def test_mutating_call_is_not_constant_bound(bound_backend):
    """`lst = []` rồi `lst.append(f"...{bẩn}")` cũng không phải hằng số."""
    root = bound_backend({"mut.py": MUTATED_LIST_SOURCE})
    file = str(root / "mut.py")
    state = GraphState(finding=_finding(file, 6, 11))

    assessment = validator_node(state).validator_assessment
    assert assessment.constant_bound is False
    assert assessment.proved_safe_pattern is False


def test_early_return_guard_is_observed_but_not_proof(bound_backend):
    """Guard được ghi nhận, chưa chứng minh được ngữ nghĩa bảo vệ."""
    root = bound_backend({"guard.py": EARLY_RETURN_SOURCE})
    file = str(root / "guard.py")
    state = GraphState(finding=_finding(file, 5, 9))

    assessment = validator_node(state).validator_assessment
    assert assessment.guarded_by_early_return is True
    assert assessment.proved_safe_pattern is False


@pytest.mark.parametrize("body", [
    "    if not raw:\n        return\n",
    "    raw.strip()\n",
    "    if raw == 'admin':\n        return\n",
])
def test_heuristic_guard_or_sanitizer_does_not_prove_sql_safe(bound_backend, body):
    source = (
        "from flask import request\n"
        "def lookup(cur):\n"
        "    raw = request.args.get('name')\n"
        + body
        + "    cur.execute('SELECT * FROM users WHERE name = ' + raw)\n"
    )
    root = bound_backend({"case.py": source})
    sink_line = len(source.splitlines())
    state = GraphState(finding=_finding(str(root / "case.py"), 3, sink_line))
    state.finding.severity = "medium"
    reviewed = validator_node(state)
    assessment = reviewed.validator_assessment
    assert assessment.proved_safe_pattern is False
    from ai.config import get_settings
    from ai.policies.suppression import apply_suppression_policy
    from ai.schemas.verdict import TriageState

    settings = get_settings().model_copy(update={
        "require_evidence_citations": False,
        "require_static_validation_for_false_positive": True,
    })
    outcome = apply_suppression_policy(reviewed, TriageState.SUPPRESSED, settings)
    assert outcome.triage_state == TriageState.NEEDS_REVIEW
    assert outcome.safe_suppression is False


def test_conditional_literal_assignment_does_not_prove_parameter_safe(bound_backend):
    source = (
        "def lookup(cur, raw, choice):\n"
        "    if choice:\n"
        "        raw = 'safe'\n"
        "    cur.execute('SELECT * FROM users WHERE name = ' + raw)\n"
    )
    root = bound_backend({"conditional.py": source})
    assessment = validator_node(
        GraphState(finding=_finding(str(root / "conditional.py"), 1, 4))
    ).validator_assessment
    assert assessment.proved_safe_pattern is False
