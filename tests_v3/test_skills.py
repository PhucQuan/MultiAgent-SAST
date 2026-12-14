"""Tự sinh kỹ năng theo dự án: chỉ nhận định danh có thật, kiểm chứng bằng mã, đưa vào bằng chứng đúng tệp."""
import json

from aegis.skills.runtime import skill_context
from aegis.skills.synth import shared_helpers, synthesize


class _LLM:
    def __init__(self, reply):
        self.reply = reply

    def chat(self, system, user, **kw):
        return json.dumps(self.reply)


def test_skill_runtime_loads_body_and_records_revision(tmp_path):
    path = tmp_path / "skills" / "audit" / "SKILL.md"
    path.parent.mkdir(parents=True)
    path.write_text("---\nname: fp-check\ndescription: taint audit\n---\nĐọc guard trước sink.", encoding="utf-8")
    text, manifest = skill_context("taint audit", root=tmp_path, max_chars=2000)
    assert "Đọc guard trước sink." in text
    assert len(manifest) == 1 and len(manifest[0]["sha256"]) == 64
    limited, revision = skill_context("taint audit", root=tmp_path, max_chars=12)
    assert len(limited) == 12 and revision[0]["truncated"]
    assert skill_context("audit", packs=["missing"], root=tmp_path) == ("", [])


def _proj(tmp_path):
    (tmp_path / "helpers.py").write_text(
        "def get_safe_value(request, name):\n    return 'bar'\n\n"
        "def read_param(request, name):\n    return request.args.get(name)\n", encoding="utf-8")
    for i in range(3):
        (tmp_path / f"view{i}.py").write_text(
            "from helpers import get_safe_value, read_param\n"
            "def init(app):\n    v = get_safe_value(None, 'x')\n    w = read_param(None, 'y')\n", encoding="utf-8")
    return tmp_path


def test_shared_helpers_skip_framework_entry_points(tmp_path):
    names = {h.name for h in shared_helpers(_proj(tmp_path))}
    assert names == {"get_safe_value", "read_param"}      # 'init' định nghĩa ở nhiều tệp nên bị bỏ


def test_synthesize_grounds_ids_and_verifies_roles(tmp_path):
    root = _proj(tmp_path)
    ids = {h.name: f"h{i}" for i, h in enumerate(shared_helpers(root), 1)}
    reply = {"skills": [
        {"id": ids["get_safe_value"], "role": "source", "cwes": [], "summary": "trả về hằng số"},   # không chạm request -> hạ mức
        {"id": ids["read_param"], "role": "source", "cwes": [], "summary": "đọc tham số truy vấn"},
        {"id": "bia.py:1", "role": "sink", "cwes": ["CWE-78"], "summary": "bịa"}]}
    sk = synthesize(_LLM(reply), root)
    roles = {s.helper.name: (s.role, s.verified) for s in sk.skills}
    assert roles == {"get_safe_value": ("neutral", False), "read_param": ("source", True)}
    assert sk.stats["rejected_ids"] == 1
    ev = sk.for_file("x = read_param(r, 'q')")
    assert len(ev) == 1 and ev[0].ref.startswith("helpers.py:4") and "read_param" in ev[0].content
    assert sk.for_file("nothing here") == []
