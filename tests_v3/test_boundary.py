"""Ranh giới tin cậy và kho mô hình API: liệt kê chỗ dữ liệu từ điểm vào đi tới API ngoài, rồi gán nhãn một lần (LLM giả)."""
import json

from aegis.autonomous import AutonomousOrchestrator
from aegis.autonomous.api_models import ApiModel, ApiModelStore, label_apis
from aegis.autonomous.boundary import find_boundaries
from aegis.llm.client import ScriptedLLM

# Thư viện Java thu nhỏ theo đúng dạng CVE-2026-59344: khóa lọc đi qua hàm private rồi vào một lớp trích xuất bên ngoài.
CONVERTER = """package demo.store;

import com.vendor.util.Filters;
import com.vendor.util.extractor.ReflectiveExtractor;
import java.util.List;

public class FilterConverter {
    public Object convert(Expression expression) {
        return Filters.equal(extractor(expression.left()), "x");
    }

    private Object extractor(Operand op) {
        List<String> seen = List.of(op.key());
        String safe = String.valueOf(op.key());
        return new ReflectiveExtractor<>(((Key) op).key());
    }
}
"""
STORE = """package demo.store;

public class Store {
    private final FilterConverter converter = new FilterConverter();

    public void doDelete(java.util.List<String> ids) {
        Object f = this.converter.convert(null);
    }
}
"""
SPRING_APP = """package demo.web;

import org.springframework.web.bind.annotation.GetMapping;
import com.vendor.Template;

public class Controller {
    @GetMapping("/render")
    public String render(String name) {
        return Template.compile(name);
    }

    public String helper(String other) {
        return Template.compile(other);
    }
}
"""


def _java_lib(tmp_path):
    d = tmp_path / "lib" / "src" / "main" / "java" / "demo" / "store"
    d.mkdir(parents=True)
    (d / "FilterConverter.java").write_text(CONVERTER, encoding="utf-8")
    (d / "Store.java").write_text(STORE, encoding="utf-8")
    return tmp_path / "lib"


def test_library_mode_reaches_external_extractor_through_private_helper(tmp_path):
    res = find_boundaries(_java_lib(tmp_path))
    assert res["stats"]["java"]["mode"] == "library"  # Store.doDelete không phải servlet nên không chuyển sang chế độ ứng dụng
    by_api = {b.api: b for b in res["boundaries"]}
    b = by_api["new com.vendor.util.extractor.ReflectiveExtractor"]
    assert b.line == 15 and b.args == [0] and b.chain == ["FilterConverter.convert", "FilterConverter.extractor"]
    assert "com.vendor.util.Filters.equal" in by_api
    assert not any(a.startswith(("java.util", "String")) for a in by_api)  # lớp chuẩn chỉ chứa dữ liệu thì bỏ qua


def test_app_mode_only_follows_routes(tmp_path):
    d = tmp_path / "app"
    d.mkdir()
    (d / "Controller.java").write_text(SPRING_APP, encoding="utf-8")
    res = find_boundaries(d)
    assert res["stats"]["java"]["mode"] == "app" and res["stats"]["java"]["entries"] == 1
    assert [(b.api, b.line) for b in res["boundaries"]] == [("com.vendor.Template.compile", 9)]  # helper không phải điểm vào


def test_python_library_and_route_modes(tmp_path):
    lib = tmp_path / "pylib"
    lib.mkdir()
    (lib / "api.py").write_text(
        "import json\nimport yaml\n\n"
        "def lookup(obj, field):\n    json.dumps(field)\n    return _get(obj, field)\n\n"
        "def _get(o, f):\n    return getattr(o, f)\n\n"
        "def load(text):\n    return yaml.load(text)\n", encoding="utf-8")
    res = find_boundaries(lib)
    apis = {(b.api, b.line) for b in res["boundaries"]}
    assert res["stats"]["python"]["mode"] == "library"
    assert ("builtins.getattr", 9) in apis and ("yaml.load", 12) in apis and not any(a.startswith("json") for a, _ in apis)
    app = tmp_path / "pyapp"
    app.mkdir()
    (app / "web.py").write_text(
        "import subprocess\nfrom flask import Flask\napp = Flask(__name__)\n\n"
        "@app.get('/run')\ndef run(cmd):\n    return subprocess.run(cmd)\n\n"
        "def tool(cmd):\n    return subprocess.call(cmd)\n", encoding="utf-8")
    res = find_boundaries(app)
    assert res["stats"]["python"]["mode"] == "app" and [b.api for b in res["boundaries"]] == ["subprocess.run"]


def test_label_once_and_manual_label_wins(tmp_path):
    root = _java_lib(tmp_path)
    bs = find_boundaries(root)["boundaries"]
    calls = []

    def handler(system, user):
        calls.append(user)
        kind = "sink" if "ReflectiveExtractor" in user.split("\n")[0] else "propagator"
        return json.dumps({"kind": kind, "cwe": "CWE-470" if kind == "sink" else "", "reason": "r", "confidence": 0.6})

    shipped = tmp_path / "shipped.json"
    shipped.write_text(json.dumps([{"api": "com.vendor.util.Filters.equal", "kind": "safe", "reason": "reviewed"}]), encoding="utf-8")
    learned = tmp_path / "learned.json"
    store = ApiModelStore(shipped=shipped, learned=learned)
    out = label_apis(ScriptedLLM(handler), root, bs, store)
    assert out == {"sink": 1} and len(calls) == 1  # Filters.equal đã có nhãn duyệt tay nên không hỏi lại
    assert store.get("new com.vendor.util.extractor.ReflectiveExtractor").kind == "sink"
    store.put(ApiModel(api="com.vendor.util.Filters.equal", kind="sink", provenance="llm"))
    assert store.get("com.vendor.util.Filters.equal").kind == "safe"  # nhãn máy không ghi đè nhãn người duyệt
    again = ApiModelStore(shipped=shipped, learned=learned)
    assert again.get("new com.vendor.util.extractor.ReflectiveExtractor").provenance == "llm"
    assert label_apis(ScriptedLLM(handler), root, bs, again) == {} and len(calls) == 1  # lần quét sau dùng lại, không gọi LLM


def test_orchestrator_turns_sink_boundary_into_candidate(tmp_path, monkeypatch):
    root = _java_lib(tmp_path)
    monkeypatch.setattr("aegis.web.scan_service.run_scan", lambda *a, **k: {"report": {"findings": []}, "files": 2})

    def handler(system, user):
        if "phân loại API" in system:
            sink = "ReflectiveExtractor" in user.split("\n")[0]
            return json.dumps({"kind": "sink" if sink else "safe", "cwe": "CWE-470" if sink else "", "reason": "reflection", "confidence": 0.6})
        if "tác tử lập kế hoạch" in system:
            return json.dumps({"thought": "ok", "action": "finish"})
        return json.dumps({"action": "final", "summary": "", "candidates": []})

    out = AutonomousOrchestrator(root, "audit the filter converter", enable_ai=True, llm=ScriptedLLM(handler),
                                 investigate_budget=0).run()
    tb = [f for f in out["report"]["findings"] if f["type"] == "trust-boundary"]
    assert [(f["file"].split("/")[-1], f["line"], f["cwe"]) for f in tb] == [("FilterConverter.java", 15, "CWE-470")]
    assert tb[0]["triage_status"] == "needs-review"  # chỉ là ứng viên, chưa được xác nhận
    rows = [r for r in out["report"]["coverage"]["rows"] if r["risk_area"] == "BOUNDARY"]
    assert any(r["outcome"] == "no_issue_found" and "Filters.equal" in r["surface"] for r in rows)
    assert any(r["outcome"] == "needs_follow_up" and "ReflectiveExtractor" in r["surface"] for r in rows)


def test_old_prompt_labels_are_asked_again(tmp_path):
    learned = tmp_path / "learned.json"
    learned.write_text(json.dumps([{"api": "x.Y.z", "kind": "safe", "provenance": "llm", "prompt_version": 1}]), encoding="utf-8")
    assert ApiModelStore(shipped=None, learned=learned).get("x.Y.z") is None


def test_read_file_reports_where_it_was_cut(tmp_path):
    from aegis.triage.strategies.agent_tools import ToolBox

    (tmp_path / "big.py").write_text("\n".join(f"x{i} = {'a' * 60}" for i in range(1, 201)), encoding="utf-8")
    ev = ToolBox(tmp_path, max_chars=1000).read_file("big.py", 1, 200)
    last = int(ev.ref.rsplit("-", 1)[1])
    assert 1 < last < 200 and f"đọc tiếp từ dòng {last + 1}" in ev.content  # ref khớp nội dung thật, không ghi 1-200
