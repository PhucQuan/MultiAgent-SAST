"""Kiểm thử cho MultiSurface (Java/PHP), Patch-Delta Variant Analysis và tích hợp KG/CLI."""
from __future__ import annotations

import json
from pathlib import Path

from aegis.autonomous.graph import REACHES, SINK, KnowledgeGraph
from aegis.autonomous.kg_build import build_graph
from aegis.cli import main as cli_main
from aegis.trace.multi_surface import MultiSurface
from aegis.variant import VariantEngine, extract_signature_from_diff, write_variant_report


class _FakeLLM:
    def __init__(self, payload: dict):
        self.payload = payload

    def chat(self, system: str, user: str) -> str:
        return json.dumps(self.payload, ensure_ascii=False)


def _make_java_repo(tmp_path: Path) -> Path:
    src = tmp_path / "src" / "main" / "java" / "com" / "acme"
    src.mkdir(parents=True)

    # 1. Tệp gốc đã được vá đầy đủ (normalize + startsWith)
    (src / "DownloadController.java").write_text(
        """package com.acme;
import java.nio.file.*;
public class DownloadController {
    @GetMapping("/download")
    public byte[] download(@RequestParam String name) throws Exception {
        Path base = Paths.get("/srv/data").toAbsolutePath().normalize();
        Path target = base.resolve(name).normalize();
        if (!target.startsWith(base)) {
            throw new SecurityException("blocked");
        }
        return Files.readAllBytes(target);
    }
}
""",
        encoding="utf-8",
    )

    # 2. Tệp anh em gọi liên tệp sang FileHelper chưa có guard
    (src / "ExportController.java").write_text(
        """package com.acme;
public class ExportController {
    @PostMapping("/export")
    public byte[] exportReport(@RequestParam String file) throws Exception {
        return FileHelper.readReport(file);
    }
}
""",
        encoding="utf-8",
    )
    (src / "FileHelper.java").write_text(
        """package com.acme;
import java.nio.file.*;
public class FileHelper {
    public static byte[] readReport(String file) throws Exception {
        Path p = Paths.get("/srv/reports", file);
        return Files.readAllBytes(p);
    }
}
""",
        encoding="utf-8",
    )

    # 3. Tệp anh em chỉ gọi normalize() mà quên kiểm tra startsWith() -> incomplete_guard_variant
    (src / "BackupController.java").write_text(
        """package com.acme;
import java.nio.file.*;
public class BackupController {
    @GetMapping("/backup")
    public byte[] readBackup(@RequestParam String f) throws Exception {
        Path p = Paths.get("/srv/backups").resolve(f).normalize();
        return Files.readAllBytes(p);
    }
}
""",
        encoding="utf-8",
    )
    return tmp_path


def _make_php_repo(tmp_path: Path) -> Path:
    app = tmp_path / "app"
    app.mkdir(parents=True)

    # 1. Tệp gốc đã vá allowed_classes => false
    (app / "SessionController.php").write_text(
        """<?php
class SessionController {
    public function loadSession() {
        $raw = $_COOKIE['sess'];
        return unserialize($raw, ['allowed_classes' => false]);
    }
}
""",
        encoding="utf-8",
    )

    # 2. Tệp anh em gọi qua CacheHelper chưa có guard
    (app / "ImportController.php").write_text(
        """<?php
class ImportController {
    public function importState() {
        $payload = $_POST['state'];
        return CacheHelper::restoreState($payload);
    }
}
""",
        encoding="utf-8",
    )
    (app / "CacheHelper.php").write_text(
        """<?php
class CacheHelper {
    public static function restoreState($data) {
        return unserialize($data);
    }
}
""",
        encoding="utf-8",
    )
    return tmp_path


def test_java_patch_delta_variant_analysis_cross_file(tmp_path: Path):
    repo = _make_java_repo(tmp_path)
    diff = """--- a/src/main/java/com/acme/DownloadController.java
+++ b/src/main/java/com/acme/DownloadController.java
@@ -5,3 +5,7 @@
-        Path target = Paths.get("/srv/data", name);
+        Path base = Paths.get("/srv/data").toAbsolutePath().normalize();
+        Path target = base.resolve(name).normalize();
+        if (!target.startsWith(base)) {
+            throw new SecurityException("blocked");
+        }
         return Files.readAllBytes(target);
"""
    engine = VariantEngine()
    report = engine.run_from_diff(repo, diff, name="Spring-CWE22-Variant")

    assert report.signature.cwe == "CWE-22"
    assert report.signature.language == "java"
    assert report.signature.guard_mode == "all"

    # DownloadController đã vá -> nằm trong suppressed_guarded
    guarded_files = {g.file for g in report.suppressed_guarded}
    assert any(f.endswith("DownloadController.java") for f in guarded_files)

    # FileHelper (chưa vá, gọi từ ExportController) và BackupController (thiếu startsWith) phải bị bắt
    by_file = {Path(c.file).name: c for c in report.candidates}
    assert "FileHelper.java" in by_file
    assert by_file["FileHelper.java"].status == "unpatched_variant"
    assert by_file["FileHelper.java"].entry_reachable is True
    assert by_file["FileHelper.java"].is_seed_file is False
    assert "ExportController.exportReport" in by_file["FileHelper.java"].call_chain

    assert "BackupController.java" in by_file
    assert by_file["BackupController.java"].status == "incomplete_guard_variant"
    assert by_file["BackupController.java"].missing_guards


def test_php_unserialize_variant_analysis_cross_file(tmp_path: Path):
    repo = _make_php_repo(tmp_path)
    diff = """--- a/app/SessionController.php
+++ b/app/SessionController.php
@@ -4,1 +4,1 @@
-        return unserialize($raw);
+        return unserialize($raw, ['allowed_classes' => false]);
"""
    engine = VariantEngine()
    report = engine.run_from_diff(repo, diff)

    assert report.signature.cwe == "CWE-502"
    assert report.signature.language == "php"
    assert any(g.file.endswith("SessionController.php") for g in report.suppressed_guarded)

    by_file = {Path(c.file).name: c for c in report.candidates}
    assert "CacheHelper.php" in by_file
    cand = by_file["CacheHelper.php"]
    assert cand.status == "unpatched_variant"
    assert cand.entry_reachable is True
    assert cand.is_seed_file is False
    assert "ImportController.importState" in cand.call_chain


def test_kg_build_enriches_java_and_php_nodes_and_reaches(tmp_path: Path):
    _make_java_repo(tmp_path)
    _make_php_repo(tmp_path)

    kg = KnowledgeGraph(target=str(tmp_path), objective="audit java and php")
    stats = build_graph(kg, tmp_path)

    assert stats["java_files"] == 4
    assert stats["php_files"] == 3
    assert stats["functions"] >= 7
    assert stats["sinks"] >= 4
    assert stats["reaches"] >= 2
    assert any(n.kind == SINK and n.attrs.get("language") == "java" for n in kg.nodes.values())
    assert any(n.kind == SINK and n.attrs.get("language") == "php" for n in kg.nodes.values())
    assert any(e.kind == REACHES for e in kg.edges)


def test_multi_surface_backward_paths_java_and_php(tmp_path: Path):
    _make_java_repo(tmp_path)
    _make_php_repo(tmp_path)
    ms = MultiSurface(tmp_path, languages=("java", "php"))
    helper_java = next(f for f in ms.funcs.values() if f.qual == "FileHelper.readReport")
    jpaths = ms.backward_paths_to_entry(helper_java.id)
    assert jpaths and any("ExportController.exportReport" in p[0] for p in jpaths)

    helper_php = next(f for f in ms.funcs.values() if f.qual == "CacheHelper.restoreState")
    ppaths = ms.backward_paths_to_entry(helper_php.id)
    assert ppaths and any("ImportController.importState" in p[0] for p in ppaths)


def test_llm_verification_enforces_grounded_citation_policy(tmp_path: Path):
    repo = _make_php_repo(tmp_path)
    diff = """--- a/app/SessionController.php
+++ b/app/SessionController.php
@@ -4,1 +4,1 @@
-        return unserialize($raw);
+        return unserialize($raw, ['allowed_classes' => false]);
"""
    # LLM cố bác bỏ (false_positive) nhưng trích ref giả -> chính sách grounding phải giữ lại (needs_review)
    fake_ungrounded = _FakeLLM({
        "verdict": "false_positive",
        "confidence": 0.95,
        "reasoning": "Claimed safe without valid citation",
        "cited_refs": ["nonexistent.php:1-5"],
    })
    engine = VariantEngine(llm=fake_ungrounded, verify_with_llm=True)
    report = engine.run_from_diff(repo, diff)
    assert len(report.candidates) == 1
    assert report.candidates[0].llm_verdict == "needs_review"


def test_cli_variant_command_and_report_export(tmp_path: Path):
    repo = _make_php_repo(tmp_path / "repo")
    patch_file = tmp_path / "fix.diff"
    patch_file.write_text(
        """--- a/app/SessionController.php
+++ b/app/SessionController.php
@@ -4,1 +4,1 @@
-        return unserialize($raw);
+        return unserialize($raw, ['allowed_classes' => false]);
""",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc = cli_main(["variant", str(repo), "--patch", str(patch_file), "-o", str(out_dir)])
    assert rc == 0
    assert (out_dir / "variant_report.json").is_file()
    assert (out_dir / "variant_report.md").is_file()
    data = json.loads((out_dir / "variant_report.json").read_text(encoding="utf-8"))
    assert data["stats"]["active_variants"] == 1
    assert data["stats"]["suppressed_guarded"] == 1


def test_extract_signature_detects_weak_guard_in_python(tmp_path: Path):
    (tmp_path / "views.py").write_text(
        """from pathlib import Path
def download(request):
    name = request.args.get("f")
    safe = name.replace("../", "")
    return open("/data/" + safe).read()
""",
        encoding="utf-8",
    )
    diff = """--- a/other.py
+++ b/other.py
@@ -1,2 +1,4 @@
-    return open("/data/" + name).read()
+    p = (Path("/data") / name).resolve()
+    if not p.is_relative_to(Path("/data")):
+        raise ValueError("bad")
+    return open(p).read()
"""
    sig = extract_signature_from_diff(diff, language="python")
    report = VariantEngine().run_with_signature(tmp_path, sig)
    assert len(report.candidates) == 1
    assert report.candidates[0].status == "incomplete_guard_variant"
    assert report.candidates[0].weak_guards_found
    out = write_variant_report(report, tmp_path / "report")
    assert "incomplete_guard_variant" in out["markdown"].read_text(encoding="utf-8")
