"""Bộ lọc luật không phải bảo mật của gói luật Semgrep."""
from aegis.detect.semgrep import SemgrepDetector, is_listed, non_security_rules


def _pack(tmp_path):
    d = tmp_path / "pack" / "lang" / "best-practice"
    d.mkdir(parents=True)
    (d / "pass-body.yaml").write_text(
        "rules:\n"
        "- id: pass-body-fn\n  metadata: {category: best-practice}\n  languages: [python]\n  message: m\n"
        "  severity: INFO\n  pattern: pass\n"
        "- id: flagged-but-has-cwe\n  metadata: {category: correctness, cwe: ['CWE-20']}\n  languages: [python]\n"
        "  message: m\n  severity: INFO\n  pattern: pass\n", encoding="utf-8")
    s = tmp_path / "pack" / "lang" / "security"
    s.mkdir(parents=True)
    (s / "sqli.yaml").write_text(
        "rules:\n- id: sqli\n  metadata: {category: security}\n  languages: [python]\n  message: m\n"
        "  severity: ERROR\n  pattern: pass\n", encoding="utf-8")
    return tmp_path / "pack"


def test_non_security_rules_listed_by_category_without_cwe(tmp_path):
    keys = non_security_rules(str(_pack(tmp_path)))
    assert keys == frozenset({"lang.best-practice.pass-body-fn"})


def test_is_listed_matches_any_path_prefix():
    keys = frozenset({"lang.best-practice.pass-body-fn"})
    assert is_listed("rules.semgrep-oss-full.lang.best-practice.pass-body-fn", keys)
    assert is_listed("C.repo.rules.semgrep-oss-full.lang.best-practice.pass-body-fn", keys)
    assert not is_listed("rules.semgrep-oss-full.lang.security.sqli", keys)
    assert not is_listed("rules.semgrep-oss-full.lang.best-practice.pass-body-fn-2", keys)


def test_bundled_pack_drops_quality_rules_but_keeps_security():
    from pathlib import Path

    keys = non_security_rules(str(Path(__file__).resolve().parents[1] / "rules" / "semgrep-oss-full"))
    assert "lang.best-practice.pass-body-fn" in keys
    assert "lang.maintainability.is-function-without-parentheses" in keys
    assert not any(".security." in k for k in keys)


def test_detector_defaults_keep_everything():
    assert SemgrepDetector("auto").security_only is False
