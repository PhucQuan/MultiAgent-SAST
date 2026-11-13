from scripts.score_owasp_benchmark import OWASP_CATEGORY_TO_FAMILY


def test_benchmark_maps_all_owasp_python_categories():
    expected = {"cmdi", "codeinj", "deserialization", "ldapi", "pathtraver", "redirect",
                "sqli", "ssrf", "xpathi", "xss", "xxe", "weakrand", "hash", "securecookie", "trustbound"}
    assert expected <= set(OWASP_CATEGORY_TO_FAMILY)


def test_labeled_category_metrics_separate_unlabeled_other_family_alerts():
    from scripts.score_owasp_benchmark import ExpectedCase, score_family, aggregate_family_scores
    cases = [ExpectedCase("one", "sqli", "SQL_INJECTION", True),
             ExpectedCase("two", "sqli", "SQL_INJECTION", False),
             ExpectedCase("three", "xss", "XSS", True)]
    findings = [{"_case_id": "one", "_family": "SQL_INJECTION"},
                {"_case_id": "two", "_family": "SQL_INJECTION"},
                {"_case_id": "three", "_family": "SQL_INJECTION"}]
    family = score_family("SQL_INJECTION", cases, findings, max_case_list=10)
    result = aggregate_family_scores([family])
    assert result["fp"] == 2
    assert result["within_labeled_category"]["fp"] == 1
    assert result["within_labeled_category"]["out_of_category_unlabeled"] == 1
