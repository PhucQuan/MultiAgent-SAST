"""Copy what each case needs from the CVE dataset (scripts/datasets/fetch_pilot.py) into <trees>/<ghsa>/{vuln,fixed}.

Usage: python -I -X utf8 benchmarks/dismissal_audit/prepare_real.py --dataset D:/aegis_work/datasets/cve_python_pilot --trees D:/aegis_work/dismissal_cve
"""
from __future__ import annotations

import argparse
import importlib.util
import shutil
from pathlib import Path

NEED = {
    "GHSA-rj98-crf4-g69w": ["web/pgadmin/utils/session.py"],
    "GHSA-r25m-cr6v-p9hq": ["src/fides/api/main.py", "src/fides/api/ui.py", "src/fides/api/common_exceptions.py"],
    "GHSA-hj66-6f7g-4r5v": ["oauthlib"],
    "GHSA-j5h9-9r39-43q5": ["python/paddle/incubate/distributed/fleet/fleet_util.py"],
    "GHSA-xch3-2f9x-wh9f": ["mlflow/sagemaker/__init__.py"],
    "GHSA-h6m6-jj8v-94jj": ["litellm/proxy/proxy_server.py"],
    "GHSA-34mr-6q8x-g9r6": ["mindsdb/api/http/namespaces/file.py", "mindsdb/utilities/security.py"],
    "GHSA-8359-h9fx-j6v9": ["src/datamodel_code_generator"],
}
# Real pure-Python dependencies: a fix that relies on them (safe_join) must not be judged through a mock.
DEPS = {"GHSA-rj98-crf4-g69w": ["werkzeug", "markupsafe"]}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", required=True)
    ap.add_argument("--trees", required=True)
    a = ap.parse_args()
    skip = shutil.ignore_patterns("__pycache__", "*.pyd", "*.so", "*.c")
    for ghsa, paths in NEED.items():
        for side, src_name in (("vuln", "vulnerable"), ("fixed", "fixed")):
            src, dst = Path(a.dataset) / ghsa / src_name, Path(a.trees) / ghsa / side
            for rel in paths:
                if (src / rel).is_dir():
                    shutil.copytree(src / rel, dst / rel, ignore=skip, dirs_exist_ok=True)
                elif (src / rel).exists():
                    (dst / rel).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(src / rel, dst / rel)
            for dep in DEPS.get(ghsa, []):
                origin = Path(importlib.util.find_spec(dep).origin).parent
                shutil.copytree(origin, dst / "_deps" / dep, ignore=skip, dirs_exist_ok=True)
        print("ready", ghsa)


if __name__ == "__main__":
    main()
