"""Git automation bot for verified AI security patches and CI/CD integration."""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import subprocess
from pathlib import Path
from typing import Any


def verify_github_signature(payload: bytes, signature_header: str | None, secret: str | None) -> bool:
    """Verify GitHub X-Hub-Signature-256 HMAC header."""
    if not secret:
        return True
    if not signature_header or not signature_header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header)


def _run_git(repo_dir: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    return subprocess.run(
        ["git", *args],
        cwd=str(repo_dir),
        capture_output=True,
        text=True,
        timeout=30,
        env=env,
        check=False,
    )


def _github_repo_from_remote(remote_url: str) -> str | None:
    m = re.search(r"github\.com[:/]([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?$", remote_url.strip())
    return m.group(1) if m else None


_AEGIS_IDENT = ["-c", "user.name=Aegis-SAST", "-c", "user.email=aegis-sast@localhost"]


def _commit_ident(repo_dir: Path) -> list[str]:
    """Use the repository's own author identity; fall back to Aegis-SAST only when none is configured (CI runners, fresh servers)."""
    has_name = _run_git(repo_dir, ["config", "--get", "user.name"]).returncode == 0
    has_email = _run_git(repo_dir, ["config", "--get", "user.email"]).returncode == 0
    return [] if has_name and has_email else _AEGIS_IDENT


def init_local_repo(repo_dir: Path) -> None:
    """Tạo kho Git cục bộ cho bản sao do Aegis giải nén (ZIP đã tải lên, không có .git) và ghi nhận trạng thái gốc làm commit đầu tiên.

    Chỉ dùng cho thư mục do Aegis quản lý; người gọi phải bảo đảm đây không phải thư mục gốc của người dùng.
    """
    ident = _AEGIS_IDENT
    steps = (
        ("init", ["init"]),
        ("add", ["add", "-A"]),
        ("commit", [*ident, "commit", "-m", "chore: baseline snapshot before Aegis fixes", "--allow-empty"]),
    )
    for label, args in steps:
        r = _run_git(repo_dir, args)
        if r.returncode != 0:
            raise RuntimeError(f"git {label} failed: {(r.stderr or r.stdout).strip()}")


def apply_patch_and_commit(
    repo_dir: Path,
    rel_file: str,
    fixed_content: str,
    branch_name: str,
    commit_message: str,
    *,
    push: bool = False,
    open_pr: bool = False,
    pr_title: str | None = None,
    pr_body: str | None = None,
    init_if_missing: bool = False,
) -> dict[str, Any]:
    """Safely create a dedicated fix branch, write the verified file, commit, and optionally push & open a GitHub PR.

    Never commits directly to main/master.
    """
    repo_dir = repo_dir.resolve()
    created_local_repo = False
    if not (repo_dir / ".git").exists() and init_if_missing:
        init_local_repo(repo_dir)
        created_local_repo = True
    if not (repo_dir / ".git").exists():
        raise ValueError("Target workspace is not a Git repository (.git folder not found). Only Git-backed folders can be committed.")

    safe_branch = re.sub(r"[^A-Za-z0-9._/-]", "-", branch_name).strip("/")
    if not safe_branch or safe_branch in {"main", "master"} or not safe_branch.startswith("aegis-fix/"):
        safe_branch = f"aegis-fix/{safe_branch or 'patch'}"

    target_file = (repo_dir / rel_file).resolve()
    target_file.relative_to(repo_dir)

    if push and _run_git(repo_dir, ["remote", "get-url", "origin"]).returncode != 0:
        raise ValueError(
            "This workspace has no 'origin' remote, so it cannot be pushed or opened as a PR. "
            "Commit locally, download the .patch, or scan the project through its Git URL."
        )

    # Remember current branch so we can stay clean on error
    base_proc = _run_git(repo_dir, ["rev-parse", "--abbrev-ref", "HEAD"])
    base_branch = (base_proc.stdout or "main").strip() or "main"

    co = _run_git(repo_dir, ["checkout", "-B", safe_branch])
    if co.returncode != 0:
        raise RuntimeError(f"Unable to create branch {safe_branch}: {(co.stderr or co.stdout).strip()}")

    target_file.write_text(fixed_content, encoding="utf-8")
    add = _run_git(repo_dir, ["add", "--", rel_file])
    if add.returncode != 0:
        raise RuntimeError(f"git add failed: {(add.stderr or add.stdout).strip()}")

    commit = _run_git(repo_dir, [*_commit_ident(repo_dir), "commit", "-m", commit_message])
    if commit.returncode != 0:
        raise RuntimeError(f"git commit failed: {(commit.stderr or commit.stdout).strip()}")

    sha = (_run_git(repo_dir, ["rev-parse", "HEAD"]).stdout or "").strip()
    result: dict[str, Any] = {
        "branch": safe_branch,
        "base_branch": base_branch,
        "commit_sha": sha,
        "pushed": False,
        "pr_url": None,
        "local_only": created_local_repo,
    }

    if push:
        p = _run_git(repo_dir, ["push", "-u", "origin", safe_branch])
        if p.returncode != 0:
            raise RuntimeError(f"git push failed: {(p.stderr or p.stdout).strip()}")
        result["pushed"] = True

    if push and open_pr:
        token = os.environ.get("GITHUB_TOKEN") or os.environ.get("AEGIS_GITHUB_TOKEN")
        remote = (_run_git(repo_dir, ["remote", "get-url", "origin"]).stdout or "").strip()
        repo_slug = _github_repo_from_remote(remote)
        if token and repo_slug:
            import httpx

            resp = httpx.post(
                f"https://api.github.com/repos/{repo_slug}/pulls",
                headers={
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28",
                },
                json={
                    "title": pr_title or commit_message.splitlines()[0],
                    "head": safe_branch,
                    "base": base_branch,
                    "body": pr_body or commit_message,
                },
                timeout=20,
            )
            if resp.status_code in (200, 201):
                result["pr_url"] = resp.json().get("html_url")
            else:
                result["pr_error"] = f"GitHub PR API returned {resp.status_code}: {resp.text[:200]}"
        else:
            result["pr_error"] = "Set GITHUB_TOKEN on the server with a GitHub origin remote to open PRs automatically."

    return result


def github_actions_workflow(tool_repo: str | None = None, tool_ref: str | None = None, fail_on: str = "high") -> str:
    """Mẫu GitHub Actions: cài Aegis từ một phiên bản xác định, quét kho đang kiểm tra, tải SARIF và chặn theo ngưỡng.

    Aegis được checkout vào thư mục riêng `.aegis-tool` (kèm bộ luật Semgrep đi cùng phiên bản) thay vì `pip install -e .`,
    vì kho đang được quét thường không phải kho Aegis; mã cần quét nằm ở `target/` để không quét lẫn mã của công cụ. Nên ghim `tool_ref` vào một tag hoặc commit để kết quả tái lập được.
    """
    repo = tool_repo or os.environ.get("AEGIS_TOOL_REPO", "PhucQuan/MultiAgent-SAST")
    ref = tool_ref or os.environ.get("AEGIS_TOOL_REF", "main")
    return f"""name: Aegis-SAST Security Scan

on:
  push:
    branches: [ main, master ]
  pull_request:
    branches: [ main, master ]

permissions:
  contents: read
  security-events: write

env:
  AEGIS_FAIL_ON: {fail_on}          # low | medium | high | critical
  AEGIS_LANGUAGE: python      # python | java (deep route analysis); Semgrep rules still run on every file

jobs:
  aegis-sast:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout code under test
        uses: actions/checkout@v4
        with:
          path: target              # keep the scanned tree apart from the tool checkout

      - name: Checkout pinned Aegis-SAST
        uses: actions/checkout@v4
        with:
          repository: {repo}
          ref: {ref}
          path: .aegis-tool

      - name: Set up Python 3.12
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install Aegis-SAST
        run: pip install ./.aegis-tool

      - name: Run Aegis-SAST
        env:
          OPENAI_COMPATIBLE_BASE_URL: ${{{{ secrets.OPENAI_COMPATIBLE_BASE_URL }}}}
          OPENAI_COMPATIBLE_API_KEY: ${{{{ secrets.OPENAI_COMPATIBLE_API_KEY }}}}
          OPENAI_COMPATIBLE_MODEL: ${{{{ secrets.OPENAI_COMPATIBLE_MODEL }}}}
        run: |
          STRATEGY=S0
          if [ -n "$OPENAI_COMPATIBLE_BASE_URL" ]; then STRATEGY=S1; fi
          python -m aegis scan target --strategy "$STRATEGY" --language "$AEGIS_LANGUAGE" --trace-routes \\
            --config .aegis-tool/rules/semgrep-oss-full -o aegis-out --fail-on "$AEGIS_FAIL_ON"

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: aegis-out/aegis.sarif
          checkout_path: target
          category: aegis-sast

      - name: Keep reports
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: aegis-report
          path: aegis-out/
"""
