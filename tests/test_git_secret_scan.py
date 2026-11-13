import json
import os
import secrets
import string
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
GITLEAKS = ROOT / '.aegis_cache' / 'tools' / ('gitleaks.exe' if sys.platform == 'win32' else 'gitleaks')


@pytest.mark.skipif(not GITLEAKS.is_file(), reason='Gitleaks chưa được cài cục bộ')
def test_finds_removed_secret_in_git_history_without_publishing_value(tmp_path):
    repo = tmp_path / 'repo'
    repo.mkdir()
    subprocess.run(['git', 'init', '-q'], cwd=repo, check=True)
    subprocess.run(['git', 'config', 'user.email', 'test@example.invalid'], cwd=repo, check=True)
    subprocess.run(['git', 'config', 'user.name', 'Test'], cwd=repo, check=True)
    value = 'ghp_' + ''.join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))
    (repo / 'sample.txt').write_text('token=' + value + '\n', encoding='utf-8')
    subprocess.run(['git', 'add', 'sample.txt'], cwd=repo, check=True)
    subprocess.run(['git', 'commit', '-qm', 'add test'], cwd=repo, check=True)
    (repo / 'sample.txt').write_text('removed', encoding='utf-8')
    subprocess.run(['git', 'add', 'sample.txt'], cwd=repo, check=True)
    subprocess.run(['git', 'commit', '-qm', 'remove test'], cwd=repo, check=True)
    out = tmp_path / 'result.json'
    result = subprocess.run([sys.executable, str(ROOT / 'scripts/scan_git_secrets.py'),
                             str(repo), '--output', str(out)], capture_output=True, text=True,
                            encoding='utf-8', env={**os.environ, 'PYTHONIOENCODING': 'utf-8'})
    assert result.returncode == 1, result.stdout + result.stderr
    contents = out.read_text(encoding='utf-8')
    assert value not in contents
    assert json.loads(contents)['findings']
