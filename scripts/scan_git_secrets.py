"""Quét lịch sử Git bằng Gitleaks và chỉ lưu các trường cần kiểm duyệt."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(description='Quét lịch sử Git cục bộ bằng Gitleaks.')
    parser.add_argument('repository', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    target = args.repository.resolve()
    if not target.is_dir():
        parser.error('Thư mục kho không tồn tại.')
    binary = ROOT / '.aegis_cache' / 'tools' / ('gitleaks.exe' if os.name == 'nt' else 'gitleaks')
    executable = str(binary) if binary.is_file() else shutil.which('gitleaks')
    if not executable:
        print('Không tìm thấy Gitleaks; xem tài liệu 103 để cài đặt.')
        return 2
    with tempfile.TemporaryDirectory(prefix='aegis-gitleaks-') as tmp:
        report = Path(tmp) / 'report.json'
        cmd = [executable, 'git', '--log-opts=--all', '--redact=100', '--report-format', 'json',
               '--report-path', str(report), '--no-banner', str(target)]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        except (OSError, subprocess.TimeoutExpired):
            print('Không thể hoàn thành quét Gitleaks.')
            return 2
        if proc.returncode not in (0, 1) or not report.is_file():
            print('Gitleaks báo lỗi hoặc không tạo báo cáo; chưa thể kết luận.')
            return 2
        try:
            items = json.loads(report.read_text(encoding='utf-8-sig')) or []
            if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
                raise ValueError('invalid report')
            if proc.returncode == 1 and not items:
                raise ValueError('missing findings')
        except (OSError, ValueError):
            print('Không đọc được báo cáo Gitleaks.')
            return 2
    # Không lưu Secret, Match, dòng mã, tên tác giả hay thông điệp commit.
    findings = [{key: item.get(key) for key in ('RuleID', 'File', 'StartLine', 'Commit')}
                for item in items]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps({'tool': 'gitleaks', 'scope': 'git-history',
                                       'findings': findings}, ensure_ascii=False, indent=2),
                           encoding='utf-8')
    print(f'Đã lưu {len(findings)} cảnh báo cần xem xét vào {args.output}.')
    return 1 if findings else 0


if __name__ == '__main__':
    raise SystemExit(main())
