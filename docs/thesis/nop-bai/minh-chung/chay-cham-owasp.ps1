# Chạy lại phép chấm OWASP Benchmark Python để trình diễn và chụp màn hình làm minh chứng.
# Chạy từ thư mục gốc của repository:  & .\docs\thesis\nop-bai\minh-chung\chay-cham-owasp.ps1
param([string]$Bench = "D:/BenchmarkPython", [switch]$ChiSemgrep)
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$out = Join-Path $env:TEMP "semgrep-owasp-python-demo.sarif"

Write-Host "=== BUOC 1. Semgrep chay doc lap tren OWASP Benchmark Python (1.230 tep) ===" -ForegroundColor Cyan
Write-Host ("Thoi diem: " + (Get-Date -Format "yyyy-MM-dd HH:mm:ss"))
semgrep --version
$sw = [Diagnostics.Stopwatch]::StartNew()
semgrep --config rules/semgrep-oss-full --sarif --metrics=off --disable-version-check --timeout 20 --jobs 4 -o $out "$Bench/testcode"
$sw.Stop()
Write-Host ("Semgrep xong sau {0:N1} giay. Ket qua: {1}" -f $sw.Elapsed.TotalSeconds, $out) -ForegroundColor Green

if ($ChiSemgrep) { return }
Write-Host ""
Write-Host "=== BUOC 2. Cham theo nhan chuan cua OWASP (887 ca test) ===" -ForegroundColor Cyan
Write-Host "Dong 1-4: cham tu tep ket qua goc cua luot chay 25/11/2026 (4.211 canh bao kem ket luan S1)"
Write-Host "Dong 5  : cham tu tep Semgrep vua chay o buoc 1"
python -I -X utf8 docs/thesis/nop-bai/minh-chung/cham-lai-owasp.py --bench $Bench --sarif $out -o (Join-Path $env:TEMP "cham-lai-demo.md")
Write-Host ("Hoan tat: " + (Get-Date -Format "yyyy-MM-dd HH:mm:ss")) -ForegroundColor Green
