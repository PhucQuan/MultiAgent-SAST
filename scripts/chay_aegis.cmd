@echo off
rem Chay Aegis tren Windows. Dung:
rem   scripts\chay_aegis.cmd test                      chay bo test (khong can LLM)
rem   scripts\chay_aegis.cmd scan D:\duong\dan\repo     quet 1 thu muc, loc bang S1
rem   scripts\chay_aegis.cmd bench D:\BenchmarkPython   cham OWASP Benchmark Python (S0 S1 S5) tren mau 121 canh bao
rem Truoc khi chay: pip install -r requirements-aegis.txt  va tao .env.local (xem HUONG_DAN_AEGIS_V3.md)
setlocal
cd /d "%~dp0.."
set PYTHONUTF8=1
if "%AEGIS_WORK%"=="" set AEGIS_WORK=%CD%\.aegis_work
if "%1"=="test" (
  python -m pytest tests_v3 -q -p no:cacheprovider
  goto :eof
)
if "%1"=="scan" (
  python -m aegis --mode research scan "%2" --strategy S1 --config rules/semgrep-oss-full -o "%AEGIS_WORK%\ket_qua_quet"
  goto :eof
)
if "%1"=="bench" (
  python -m aegis --mode research --workers 8 bench owasp-python --root "%2" --strategies S0 S1 S5 --theta 0.8 --split test --limit 120 -o "%AEGIS_WORK%\ket_qua_benchmark"
  goto :eof
)
echo Cach dung: scripts\chay_aegis.cmd [test ^| scan DUONG_DAN ^| bench THU_MUC_BENCHMARK]
