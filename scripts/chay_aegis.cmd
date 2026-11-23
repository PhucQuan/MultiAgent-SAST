@echo off
rem Chay Aegis tren Windows. Dung:
rem   scripts\chay_aegis.cmd test                      chay bo test (khong can LLM)
rem   scripts\chay_aegis.cmd scan D:\duong\dan\repo     quet + triage + kiem tra tuyen Python
rem   scripts\chay_aegis.cmd bench D:\BenchmarkPython dev chay tap phat trien
rem   scripts\chay_aegis.cmd bench D:\BenchmarkPython test chay tap thi (chi mot lan sau khi khoa)
rem Truoc khi chay: pip install -r requirements-aegis.txt  va tao .env.local (xem HUONG_DAN_AEGIS_V3.md)
setlocal
cd /d "%~dp0.."
set PYTHONUTF8=1
set "WORKDIR=%AEGIS_WORK%"
if "%WORKDIR%"=="" for /f "tokens=1,* delims==" %%A in ('findstr /b /c:"AEGIS_WORK=" .env.local 2^>nul') do set "WORKDIR=%%B"
if "%WORKDIR%"=="" if exist D:\ set "WORKDIR=D:\aegis_work"
if "%WORKDIR%"=="" set "WORKDIR=%CD%\.aegis_work"
set "AEGIS_WORK=%WORKDIR%"
if not exist "%WORKDIR%" mkdir "%WORKDIR%"
if "%1"=="test" (
  python -m pytest tests_v3 -q -p no:cacheprovider
  goto :eof
)
if "%1"=="scan" (
  python -m aegis --mode research --workers 4 scan "%2" --strategy S1 --trace-routes --verify-paths --config rules/semgrep-oss-full -o "%WORKDIR%\ket_qua_quet"
  goto :eof
)
if "%1"=="bench" (
  if not "%3"=="" if not "%3"=="dev" if not "%3"=="test" (
    echo Tap phai la dev hoac test.
    exit /b 2
  )
  if "%3"=="test" python scripts\run_trace_e2e.py test --benchmark-root "%2" --output-dir "%WORKDIR%\owasp_trace_test" --workers 4
  if "%3"=="dev" python scripts\run_trace_e2e.py dev --benchmark-root "%2" --output-dir "%WORKDIR%\owasp_trace_dev" --workers 4
  if "%3"=="" python scripts\run_trace_e2e.py dev --benchmark-root "%2" --output-dir "%WORKDIR%\owasp_trace_dev" --workers 4
  goto :eof
)
echo Cach dung: scripts\chay_aegis.cmd [test ^| scan DUONG_DAN ^| bench THU_MUC_BENCHMARK [dev^|test]]
