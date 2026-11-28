@echo off
rem Chấm OWASP Benchmark Python và Java bằng cấu hình chuẩn của Aegis-SAST, rồi in bảng scorecard.
rem Dùng:  scripts\cham_benchmark.cmd [dev|test] [thu-muc-BenchmarkPython] [thu-muc-BenchmarkJava]
rem Ví dụ: scripts\cham_benchmark.cmd test D:\BenchmarkPython D:\BenchmarkJava
setlocal
chcp 65001 >nul
set PYTHONIOENCODING=utf-8
set SPLIT=%1
if "%SPLIT%"=="" set SPLIT=test
set PYB=%2
if "%PYB%"=="" set PYB=D:\BenchmarkPython
set JVB=%3
if "%JVB%"=="" set JVB=D:\BenchmarkJava

cd /d "%~dp0.."
if not exist ".env.local" (
  echo Thieu .env.local. Sao chep .env.example thanh .env.local roi dien may chu mo hinh, khoa va ten mo hinh.
  exit /b 1
)
if not exist "%PYB%\expectedresults-0.1.csv" echo Khong thay BenchmarkPython o %PYB% & exit /b 1
if not exist "%JVB%\expectedresults-1.2.csv" echo Khong thay BenchmarkJava o %JVB% & exit /b 1

set OUT=%CD%\ketqua_cham
echo === Python (%SPLIT%) ===
python scripts\run_trace_e2e.py %SPLIT% --benchmark-root "%PYB%" --routes-per-cwe --project-skills --output-dir "%OUT%\python_%SPLIT%"
if errorlevel 1 echo Python: co loi, xem thong bao tren.
echo === Java (%SPLIT%) ===
python scripts\run_java_benchmark.py %SPLIT% --benchmark-root "%JVB%" --project-skills --output-dir "%OUT%\java_%SPLIT%"
if errorlevel 1 echo Java: co loi, xem thong bao tren.

echo === Scorecard (TPR, FPR, Score = TPR - FPR) ===
python scripts\owasp_scorecard.py "%OUT%\python_%SPLIT%\summary.json" "OWASP Benchmark Python, tap %SPLIT%" "%OUT%\java_%SPLIT%\summary.json" "OWASP Benchmark Java, tap %SPLIT%"
echo Ket qua chi tiet: %OUT%
