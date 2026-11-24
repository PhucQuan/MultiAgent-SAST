@echo off
rem Mo giao dien web day du cua Aegis-SAST: may chu quet (cong 8000) va bang dieu khien (cong 3000).
rem Lan dau can cai: pip install -r requirements-aegis.txt ; cd apps\findings-dashboard ; npm.cmd install
cd /d "%~dp0.."
set PYTHONUTF8=1
start "Aegis may chu quet" cmd /k python -m uvicorn backend.api:app --port 8000
start "Aegis bang dieu khien" cmd /k npm.cmd --prefix apps\findings-dashboard run dev -- --port 3000
echo Doi vai giay roi mo http://localhost:3000
timeout /t 8 >nul
start http://localhost:3000
