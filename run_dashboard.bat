@echo off
cd /d "%~dp0"
echo Dang khoi dong SOAR/Defender dashboard...
start "SOAR Dashboard Server (dong cua so nay de tat web)" ".venv\Scripts\python.exe" "scripts\demo_dashboard.py"
timeout /t 3 /nobreak >nul
start "" "http://127.0.0.1:8765/defender"
echo.
echo Da mo: http://127.0.0.1:8765/defender
echo Trang ky thuat cu: http://127.0.0.1:8765/soar va /physical01
echo.
echo Server dang chay trong cua so rieng ten "SOAR Dashboard Server".
echo Dong cua so do (hoac Ctrl+C) de tat web. Dong cua so nay khong lam tat web.
echo.
pause
