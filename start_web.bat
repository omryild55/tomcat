@echo off
chcp 65001 >nul
for /f "tokens=5" %%a in ('netstat -ano ^| findstr ":8090" ^| findstr "LISTENING"') do (
    echo Eski TomcatSec sunucusu kapatiliyor (PID %%a^)...
    taskkill /F /PID %%a >nul 2>&1
)
timeout /t 1 /nobreak >nul
echo TomcatSec Web Guvenlik Denetim Konsolu baslatiliyor...
python "%~dp0web_app.py"
pause
