@echo off
chcp 65001 >nul
echo TomcatSec Web Guvenlik Denetim Konsolu baslatiliyor...
python "%~dp0web_app.py"
pause
