@echo off
chcp 65001 >nul
echo.
echo [1/2] Zafiyetli (ONCE) yapilandirma profili denetleniyor...
python "%~dp0tomcat_audit.py" --profile "%~dp0configs\before"
echo.
echo [2/2] Sikilastirilmis (SONRA) yapilandirma profili denetleniyor...
python "%~dp0tomcat_audit.py" --profile "%~dp0configs\after"

if exist "C:\xampp\tomcat\conf\server.xml" (
    echo.
    echo [CANLI] Yerel C:\xampp\tomcat kurulumu denetleniyor...
    python "%~dp0tomcat_audit.py" --tomcat-dir "C:\xampp\tomcat"
)
echo.
pause
