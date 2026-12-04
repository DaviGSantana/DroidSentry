@echo off
cd /d "%~dp0"
set "PATH=%PATH%;%ProgramFiles%\nodejs"
if not exist .venv\Scripts\python.exe goto instalar
if not exist .next\BUILD_ID goto instalar
if not exist tools\platform-tools\adb.exe goto instalar
set "MODO=edge"
if exist modo.txt set /p MODO=<modo.txt
if /i "%MODO%"=="janela" goto janela
start "" /b powershell -NoProfile -Command "Start-Sleep 4; Start-Process msedge -ArgumentList '--app=http://127.0.0.1:3000'"
echo DroidSentry em execucao. Feche esta janela para encerrar.
call npm start
if errorlevel 1 pause
goto :eof
:janela
start "" "%~dp0node_modules\electron\dist\electron.exe" "%~dp0."
goto :eof
:instalar
echo Instalacao incompleta. Execute o install.bat primeiro.
pause
