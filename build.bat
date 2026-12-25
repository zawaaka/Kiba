@echo off
cd /d "%~dp0"
if not exist .venv python -m venv .venv || goto :err
call .venv\Scripts\activate.bat
pip install -q -r requirements.txt pyinstaller || goto :err
python make_icon.py || goto :err
set "INNO="
if exist innounp.exe set "INNO=--add-binary innounp.exe;."
pyinstaller --noconfirm --clean --noconsole --onefile --name Kiba --icon icon.ico --add-data "frontend;frontend" %INNO% --add-data "icon.ico;." main.py || goto :err
echo Done: dist\Kiba.exe
pause
exit /b 0
:err
echo Build failed
pause
exit /b 1
