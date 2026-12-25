@echo off
cd /d "%~dp0"
if not exist .venv python -m venv .venv || goto :err
call .venv\Scripts\activate.bat
pip install -q -r requirements.txt || goto :err
python main.py || goto :err
exit /b 0
:err
pause
exit /b 1
