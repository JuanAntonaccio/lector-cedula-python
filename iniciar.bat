@echo off
cd /d "%~dp0"
python -c "import PIL" >nul 2>&1
if errorlevel 1 python -m pip install -r requirements.txt
if errorlevel 1 pause & exit /b 1
python cedula_reader.py
if errorlevel 1 pause
