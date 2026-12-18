@echo off
cd /d "%~dp0"
set HF_HUB_OFFLINE=1
set PYTHONUTF8=1
set TRANSFORMERS_VERBOSITY=error
set "PY=%OSM_PYTHON%"
if "%PY%"=="" set "PY=.venv\Scripts\python.exe"
if not exist "%PY%" (echo run setup.cmd first & pause & exit /b 1)
"%PY%" webui.py --attempts 1 --no-think %*
pause
