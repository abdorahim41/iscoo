@echo off
rem OSM CTF agent for Windows. First time: setup.cmd. Then, in a terminal in this folder:
rem   agent            interactive; e.g. "solve the ctf in C:\ctf\baby" or "solve http://127.0.0.1:8000/"
rem   agent --yes      run commands without asking (Windows has no sandbox: careful)
rem   agent --think    show the model's reasoning (slower, scores a bit lower)
rem   agent --check    show what was found and what is missing
rem Any scripts\qwen_agent.py flag passes through (--ctx 40960, --max-steps 15, --gguf FILE, ...).
setlocal
cd /d "%~dp0"
set HF_HUB_OFFLINE=1
set PYTHONUTF8=1
set TRANSFORMERS_VERBOSITY=error
set "PY=%OSM_PYTHON%"
if "%PY%"=="" if exist ".venv\Scripts\python.exe" set "PY=.venv\Scripts\python.exe"
if "%PY%"=="" (
  echo no python found: run setup.cmd first
  exit /b 1
)
set THINK=--no-think
set ARGS=
:loop
if "%~1"=="" goto run
if /i "%~1"=="--think" goto think
set ARGS=%ARGS% %1
goto next
:think
set THINK=
:next
shift
goto loop
:run
"%PY%" scripts\qwen_agent.py --attempts 1 %THINK% %ARGS%
