@echo off
rem Windows setup for the OSM agent: double-click it, or run it in a terminal.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup.ps1" %*
if "%~1"=="" pause
