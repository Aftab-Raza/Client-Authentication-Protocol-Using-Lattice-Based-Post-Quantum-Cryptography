@echo off
cd /d "%~dp0"
python skeba.py demo --step --report evidence/latest-demo.json
pause
