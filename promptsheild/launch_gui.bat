@echo off
cd /d "%~dp0"
if not exist build\promptshield.exe (
    echo Building PromptShield first...
    powershell -ExecutionPolicy Bypass -File build.ps1
)
start "" build\promptshield.exe gui
