@echo off
rem can-log-analyzer - Zeraig Amine
rem Usage: run.bat examples\sample.log --show-matches
setlocal
set "SCRIPT_DIR=%~dp0"
where py >nul 2>nul
if %ERRORLEVEL%==0 (
    py -3 "%SCRIPT_DIR%can_log_analyzer.py" %*
) else (
    python "%SCRIPT_DIR%can_log_analyzer.py" %*
)
exit /b %ERRORLEVEL%
