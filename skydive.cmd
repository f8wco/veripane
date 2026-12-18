@echo off
setlocal
set "DIR=%~dp0"
if exist "%DIR%dist\skydive-portable.pyz" (
    python "%DIR%dist\skydive-portable.pyz" %*
    exit /b %ERRORLEVEL%
)
if exist "%DIR%skydive-portable.pyz" (
    python "%DIR%skydive-portable.pyz" %*
    exit /b %ERRORLEVEL%
)
set "PYTHONPATH=%DIR%core_py;%DIR%brain"
python -m skydive_brain.setup_cli %*
