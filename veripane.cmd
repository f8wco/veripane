@echo off
setlocal
set "DIR=%~dp0"
if exist "%DIR%dist\veripane-portable.pyz" (
    python "%DIR%dist\veripane-portable.pyz" %*
    exit /b %ERRORLEVEL%
)
if exist "%DIR%veripane-portable.pyz" (
    python "%DIR%veripane-portable.pyz" %*
    exit /b %ERRORLEVEL%
)
set "PYTHONPATH=%DIR%core_py;%DIR%brain"
python -m veripane_brain.setup_cli %*
