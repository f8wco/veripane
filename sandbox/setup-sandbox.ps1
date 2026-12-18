<#
.SYNOPSIS
    Safe bootstrap & staged validation script intended to run ONLY inside Windows Sandbox.
.DESCRIPTION
    Follows the 5-step "Brakes First, Engine Second" validation roadmap:
      1. Confirms execution inside Windows Sandbox (refuses to run live tests on host).
      2. Copies the read-only mapped repository into writable C:\VeriPaneWork.
      3. Runs read-only `veripane-core.exe --self-test` (DPI, monitor geometry, DXGI/GDI latency, UIA).
      4. Verifies safe DRY-RUN IPC + Notepad/Calculator test workflow before enabling `--live`.
#>

param(
    [switch]$ForceHostCheckBypass,
    [switch]$LaunchNotepadDemo
)

$ErrorActionPreference = "Stop"

# Safety guard: ensure we are running inside Windows Sandbox (WDAGUtilityAccount)
if (-not $ForceHostCheckBypass -and $env:USERNAME -ne "WDAGUtilityAccount") {
    Write-Host "[SAFETY GUARD] Refusing to run live Sandbox bootstrap on host user '$env:USERNAME'." -ForegroundColor Red
    Write-Host "Double-click sandbox\veripane.wsb to launch an isolated Windows Sandbox first." -ForegroundColor Yellow
    exit 1
}

$SourceRepo = "C:\Users\WDAGUtilityAccount\Desktop\VeriPane"
$WorkDir = "C:\VeriPaneWork"

Write-Host "=== VeriPane Windows Sandbox Bootstrap ===" -ForegroundColor Cyan

if (-not (Test-Path $WorkDir)) {
    Write-Host "[1/4] Copying read-only repo into writable workspace $WorkDir..." -ForegroundColor Green
    Copy-Item -Path $SourceRepo -Destination $WorkDir -Recurse -Force
} else {
    Write-Host "[1/4] Using existing workspace $WorkDir" -ForegroundColor Green
}

# Check for pre-built Rust engine binary
$CoreExe = Join-Path $WorkDir "core\target\release\veripane-core.exe"
if (-not (Test-Path $CoreExe)) {
    $CoreExe = Join-Path $WorkDir "core\target\debug\veripane-core.exe"
}

if (Test-Path $CoreExe) {
    Write-Host "[2/4] Running non-invasive read-only self-test (DPI / Capture / UIA)..." -ForegroundColor Green
    & $CoreExe --self-test
} else {
    Write-Host "[2/4] Pre-built veripane-core.exe not found yet." -ForegroundColor Yellow
    Write-Host "      Build it on host first (`cd core; cargo build --release`) so the Sandbox picks it up automatically." -ForegroundColor Yellow
}

Write-Host "[3/4] Checking Python installation inside Sandbox..." -ForegroundColor Green
$PyCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $PyCmd) {
    Write-Host "      Python is not pre-installed in a fresh Windows Sandbox." -ForegroundColor Yellow
    Write-Host "      Run: winget install Python.Python.3.12 --silent --accept-package-agreements --accept-source-agreements" -ForegroundColor Cyan
} else {
    Write-Host "      Found $(python --version). Installing veripane-brain editable..." -ForegroundColor Green
    python -m pip install -e (Join-Path $WorkDir "brain") --quiet
}

Write-Host ""
Write-Host "[4/4] Next Steps Inside Windows Sandbox:" -ForegroundColor Cyan
Write-Host "  1. (Recommended) Open Display Settings -> set Scale to 125% or 150% to verify Per-Monitor DPI Aware v2."
Write-Host "  2. Launch Notepad (notepad.exe) or Calculator (calc.exe) as a harmless target."
Write-Host "  3. Terminal A (Rust Core - SAFE DRY-RUN first):"
Write-Host "       $CoreExe --port 18765 --token sandbox-token" -ForegroundColor White
Write-Host "     To test real mouse/keyboard control INSIDE Sandbox (move mouse or double-press Esc to kill-switch!):"
Write-Host "       $CoreExe --live --port 18765 --token sandbox-token" -ForegroundColor Yellow
Write-Host "  4. Terminal B (Python Brain):"
Write-Host "       `$env:OPENAI_API_KEY = 'sk-...'"
Write-Host "       veripane-brain run --provider openai --model gpt-4o --token sandbox-token --goal 'Type Hello VeriPane in Notepad'" -ForegroundColor White
Write-Host "     Or run Guide Mode (annotate-only, zero input injection):"
Write-Host "       veripane-brain run --mode guide --provider openai --model gpt-4o --token sandbox-token --goal 'Show me where File -> Save is in Notepad'" -ForegroundColor Green

if ($LaunchNotepadDemo) {
    Start-Process notepad.exe
}
