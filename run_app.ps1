# Launch SecAudit-AI (React + Material UI SPA & FastAPI Gateway)
# Default mode : Single-port production server at http://127.0.0.1:8000 (auto-builds frontend/dist if missing)
# -Dev mode    : FastAPI (:8000) + Vite HMR dev server (:5173) side-by-side
[CmdletBinding()]
param(
    [int]$ApiPort = 8000,
    [int]$DevPort = 5173,
    [switch]$Dev,
    [switch]$NoBrowser
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

$py = Join-Path $root ".venv\Scripts\python.exe"
if (-not (Test-Path $py)) {
    Write-Error "Virtual environment not found at $py. Create it with: python -m venv .venv"
    exit 1
}

$frontendDir = Join-Path $root "frontend"
$distIndex = Join-Path $frontendDir "dist\index.html"
$apiBaseUrl = "http://127.0.0.1:$ApiPort"
$healthUrl = "$apiBaseUrl/api/v1/health"
$env:SECAUDIT_API_URL = $apiBaseUrl

function Stop-ProcessTree {
    param([int]$ProcessId)
    try {
        $children = Get-CimInstance Win32_Process -Filter "ParentProcessId = $ProcessId" -ErrorAction SilentlyContinue
        foreach ($child in $children) {
            Stop-ProcessTree -ProcessId $child.ProcessId
        }
    }
    catch {
        # Best-effort child cleanup
    }
    Stop-Process -Id $ProcessId -Force -ErrorAction SilentlyContinue
}

function Ensure-FrontendDeps {
    if (-not (Get-Command npm -ErrorAction SilentlyContinue)) {
        Write-Error "Node.js / npm was not found in PATH. Install Node.js 18+ to build or run the React frontend."
        exit 1
    }
    $nodeModules = Join-Path $frontendDir "node_modules"
    if (-not (Test-Path $nodeModules)) {
        Write-Host "Installing frontend dependencies (npm install) ..." -ForegroundColor Cyan
        Push-Location $frontendDir
        try {
            & npm install
            if ($LASTEXITCODE -ne 0) {
                Write-Error "npm install failed with exit code $LASTEXITCODE."
                exit $LASTEXITCODE
            }
        }
        finally {
            Pop-Location
        }
    }
}

function Wait-ForBackend {
    param(
        [System.Diagnostics.Process]$Process,
        [string]$Url
    )
    for ($i = 0; $i -lt 30; $i++) {
        if ($Process.HasExited) {
            Write-Error "FastAPI backend exited unexpectedly with code $($Process.ExitCode)."
            exit 1
        }
        try {
            $resp = Invoke-RestMethod -Uri $Url -TimeoutSec 1 -ErrorAction Stop
            if ($resp.status -eq "ok") {
                Write-Host "FastAPI ready (v$($resp.version), OPA: $($resp.opa_engine_mode))." -ForegroundColor Cyan
                return $true
            }
        }
        catch {
            Start-Sleep -Milliseconds 500
        }
    }
    Write-Warning "FastAPI health check did not respond within 15s."
    return $false
}

$apiProc = $null

try {
    if ($Dev) {
        Ensure-FrontendDeps

        Write-Host "Starting SecAudit-AI FastAPI backend (dev) on $apiBaseUrl ..." -ForegroundColor Cyan
        $apiProc = Start-Process -FilePath $py `
            -ArgumentList "-m", "uvicorn", "app.api.main:app", "--host", "127.0.0.1", "--port", "$ApiPort", "--reload" `
            -WorkingDirectory $root `
            -NoNewWindow `
            -PassThru

        [void](Wait-ForBackend -Process $apiProc -Url $healthUrl)

        $devUrl = "http://127.0.0.1:$DevPort"
        Write-Host "Starting Vite dev server (React + Material UI) on $devUrl ..." -ForegroundColor Green
        Write-Host "  Frontend (HMR) : $devUrl" -ForegroundColor Green
        Write-Host "  API / OpenAPI  : $apiBaseUrl/docs" -ForegroundColor Cyan

        $viteArgs = @("run", "dev", "--", "--host", "127.0.0.1", "--port", "$DevPort")
        if (-not $NoBrowser) {
            $viteArgs += "--open"
        }

        Push-Location $frontendDir
        try {
            & npm @viteArgs
        }
        finally {
            Pop-Location
        }
    }
    else {
        if (-not (Test-Path $distIndex)) {
            Ensure-FrontendDeps
            Write-Host "frontend\dist\index.html not found; building React + Material UI bundle ..." -ForegroundColor Cyan
            Push-Location $frontendDir
            try {
                & npm run build
                if ($LASTEXITCODE -ne 0) {
                    Write-Error "Frontend build failed with exit code $LASTEXITCODE."
                    exit $LASTEXITCODE
                }
            }
            finally {
                Pop-Location
            }
        }

        Write-Host "Starting SecAudit-AI (FastAPI + React/MUI SPA) on $apiBaseUrl ..." -ForegroundColor Cyan
        $apiProc = Start-Process -FilePath $py `
            -ArgumentList "-m", "uvicorn", "app.api.main:app", "--host", "127.0.0.1", "--port", "$ApiPort" `
            -WorkingDirectory $root `
            -NoNewWindow `
            -PassThru

        $ready = Wait-ForBackend -Process $apiProc -Url $healthUrl

        Write-Host "SecAudit-AI is running (press Ctrl+C to stop):" -ForegroundColor Green
        Write-Host "  Web UI (React + MUI) : $apiBaseUrl" -ForegroundColor Green
        Write-Host "  OpenAPI / Swagger    : $apiBaseUrl/docs" -ForegroundColor Cyan

        if ($ready -and (-not $NoBrowser)) {
            Start-Process $apiBaseUrl
        }

        Wait-Process -Id $apiProc.Id
    }
}
finally {
    if ($apiProc -and -not $apiProc.HasExited) {
        Stop-ProcessTree -ProcessId $apiProc.Id
        Write-Host "Stopped FastAPI backend." -ForegroundColor Yellow
    }
}
