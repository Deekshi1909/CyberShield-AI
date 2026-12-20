$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$pgBin = "C:\Program Files\PostgreSQL\18\bin"
$pgData = Join-Path $root ".pgdata"
$bcDir = Join-Path $root "blockchain"
$beDir = Join-Path $root "backend"
$venvPy = Join-Path $beDir "venv\Scripts\python.exe"

$pgProc = $null
$hhProc = $null
$apiProc = $null

function Wait-TcpPort([string]$TargetHost, [int]$Port, [int]$TimeoutSec = 30) {
    for ($i = 0; $i -lt $TimeoutSec; $i++) {
        try {
            $client = New-Object System.Net.Sockets.TcpClient($TargetHost, $Port)
            $client.Close()
            return $true
        } catch {
            Start-Sleep -Seconds 1
        }
    }
    return $false
}

try {
    Write-Host "[E2E] Starting PostgreSQL..."
    $pidFile = Join-Path $pgData "postmaster.pid"
    if ((Test-Path $pidFile) -and (-not (Get-Process -Name postgres -ErrorAction SilentlyContinue))) {
        Remove-Item $pidFile -Force -ErrorAction SilentlyContinue
    }
    $pgOut = Join-Path $root "postgres_e2e.log"
    $pgErr = Join-Path $root "postgres_e2e_err.log"
    $pgProc = Start-Process -FilePath "$pgBin\postgres.exe" -ArgumentList "-D", "`"$pgData`"", "-p", "5432" -RedirectStandardOutput $pgOut -RedirectStandardError $pgErr -PassThru -WindowStyle Hidden
    $pgReady = $false
    for ($i = 0; $i -lt 20; $i++) {
        Start-Sleep -Seconds 1
        & "$pgBin\pg_isready.exe" -h 127.0.0.1 -p 5432 *> $null
        if ($LASTEXITCODE -eq 0) { $pgReady = $true; break }
    }
    if (-not $pgReady) {
        if (Test-Path $pgErr) { Get-Content $pgErr }
        throw "PostgreSQL failed to open port 5432"
    }

    Write-Host "[E2E] Starting Hardhat local Ethereum node..."
    $env:HARDHAT_EXPERIMENTAL_ALLOW_NON_LOCAL_INSTALLATION = "true"
    $hhOut = Join-Path $root "hardhat_e2e.log"
    $hhErr = Join-Path $root "hardhat_e2e_err.log"
    $hhProc = Start-Process -FilePath "node" -ArgumentList "node_modules\hardhat\internal\cli\cli.js", "node", "--hostname", "127.0.0.1", "--port", "8545" -WorkingDirectory $bcDir -RedirectStandardOutput $hhOut -RedirectStandardError $hhErr -PassThru -WindowStyle Hidden
    if (-not (Wait-TcpPort "127.0.0.1" 8545 30)) {
        if (Test-Path $hhErr) { Get-Content $hhErr }
        throw "Hardhat node failed to open port 8545"
    }

    Write-Host "[E2E] Deploying CyberShieldAudit contract..."
    Push-Location $bcDir
    & node "node_modules\hardhat\internal\cli\cli.js" run scripts/deploy.js --network localhost
    if ($LASTEXITCODE -ne 0) { throw "Contract deployment failed" }
    Pop-Location

    Write-Host "[E2E] Starting FastAPI backend..."
    $apiOut = Join-Path $root "fastapi_e2e.log"
    $apiErr = Join-Path $root "fastapi_e2e_err.log"
    $apiProc = Start-Process -FilePath $venvPy -ArgumentList "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000" -WorkingDirectory $beDir -RedirectStandardOutput $apiOut -RedirectStandardError $apiErr -PassThru -WindowStyle Hidden

    $ready = $false
    for ($i = 0; $i -lt 30; $i++) {
        Start-Sleep -Seconds 1
        try {
            $resp = Invoke-WebRequest -Uri "http://127.0.0.1:8000/api/health" -UseBasicParsing -TimeoutSec 2
            if ($resp.StatusCode -eq 200) { $ready = $true; break }
        } catch {}
    }
    if (-not $ready) {
        if (Test-Path $apiErr) { Get-Content $apiErr }
        throw "FastAPI did not become ready in time."
    }

    Write-Host "[E2E] Running live_e2e_check.py..."
    Push-Location $beDir
    & $venvPy "tests\live_e2e_check.py"
    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0) { Pop-Location; throw "live_e2e_check.py failed with exit code $exitCode" }

    Write-Host "[E2E] Running live_two_device_e2e.py..."
    & $venvPy "tests\live_two_device_e2e.py"
    $exitCode2 = $LASTEXITCODE
    Pop-Location
    if ($exitCode2 -ne 0) { throw "live_two_device_e2e.py failed with exit code $exitCode2" }
}
finally {
    Write-Host "[E2E] Cleaning up processes..."
    if ($apiProc -and -not $apiProc.HasExited) { Stop-Process -Id $apiProc.Id -Force -ErrorAction SilentlyContinue }
    if ($hhProc -and -not $hhProc.HasExited) { Stop-Process -Id $hhProc.Id -Force -ErrorAction SilentlyContinue }
    if ($pgProc -and -not $pgProc.HasExited) {
        & "$pgBin\pg_ctl.exe" -D $pgData stop -m fast *> $null
        Start-Sleep -Seconds 1
        if (-not $pgProc.HasExited) { Stop-Process -Id $pgProc.Id -Force -ErrorAction SilentlyContinue }
    }
    Remove-Item (Join-Path $root "*_e2e*.log") -Force -ErrorAction SilentlyContinue
}
