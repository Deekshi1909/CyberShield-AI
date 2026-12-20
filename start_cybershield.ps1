<#
.SYNOPSIS
  Starts PostgreSQL, Hardhat local Ethereum node + deploys CyberShieldAudit,
  FastAPI backend, and React Vite dashboard in separate console windows.
#>
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$pgBin = "C:\Program Files\PostgreSQL\18\bin"
$pgData = Join-Path $root ".pgdata"
$bcDir = Join-Path $root "blockchain"
$beDir = Join-Path $root "backend"
$feDir = Join-Path $root "frontend"

Write-Host "[CyberShield AI] Starting PostgreSQL..."
& "$pgBin\pg_ctl.exe" -D "`"$pgData`"" -l "`"$pgData\postgres.log`"" -o "-p 5432" start

Write-Host "[CyberShield AI] Starting Hardhat Ethereum node on 127.0.0.1:8545..."
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$bcDir'; `$env:HARDHAT_EXPERIMENTAL_ALLOW_NON_LOCAL_INSTALLATION='true'; node node_modules\hardhat\internal\cli\cli.js node --hostname 127.0.0.1 --port 8545"
Start-Sleep -Seconds 5

Write-Host "[CyberShield AI] Deploying CyberShieldAudit smart contract..."
Push-Location $bcDir
$env:HARDHAT_EXPERIMENTAL_ALLOW_NON_LOCAL_INSTALLATION = "true"
& node "node_modules\hardhat\internal\cli\cli.js" run scripts/deploy.js --network localhost
Pop-Location

Write-Host "[CyberShield AI] Starting FastAPI backend on http://0.0.0.0:8000 (LAN reachable) ..."
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$beDir'; .\venv\Scripts\python.exe -m uvicorn app.main:app --host 0.0.0.0 --port 8000"

Write-Host "[CyberShield AI] Starting React Vite dashboard on http://127.0.0.1:5173 ..."
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$feDir'; npm run dev"

Write-Host "[CyberShield AI] All services launched! Open http://127.0.0.1:5173 in your browser."
