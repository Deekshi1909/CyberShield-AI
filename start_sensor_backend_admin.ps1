$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$beDir = Join-Path $root "backend"
Start-Process powershell -Verb RunAs -ArgumentList "-NoExit", "-Command", "cd '$beDir'; .\venv\Scripts\python.exe -m uvicorn app.main:app --host 0.0.0.0 --port 8000"
