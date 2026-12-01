param([int]$Port = 8001)
Set-Location $PSScriptRoot
$Python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (-not (Test-Path $Python)) { throw 'Créer .venv et installer requirements.txt avant de démarrer.' }
& $Python webapp.py --port $Port
exit $LASTEXITCODE
