$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
if (Test-Path '.venv/Scripts/python.exe') {
    $interpreter = (Resolve-Path '.venv/Scripts/python.exe').Path
} else {
    $preferred = Join-Path $env:LOCALAPPDATA "Python/pythoncore-3.14-64/python.exe"
    if (Test-Path $preferred) { $installed = Get-Item $preferred } else { $installed = Get-ChildItem "$env:LOCALAPPDATA/Python/pythoncore-*/python.exe" -ErrorAction SilentlyContinue | Select-Object -First 1 }
    if ($installed) { $interpreter = $installed.FullName } else { $interpreter = 'python' }
    if (Test-Path '.deps') { $env:PYTHONPATH = (Resolve-Path '.deps').Path }
}
& $interpreter -m streamlit run app.py --global.developmentMode false --server.address 127.0.0.1 --server.port 8502 --server.headless true --browser.gatherUsageStats false
