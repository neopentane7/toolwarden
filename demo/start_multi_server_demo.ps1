param([switch]$NoBrowser)
$ErrorActionPreference = 'Stop'
$DemoProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $DemoProjectRoot
$DemoPython = Join-Path $DemoProjectRoot '.git-mcp-env\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $DemoPython)) {
    throw 'Demo Python environment missing. See demo/MULTI_SERVER_DEMO.md for setup.'
}
if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'multi_server_sandbox\repo\.git'))) {
    & (Join-Path $PSScriptRoot 'prepare_multi_server_demo.ps1')
}
$DemoFrontendArgs = @((Join-Path $PSScriptRoot 'multi_server_frontend.py'))
if ($NoBrowser) { $DemoFrontendArgs += '--no-browser' }
& $DemoPython @DemoFrontendArgs
exit $LASTEXITCODE
