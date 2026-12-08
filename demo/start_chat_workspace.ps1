param([string]$PythonPath = '', [switch]$NoBrowser)
$ErrorActionPreference = 'Stop'
$WorkspaceRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $WorkspaceRoot
if (-not $PythonPath) {
    $WorkspacePython = Join-Path $WorkspaceRoot '.git-mcp-env\Scripts\python.exe'
    if (Test-Path -LiteralPath $WorkspacePython) { $PythonPath = $WorkspacePython }
    else { $PythonPath = (Get-Command python -ErrorAction Stop).Source }
}
$WorkspaceArgs = @((Join-Path $PSScriptRoot 'multi_server_frontend.py'))
if ($NoBrowser) { $WorkspaceArgs += '--no-browser' }
& $PythonPath @WorkspaceArgs
exit $LASTEXITCODE
