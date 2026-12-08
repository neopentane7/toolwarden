param([switch]$Authenticate)
$ErrorActionPreference = 'Stop'
$GmailProjectRoot = Split-Path -Parent $PSScriptRoot
$GmailResolver = Join-Path $PSScriptRoot 'prepare_gmail_config.cjs'
Push-Location -LiteralPath $GmailProjectRoot
try {
    # A pinned isolated runtime avoids changing the machine's existing Node.
    $GmailResolution = & npm.cmd exec --yes --package=node@24.18.1 --package=@klodr/gmail-mcp@3.0.1 -- node $GmailResolver
    if ($LASTEXITCODE -ne 0) { throw 'Could not prepare the Gmail MCP package and runtime.' }
    $GmailResolved = ($GmailResolution -join "`n") | ConvertFrom-Json
    Write-Host "Prepared Gmail MCP $($GmailResolved.serverVersion) with Node $($GmailResolved.nodeVersion)"
    Write-Host "Import configuration: $($GmailResolved.configPath)"
    if (-not $Authenticate) {
        Write-Host "Save your Google Desktop OAuth client JSON at: $($GmailResolved.oauth)"
        Write-Host 'Then run: .\demo\setup_gmail_mcp.ps1 -Authenticate'
        return
    }
    if (-not (Test-Path -LiteralPath $GmailResolved.oauth -PathType Leaf)) {
        throw "Save your Google OAuth client JSON at $($GmailResolved.oauth) first."
    }
    $GmailPreviousOAuth = $env:GMAIL_OAUTH_PATH
    $GmailPreviousCredentials = $env:GMAIL_CREDENTIALS_PATH
    try {
        $env:GMAIL_OAUTH_PATH = $GmailResolved.oauth
        $env:GMAIL_CREDENTIALS_PATH = $GmailResolved.credentials
        & $GmailResolved.node $GmailResolved.entry auth --scopes=gmail.readonly 'http://localhost:3000/oauth2callback'
        if ($LASTEXITCODE -ne 0) { throw 'Gmail sign-in did not complete. Check the local terminal message.' }
        Write-Host 'Read-only sign-in complete. Import the configuration in ToolWarden.'
    }
    finally {
        $env:GMAIL_OAUTH_PATH = $GmailPreviousOAuth
        $env:GMAIL_CREDENTIALS_PATH = $GmailPreviousCredentials
    }
}
finally { Pop-Location }
