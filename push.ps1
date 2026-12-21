<#
  Commit and push everything in one step.

  Usage (from the project folder, in a PowerShell terminal):
    .\push.ps1 "Describe your change"
    .\push.ps1 "Describe your change" -Branch develop

  If Windows blocks the script, run it once like this:
    powershell -ExecutionPolicy Bypass -File .\push.ps1 "Describe your change"

  Pushing to main or develop runs the Integration & E2E workflow; changes under
  backend-php/ or frontend/ also run Backend CI / Frontend CI.
#>
param(
    [Parameter(Mandatory = $true, Position = 0)][string]$Message,
    [string]$Branch = ""
)
$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

if ($Branch -ne "") {
    git switch $Branch 2>$null
    if ($LASTEXITCODE -ne 0) { git switch -c $Branch }
}
$current = (git rev-parse --abbrev-ref HEAD).Trim()

git add -A
$staged = git diff --cached --name-only
if (-not $staged) {
    Write-Host "Nothing new to commit on '$current'; pushing existing commits." -ForegroundColor Yellow
} else {
    Write-Host "Files to commit:" -ForegroundColor Cyan
    $staged | ForEach-Object { Write-Host "  $_" }
    git commit -m $Message
    if ($LASTEXITCODE -ne 0) { throw "git commit failed" }
}

git push -u origin $current
if ($LASTEXITCODE -ne 0) { throw "git push failed" }

$remote = (git remote get-url origin).Trim() -replace '\.git$', ''
Write-Host ""
Write-Host "Pushed '$current'. Watch the workflows here:" -ForegroundColor Green
Write-Host "  $remote/actions"
