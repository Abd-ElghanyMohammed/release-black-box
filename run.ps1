# PowerShell entry point. Same behaviour as run.cmd.
#
# If PowerShell refuses to run this file, the policy is the reason, not the script.
# The one-line fix (no admin needed) is printed below when that happens.

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot

function Fail($message, $fix) {
    Write-Host ""
    Write-Host "  $message" -ForegroundColor Red
    if ($fix) { Write-Host ""; Write-Host "  $fix" }
    Write-Host ""
    exit 1
}

# 1. Execution policy. A Restricted policy blocks this file before it runs, so check it first.
$policy = Get-ExecutionPolicy -Scope CurrentUser
if ($policy -eq "Restricted" -or $policy -eq "AllSigned") {
    Fail "PowerShell policy '$policy' blocks scripts in this folder." @"
  Either run the batch file instead (no policy involved):
      .\run.cmd <command>

  Or allow locally-signed scripts for your user only (no admin needed), then try again:
      Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
"@
}

# 2. Node present and new enough.
if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    Fail "Node.js is not installed, or it is not on PATH." @"
  Easiest: double-click run.cmd with no arguments. It offers to install Node and Python
  with winget, then runs the demo and the pipeline without asking anything else.

  Or install it by hand, then open a NEW terminal:
      winget install OpenJS.NodeJS.LTS
  Download page: https://nodejs.org/en/download
"@
}
$nodeVersion = (& node -p "process.versions.node").Trim()
$nodeMajor = [int]($nodeVersion.Split(".")[0])
if ($nodeMajor -lt 20) {
    Fail "Node.js $nodeVersion is too old. Release Black Box needs 20 or newer." @"
  Update it with:
      winget upgrade OpenJS.NodeJS.LTS
  or download the LTS installer from:
      https://nodejs.org/en/download
"@
}

# 3. The built tool has to be there; the zip ships it.
if (-not (Test-Path (Join-Path $root "dist/src/cli.js"))) {
    Fail "This copy is incomplete: dist/src/cli.js is missing." @"
  Unzip the whole archive again, or rebuild:
      cd "$root"; npm install; npm run build
"@
}

& node (Join-Path $root "scripts/rbx.mjs") @args
$code = $LASTEXITCODE
if ($code -ne 0) {
    Write-Host ""
    Write-Host "  That command exited with code $code." -ForegroundColor Yellow
    Write-Host "  To report it, send: the last 15 lines above, the output of 'run.cmd doctor',"
    Write-Host "  and whether this folder's path contains spaces or non-English characters."
    Write-Host ""
}
exit $code
