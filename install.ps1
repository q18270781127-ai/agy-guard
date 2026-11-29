# agy-guard one-command installer for Windows PowerShell
# Local usage:
#   .\install.ps1
#   .\install.ps1 status
#   .\install.ps1 uninstall
# Remote usage:
#   irm https://raw.githubusercontent.com/q18270781127-ai/agy-guard/main/install.ps1 | iex

$__agyGuardScriptPath = ""
if ($null -ne $MyInvocation.MyCommand -and $null -ne $MyInvocation.MyCommand.PSObject.Properties["Path"]) {
  $__agyGuardScriptPath = [string]$MyInvocation.MyCommand.Path
}
$__agyGuardScriptRoot = if ($null -ne $PSScriptRoot) { [string]$PSScriptRoot } else { "" }
$__agyGuardIsFile = -not [string]::IsNullOrEmpty($__agyGuardScriptPath)
$__agyGuardRawArgs = @()
if ($__agyGuardIsFile -and $null -ne $args) {
  $__agyGuardRawArgs = @($args | ForEach-Object { [string]$_ })
}
$__agyGuardState = @{ ExitCode = 0 }

& {
  param([string[]]$InputArgs = @(), [string]$ScriptRoot = "", [bool]$IsFile = $false, [hashtable]$State)
  $ErrorActionPreference = "Continue"
  $defaultRepo = "https://github.com/q18270781127-ai/agy-guard.git"

  if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    [Console]::Error.WriteLine("Node.js >= 20 is required. Install Node.js first: https://nodejs.org/")
    $State.ExitCode = 1
    return
  }

  $nodeMajorRaw = (& node -p "process.versions.node.split('.')[0]" | Out-String).Trim()
  $nodeMajor = 0
  if ($LASTEXITCODE -ne 0 -or -not [int]::TryParse($nodeMajorRaw, [ref]$nodeMajor) -or $nodeMajor -lt 20) {
    [Console]::Error.WriteLine("Node.js >= 20 is required.")
    $State.ExitCode = 1
    return
  }

  $subcommands = @("install", "uninstall", "status", "-h", "--help")
  $hasSubcmd = ($InputArgs.Length -gt 0) -and ($subcommands -contains $InputArgs[0])
  $forwardArgs = if ($hasSubcmd) { $InputArgs } else { @("install") + $InputArgs }

  if ($IsFile -and -not [string]::IsNullOrEmpty($ScriptRoot)) {
    $localManifest = Join-Path $ScriptRoot "plugin.json"
    $localInstaller = Join-Path $ScriptRoot "scripts\install.mjs"
    if ((Test-Path $localManifest) -and (Test-Path $localInstaller)) {
      & node $localInstaller @forwardArgs
      $State.ExitCode = $LASTEXITCODE
      return
    }
  }

  $installedInstaller = Join-Path $env:USERPROFILE ".gemini\config\plugins\agy-guard\scripts\install.mjs"
  if ($hasSubcmd -and ($InputArgs[0] -ne "install") -and (Test-Path $installedInstaller)) {
    & node $installedInstaller @forwardArgs
    $State.ExitCode = $LASTEXITCODE
    return
  }

  if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    [Console]::Error.WriteLine("git is required for remote installation.")
    $State.ExitCode = 1
    return
  }

  $repoUrl = if ($env:AGY_GUARD_REPO) { $env:AGY_GUARD_REPO } else { $defaultRepo }
  $tmpClone = Join-Path ([System.IO.Path]::GetTempPath()) ("agy-guard-install-" + [System.Guid]::NewGuid().ToString("N"))
  try {
    Write-Host "Cloning agy-guard from $repoUrl..."
    & git clone --depth 1 $repoUrl $tmpClone
    if ($LASTEXITCODE -ne 0) {
      $State.ExitCode = $LASTEXITCODE
      return
    }
    $clonedInstaller = Join-Path $tmpClone "scripts\install.mjs"
    & node $clonedInstaller @forwardArgs
    $State.ExitCode = $LASTEXITCODE
  } finally {
    if (Test-Path $tmpClone) {
      Remove-Item -Path $tmpClone -Recurse -Force -ErrorAction SilentlyContinue
    }
  }
} -InputArgs $__agyGuardRawArgs -ScriptRoot $__agyGuardScriptRoot -IsFile $__agyGuardIsFile -State $__agyGuardState

$__exit = $__agyGuardState.ExitCode
if ($__agyGuardIsFile) { exit $__exit }
