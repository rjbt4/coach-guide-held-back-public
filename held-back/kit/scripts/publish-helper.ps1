# Builds the server-only policy helper into app/tools.
#   Azure (default):  pwsh scripts/publish-helper.ps1
#   Local Windows:    pwsh scripts/publish-helper.ps1 -Runtime win-x64
param([string]$Runtime = 'linux-x64')
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
dotnet publish (Join-Path $root 'policyhelper/PolicyHelper.csproj') -c Release -r $Runtime `
  --self-contained true -p:PublishSingleFile=true -o (Join-Path $root 'app/tools')
if ($LASTEXITCODE -ne 0) { throw "Policy helper publish failed ($LASTEXITCODE)" }
