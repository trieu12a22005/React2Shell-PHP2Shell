<#
  run.ps1 - dieu khien lab DVWA-style (CVE-2025-55182 + CVE-2026-109618).

  .\run.ps1                 # build (neu can) + up + cho portal + mo browser
  .\run.ps1 -SkipBuild      # chi up
  .\run.ps1 -Rebuild        # build lai tat ca
  .\run.ps1 -Down           # tat
  .\run.ps1 -Logs           # xem log portal
  .\run.ps1 -Port 9090

  YEU CAU: Docker Desktop dang chay.
#>
[CmdletBinding()]
param(
  [int]$Port = 8080,
  [switch]$SkipBuild,
  [switch]$Rebuild,
  [switch]$Down,
  [switch]$Logs,
  [switch]$NoBrowser
)

$ErrorActionPreference = 'Continue'
$root = $PSScriptRoot
$base = "http://127.0.0.1:$Port"
$url = "$base/"

function Say($m) { Write-Host "== $m" -ForegroundColor Cyan }
function Ok($m) { Write-Host "   $m" -ForegroundColor Green }
function Info($m) { Write-Host "   $m" -ForegroundColor Gray }

if ($Down) {
  Say 'Tat lab'
  Push-Location $root; docker compose down; Pop-Location
  Ok 'da tat'
  return
}

if ($Logs) {
  Push-Location $root; docker compose logs -f portal; Pop-Location
  return
}

$env:PORTAL_PORT = "$Port"

Push-Location $root

if ($Rebuild) {
  Say 'Build lai tat ca image'
  docker compose build 2>&1 | Out-Null
}

if (-not $SkipBuild -and -not $Rebuild) {
  Say 'Build image (lan dau ~2-4 phut)'
  docker compose build 2>&1 | Out-Null
}

Say 'docker compose up -d'
docker compose up -d 2>&1 | Out-Null
$code = $LASTEXITCODE
Pop-Location
if ($code -ne 0) { throw "docker compose up that bai (exit $code)" }

Say 'Cho portal san sang'
$deadline = (Get-Date).AddSeconds(180)
$ready = $false
while ((Get-Date) -lt $deadline) {
  try {
    $r = Invoke-WebRequest -UseBasicParsing -Uri "$base/api/labs" -TimeoutSec 3
    if ($r.StatusCode -eq 200) { $ready = $true; break }
  } catch { Start-Sleep -Seconds 3 }
}
if (-not $ready) { throw "portal khong len: $url" }

$labs = (Invoke-WebRequest -UseBasicParsing -Uri "$base/api/labs").Content | ConvertFrom-Json
Ok "portal: $url"
foreach ($l in $labs.labs) {
  $state = if ($l.reachable) { "online ($($l.version))" } else { 'OFFLINE' }
  Info ("{0,-12} {1,-18} {2,-10} {3}" -f $l.id, $l.cve, $l.mode, $state)
}

if (-not $NoBrowser) { Start-Process $url }

Info 'Trong UI: chon lo hong -> doi Vulnerable/Patched -> Fire PoC.'
Info 'Tat: .\run.ps1 -Down'
exit 0
