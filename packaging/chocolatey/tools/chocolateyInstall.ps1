$ErrorActionPreference = 'Stop'

$toolsDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$url64    = 'https://github.com/DrOlu/plasma/releases/download/v2.4.0/plasma-2.4.0-windows-x64.exe'
$checksum = '742E2F6A60C8872BA0224B62489A14A1F191891BE3C9FFD12F2B90FA2727DF8B'
$exePath  = Join-Path $toolsDir 'plasma.exe'

Get-ChocolateyWebFile -PackageName 'plasma-edr' -FileFullPath $exePath -Url64bit $url64 -Checksum64 $checksum -ChecksumType64 'sha256'
Install-BinFile -Name 'plasma' -Path $exePath

Write-Host 'Plasma CLI installed. Run `plasma install` from an elevated PowerShell to provision sensors and services.'
