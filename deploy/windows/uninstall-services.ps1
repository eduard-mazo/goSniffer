<#
.SYNOPSIS
  Detiene y elimina los servicios de goSniffer. Las capturas, los valores y
  los logs de C:\ProgramData\goSniffer se conservan.

.EXAMPLE
  .\uninstall-services.ps1
.EXAMPLE
  .\uninstall-services.ps1 -RemoveProgram
#>
[CmdletBinding()]
param(
    [string] $InstallDir = (Join-Path $env:ProgramFiles 'goSniffer'),
    [switch] $RemoveProgram
)
$ErrorActionPreference = 'Stop'
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Ejecute PowerShell como Administrador.'
}
foreach ($svc in Get-Service -Name 'goSniffer-*' -ErrorAction SilentlyContinue) {
    Write-Host "Deteniendo y eliminando $($svc.Name)..."
    Stop-Service -Name $svc.Name -Force -ErrorAction SilentlyContinue
    sc.exe delete $svc.Name | Out-Null
}
if ($RemoveProgram -and (Test-Path $InstallDir)) {
    Start-Sleep -Seconds 2
    Remove-Item -Recurse -Force $InstallDir
    Write-Host "Eliminado $InstallDir"
}
Write-Host "Los datos se conservan en $(Join-Path $env:ProgramData 'goSniffer')"
