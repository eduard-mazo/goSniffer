<#
.SYNOPSIS
  Instala goSniffer como servicios de Windows: grabación en bruto (pcap) y
  registro de valores de proceso (JSON + tabla de puntos) por protocolo.

.DESCRIPTION
  Ejecutar en una consola de PowerShell como Administrador, desde la carpeta
  descomprimida del paquete (104Scan.exe, signals.csv y este script).
  Requiere Npcap (https://npcap.com) instalado antes.

  Crea:
    C:\Program Files\goSniffer\104Scan.exe
    C:\ProgramData\goSniffer\signals.csv           (solo si no existe)
    C:\ProgramData\goSniffer\pcap\                 capturas rotadas
    C:\ProgramData\goSniffer\values\               valores JSON Lines (un fichero por día)
    C:\ProgramData\goSniffer\points-<proto>.csv    tabla de puntos (cada 30 s)
    C:\ProgramData\goSniffer\logs\                 log de cada servicio
  y los servicios goSniffer-record, goSniffer-iec104 y goSniffer-modbus
  (arranque automático retrasado, reinicio automático si fallan).

.EXAMPLE
  .\install-services.ps1 -Interface "Ethernet 2"

.EXAMPLE
  .\install-services.ps1 -Interface "Ethernet 2" -Protocols iec104 -IecArgs '--port','2404,2405' -KeepPcap 30d -MaxDisk 100GB

.EXAMPLE
  # Pasarela Modbus RTU sobre TCP en el puerto 4001, sin grabación en bruto
  .\install-services.ps1 -Interface "Ethernet 2" -Protocols modbus -ModbusArgs '--rtu','--port','4001' -NoRecord
#>
[CmdletBinding()]
param(
    # Interfaz conectada al puerto SPAN/espejo o TAP: nombre de Windows ("Ethernet 2"),
    # fragmento de la descripción o nombre \Device\NPF_{...} (ver: 104Scan.exe list-interfaces)
    [Parameter(Mandatory = $true)] [string] $Interface,
    [ValidateSet('iec104', 'modbus')] [string[]] $Protocols = @('iec104', 'modbus'),
    [string] $InstallDir = (Join-Path $env:ProgramFiles 'goSniffer'),
    [string] $DataDir = (Join-Path $env:ProgramData 'goSniffer'),
    # Grabación en bruto
    [string] $RecordPorts = '2404,502',
    [string] $RotateSize = '100MB',
    [string] $RotateEvery = '1h',
    [string] $KeepPcap = '14d',
    [string] $MaxDisk = '50GB',
    # Registro de valores
    [string] $KeepValues = '90d',
    [string[]] $IecArgs = @(),
    [string[]] $ModbusArgs = @(),
    [switch] $NoRecord,
    [switch] $NoStart
)
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Ejecute PowerShell como Administrador.'
}
if (-not (Get-Service -Name npcap -ErrorAction SilentlyContinue)) {
    throw 'Npcap no está instalado. Descárguelo de https://npcap.com e instálelo antes.'
}
$srcExe = Join-Path $PSScriptRoot '104Scan.exe'
if (-not (Test-Path $srcExe)) { throw "No se encuentra $srcExe" }

# Quitar servicios anteriores (se detienen limpiamente) antes de sustituir el programa.
$names = @()
if (-not $NoRecord) { $names += 'goSniffer-record' }
$names += $Protocols | ForEach-Object { "goSniffer-$_" }
foreach ($n in $names) {
    if (Get-Service -Name $n -ErrorAction SilentlyContinue) {
        Write-Host "Quitando el servicio existente $n..."
        Stop-Service -Name $n -Force -ErrorAction SilentlyContinue
        sc.exe delete $n | Out-Null
        for ($i = 0; $i -lt 20 -and (Get-Service -Name $n -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 500 }
    }
}

New-Item -ItemType Directory -Force -Path $InstallDir, $DataDir | Out-Null
$exe = Join-Path $InstallDir '104Scan.exe'
Copy-Item -Path $srcExe -Destination $exe -Force
$signals = Join-Path $DataDir 'signals.csv'
if (-not (Test-Path $signals)) {
    Copy-Item -Path (Join-Path $PSScriptRoot 'signals.csv') -Destination $signals
    Write-Warning "Se copió un mapa de señales de EJEMPLO a $signals. Sustitúyalo por su lista de puntos."
}

function Install-GsService([string] $Name, [string[]] $Command) {
    $a = @('service', 'install', $Name, '--workdir', $DataDir)
    if (-not $NoStart) { $a += '--start' }
    $a += $Command
    & $exe @a
    if ($LASTEXITCODE -ne 0) { throw "No se pudo instalar $Name" }
}

if (-not $NoRecord) {
    Install-GsService 'goSniffer-record' @('record', '--iface', $Interface, '--port', $RecordPorts, '--out', 'pcap',
        '--rotate-size', $RotateSize, '--rotate-every', $RotateEvery, '--keep', $KeepPcap, '--max-disk', $MaxDisk, '--status', '15m')
}
foreach ($p in $Protocols) {
    $extra = if ($p -eq 'iec104') { $IecArgs } else { $ModbusArgs }
    Install-GsService "goSniffer-$p" (@('sniff', $p, '--iface', $Interface, '--quiet', '--signals', 'signals.csv',
            '--json', "values\$p.jsonl", '--rotate-every', '24h', '--keep', $KeepValues,
            '--points-out', "points-$p.csv", '--points-every', '30s') + $extra)
}

Write-Host ''
Write-Host "Datos:      $DataDir"
Write-Host "Servicios:  $($names -join ', ')   (services.msc)"
Write-Host "Estado:     & '$exe' service status goSniffer-record"
Write-Host "Log:        Get-Content -Wait '$DataDir\logs\goSniffer-record.log'"
Write-Host "Puntos:     Import-Csv '$DataDir\points-iec104.csv' | Out-GridView"
