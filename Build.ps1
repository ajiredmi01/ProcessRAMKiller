#requires -Version 5.1
<#
    Build.ps1 - kompilasi ProcessRAMKiller.ps1 menjadi ProcessRAMKiller.exe
    dengan icon ProcessRAMKiller.ico (manifest requireAdmin sudah embed).

    Cara pakai di Windows PowerShell 5.1:
        powershell.exe -ExecutionPolicy Bypass -File .\Build.ps1

    Output: ProcessRAMKiller.exe (nama WAJIB persis seperti ini -- script
    menolak jalan jika exe di-rename).
#>

[CmdletBinding()]
param(
    [string]$Version = "6.0.0.0"
)

$ErrorActionPreference = "Stop"

$root       = Split-Path -Parent $MyInvocation.MyCommand.Path
$inputFile  = Join-Path $root "ProcessRAMKiller.ps1"
$iconFile   = Join-Path $root "ProcessRAMKiller.ico"
$outputFile = Join-Path $root "ProcessRAMKiller.exe"

foreach ($f in @($inputFile, $iconFile)) {
    if (-not (Test-Path $f)) { throw "File tidak ditemukan: $f" }
}

if (-not (Get-Module -ListAvailable -Name ps2exe)) {
    Write-Host "Modul ps2exe belum ada -- menginstal untuk user ini..." -ForegroundColor Cyan
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Install-Module -Name ps2exe -Scope CurrentUser -Force -AllowClobber
}
Import-Module ps2exe

if (Test-Path $outputFile) { Remove-Item $outputFile -Force }

Write-Host "Mengompilasi $inputFile -> $outputFile" -ForegroundColor Cyan

Invoke-ps2exe `
    -inputFile  $inputFile `
    -outputFile $outputFile `
    -iconFile   $iconFile `
    -noConsole `
    -requireAdmin `
    -title       "Process RAM Killer" `
    -description "Monitor dan akhiri proses pemakan RAM (Chrome/Edge/Firefox + proses sistem)" `
    -product     "ProcessRAMKiller" `
    -version     $Version `
    -copyright   "ProcessRAMKiller"

if (Test-Path $outputFile) {
    Write-Host ""
    Write-Host "Build sukses: $outputFile" -ForegroundColor Green
    Write-Host "Jalankan langsung -- exe sudah embed manifest 'requireAdmin' (UAC muncul otomatis)." -ForegroundColor Yellow
} else {
    throw "Build gagal: $outputFile tidak dihasilkan. Jalankan lagi dengan -verbose untuk detail."
}
