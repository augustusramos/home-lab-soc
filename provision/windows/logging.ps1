# Telemetria nativa do Windows + estado do Defender — Home Lab SOC. Idempotente.
#
#  - PowerShell ScriptBlock e Module logging (canal Microsoft-Windows-PowerShell/Operational)
#  - Auditoria de criação de processo com linha de comando (evento 4688, canal Security)
#  - Defender: a box gusztavvargadr "desliga" o Defender com uma EXCLUSÃO de C:\ inteiro.
#    Com -RestoreDefender, remove essa exclusão (Defender ligado de verdade); exclusões
#    pontuais para o Atomic Red Team são decididas no cenário 04.
param([switch] $RestoreDefender)
. 'C:\HomeLabSOC\provision\windows\common.ps1'
Assert-Hardened

function Set-Reg([string]$Path, [string]$Name, [int]$Value) {
  New-Item -Path $Path -Force | Out-Null
  New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType DWord -Force | Out-Null
}

# PowerShell
$ps = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
Set-Reg "$ps\ScriptBlockLogging" 'EnableScriptBlockLogging' 1
Set-Reg "$ps\ModuleLogging"      'EnableModuleLogging'      1
New-Item -Path "$ps\ModuleLogging\ModuleNames" -Force | Out-Null
New-ItemProperty -Path "$ps\ModuleLogging\ModuleNames" -Name '*' -Value '*' -PropertyType String -Force | Out-Null
Write-Lab 'logging' 'PowerShell ScriptBlock + Module logging ligados'

# 4688 com linha de comando
Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled' 1
& auditpol.exe /set /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}" /success:enable | Out-Null   # Process Creation
if ($LASTEXITCODE -ne 0) { throw "auditpol falhou ($LASTEXITCODE)" }
Write-Lab 'logging' 'auditoria de criação de processo (4688) com linha de comando'

# Defender
$mp = Get-MpPreference
if ($RestoreDefender) {
  if ($mp.ExclusionPath -contains 'C:\') {
    Remove-MpPreference -ExclusionPath 'C:\'
    Write-Lab 'logging' 'Defender: exclusão de C:\ (herdada da box) REMOVIDA'
  }
  Set-MpPreference -DisableRealtimeMonitoring $false
}
$st = Get-MpComputerStatus
$exc = (Get-MpPreference).ExclusionPath
Write-Lab 'logging' ("Defender: AMService={0} RealTime={1} Antivirus={2} | exclusões: {3}" -f `
  $st.AMServiceEnabled, $st.RealTimeProtectionEnabled, $st.AntivirusEnabled, ($(if ($exc) { $exc -join ', ' } else { 'nenhuma' })))
