# Agente Wazuh no Windows (LAN, fala direto com o manager) — Home Lab SOC. Idempotente.
#  - MSI com SHA256 fixado + assinatura "Wazuh, Inc" verificada
#  - Coleta extra: Sysmon/Operational e PowerShell/Operational (bloco marcado)
#  - Confere que o agente CONECTOU ao manager
param(
  [Parameter(Mandatory)] [string] $MsiUrl,
  [Parameter(Mandatory)] [string] $MsiSha256,
  [Parameter(Mandatory)] [string] $Manager,
  [Parameter(Mandatory)] [string] $AgentName
)
. 'C:\HomeLabSOC\provision\windows\common.ps1'
Assert-Hardened

$root = 'C:\Program Files (x86)\ossec-agent'
if (-not (Test-Path "$root\wazuh-agent.exe")) {
  $msi = Get-VerifiedFile -Url $MsiUrl -Sha256 $MsiSha256 -OutFile "$LabDir\wazuh-agent.msi" -Signer 'Wazuh, Inc'
  $log = "$LabDir\wazuh-agent-msi.log"
  $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList @(
    '/i', "`"$msi`"", '/qn', '/l*v', "`"$log`"",
    "WAZUH_MANAGER=$Manager", "WAZUH_REGISTRATION_SERVER=$Manager", "WAZUH_AGENT_NAME=$AgentName")
  if ($p.ExitCode -ne 0) { throw "msiexec saiu com $($p.ExitCode) (log: $log)" }
  Write-Lab 'wazuh-agent' "instalado (MSI verificado: SHA256 + assinatura Wazuh, Inc)"
}

$conf = "$root\ossec.conf"
$mark = 'home-lab-soc: Sysmon + PowerShell'
if (-not (Select-String -Path $conf -SimpleMatch $mark -Quiet)) {
  $block = @"

<ossec_config>
  <!-- $mark -->
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <localfile>
    <location>Microsoft-Windows-PowerShell/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
</ossec_config>
"@
  Add-Content -Path $conf -Value $block -Encoding UTF8
  Write-Lab 'wazuh-agent' 'coleta de Sysmon/Operational e PowerShell/Operational adicionada'
}

Restart-Service WazuhSvc
$state = "$root\wazuh-agent.state"
for ($i = 0; $i -lt 30; $i++) {
  if ((Test-Path $state) -and (Select-String -Path $state -SimpleMatch "status='connected'" -Quiet)) { break }
  Start-Sleep -Seconds 2
}
if ((Test-Path $state) -and (Select-String -Path $state -SimpleMatch "status='connected'" -Quiet)) {
  Write-Lab 'wazuh-agent' "agente '$AgentName' CONECTADO a $Manager"
} else {
  Get-Content "$root\ossec.log" -Tail 8 | Write-Host
  throw "agente não conectou a $Manager"
}
