<#
.SYNOPSIS
  Conecta/desconecta o "cabo" da NIC NAT (NIC1) de uma VM do lab.

.DESCRIPTION
  O Vagrant dá a toda VM uma NIC NAT (NIC1) com internet, que NÃO passa pelo
  pfSense. Nos alvos vulneráveis (dvwa, windows) ela só deve ficar ligada
  durante o provisionamento. Depois: -State off.

  Com o cabo desligado, `vagrant ssh`/`vagrant provision`/`vagrant up` NÃO
  funcionam nessa VM (o Vagrant fala com ela pela NAT). Religue antes (-State on).

  A mudança fica gravada na configuração da VM (vale para o próximo boot).

.EXAMPLE
  .\scripts\lab-nat.ps1 -Vm dvwa -State off
  .\scripts\lab-nat.ps1 -Vm dvwa -State status
#>
param(
  [Parameter(Mandatory)] [string] $Vm,
  [Parameter(Mandatory)] [ValidateSet('on', 'off', 'status')] [string] $State,
  [switch] $Force
)
$ErrorActionPreference = 'Stop'
$vbox = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"

# O Wazuh precisa da NAT: é por ela que o dashboard chega ao host (127.0.0.1:8443).
if ($Vm -eq 'wazuh' -and $State -eq 'off' -and -not $Force) {
  throw "A NAT do Wazuh carrega o dashboard (127.0.0.1:8443). Use -Force se for isso mesmo."
}

$info = & $vbox showvminfo $Vm --machinereadable
if ($LASTEXITCODE -ne 0) { throw "VM '$Vm' não encontrada no VirtualBox." }
$vmState = (($info | Select-String '^VMState=').Line -split '=')[1].Trim('"')
$nic1    = (($info | Select-String '^nic1=').Line -split '=')[1].Trim('"')
$cable   = (($info | Select-String '^cableconnected1=').Line -split '=')[1].Trim('"')
if ($nic1 -ne 'nat') { throw "NIC1 de '$Vm' é '$nic1', não NAT — nada a fazer." }

if ($State -eq 'status') {
  "{0}: VM {1}, NIC1 NAT, cabo {2}" -f $Vm, $vmState, $cable
  return
}

# VM ligada: controlvm (vale na hora e é gravado na configuração).
# VM desligada: modifyvm (com a VM ligada ele falha: máquina travada pela sessão).
if ($vmState -eq 'running') {
  & $vbox controlvm $Vm setlinkstate1 $State
} else {
  & $vbox modifyvm $Vm --cableconnected1 $State
}
if ($LASTEXITCODE -ne 0) { throw "Falha ao alterar o cabo da NIC1 de '$Vm'." }

$cable = ((& $vbox showvminfo $Vm --machinereadable | Select-String '^cableconnected1=').Line -split '=')[1].Trim('"')
"{0}: NIC1 NAT agora com cabo {1}" -f $Vm, $cable
if ($State -eq 'off') { "Lembrete: para vagrant ssh/provision/up nesta VM, rode antes: .\scripts\lab-nat.ps1 -Vm $Vm -State on" }
