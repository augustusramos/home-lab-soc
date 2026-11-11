# Rotas do lab via pfSense no Windows (LAN 10.0.10.20) — Home Lab SOC. Idempotente.
# A rota padrão fica na NIC NAT do Vagrant (só para provisionar). DMZ e ATT vão pelo
# pfSense (10.0.10.1), para o tráfego cruzar o firewall e o Suricata.
param(
  [Parameter(Mandatory)] [string] $LabIp,
  [Parameter(Mandatory)] [string] $Gateway,
  [Parameter(Mandatory)] [string] $Routes   # lista separada por vírgula (vem via -File)
)
. 'C:\HomeLabSOC\provision\windows\common.ps1'

$addr = Get-NetIPAddress -AddressFamily IPv4 -IPAddress $LabIp -ErrorAction SilentlyContinue
if (-not $addr) { throw "Nenhuma interface com o IP $LabIp" }
$if = $addr.InterfaceIndex
Write-Lab 'lab-network' "interface do lab: $((Get-NetAdapter -InterfaceIndex $if).Name) (ifIndex $if)"

foreach ($r in ($Routes -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
  if (-not (Get-NetRoute -DestinationPrefix $r -InterfaceIndex $if -NextHop $Gateway -ErrorAction SilentlyContinue)) {
    # Sem -PolicyStore: o padrão já grava a rota no ActiveStore E no PersistentStore.
    # (-PolicyStore PersistentStore sozinho dá 'Invalid parameter' / erro 87.)
    New-NetRoute -DestinationPrefix $r -InterfaceIndex $if -NextHop $Gateway | Out-Null
    Write-Lab 'lab-network' "rota $r via $Gateway"
  }
}
# Confere que cada rota existe também na configuração persistente (sobrevive ao reboot)
foreach ($r in ($Routes -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
  if (-not (Get-NetRoute -DestinationPrefix $r -NextHop $Gateway -PolicyStore PersistentStore -ErrorAction SilentlyContinue)) {
    throw "rota $r via $Gateway não está no PersistentStore"
  }
}
Get-NetRoute -InterfaceIndex $if -NextHop $Gateway | Format-Table DestinationPrefix, NextHop -AutoSize | Out-String | Write-Host
Write-Lab 'lab-network' 'rotas ativas e persistentes OK'
