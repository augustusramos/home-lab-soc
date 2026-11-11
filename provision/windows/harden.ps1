# Troca a senha padrão do usuário vagrant do Windows — Home Lab SOC.
# Rodado SÓ sob demanda e ANTES de qualquer telemetria (Sysmon, 4688, ScriptBlock logging):
#   vagrant up windows --provision-with files,lab-network,harden
#
# Motivo: a regra ATT -> WIN libera qualquer porta, então a Kali alcança SMB/RDP/WinRM;
# com vagrant/vagrant isso seria um atalho acidental. A senha nova vem do .env do host
# (WIN_VAGRANT_PASSWORD) pela variável de ambiente LAB_NEW_PASSWORD e NUNCA é impressa.
. 'C:\HomeLabSOC\provision\windows\common.ps1'

if (Test-Path $HardenedMark) {
  Write-Lab 'harden' 'senha já trocada anteriormente (marca presente) — nada a fazer'
} else {
  if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) {
    throw 'Sysmon já instalado: a troca de senha precisa acontecer ANTES da telemetria'
  }
  $new = $env:LAB_NEW_PASSWORD
  if ([string]::IsNullOrWhiteSpace($new) -or $new.Length -lt 20) {
    throw 'LAB_NEW_PASSWORD ausente ou curta (esperado: WIN_VAGRANT_PASSWORD do .env, 20+ caracteres)'
  }
  Set-LocalUser -Name 'vagrant' -Password (ConvertTo-SecureString $new -AsPlainText -Force)
  Remove-Variable new
  New-Item -ItemType File -Force -Path $HardenedMark | Out-Null
  $u = Get-LocalUser -Name 'vagrant'
  Write-Lab 'harden' ("senha do usuario vagrant trocada (PasswordLastSet={0:yyyy-MM-dd HH:mm})" -f $u.PasswordLastSet)
}
$env:LAB_NEW_PASSWORD = $null

# O Vagrant envia cada provisionador como C:\tmp\vagrant-shell*.ps1 e pode embutir nele a
# atribuição das variáveis de ambiente — inclusive a senha. Apaga as cópias deixadas.
$left = Get-ChildItem 'C:\tmp' -Filter 'vagrant-shell*' -ErrorAction SilentlyContinue
$left | Remove-Item -Force -ErrorAction SilentlyContinue
$still = Get-ChildItem 'C:\tmp' -Filter 'vagrant-shell*' -ErrorAction SilentlyContinue
Write-Lab 'harden' ("temporarios do Vagrant em C:\tmp: {0} encontrado(s), {1} restante(s)" -f @($left).Count, @($still).Count)
Write-Lab 'harden' 'proximo passo (host): WIN_VAGRANT_PASSWORD_ROTATED=1 no .env'
