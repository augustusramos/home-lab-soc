# Sysmon (Sysinternals) + config sysmon-modular — Home Lab SOC. Idempotente.
#
# A URL do Sysmon na Sysinternals NÃO é versionada (sempre a última). Por isso o
# SHA256 fica fixado: se a Microsoft publicar outra versão, o provisionamento PARA,
# e a atualização vira uma decisão consciente (novo hash no Vagrantfile).
param(
  [Parameter(Mandatory)] [string] $SysmonUrl,
  [Parameter(Mandatory)] [string] $SysmonSha256,
  [Parameter(Mandatory)] [string] $ConfigUrl,
  [Parameter(Mandatory)] [string] $ConfigSha256
)
. 'C:\HomeLabSOC\provision\windows\common.ps1'
Assert-Hardened

$zip = Get-VerifiedFile -Url $SysmonUrl -Sha256 $SysmonSha256 -OutFile "$LabDir\Sysmon.zip"
$dir = "$LabDir\Sysmon"
Expand-Archive -Path $zip -DestinationPath $dir -Force
$exe = "$dir\Sysmon64.exe"
$sig = Get-AuthenticodeSignature $exe
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notlike '*Microsoft*') {
  throw "Sysmon64.exe sem assinatura válida da Microsoft ($($sig.Status))"
}
Write-Lab 'sysmon' "Sysmon $((Get-Item $exe).VersionInfo.FileVersion), assinatura Microsoft OK"

$cfg = Get-VerifiedFile -Url $ConfigUrl -Sha256 $ConfigSha256 -OutFile "$LabDir\sysmonconfig.xml"

if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) {
  & $exe -c $cfg | Out-Null                 # já instalado: só (re)aplica a config
  Write-Lab 'sysmon' 'config reaplicada'
} else {
  & $exe -accepteula -i $cfg | Out-Null
  Write-Lab 'sysmon' 'instalado com a config sysmon-modular'
}
if ($LASTEXITCODE -ne 0) { throw "Sysmon64.exe saiu com código $LASTEXITCODE" }

$svc = Get-Service Sysmon64
if ($svc.Status -ne 'Running') { throw "Serviço Sysmon64 em $($svc.Status)" }
$n = (Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 50 -ErrorAction SilentlyContinue | Measure-Object).Count
Write-Lab 'sysmon' "serviço Running; eventos recentes no canal Sysmon/Operational: $n"
