# Funções comuns aos provisionadores do Windows — Home Lab SOC.
# Uso: . 'C:\HomeLabSOC\provision\windows\common.ps1'  (pasta enviada pelo provisionador "files")
$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'   # Invoke-WebRequest fica muito lento com a barra
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$LabDir = 'C:\ProgramData\HomeLabSOC'
New-Item -ItemType Directory -Force -Path $LabDir | Out-Null

function Write-Lab([string]$Tag, [string]$Msg) { Write-Host "[$Tag] $Msg" }

<#
  Baixa um arquivo e só o aceita se:
   - o SHA256 for exatamente o fixado no Vagrantfile, e
   - (opcional) a assinatura Authenticode for válida e o signatário contiver $Signer.
  Arquivo que não confere é apagado e o provisionamento PARA.
#>
function Get-VerifiedFile {
  param(
    [Parameter(Mandatory)] [string] $Url,
    [Parameter(Mandatory)] [string] $Sha256,
    [Parameter(Mandatory)] [string] $OutFile,
    [string] $Signer
  )
  if (-not (Test-Path $OutFile) -or (Get-FileHash $OutFile -Algorithm SHA256).Hash -ne $Sha256.ToUpper()) {
    Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing
  }
  $got = (Get-FileHash $OutFile -Algorithm SHA256).Hash
  if ($got -ne $Sha256.ToUpper()) {
    Remove-Item $OutFile -Force
    throw "SHA256 NÃO confere para $Url`n  esperado: $Sha256`n  obtido:   $got"
  }
  if ($Signer) {
    $sig = Get-AuthenticodeSignature $OutFile
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notlike "*$Signer*") {
      throw "Assinatura inválida em $OutFile ($($sig.Status), $($sig.SignerCertificate.Subject))"
    }
  }
  return $OutFile
}

# Marca deixada pelo harden.ps1. Sysmon, logging e agente só rodam DEPOIS da troca da
# senha padrão: assim a senha nova nunca passa por uma máquina já instrumentada
# (Sysmon/4688 registram linhas de comando; ScriptBlock logging registra código PowerShell).
$HardenedMark = "$LabDir\password-rotated"
function Assert-Hardened {
  if (-not (Test-Path $HardenedMark)) {
    throw "Rode antes: vagrant provision windows --provision-with harden (senha padrão ainda ativa)"
  }
}
