#!/usr/bin/env bash
# Endurecimento mínimo do DVWA que NÃO faz parte do alvo — Home Lab SOC.
# Idempotente (`vagrant provision dvwa --provision-with harden`).
#
# O alvo do lab é a aplicação DVWA e, no cenário 02, um usuário dedicado com senha
# fraca DE PROPÓSITO. A conta `vagrant` (senha padrão "vagrant" nas boxes bento) não
# deve ser um atalho acidental: a Kali alcança o SSH do DVWA (regra ATT #1).
set -euo pipefail
log() { echo "[dvwa-harden] $*"; }

# Senha forte e aleatória para `vagrant`, gerada uma vez e guardada só na VM.
# O Vagrant entra por chave SSH, então nada no fluxo do Vagrant depende dela.
PWF=/root/.vagrant-user-password
if [ ! -s "$PWF" ]; then
  ( umask 077; openssl rand -base64 30 | tr -d '\n' > "$PWF" )
  printf 'vagrant:%s\n' "$(cat "$PWF")" | chpasswd
  log "senha do usuário vagrant trocada (aleatória, 40 caracteres) -> $PWF (modo 600)"
else
  log "senha do usuário vagrant já trocada anteriormente ($PWF)"
fi
passwd -S vagrant | awk '{print "[dvwa-harden] passwd -S: " $1 " estado=" $2 " alterada_em=" $3}'
