#!/usr/bin/env bash
# Cenário 02 (força bruta SSH): usuário dedicado com senha FRACA DE PROPÓSITO.
# Home Lab SOC. Idempotente: `vagrant provision dvwa --provision-with cenario02-user`.
#
# ATENÇÃO: isto enfraquece o SSH do DVWA de propósito, para o exercício de detecção.
# É seguro só porque o DVWA é um alvo isolado (DMZ, NAT cortada) e já intencionalmente
# vulnerável. NÃO replicar em máquina real. A conta `vagrant` continua com senha forte
# (harden.sh); o atalho é só este usuário.
#
# Variáveis (vêm do Vagrantfile):
#   C02_USER   nome do usuário (ex.: suporte)
#   C02_PASS   senha fraca (ex.: suporte123)
set -euo pipefail
: "${C02_USER:?}" "${C02_PASS:?}"
log() { echo "[dvwa-cenario02] $*"; }

# 1. Usuário com shell (precisa logar via SSH). Senha fraca via chpasswd.
if id "$C02_USER" >/dev/null 2>&1; then
  log "usuário $C02_USER já existe"
else
  useradd -m -s /bin/bash "$C02_USER"
  log "usuário $C02_USER criado (-m -s /bin/bash)"
fi
printf '%s:%s\n' "$C02_USER" "$C02_PASS" | chpasswd
log "senha de $C02_USER (re)definida — FRACA de propósito"
passwd -S "$C02_USER" | awk '{print "[dvwa-cenario02] passwd -S: " $1 " estado=" $2}'

# 2. sshd precisa aceitar senha e não bloquear o usuário. Drop-in idempotente, só com
#    o necessário; validado com `sshd -t` antes de recarregar.
SSHDIR=/etc/ssh/sshd_config.d
DROPIN="$SSHDIR/60-home-lab-cenario02.conf"
mkdir -p "$SSHDIR"
WANT=$(printf '# Home Lab SOC cenário 02 (força bruta SSH) — senha fraca proposital\nPasswordAuthentication yes\nKbdInteractiveAuthentication yes\n')
if [ "$(cat "$DROPIN" 2>/dev/null)" != "$WANT" ]; then
  printf '%s' "$WANT" > "$DROPIN"; chmod 644 "$DROPIN"
  log "drop-in do sshd escrito ($DROPIN)"
fi
# Se houver um AllowUsers restritivo em algum lugar, inclui o usuário do cenário.
if grep -RqsiE '^[[:space:]]*AllowUsers' /etc/ssh/sshd_config /etc/ssh/sshd_config.d 2>/dev/null; then
  if ! grep -RqsiE "^[[:space:]]*AllowUsers.*\b$C02_USER\b" /etc/ssh/sshd_config /etc/ssh/sshd_config.d; then
    printf 'AllowUsers %s\n' "$C02_USER" >> "$DROPIN"
    log "AllowUsers detectado: $C02_USER adicionado ao drop-in"
  fi
fi
if sshd -t; then
  systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || service ssh reload
  log "sshd recarregado"
else
  log "ERRO: sshd -t reprovou a config; removendo o drop-in"; rm -f "$DROPIN"; sshd -t; exit 1
fi

# 3. Estado efetivo (para conferência)
log "PasswordAuthentication efetivo: $(sshd -T 2>/dev/null | awk '/^passwordauthentication/{print $2}')"
log "AllowUsers efetivo: $(sshd -T 2>/dev/null | awk '/^allowusers/{$1="";print}' | sed 's/^ //' || echo '(sem restrição)')"
