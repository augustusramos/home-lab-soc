#!/usr/bin/env bash
# Provisiona o Wazuh all-in-one (indexer + manager + dashboard) — Home Lab SOC.
# Chamado pelo Vagrantfile; idempotente (pode rodar `vagrant provision` de novo).
#
# Variáveis (vêm do Vagrantfile):
#   WAZUH_VERSION  ex.: 4.14
#   INDEXER_HEAP   ex.: 2g   (Xms = Xmx)
#   LAB_IFACE_IP   IP da VM na lab-lan (10.0.10.10)
#   LAB_GW         gateway do lab = pfSense na LAN (10.0.10.1)
#   LAB_ROUTES     redes do lab alcançadas via pfSense (DMZ, ATT)
set -euo pipefail

: "${WAZUH_VERSION:?}" "${INDEXER_HEAP:?}" "${LAB_IFACE_IP:?}" "${LAB_GW:?}" "${LAB_ROUTES:?}"
log() { echo "[wazuh-provision] $*"; }

# ---------------------------------------------------------------
# 1. Rotas do lab via pfSense
# A rota padrão continua na NIC NAT do Vagrant (só para instalar pacotes).
# DMZ e ATT precisam ir pelo pfSense, senão o retorno ao agente/atacante
# sai pela NAT e o tráfego não cruza o firewall/IDS.
# ---------------------------------------------------------------
IFACE=$(ip -o -4 addr show | awk -v ip="$LAB_IFACE_IP" '$4 ~ "^"ip"/" {print $2; exit}')
[ -n "$IFACE" ] || { log "ERRO: interface com $LAB_IFACE_IP não encontrada"; exit 1; }
log "interface do lab: $IFACE"

ROUTES_YAML="/etc/netplan/60-lab-routes.yaml"
{
  echo "network:"
  echo "  version: 2"
  echo "  ethernets:"
  echo "    $IFACE:"
  echo "      routes:"
  for net in $LAB_ROUTES; do
    echo "        - to: $net"
    echo "          via: $LAB_GW"
  done
} > "$ROUTES_YAML.new"
if ! cmp -s "$ROUTES_YAML.new" "$ROUTES_YAML" 2>/dev/null; then
  mv "$ROUTES_YAML.new" "$ROUTES_YAML"
  chmod 600 "$ROUTES_YAML"
  netplan apply
  log "rotas aplicadas: $LAB_ROUTES via $LAB_GW"
else
  rm -f "$ROUTES_YAML.new"
fi
ip route | grep -E "via $LAB_GW" || true

# ---------------------------------------------------------------
# 1b. Usar o disco inteiro. A box bento cria o LV raiz com ~metade do
#     VG (31 de 62 GB); o feed de vulnerabilidades sozinho ocupa ~15 GB
#     em /var/ossec e o indexer cresce com os agentes. Online (ext4).
# ---------------------------------------------------------------
ROOT_DEV=$(findmnt -no SOURCE /)
VG_FREE=$(vgs --noheadings --units m --nosuffix -o vg_free 2>/dev/null | tr -d ' ' | cut -d. -f1)
if [ "${VG_FREE:-0}" -gt 1024 ]; then
  log "expandindo $ROOT_DEV (+${VG_FREE} MB livres no VG)"
  lvextend -r -l +100%FREE "$ROOT_DEV"
fi
df -h / | tail -1

# ---------------------------------------------------------------
# 2. Instalação all-in-one (só se ainda não instalado)
# ---------------------------------------------------------------
if [ -x /var/ossec/bin/wazuh-control ]; then
  log "Wazuh já instalado — pulando instalação"
else
  log "instalando Wazuh $WAZUH_VERSION (all-in-one) — leva ~10-20 min"
  cd /root
  curl -fsSO "https://packages.wazuh.com/${WAZUH_VERSION}/wazuh-install.sh"
  # O resumo final do instalador imprime a senha do admin em texto claro, e a
  # saída do `vagrant up` costuma ir para terminais/logs. Redige a linha; a senha
  # continua em /root/wazuh-install-files.tar. (pipefail preserva o exit code.)
  bash ./wazuh-install.sh -a 2>&1 | sed -u -E 's/(Password: ).*/\1[REDACTED — ver wazuh-install-files.tar]/'
fi

# ---------------------------------------------------------------
# 3. Heap do indexer (Xms = Xmx). Upgrades podem sobrescrever o
#    jvm.options — rodar `vagrant provision wazuh` reaplica.
# ---------------------------------------------------------------
JVM=/etc/wazuh-indexer/jvm.options
if ! grep -qx -- "-Xms${INDEXER_HEAP}" "$JVM" || ! grep -qx -- "-Xmx${INDEXER_HEAP}" "$JVM"; then
  sed -i -E "s/^-Xms[0-9]+[gGmM]$/-Xms${INDEXER_HEAP}/; s/^-Xmx[0-9]+[gGmM]$/-Xmx${INDEXER_HEAP}/" "$JVM"
  grep -qx -- "-Xms${INDEXER_HEAP}" "$JVM" && grep -qx -- "-Xmx${INDEXER_HEAP}" "$JVM" || { log "ERRO: não achei as linhas -Xms/-Xmx em $JVM"; exit 1; }
  log "heap do indexer -> ${INDEXER_HEAP}; reiniciando wazuh-indexer"
  systemctl restart wazuh-indexer
fi
grep -E '^-Xm[sx]' "$JVM"

# ---------------------------------------------------------------
# 3b. Timeout de start do wazuh-manager. Num boot a frio o indexer e o
#     dashboard disputam CPU com o `wazuh-control start` (que sobe os
#     daemons um a um); o systemd estourou o timeout e deixou o manager
#     pela metade. Folga de 5 min.
# ---------------------------------------------------------------
DROPIN=/etc/systemd/system/wazuh-manager.service.d/10-home-lab-timeout.conf
if [ ! -f "$DROPIN" ]; then
  mkdir -p "$(dirname "$DROPIN")"
  printf '[Service]\nTimeoutStartSec=300\n' > "$DROPIN"
  systemctl daemon-reload
  log "wazuh-manager: TimeoutStartSec=300"
fi

# ---------------------------------------------------------------
# 3c. .pid velhos depois de desligamento abrupto (incidente 2026-11-18).
#     /var/ossec/var/run fica em disco: se a VM cai sem desligar, os .pid
#     sobrevivem. No boot seguinte o PID antigo pode ter sido reaproveitado
#     por OUTRO daemon do Wazuh (ex.: wazuh-db-1426.pid -> wazuh-authd), o
#     wazuh-control acha que o wazuh-db "already running" e nunca o inicia
#     -> API 500 em /agents -> dashboard repete em rajada -> 429.
#     Antes de cada start, se NENHUM daemon do Wazuh estiver rodando, os
#     .pid só podem ser velhos: apaga. (Num restart o stop já parou tudo.)
# ---------------------------------------------------------------
CLEAN=/usr/local/sbin/wazuh-clean-stale-pids
cat > "$CLEAN.new" <<'SH'
#!/bin/sh
# Chamado pelo ExecStartPre do wazuh-manager (Home Lab SOC).
RUN=/var/ossec/var/run
if pgrep -f '^/var/ossec/(bin|framework)/' >/dev/null; then
  echo "home-lab: daemons do Wazuh em execucao; .pid mantidos"
  exit 0
fi
n=$(ls "$RUN"/*.pid 2>/dev/null | wc -l)
rm -f "$RUN"/*.pid
echo "home-lab: $n arquivo(s) .pid velho(s) removido(s) de $RUN"
SH
if ! cmp -s "$CLEAN.new" "$CLEAN" 2>/dev/null; then
  install -m 0755 "$CLEAN.new" "$CLEAN"; log "instalado $CLEAN"
fi
rm -f "$CLEAN.new"
DROPIN2=/etc/systemd/system/wazuh-manager.service.d/20-home-lab-stale-pids.conf
WANT2=$(printf '[Service]\nExecStartPre=%s\n' "$CLEAN")
if [ "$(cat "$DROPIN2" 2>/dev/null)" != "$WANT2" ]; then
  printf '%s\n' "$WANT2" > "$DROPIN2"
  systemctl daemon-reload
  log "wazuh-manager: ExecStartPre limpa .pid velhos ($DROPIN2)"
fi

# ---------------------------------------------------------------
# 3d. KillMode=control-group (incidente 2026-11-18, 2ª parte).
#     A unidade do pacote usa KillMode=process: no stop o systemd só
#     encerra o processo principal e deixa vivo o que sobrar. Num
#     `systemctl restart`, o processo mestre da API (wazuh_apid.py)
#     sobreviveu órfão, preso à porta 55000 e com os workers mortos ->
#     "Error 900 ... process pool is not usable" -> authenticate 500 ->
#     "No API available to connect" no dashboard. Com control-group, depois
#     do ExecStop o systemd encerra TUDO que restar na unidade (SIGTERM e,
#     estourando o TimeoutStopSec, SIGKILL).
# ---------------------------------------------------------------
DROPIN3=/etc/systemd/system/wazuh-manager.service.d/30-home-lab-killmode.conf
WANT3=$(printf '[Service]\nKillMode=control-group\n')
if [ "$(cat "$DROPIN3" 2>/dev/null)" != "$WANT3" ]; then
  printf '%s\n' "$WANT3" > "$DROPIN3"
  systemctl daemon-reload
  log "wazuh-manager: KillMode=control-group ($DROPIN3)"
fi

# ---------------------------------------------------------------
# 4. Receber syslog do pfSense, só no IP do lab e só da origem pfSense.
#    - UDP/514: syslog nativo do pfSense (logs do firewall; mensagens
#      curtas — o syslogd do FreeBSD corta UDP/IPv4 em 480 bytes).
#    - TCP/514: pacote syslog-ng do pfSense enviando o eve.json do
#      Suricata, uma linha JSON por mensagem, sem cabeçalho syslog
#      (template com só $MSG + quebra de linha) -> decoder json nativo
#      + regras 866xx.
#    Um bloco <ossec_config> marcado por protocolo (idempotente).
# ---------------------------------------------------------------
: "${SYSLOG_ALLOWED:?}"
OSSEC=/var/ossec/etc/ossec.conf
CHANGED=0
BAK=""

ensure_syslog_block() {   # $1 = udp|tcp   $2 = marcador único
  local proto="$1" mark="$2"
  grep -qF -- "$mark" "$OSSEC" && return 0
  [ -n "$BAK" ] || { BAK="$OSSEC.bak-$(date +%Y%m%d%H%M%S)"; cp -a "$OSSEC" "$BAK"; }
  cat >> "$OSSEC" <<XML

<ossec_config>
  <!-- $mark -->
  <remote>
    <connection>syslog</connection>
    <port>514</port>
    <protocol>${proto}</protocol>
    <allowed-ips>${SYSLOG_ALLOWED}</allowed-ips>
    <local_ip>${LAB_IFACE_IP}</local_ip>
  </remote>
</ossec_config>
XML
  log "syslog remoto: ${proto}/514 em ${LAB_IFACE_IP}, origem ${SYSLOG_ALLOWED}"
  CHANGED=1
}

# (o texto do marcador UDP é o original — não mudar, senão duplica o bloco)
ensure_syslog_block udp "home-lab-soc: syslog do pfSense"
ensure_syslog_block tcp "home-lab-soc: syslog TCP do pfSense (syslog-ng / eve.json)"

restore_and_fail() {
  log "ERRO: $1; restaurando $BAK"
  cp -a "$BAK" "$OSSEC"; systemctl restart wazuh-manager || true; exit 1
}

if [ "$CHANGED" = 1 ]; then
  /var/ossec/bin/wazuh-analysisd -t >/dev/null 2>&1 || restore_and_fail "ossec.conf inválido"
  systemctl restart wazuh-manager || restore_and_fail "wazuh-manager não reiniciou"
  for proto in udp tcp; do
    ok=0
    for i in $(seq 1 15); do
      ss -H -ln --"$proto" "src ${LAB_IFACE_IP}:514" | grep -q . && { ok=1; break; }
      sleep 2
    done
    [ "$ok" = 1 ] || restore_and_fail "${proto}/514 não abriu em ${LAB_IFACE_IP}"
  done
  log "syslog do pfSense ok (udp+tcp/514)"
fi

# ---------------------------------------------------------------
# 5. Status
# ---------------------------------------------------------------
for s in wazuh-indexer wazuh-manager wazuh-dashboard; do
  printf '%-16s %s\n' "$s" "$(systemctl is-active "$s" || true)"
done

cat <<'EOF'

[wazuh-provision] Pronto. Dashboard: https://127.0.0.1:8443  (usuário: admin)
Senha INICIAL do admin (NÃO fica no repo — copie para o .env e troque-a):
  vagrant ssh wazuh -c "sudo tar -O -xf /root/wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt" | grep -A1 "'admin'"
EOF
