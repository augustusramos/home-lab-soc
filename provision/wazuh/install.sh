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
# 4. Status
# ---------------------------------------------------------------
for s in wazuh-indexer wazuh-manager wazuh-dashboard; do
  printf '%-16s %s\n' "$s" "$(systemctl is-active "$s" || true)"
done

cat <<'EOF'

[wazuh-provision] Pronto. Dashboard: https://127.0.0.1:8443  (usuário: admin)
Senha do admin (NÃO fica no repo — copie para o seu .env):
  vagrant ssh wazuh -c "sudo tar -O -xf /root/wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt" | grep -A1 "'admin'"
EOF
