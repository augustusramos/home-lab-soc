#!/usr/bin/env bash
# Rotas do lab via pfSense — comum às VMs Linux (Home Lab SOC). Idempotente.
#
# A rota padrão de toda VM Vagrant fica na NIC NAT (só para provisionar).
# O tráfego entre segmentos do lab precisa ir pelo pfSense, senão não cruza
# o firewall nem o Suricata (e a resposta sai pela NAT).
#
# Variáveis:
#   LAB_IFACE_IP  IP da VM na rede do lab (ex.: 10.0.20.10)
#   LAB_GW        pfSense nesse segmento   (ex.: 10.0.20.1)
#   LAB_ROUTES    redes alcançadas via pfSense, separadas por espaço
set -euo pipefail
: "${LAB_IFACE_IP:?}" "${LAB_GW:?}" "${LAB_ROUTES:?}"
log() { echo "[lab-routes] $*"; }

IFACE=$(ip -o -4 addr show | awk -v ip="$LAB_IFACE_IP" '$4 ~ "^"ip"/" {print $2; exit}')
[ -n "$IFACE" ] || { log "ERRO: interface com $LAB_IFACE_IP não encontrada"; exit 1; }

YAML=/etc/netplan/60-lab-routes.yaml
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
} > "$YAML.new"
if ! cmp -s "$YAML.new" "$YAML" 2>/dev/null; then
  mv "$YAML.new" "$YAML"; chmod 600 "$YAML"; netplan apply
  log "rotas aplicadas em $IFACE: $LAB_ROUTES via $LAB_GW"
else
  rm -f "$YAML.new"
fi
ip route | grep -E "via $LAB_GW" || { log "ERRO: rotas via $LAB_GW ausentes"; exit 1; }
