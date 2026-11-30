#!/usr/bin/env bash
# Deploy das regras locais do Wazuh (detections/wazuh/*.xml) — Home Lab SOC.
# Chamado pelo Vagrantfile depois do install.sh. Idempotente:
#   - nada mudou            -> não toca em nada e NÃO reinicia o manager;
#   - algo mudou            -> backup, instala, `wazuh-analysisd -t`, reinicia;
#   - `-t` falhou ou avisou -> restaura o backup e sai com erro, SEM reiniciar
#                              (o manager segue rodando com as regras antigas).
#
# Variáveis (vêm do Vagrantfile):
#   STAGE  pasta temporária para onde o provisionador "file" copiou detections/wazuh
#
# Só arquivos *.xml da raiz do STAGE. Os arquivos instalados ficam listados em
# MANIFEST; um .xml que sai do repo é removido do manager no deploy seguinte.
# local_rules.xml (do pacote) e qualquer arquivo fora do manifesto não são tocados.
set -euo pipefail

: "${STAGE:?}"
log() { echo "[wazuh-detections] $*"; }

RULES=/var/ossec/etc/rules
MANIFEST=/var/ossec/etc/.home-lab-soc-rules.manifest
BACKUP_ROOT=/var/ossec/backup/home-lab-soc
trap 'rm -rf "$STAGE"' EXIT

[ -x /var/ossec/bin/wazuh-analysisd ] || { log "ERRO: Wazuh não instalado"; exit 1; }

shopt -s nullglob
NEW=("$STAGE"/*.xml)
shopt -u nullglob
# Sem nenhum .xml, o mais provável é cópia falha (não um repo vazio): parar antes
# que o manifesto mande apagar as regras instaladas.
[ "${#NEW[@]}" -gt 0 ] || { log "ERRO: nenhum .xml em $STAGE"; exit 1; }

# Normaliza fim de linha (o checkout no Windows pode trazer CRLF).
for f in "${NEW[@]}"; do sed -i 's/\r$//' "$f"; done

# ---------------------------------------------------------------
# 1. O que muda
# ---------------------------------------------------------------
CHANGE=() ; REMOVE=()
for f in "${NEW[@]}"; do
  n=$(basename "$f")
  if [ "$n" = local_rules.xml ]; then log "ERRO: local_rules.xml é do pacote, renomeie"; exit 1; fi
  cmp -s "$f" "$RULES/$n" || CHANGE+=("$n")
done
if [ -f "$MANIFEST" ]; then
  while read -r n; do
    [ -n "$n" ] || continue
    if [ ! -f "$STAGE/$n" ] && [ -f "$RULES/$n" ]; then REMOVE+=("$n"); fi
  done < "$MANIFEST"
fi

write_manifest() {
  for f in "${NEW[@]}"; do basename "$f"; done | sort > "$MANIFEST.new"
  chown root:wazuh "$MANIFEST.new"; chmod 0640 "$MANIFEST.new"
  mv "$MANIFEST.new" "$MANIFEST"
}

if [ "${#CHANGE[@]}" -eq 0 ] && [ "${#REMOVE[@]}" -eq 0 ]; then
  # Arquivos instalados antes do manifesto existir (ou à mão) passam a ser rastreados.
  write_manifest
  log "regras locais já atualizadas (${#NEW[@]} arquivo(s)); manager não reiniciado"
  exit 0
fi
log "instalar/atualizar: ${CHANGE[*]:-nenhum} | remover: ${REMOVE[*]:-nenhum}"

# ---------------------------------------------------------------
# 2. Backup do que vai ser substituído ou removido (fora de etc/rules:
#    todo .xml lá dentro é carregado pelo analysisd)
# ---------------------------------------------------------------
BAK="$BACKUP_ROOT/rules-$(date +%Y%m%d%H%M%S)"
mkdir -p "$BAK"
ADDED=()
for n in "${CHANGE[@]}" "${REMOVE[@]}"; do
  if [ -f "$RULES/$n" ]; then cp -a "$RULES/$n" "$BAK/"; else ADDED+=("$n"); fi
done
[ -f "$MANIFEST" ] && cp -a "$MANIFEST" "$BAK/manifest"

restore_and_fail() {
  log "ERRO: $1; restaurando $BAK (manager NÃO reiniciado)"
  for n in "${ADDED[@]}"; do rm -f "$RULES/$n"; done
  shopt -s nullglob
  for b in "$BAK"/*.xml; do cp -a "$b" "$RULES/"; done
  shopt -u nullglob
  if [ -f "$BAK/manifest" ]; then cp -a "$BAK/manifest" "$MANIFEST"; else rm -f "$MANIFEST"; fi
  exit 1
}

# ---------------------------------------------------------------
# 3. Instala, valida, reinicia
# ---------------------------------------------------------------
for n in "${CHANGE[@]}"; do install -o wazuh -g wazuh -m 0660 "$STAGE/$n" "$RULES/$n"; done
for n in "${REMOVE[@]}"; do rm -f "$RULES/$n"; done
write_manifest

# Validação do -t. Com o manager ativo (e sob carga, ex.: vuln-scanner atualizando o
# feed), o `wazuh-analysisd -t` às vezes carrega o ruleset BASE de forma parcial e emite
# WARNINGs "Signature ID not found" espúrios para regras que referenciam SIDs base
# (medido em 2026-11-30: ora 0, ora 14 warnings, para o MESMO arquivo). Comparar dois -t
# separados é frágil por isso. Estratégia determinística:
#   - reprova SEMPRE em exit!=0 ou ERROR/CRITICAL (pega XML/atributo inválido; não varia);
#   - para "regra ignorada", olha só WARNINGs que citam uma regra DESTE arquivo; e dá
#     RETRY, porque uma rodada em que o base carregou vem limpa. Uma regra de fato
#     quebrada (if_sid/if_group inválido) avisa em TODA rodada -> nunca fica limpa.
SIDS=$(grep -ohE 'rule id="[0-9]+"' "$STAGE"/*.xml 2>/dev/null | grep -oE '[0-9]+' | sort -u | paste -sd'|' -)
ok_t=0; RC=0; FATAL=""; MINE=""
for attempt in 1 2 3 4; do
  OUT=$(/var/ossec/bin/wazuh-analysisd -t 2>&1); RC=$?
  FATAL=$(echo "$OUT" | grep -E "ERROR|CRITICAL" || true)
  MINE=$(echo "$OUT" | grep -E "WARNING" | grep -iE "rule (id )?'($SIDS)'" || true)
  [ "$RC" -eq 0 ] && [ -z "$FATAL" ] && [ -z "$MINE" ] && { ok_t=1; break; }
  [ -n "$FATAL" ] && break   # erro fatal é determinístico; não adianta repetir
  sleep 4
done
if [ "$ok_t" -ne 1 ]; then
  echo "$FATAL" | sed 's/^/    fatal: /'
  echo "$MINE"  | sed 's/^/    regra ignorada: /'
  restore_and_fail "wazuh-analysisd -t reprovou as regras (exit $RC)"
fi
log "wazuh-analysisd -t ok (exit 0, nenhuma regra local ignorada)"

T=$(date '+%Y/%m/%d %H:%M:%S')
systemctl restart wazuh-manager || { log "ERRO: restart do wazuh-manager falhou (regras novas já passaram no -t)"; exit 1; }
for i in $(seq 1 45); do ss -Htln '( sport = :55000 )' | grep -q . && break; sleep 2; done
ok=1
pgrep -x wazuh-analysisd >/dev/null || { log "ERRO: wazuh-analysisd não está rodando"; ok=0; }
pgrep -x wazuh-db        >/dev/null || { log "ERRO: wazuh-db não está rodando"; ok=0; }
ss -Htln '( sport = :55000 )' | grep -q . || { log "ERRO: API (55000) não abriu em 90 s"; ok=0; }
awk -v t="$T" '$1" "$2 >= t' /var/ossec/logs/ossec.log | grep -iE "error|critical" | head -5 | sed 's/^/    ossec.log: /' || true
[ "$ok" = 1 ] || exit 1
log "manager reiniciado com as regras novas (backup em $BAK)"
