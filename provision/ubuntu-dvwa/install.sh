#!/usr/bin/env bash
# Ubuntu + DVWA (alvo web intencionalmente vulnerável) + agente Wazuh — Home Lab SOC.
# Roda na DMZ (10.0.20.10). Idempotente (`vagrant provision dvwa`).
#
# ⚠️ O DVWA é VULNERÁVEL DE PROPÓSITO. Só existe dentro do lab isolado: depois do
#    provisionamento, a NIC NAT é desconectada (scripts/lab-nat.ps1).
#
# Variáveis (vêm do Vagrantfile):
#   DVWA_REF             commit fixado do DVWA (release 2.5)
#   DVWA_SECURITY        nível padrão do DVWA (low|medium|high|impossible)
#   WAZUH_MANAGER        IP do manager (10.0.10.10, via pfSense)
#   WAZUH_AGENT_VERSION  versão exata do pacote (= versão do manager)
#   WAZUH_AGENT_NAME     nome do agente no dashboard
set -euo pipefail
: "${DVWA_REF:?}" "${DVWA_SECURITY:?}" "${WAZUH_MANAGER:?}" "${WAZUH_AGENT_VERSION:?}" "${WAZUH_AGENT_NAME:?}"
log() { echo "[dvwa-provision] $*"; }
export DEBIAN_FRONTEND=noninteractive

# ---------------------------------------------------------------
# 1. Pacotes: Apache + PHP + MariaDB (pela NAT do Vagrant)
# ---------------------------------------------------------------
apt-get update -qq
apt-get install -y -qq apache2 mariadb-server php libapache2-mod-php php-mysql php-gd git curl gnupg >/dev/null
PHPV=$(php -r 'echo PHP_MAJOR_VERSION.".".PHP_MINOR_VERSION;')
log "Apache $(apache2 -v | head -1 | grep -oE '[0-9.]+' | head -1), PHP $PHPV, $(mariadb --version | grep -oE 'Distrib [0-9.]+|[0-9]+\.[0-9]+\.[0-9]+-MariaDB' | head -1)"

# ---------------------------------------------------------------
# 2. DVWA no commit fixado
# ---------------------------------------------------------------
DVWA=/var/www/html/dvwa
if [ ! -d "$DVWA/.git" ]; then
  git clone -q https://github.com/digininja/DVWA.git "$DVWA"
fi
git -C "$DVWA" fetch -q origin "$DVWA_REF" 2>/dev/null || true
git -C "$DVWA" -c advice.detachedHead=false checkout -q "$DVWA_REF"
[ "$(git -C "$DVWA" rev-parse HEAD)" = "$DVWA_REF" ] || { log "ERRO: DVWA não está em $DVWA_REF"; exit 1; }
log "DVWA em $(git -C "$DVWA" rev-parse --short HEAD)"

# ---------------------------------------------------------------
# 3. Banco: senha aleatória gerada uma vez, guardada só na VM
# ---------------------------------------------------------------
PWF=/root/.dvwa-db-password
[ -s "$PWF" ] || { openssl rand -hex 16 > "$PWF"; chmod 600 "$PWF"; }
DBPW=$(cat "$PWF")
systemctl enable --now mariadb >/dev/null
mariadb -e "CREATE DATABASE IF NOT EXISTS dvwa;
            CREATE USER IF NOT EXISTS 'dvwa'@'localhost' IDENTIFIED BY '${DBPW}';
            ALTER USER 'dvwa'@'localhost' IDENTIFIED BY '${DBPW}';
            GRANT ALL PRIVILEGES ON dvwa.* TO 'dvwa'@'localhost'; FLUSH PRIVILEGES;"

# ---------------------------------------------------------------
# 4. Configuração do DVWA (a partir do .dist do commit fixado)
# ---------------------------------------------------------------
CFG="$DVWA/config/config.inc.php"
cp "$DVWA/config/config.inc.php.dist" "$CFG"
set_cfg() {  # $1 = chave, $2 = valor — comparação literal (sem regex)
  local tmp; tmp=$(mktemp)
  awk -v k="'$1'" -v v="$2" -v q="'" '
    index($0, "$_DVWA[") == 1 && index($0, k) { n++; sub(/=.*$/, "= " q v q ";") }
    { print }
    END { exit (n == 1 ? 0 : 3) }' "$CFG" > "$tmp" \
    || { rm -f "$tmp"; log "ERRO: chave '$1' não encontrada (ou repetida) em $CFG"; exit 1; }
  mv "$tmp" "$CFG"
}
set_cfg db_server   127.0.0.1
set_cfg db_database dvwa
set_cfg db_user     dvwa
set_cfg db_password "$DBPW"
set_cfg default_security_level "$DVWA_SECURITY"
chown -R www-data:www-data "$DVWA/hackable/uploads" "$DVWA/config"

# PHP: o módulo de File Inclusion (RFI) precisa de allow_url_include
INI=/etc/php/$PHPV/apache2/php.ini
sed -i -E 's/^;?\s*allow_url_include\s*=.*/allow_url_include = On/; s/^;?\s*allow_url_fopen\s*=.*/allow_url_fopen = On/' "$INI"
systemctl restart apache2

# ---------------------------------------------------------------
# 5. Criar as tabelas pelo setup.php (mesmo que o botão "Create / Reset
#    Database"), só se o banco ainda estiver vazio; depois testar o login
# ---------------------------------------------------------------
BASE=http://127.0.0.1/dvwa
JAR=$(mktemp)
token() { grep -oE "name='user_token' value='[0-9a-f]+'" | grep -oE "[0-9a-f]{32}"; }
if [ "$(mariadb -N -e "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='dvwa'")" = 0 ]; then
  T=$(curl -s -c "$JAR" -b "$JAR" "$BASE/setup.php" | token)
  curl -s -c "$JAR" -b "$JAR" -o /dev/null --data-urlencode "create_db=Create / Reset Database" \
       --data-urlencode "user_token=$T" "$BASE/setup.php"
  log "tabelas do DVWA criadas"
fi
T=$(curl -s -c "$JAR" -b "$JAR" "$BASE/login.php" | token)
LOC=$(curl -s -c "$JAR" -b "$JAR" -o /dev/null -w '%{redirect_url}' \
      --data "username=admin&password=password&Login=Login&user_token=$T" "$BASE/login.php")
rm -f "$JAR"
case "$LOC" in *index.php) log "login admin/password OK (credencial padrão do DVWA)";;
  *) log "ERRO: login no DVWA falhou (redirect: '$LOC')"; exit 1;; esac

# ---------------------------------------------------------------
# 6. Agente Wazuh, mesma versão do manager, fixado (apt-mark hold)
# ---------------------------------------------------------------
if [ ! -x /var/ossec/bin/wazuh-control ]; then
  curl -fsS https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg
  echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
    > /etc/apt/sources.list.d/wazuh.list
  apt-get update -qq
  WAZUH_MANAGER="$WAZUH_MANAGER" WAZUH_AGENT_NAME="$WAZUH_AGENT_NAME" \
    apt-get install -y -qq "wazuh-agent=${WAZUH_AGENT_VERSION}" >/dev/null
  apt-mark hold wazuh-agent >/dev/null
  log "wazuh-agent ${WAZUH_AGENT_VERSION} instalado (hold)"
fi

# Logs do Apache (cenário 03: SQLi etc.) — bloco marcado, idempotente
OSSEC=/var/ossec/etc/ossec.conf
MARK="home-lab-soc: logs do Apache (DVWA)"
if ! grep -qF "$MARK" "$OSSEC"; then
  cat >> "$OSSEC" <<XML

<ossec_config>
  <!-- $MARK -->
  <localfile>
    <log_format>apache</log_format>
    <location>/var/log/apache2/access.log</location>
  </localfile>
  <localfile>
    <log_format>apache</log_format>
    <location>/var/log/apache2/error.log</location>
  </localfile>
</ossec_config>
XML
fi
systemctl enable wazuh-agent >/dev/null
systemctl restart wazuh-agent

# Conectou ao manager? (atravessa o pfSense: regra DMZ #1, TCP 1514/1515)
for i in $(seq 1 30); do
  grep -q "status='connected'" /var/ossec/var/run/wazuh-agentd.state 2>/dev/null && break; sleep 2
done
if grep -q "status='connected'" /var/ossec/var/run/wazuh-agentd.state 2>/dev/null; then
  log "agente '$WAZUH_AGENT_NAME' CONECTADO a $WAZUH_MANAGER"
else
  log "ERRO: agente não conectou a $WAZUH_MANAGER. Últimas linhas:"
  tail -5 /var/ossec/logs/ossec.log; exit 1
fi

cat <<EOF

[dvwa-provision] Pronto.
  DVWA:  http://10.0.20.10/dvwa/   (admin / password — padrão do DVWA)
  Nível: $DVWA_SECURITY
  Agora ISOLE a VM (desconecta a NIC NAT):  .\\scripts\\lab-nat.ps1 -Vm dvwa -State off
EOF
