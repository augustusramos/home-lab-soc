# Cenário 03 — Ataque web ao DVWA: SQL Injection

| Campo | Valor |
|---|---|
| **Data** | 2026-11-27 |
| **MITRE ATT&CK** | [TA0001 Initial Access](https://attack.mitre.org/tactics/TA0001/) · [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) |
| **Atacante** | Kali — `10.0.30.100` (rede ATT), navegador |
| **Alvo** | DVWA — `http://10.0.20.10/dvwa/`, página **SQL Injection**, Security **Low** |
| **Sensor de host** | agente Wazuh `dvwa` (001) lendo `/var/log/apache2/access.log` |
| **Sensor de rede** | Suricata (pfSense), ET Open |
| **Resultado** | ✅ Credenciais exfiltradas · ✅ detectado (31164, 31106) · ⚠️ **a 31103 "crua" não aparece quando o ataque dá 200** (ver seção 4) |

> Rota ATT→DMZ via pfSense; DVWA isolado (NAT off). Esta rodada cobre **só SQLi**; XSS fica
> para um cenário separado.

---

## 1. Acesso e preparação (na Kali)

1. `http://10.0.20.10/dvwa/` → login **`admin` / `password`** (credencial padrão do DVWA).
2. **Create / Reset Database:** se o primeiro acesso redirecionar para `/setup.php` (ou der
   erro de banco), clicar em **"Create / Reset Database"** (cria a tabela `users`) e logar de
   novo. Se o SQLi já funciona, o banco já estava inicializado (provisionamento).
3. **DVWA Security → `Low` → Submit** (nível por sessão; confirmar que ficou Low).
4. Menu **SQL Injection**. O campo é **User ID**; a página usa **GET**, então o payload vai na
   URL e cai no `access.log` do Apache.

## 2. Ataque 1 — bypass booleano (2026-11-27, 15:30 local = 18:30 UTC)

Campo **User ID**:
```
' OR '1'='1
```
- **Resultado no DVWA:** listou os **5 usuários** (a condição `'1'='1'` é sempre verdadeira).
- **URL registrada:** `GET /dvwa/vulnerabilities/sqli/?id=%27+OR+%271%27%3D%271&Submit=Submit`

## 3. Ataque 2 — UNION SELECT (dump de credenciais, 18:30:55 UTC)

Campo **User ID**:
```
1' UNION SELECT user, password FROM users -- -
```
- **Resultado no DVWA:** despejou usuários e hashes — **admin, gordonb, 1337, pablo, smithy**
  (exfiltração de credenciais).
- **URL registrada:** `GET /dvwa/vulnerabilities/sqli/?id=1%27+UNION+SELECT+user%2C+password+FROM+users+--+-&Submit=Submit`

## 4. Detecção no Wazuh — agente `dvwa`

| Hora UTC | Ataque | Regra | Nível | Descrição |
|---|---|---|---|---|
| 18:30:30 | booleano | **31164** | 6 | SQL injection attempt (padrão `='`) |
| 18:30:55 | UNION | **31106** | 6 | A web attack returned code 200 (success) |

Buscar: `rule.id: (31164 OR 31106 OR 31103)` ou `rule.groups: (web OR attack OR sql_injection)`,
agente `dvwa`, `location: /var/log/apache2/access.log`.

### A nuance importante: a 31103 "crua" não apareceu
Previa-se **31103 (nível 7) + 31106** para o UNION. Saiu **só a 31106 (nível 6)**. Confirmado
no `/logtest`: a linha do UNION encadeia

```
31100 (access log, nível 0) → 31103 (SQL injection attempt, nível 7) → 31106 (returned 200, nível 6)
```

O Wazuh emite **só a regra mais profunda da cadeia** (31106), que **substitui** a 31103 — a
mesma mecânica do `100200`/`86601` (cenário 01) e do `5760`/`5716` (cenário 02). Dois efeitos:

- **A 31103 não gera alerta próprio** quando o ataque retorna 200; quem aparece é a 31106.
- **O "sucesso" rebaixa o nível (7 → 6).** Uma SQLi que recebesse 404/erro ficaria na 31103
  (nível 7); como o DVWA respondeu 200, o alerta final é 31106, **nível 6**. Contraintuitivo:
  o ataque **bem-sucedido** alerta mais baixo que a tentativa que falha.
- **O booleano (31164) não escala para 31106** — a 31106 só encadeia em 31103/31104/31105, não
  na 31164. Então o `' OR '1'='1` fica em 31164 mesmo tendo dado 200.

### Lição de SOC
Para caçar uma **SQLi servida com sucesso**, o alerta-chave é a **31106 "web attack returned
code 200"**, não a 31103 — quando o ataque funciona, a 31106 é que aparece (e num nível
*menor*). É o mesmo padrão dos cenários anteriores: o sinal de **êxito** chega diferente do
que a intuição espera (cenário 02: 5715 ausente; aqui: 31103 virando 31106). Sempre cruzar
com o `access.log`, a fonte da verdade.

## 4.1 Regra local: elevar a SQLi SERVIDA (100300 / 100301) — 2026-11-30

Fecha a lacuna #1: a SQLi que o alvo **serviu** (HTTP 200) deixava de alertar em nível alto
(a 31106 nível 6 substitui a 31103). Duas regras locais em
[`detections/wazuh/`](../../detections/wazuh/home-lab-soc_rules.xml) reclassificam por
severidade:

| Regra | Nível | Dispara quando |
|---|---|---|
| **100300** | 12 | SQLi **servida** (`<id>^200</id>`), filha da 31106 **e** da 31164, com um discriminador FORTE de injeção no `<regex>` (UNION SELECT, aspa+OR/AND, tautologia `'1'='1`, `information_schema`, `group_concat`, `concat(`, `sleep(`) |
| **100301** | 15 | o acima **+ exfiltração** (UNION SELECT, `FROM <users/information_schema/mysql>`, `group_concat`, `concat(...pass/user)`) |

**Detalhe de implementação:** `id` (código HTTP) e `url` são **campos estáticos** no Wazuh —
não aceitam `<field name=...>`. Usei as tags próprias `<id>` e `<regex type="pcre2">` (casa a
linha do log com pcre2 case-insensitive).

**Validação (logtest, eventos reais de 27/11, antes do deploy):** booleano → **100300 (12)**;
UNION → **100301 (15)**. Casos de tráfego normal **não** sobem: busca legítima com "select"
(200) fica na 31106 (6); apóstrofo/"from" benignos ficam em nível 0; SQLi que recebeu **404**
fica na 31103 (não servida). Deploy pelo provisionamento (`detections.sh`, `-t` robusto) em
2026-11-30; validação de API OK.

**Validação ao vivo (2026-11-30, 14:11 UTC):** repetidos os dois SQLi no navegador da Kali
contra o DVWA, com base limpa (marco 14:03 UTC; os únicos 2 alertas web do agente `dvwa`
depois disso foram os do teste — sem contaminação do replay de Suricata, ver seção 7):

| Hora UTC | Ataque | Regra | Nível |
|---|---|---|---|
| 14:11:00 | `' OR '1'='1` (booleano, listou os usuários) | **100300** | **12** |
| 14:11:12 | `1' UNION SELECT user, password FROM users -- -` (despejou os hashes) | **100301** | **15** |

**Antes × depois:** o **mesmo** ataque UNION que em 27/11 saía só como **31106 nível 6** (mais
baixo que uma tentativa falha) agora é elevado a **100301 nível 15 (crítico)**, e o bypass
booleano a **100300 nível 12 (alto)**. Confirmado de ponta a ponta: Apache → agente `dvwa` →
regra local.

> ⚠️ **FP residual (limitação conhecida):** a 100300/100301 casa um **padrão** no log, não
> parseia SQL. Um tráfego benigno **raro** que contenha, adjacentes, termos como
> `union select` ou uma aspa seguida de `or`/`and` **e** que retorne 200 **e** já tenha
> disparado a 31103/31164 seria elevado por engano. É improvável em app normal (a aspa crua e
> o `union select` quase não ocorrem em URLs legítimas), mas não é zero. Em produção real,
> ajustar por aplicação (allowlist de rotas) ou usar um WAF com parsing de verdade.

## 5. Detecção no Suricata (rede)
- **86601 ×2**, assinatura **`ET WEB_SERVER SELECT USER SQL Injection Attempt in URI`**
  (nível 3). O UNION com `SELECT user` casou a assinatura ET. São 2 alertas (uma por interface
  ATT/DMZ, como no cenário 01).
- **Não** é ET SCAN, então **não** vira 100200/100201 — fica na 86601 genérica.
- O booleano (`' OR '1'='1`, sem `select`/`union`) não casou assinatura ET de web — é detecção
  só de host (31164).

## 6. Lacunas e lições

1. ~~**SQLi bem-sucedida alerta em nível 6** (31106)~~ — **resolvido e validado ao vivo**
   (2026-11-30): regras locais **100300** (servida, nível 12) e **100301** (+ exfiltração,
   nível 15), seção 4.1. Limitação: FP residual por padrão adjacente em tráfego benigno raro
   (ver 4.1).
2. **Só payload em GET aparece no `access.log`.** Ataques via **POST** (ex.: formulários de
   login, SQLi POST) não expõem o corpo no access.log — exigiriam ModSecurity/WAF ou log de
   aplicação. Lacuna de cobertura a registrar.
3. **Sem WAF / active-response.** Nada bloqueou; os ataques foram servidos (200). Possível
   próximo cenário.
4. **Security=Low.** A injeção é trivial; em `medium`/`high` o DVWA muda o parsing — variação
   futura para ver o que as regras ainda pegam.

## Reproduzir

1. DVWA e Kali ligados; DVWA isolado; agente `dvwa` Active.
2. Na Kali: `http://10.0.20.10/dvwa/` → `admin`/`password` → (Create/Reset DB se preciso) →
   Security **Low** → **SQL Injection**.
3. User ID: `' OR '1'='1` (→ 31164), depois `1' UNION SELECT user, password FROM users -- -`
   (→ 31106).
4. Wazuh → *Threat Hunting* → `rule.groups: web`, agente `dvwa`.
5. Conferir no `access.log` do DVWA as URLs com o payload (o 31103 "cru" pode não aparecer —
   procurar a 31106).
