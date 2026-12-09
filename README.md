# Home Lab SOC

Laboratório de SOC reproduzível (VirtualBox + Vagrant) onde eu ataco a partir do Kali, as
defesas detectam (Suricata IDS + Wazuh SIEM), e cada lacuna de detecção encontrada vira uma
regra local versionada, testada e **validada ao vivo**.

> ⚠️ **Ambiente 100% isolado.** Alvos intencionalmente vulneráveis, em redes internas do
> VirtualBox, sem exposição à internet. Ver [Nota de segurança](#nota-de-segurança).

---

## Arquitetura

Um pfSense segmenta o lab em três redes e roda o Suricata em modo IDS nas interfaces por
onde os ataques passam. O Wazuh centraliza a telemetria de rede (Suricata + logs do
firewall) e de host (agentes no DVWA e no Windows).

```mermaid
flowchart TB
    NAT["NAT do VirtualBox<br/>(só updates / provisionamento)"]

    subgraph PF["pfSense CE 2.9.0 — firewall + Suricata (IDS)"]
        direction LR
        WAN["WAN"]
        LANif["LAN 10.0.10.1"]
        DMZif["DMZ 10.0.20.1"]
        ATTif["ATT 10.0.30.1"]
    end
    NAT --- WAN

    subgraph LAN["LAN — 10.0.10.0/24"]
        WAZUH["Wazuh 4.14.9 (SIEM)<br/>10.0.10.10"]
        WIN["Windows Server 2022<br/>Sysmon + agente<br/>10.0.10.20"]
    end

    subgraph DMZ["DMZ — 10.0.20.0/24"]
        DVWA["Ubuntu 24.04 + DVWA<br/>agente Wazuh<br/>10.0.20.10"]
    end

    subgraph ATT["ATT (atacante) — 10.0.30.0/24"]
        KALI["Kali<br/>10.0.30.100 (DHCP)"]
    end

    LANif --- LAN
    DMZif --- DMZ
    ATTif --- ATT

    KALI -. "ataques cruzam o pfSense e o Suricata" .-> PF
    DVWA -- "agente (1514/1515)" --> WAZUH
    WIN -- "agente (mesma LAN)" --> WAZUH
    PF -- "eve.json + filterlog<br/>syslog-ng TCP/514" --> WAZUH
```

| Host | Papel | Rede | IP |
|---|---|---|---|
| pfSense | Firewall/roteador + Suricata (IDS, ET Open + Snort GPLv2) | WAN/LAN/DMZ/ATT | `.1` de cada |
| Wazuh | SIEM all-in-one (indexer + manager + dashboard) | LAN | 10.0.10.10 |
| Windows Server 2022 | Alvo: Sysmon (sysmon-modular) + agente Wazuh | LAN | 10.0.10.20 |
| Ubuntu + DVWA | Alvo web vulnerável + agente Wazuh | DMZ | 10.0.20.10 |
| Kali | Atacante | ATT | 10.0.30.100 (DHCP) |

**Segmentação (regras do pfSense):**
- **ATT → DVWA / Windows:** liberado. É por onde os cenários passam, sempre cruzando o IDS.
- **ATT → Wazuh, firewall e internet:** bloqueado e logado. O atacante não alcança o SIEM.
- **DMZ → LAN / ATT:** bloqueado. Um DVWA comprometido não pivota para a LAN nem abre
  reverse shell. A única saída permitida é o agente → Wazuh (1514/1515).
- **LAN → qualquer destino:** bloqueado no pfSense.
- **NAT do Vagrant:** usada só no provisionamento e depois cortada (`scripts/lab-nat.ps1`).
- O Suricata usa `HOME_NET` = LAN + DMZ, com a ATT de fora, de propósito: o atacante vem
  "de fora".

Detalhes: [pfSense](docs/01-pfsense-manual.md) · [Wazuh](docs/02-wazuh.md) · [Alvos](docs/03-alvos.md)

---

## Diferencial: engenharia de detecção de ponta a ponta

O foco não é "instalar um SIEM", e sim fechar o ciclo completo:

```
atacar → detectar → achar a lacuna → escrever a regra → validar (logtest) → deploy → validar AO VIVO
```

### Caso real: SQL Injection servida subindo de nível 6 para 15

**Ataque** ([cenário 03](docs/cenarios/03-web-dvwa.md)): SQLi no DVWA a partir da Kali.
Um bypass booleano listou os usuários; um `UNION SELECT` despejou usuários e hashes de senha.

**Lacuna:** o Wazuh detectou, mas com **severidade invertida**. No ruleset padrão a cadeia
é `31100 → 31103 (SQLi, nível 7) → 31106 (ataque retornou 200, nível 6)`, e só a regra mais
profunda gera alerta. O ataque **bem-sucedido** (HTTP 200, credenciais exfiltradas) alertava
em **nível 6**, mais baixo que uma tentativa que falha (31103, nível 7).

**Regra:** duas regras locais em [`detections/wazuh/`](detections/wazuh/home-lab-soc_rules.xml):
- **100300 (nível 12):** SQLi **servida** (HTTP 200), filha da 31106 e da 31164, com um
  discriminador forte de injeção (`UNION SELECT`, aspa + `OR`/`AND`, tautologia,
  `information_schema`, `sleep(`…).
- **100301 (nível 15):** o mesmo da 100300 **+ exfiltração** (`UNION SELECT … FROM users`,
  `group_concat`…).

**Validação:**
1. **logtest** com os eventos reais do ataque: booleano → 100300, UNION → 100301. Casos
   negativos ficam no nível original: busca legítima com "select" (31106, nível 6),
   apóstrofo benigno (nível 0) e SQLi que recebeu 404 (31103).
2. **Deploy** pelo provisionamento (`detections.sh`). O `wazuh-analysisd -t` é estrito:
   qualquer WARNING reprova o deploy, porque o exit code sozinho não pega `if_sid` inexistente.
3. **Ao vivo** (2026-11-30), a partir de um marco de base limpa:

| Ataque | Antes (27/11) | Depois (30/11, ao vivo) |
|---|---|---|
| `' OR '1'='1` (bypass booleano) | 31164 · nível 6 | **100300 · nível 12** |
| `UNION SELECT user, password FROM users` (dump de credenciais) | 31106 · nível 6 | **100301 · nível 15** |

![Alertas 100300 (nível 12) e 100301 (nível 15) no Wazuh](docs/img/sqli-eventos-100300-100301.jpg)

*Os dois ataques ao vivo, lado a lado: o bypass booleano sobe para **100300, nível 12**, e o
dump de credenciais para **100301, nível 15**. Antes da regra, os dois ficavam em nível 6.*

![Detalhe do alerta 100301: nível 15, MITRE T1190, decoder web-accesslog, location /var/log/apache2/access.log](docs/img/sqli-100301-detalhe.jpg)

*Detalhe do alerta de nível 15: MITRE **T1190**, decoder `web-accesslog`, `location`
`/var/log/apache2/access.log`. A detecção acontece **no host**: o agente Wazuh do DVWA lê
o access.log do Apache. Não depende da assinatura de rede.*

**Limitação documentada:** a regra casa um padrão no log, não faz parsing de SQL. Um FP
residual (tráfego benigno raro com termos adjacentes) está descrito na doc, com a mitigação
de produção: allowlist por rota ou WAF.

### Outras regras locais (todas versionadas e com deploy pelo provisionamento)

| Regra | O quê | Nível |
|---|---|---|
| 100100 | Exceção ao FP recorrente `__PSScriptPolicyTest_*` do PowerShell (antes 92205/92213, nível até 15) | 0 |
| 100101–100103 | Atualização do Defender rebaixada; `MpCmdRun.exe` gravando executável fora do esperado (LOLBin, T1105) elevado | 3 / 12 |
| 87701 (overwrite) | Bloqueio individual do pfSense visível no SIEM (o original é `no_log`) | 3 |
| 100200 / 100201 | Alertas ET SCAN + correlação de port scan (3+ SIDs distintos, mesma origem/destino, 10 s), T1046 | 3 / 10 |
| 100110 / 100111 | `mshta.exe` → shell (T1218.005) / dump de LSASS via `comsvcs` MiniDump (T1003.001), [cenário 04](docs/cenarios/04-atomic-red-team.md) | 12 / 12 |
| 100112 / 100113 | Escrita em Run/RunOnce / idem com executável em AppData, Temp ou Downloads (T1547.001), [cenário 05](docs/cenarios/05-persistencia.md) | 12 / 14 |
| 100114 / 100115 | `schtasks /create` via Sysmon EID 1 / via Security 4688 (T1053.005), [cenário 05](docs/cenarios/05-persistencia.md) | 12 / 12 |
| 100300 / 100301 | SQLi servida / + exfiltração (acima) | 12 / 15 |

---

## Cenários

| # | Cenário | MITRE ATT&CK | Detecção | Status |
|---|---|---|---|---|
| [01](docs/cenarios/01-nmap-recon.md) | Reconhecimento: SYN scan com nmap | TA0007 · **T1046** Network Service Discovery | Suricata ET SCAN → 100200; correlação **100201** (nível 10) | ✅ Completo · correlação validada ao vivo · ⚠️ lacuna aberta: scan fora das portas das assinaturas |
| [02](docs/cenarios/02-ssh-bruteforce.md) | Força bruta SSH (Hydra) | TA0006 · **T1110.001** Password Guessing · **T1078** Valid Accounts | Host: 5760 → **5763** (usuário válido), 5710 → **5712** (inexistente); rede: ET SCAN SSH | ✅ Completo · ⚠️ login bem-sucedido (5715) sem alerta, causa em aberto |
| [03](docs/cenarios/03-web-dvwa.md) | SQL Injection (booleano + UNION) no DVWA | TA0001 · **T1190** Exploit Public-Facing Application | Host: **100300 / 100301** (regras locais); rede: ET WEB_SERVER | ✅ Completo · **lacuna fechada e validada ao vivo** |
| [04](docs/cenarios/04-atomic-red-team.md) | Atomic Red Team no Windows Server: PowerShell codificado, mshta, dump de LSASS | TA0002 · **T1059.001** PowerShell · TA0005 · **T1218.005** Mshta · TA0006 · **T1003.001** LSASS Memory | Sysmon/4688: **100110** (mshta → shell, nível 12), **100111** (comsvcs MiniDump, nível 12); canal do Defender coletado → bloqueio visível (**62123** nível 12) | ✅ Completo · **lacuna de coleta fechada e validada ao vivo** |
| [05](docs/cenarios/05-persistencia.md) | Persistência no Windows Server: Run key e Scheduled Task | TA0003 · **T1547.001** Registry Run Keys · **T1053.005** Scheduled Task | Sysmon/4688: **100112 / 100113** (Run key, nível 12 / 14 se em AppData/Temp), **100114 / 100115** (schtasks /create, nível 12); auditoria do 4698 ligada → nativa **60228** volta a disparar | ✅ Completo · **lacunas de geração e priorização fechadas e validadas ao vivo** |

![Cenário 04 no Wazuh Threat Hunting: 100110 (mshta) e 100111 (LSASS) em nível 12, junto com 62123 (nível 12) e 62124 (nível 3) do Defender](docs/img/c04-eventos-mshta-lsass-defender.jpg)

*Cenário 04: a mesma tela do SOC mostra a detecção **comportamental** (**100110**, mshta, e
**100111**, dump de LSASS, ambas nível 12) e o **bloqueio do Defender**, agora visível
(**62123**, nível 12, + **62124**). Isso só aparece porque o canal
`Windows Defender/Operational` passou a ser coletado.*

![Cenário 05 no Wazuh Threat Hunting: 100112 (12), 100113 (14), 100114 (12), 100115 (12) e 60228 (4) da validação ao vivo](docs/img/c05-eventos-persistencia.jpg)

*Cenário 05: as 5 detecções de persistência ao vivo. Run key (**100112**, nível 12); Run key
apontando para pasta gravável pelo usuário (**100113**, nível 14); tarefa agendada via Sysmon
EID 1 (**100114**, nível 12) e via Security 4688 (**100115**, nível 12); e a nativa **60228**
(nível 4), que voltou a disparar com a auditoria do 4698 ligada.*

---

## Pipeline de detecção em 4 camadas

Um ataque só vira alerta útil se passar por quatro camadas. Cada cenário achou e fechou a sua
lacuna numa camada diferente, e essa leitura une o projeto:

```
GERAR  →  COLETAR  →  DETECTAR  →  PRIORIZAR
o host     o agente    alguma       o alerta sai num
registra?  envia?      regra casa?  nível que o SOC olha?
```

| Camada | Lacuna encontrada | Como foi fechada |
|---|---|---|
| **Gerar** | **c05:** o EventID **4698** (tarefa agendada criada) não era gerado: auditoria *Other Object Access Events* desligada | auditoria ligada em `provision/windows/logging.ps1` (reprodutível) |
| **Coletar** | **c04:** o canal `Windows Defender/Operational` não era coletado, e o bloqueio do dump de LSASS (1116/1117) **não chegava ao SIEM** | canal adicionado ao agente → **62123** (nível 12) / 62124 |
| **Detectar** | **c05:** a regra nativa **60228** existia, mas ficava no escuro sem o 4698 · **c01/c02:** scan fora das portas das assinaturas e login SSH aceito (5715) sem alerta | c05: volta a disparar com a geração corrigida + regras comportamentais **100114/100115** · c01/c02: ⚠️ em aberto |
| **Priorizar** | **c03:** SQLi **servida** em nível 6 (abaixo da tentativa) · **c04:** mshta assinado só em nível 3–4 · **c05:** Run key em nível 6, tarefa agendada ≤ 4 | **100300/100301** (6 → 12/15) · **100110** (→ 12) · **100112/100113** (6 → 12/14) e **100114/100115** (→ 12) |

**Lição:** "a regra existe" não quer dizer que ela dispara. Antes de confiar numa detecção, é
preciso provar as quatro camadas: o evento é gerado, coletado, casado **e** sai num nível que o
SOC vê. Toda regra de correção foi validada **ao vivo**, não só no logtest.

---

## Descoberta recorrente: o ataque que funciona é o menos visível

Nos cenários 01–03 (rede e web), o **sucesso** do ataque gerou **menos** sinal que a tentativa:

| Cenário | Tentativa | Sucesso | O que aconteceu |
|---|---|---|---|
| 01 · nmap | Portas sensíveis **fechadas** dispararam ET SCAN | Portas **abertas** (22, 80): **nenhum alerta** | As assinaturas são por porta "sensível"; o host não loga um SYN scan |
| 02 · SSH | Falhas → força bruta nível 10 | Login aceito: **sem 5715** | A regra casa isolada no logtest; durante a rajada o alerta de sucesso não saiu |
| 03 · SQLi | SQLi com 404 → 31103 nível 7 | SQLi com 200 → 31106 **nível 6** | A regra mais profunda da cadeia substitui a anterior, num nível menor |

**Como foi tratado:**
- **03: corrigido por regra.** 100300/100301 elevam a SQLi servida para 12/15, validado ao vivo.
- **01: parcialmente.** A 100201 transforma alertas isolados de nível 3 num alerta de port
  scan nível 10. Continua sem sinal a superfície descoberta (portas abertas) e um scan que
  evite as portas das assinaturas (ex.: `-p 1-1000`).
- **02: mitigado na triagem, ainda sem regra.** O indicador confiável de comprometimento é
  **5763 (força bruta) → sessão da conta atacada** logo em seguida, e a fonte da verdade é o
  `auth.log`. Virar isso numa regra de correlação está no roadmap.

**Lição de SOC:** não confiar no "alerta de sucesso". Correlacionar o êxito pelo
comportamento posterior e cruzar sempre com o log do host.

---

## Stack técnica

| Camada | Componente |
|---|---|
| Host | Windows 11, 32 GB RAM, VirtualBox 7.2 (Hyper-V/VBS desligados) |
| Automação | Vagrant ≥ 2.4.9, boxes e artefatos com versão e SHA256 fixados |
| Firewall / IDS | pfSense CE 2.9.0 + Suricata (ET Open + Snort GPLv2 Community) |
| Transporte de logs | syslog-ng no pfSense → Wazuh TCP/514 (`eve.json` em JSON puro + `filterlog` com cabeçalho) |
| SIEM | Wazuh 4.14.9 all-in-one |
| Alvo web | Ubuntu 24.04 + DVWA 2.5 (Apache, PHP 8.3, MariaDB) |
| Alvo Windows | Windows Server 2022 + Sysmon 15.22 (config sysmon-modular) + ScriptBlock/4688 |
| Atacante | Kali Linux (nmap, hydra, navegador); pós-acesso no Windows com Atomic Red Team (commit fixado) |

## Como reproduzir

Os orçamentos de RAM e os perfis de VMs ligadas estão em [`docs/03-alvos.md`](docs/03-alvos.md#40-orçamento-de-ram).

1. **Host:** desativar Hyper-V/VBS ([`docs/00-setup-host.md`](docs/00-setup-host.md)).
   Copiar `.env.example` para `.env` (local, ignorado pelo git).
2. **pfSense** (manual): interfaces, regras, Suricata e syslog-ng
   ([`docs/01-pfsense-manual.md`](docs/01-pfsense-manual.md)).
3. **Wazuh:**
   ```powershell
   vagrant up wazuh
   vagrant provision wazuh --provision-with detections-files,detections   # só as regras locais
   ```
   Ver [`docs/02-wazuh.md`](docs/02-wazuh.md).
4. **DVWA:**
   ```powershell
   vagrant up dvwa
   .\scripts\lab-nat.ps1 -Vm dvwa -State off     # isola o alvo
   ```
5. **Windows** (em duas fases: a senha muda antes de qualquer telemetria):
   ```powershell
   vagrant up windows --provision-with files,lab-network,harden
   # .env: WIN_VAGRANT_PASSWORD_ROTATED=1
   vagrant provision windows --provision-with files,sysmon,logging,wazuh-agent
   .\scripts\lab-nat.ps1 -Vm windows -State off
   ```
   Ver [`docs/03-alvos.md`](docs/03-alvos.md).
6. **Cenários:** cada doc em [`docs/cenarios/`](docs/cenarios/) tem uma seção *Reproduzir*.

## Estrutura do repositório

```
Vagrantfile         VMs do Wazuh, DVWA e Windows (pfSense e Kali são manuais)
provision/          instalação e hardening (Wazuh, DVWA, Windows) + deploy das regras
detections/wazuh/   regras locais versionadas (home-lab-soc_rules.xml)
docs/               montagem por fase + relatórios por cenário (com post-mortems)
scripts/            helpers no host (lab-nat.ps1: isola/religa a NAT das VMs)
```

---

## Roadmap

- **XSS no DVWA:** cenário web separado do 03.
- **Active-response:** bloqueio automático (ex.: `firewall-drop` na força bruta) e,
  depois de validadas as detecções, o Suricata em modo IPS.
- **Persistência por serviço (T1543.003):** `sc create`/`New-Service` → System 7045 /
  Security 4697 + Sysmon EID 1, terceira técnica proposta no planejamento do cenário 05.
- **Equivalentes Sigma** das regras locais.
- **Exceção local para o FP nativo 92041:** a regra de estoque (nível 10) casa todo
  `reg add ... /d`, porque o bloco "base64" da regex pode ser vazio ([cenário 05](docs/cenarios/05-persistencia.md#5-observação-fp-nativo-92041-no-reg-add)).
- **Extensão da regra de LSASS (100111) com Sysmon EID 10:** pegar o acesso ao `lsass.exe`
  (GrantedAccess) quando o dump **não** for bloqueado pelo Defender.
- Também levantados nas docs:
  - correlação de port scan por volume, sem depender de assinatura;
  - regra de "força bruta seguida de sessão da conta atacada";
  - DVWA em `medium`/`high`;
  - cobertura de payload via POST (exige WAF ou log de aplicação).

---

## Nota de segurança

- **Isolado por projeto:** redes internas do VirtualBox (`intnet`), sem bridge com a rede
  física. A NAT do Vagrant é usada só para provisionar e depois é desconectada nos alvos.
  Dashboard do Wazuh e GUI do pfSense ficam só no loopback do host (`127.0.0.1`).
- **Sem pasta compartilhada** entre VMs e host: um alvo comprometido não lê o `.env` nem
  altera o `Vagrantfile`.
- **Credenciais fracas e padrão são propositais** (DVWA, usuário do cenário 02) e só são
  seguras **dentro deste lab isolado**. Não replique a configuração dos alvos em máquinas reais.
- **Segredos reais** (senhas de admin, senha forte do Windows) ficam só no `.env` local,
  ignorado pelo git, ou dentro das próprias VMs. Nunca no repositório.
