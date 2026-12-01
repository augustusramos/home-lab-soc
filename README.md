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
| 100300 / 100301 | SQLi servida / + exfiltração (acima) | 12 / 15 |

---

## Cenários

| # | Cenário | MITRE ATT&CK | Detecção | Status |
|---|---|---|---|---|
| [01](docs/cenarios/01-nmap-recon.md) | Reconhecimento: SYN scan com nmap | TA0007 · **T1046** Network Service Discovery | Suricata ET SCAN → 100200; correlação **100201** (nível 10) | ✅ Completo · correlação validada ao vivo · ⚠️ lacuna aberta: scan fora das portas das assinaturas |
| [02](docs/cenarios/02-ssh-bruteforce.md) | Força bruta SSH (Hydra) | TA0006 · **T1110.001** Password Guessing · **T1078** Valid Accounts | Host: 5760 → **5763** (usuário válido), 5710 → **5712** (inexistente); rede: ET SCAN SSH | ✅ Completo · ⚠️ login bem-sucedido (5715) sem alerta, causa em aberto |
| [03](docs/cenarios/03-web-dvwa.md) | SQL Injection (booleano + UNION) no DVWA | TA0001 · **T1190** Exploit Public-Facing Application | Host: **100300 / 100301** (regras locais); rede: ET WEB_SERVER | ✅ Completo · **lacuna fechada e validada ao vivo** |

---

## Descoberta recorrente: o ataque que funciona é o menos visível

Nos três cenários, o **sucesso** do ataque gerou **menos** sinal que a tentativa:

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
| Atacante | Kali Linux (nmap, hydra, navegador) |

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

- **Cenários 04–05 (Windows):** Atomic Red Team e persistência (T1053 / T1547) contra o
  Windows Server com Sysmon.
- **XSS no DVWA:** cenário web separado do 03.
- **Active-response:** bloqueio automático (ex.: `firewall-drop` na força bruta) e,
  depois de validadas as detecções, o Suricata em modo IPS.
- Também levantados nas docs:
  - correlação de port scan por volume, sem depender de assinatura;
  - regra de "força bruta seguida de sessão da conta atacada";
  - equivalentes Sigma das regras locais;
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
