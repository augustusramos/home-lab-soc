# Cenário 01 — Reconhecimento com nmap (SYN scan)

| Campo | Valor |
|---|---|
| **Data** | 2026-11-04 |
| **MITRE ATT&CK** | [TA0007 Discovery](https://attack.mitre.org/tactics/TA0007/) · [T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046/) |
| **Atacante** | Kali — `10.0.30.100` (rede ATT, `lab-att`, DHCP) |
| **Alvo** | `10.0.20.1` — interface DMZ do próprio pfSense |
| **Sensor** | Suricata (pacote do pfSense CE 2.9.0), modo **IDS**, interface **ATT** |
| **Rulesets** | ET Open + Snort GPLv2 Community |
| **SIEM** | Wazuh 4.14.9 — alertas recebidos via syslog-ng (TCP/514), regra **86601** |
| **Resultado** | ✅ Detectado (parcialmente — ver *Lacunas*) |
| **Repetição** | 2026-11-23 contra o DVWA (`10.0.20.10`) — [seção 6](#6-repetição-contra-o-dvwa-2026-11-23) |
| **Correlação** | desde 2026-11-23: ET SCAN → **100200** (nível 3) e port scan → **100201** (nível 10) — [seção 6.3](#63-depois-das-regras-locais-100200--100201) |

> **IDs das regras.** As seções 2 e 6.1/6.2 registram o estado de quando os testes
> rodaram: os alertas ET SCAN saíam como **86601**. Com as regras locais da
> [Fase 3, seção 3.7](../02-wazuh.md), eles passaram a sair como **100200** (filha da
> 86601), e o scan inteiro gera um **100201**. Para buscar no dashboard, use
> `rule.id: (86601 or 100200 or 100201)`, ou `rule.groups: suricata`, que pega os três.

> Primeiro teste ponta a ponta do sensor de rede. Os alvos reais (DVWA, Windows) ainda
> não existem; o alvo foi o IP da DMZ no pfSense, só para gerar tráfego ATT → DMZ.

---

## 1. Ataque

```bash
sudo nmap -sS -Pn 10.0.20.1
```

- `-sS` — SYN scan ("half-open"): envia SYN, não completa o handshake.
- `-Pn` — pula a descoberta de host. Sem isso o nmap considera o alvo "down", porque
  o pfSense descarta o ICMP/probe vindo da ATT (ainda não há regras de pass na ATT).

**Saída do nmap:** as **1000 portas** padrão como `filtered` — nenhuma resposta, nem
SYN/ACK nem RST. Esperado: a ATT não tem regras de pass (seção 2.6 da Fase 2 ainda
não aplicada), então o `pf` descarta tudo silenciosamente na entrada da interface.

## 2. Detecção

Mesmo com 100% do tráfego bloqueado, o Suricata da **interface ATT** alertou: no
pfSense ele captura os pacotes **antes** do filtro `pf`.

Alertas observados (*Services → Suricata → Alerts*, interface ATT) — **10 alertas,
5 assinaturas**, todos `10.0.30.100 → 10.0.20.1`, TCP, prioridade 2:

| GID:SID | Mensagem | Classe | Porta(s) | Alertas |
|---|---|---|---|---|
| 1:2010937 | ET SCAN Suspicious inbound to mySQL port 3306 | Potentially Bad Traffic | 3306 | 2 |
| 1:2010935 | ET SCAN Suspicious inbound to MSSQL port 1433 | Potentially Bad Traffic | 1433 | 2 |
| 1:2002910 | ET SCAN Potential VNC Scan 5800-5820 | Attempted Information Leak | 5811, 5800 | 2 |
| 1:2010939 | ET SCAN Suspicious inbound to PostgreSQL port 5432 | Potentially Bad Traffic | 5432 | 2 |
| 1:2010936 | ET SCAN Suspicious inbound to Oracle SQL port 1521 | Potentially Bad Traffic | 1521 | 2 |

- **Janela:** de 16:43:56 a 16:46:14 (≈ 2 min 18 s) — o scan não é instantâneo porque
  o nmap retransmite para portas `filtered` e ajusta o ritmo ao não receber respostas.
- **Pares de alertas, ~1 s de intervalo, portas de origem 43307 e 43309:** é o nmap
  reenviando o SYN para a mesma porta (sem resposta → retransmissão). Ou seja, cada
  porta sensível gerou **2 alertas para um único "toque" lógico** — relevante para
  contagem/deduplicação no SIEM.
- **VNC:** a assinatura cobre a faixa 5800–5820 e disparou para 5811 e 5800 (1 alerta
  cada), não em pares como as outras.

Print: [`evidencias/01-nmap-suricata-alerts.png`](evidencias/01-nmap-suricata-alerts.png)

![Alertas ET SCAN no Suricata (interface ATT)](evidencias/01-nmap-suricata-alerts.png)

Interface **DMZ**: não houve tráfego para ela analisar — os pacotes foram descartados
no ingresso da ATT e eram destinados ao próprio firewall.

### 2.1 Evidência no Wazuh (SIEM)

Depois da integração Suricata → Wazuh ([Fase 3, seção 3.5](../02-wazuh.md#35-integração-suricata--wazuh)),
o syslog-ng do pfSense reenviou o `eve.json` desde o início e os **mesmos 10 alertas**
chegaram ao Wazuh — sem repetir o ataque:

| Contagem | GID:SID | Porta | Regra Wazuh |
|---|---|---|---|
| 2 | 1:2010937 | 3306 | 86601 |
| 2 | 1:2010935 | 1433 | 86601 |
| 2 | 1:2010939 | 5432 | 86601 |
| 2 | 1:2010936 | 1521 | 86601 |
| 1 + 1 | 1:2002910 | 5800, 5811 | 86601 |

- **10 alertas**, regra **86601** "Suricata: Alert - <assinatura>", **nível 3**,
  `rule.groups: suricata`, `location: 10.0.10.1` (pfSense).
- Timestamps do evento (`data.timestamp`) preservados: **2026-11-04 16:43:56 → 16:46:14**
  (-03:00) — iguais aos do pfSense.
- Conferido no dashboard (*Threat Hunting*, `rule.groups: suricata`) e direto no
  `alerts.json` do manager.

**Leitura de analista:** no SIEM cada alerta é **nível 3** — isolados, nenhum chama
atenção numa fila de triagem. O valor está na **correlação** (mesma origem, vários
serviços, mesma janela), que ainda não existe — ver *Lacunas*.

## 3. Análise (como analista de SOC)

**O que um alerta desses diz:** um host da rede ATT tocou portas de bancos de dados e
VNC num ativo da DMZ, em sequência, dentro de ~2 minutos. Isoladamente, um SYN para a
3306 é pouco; **5 serviços sensíveis distintos, mesma origem, mesmo destino, mesma
janela** é padrão de varredura (T1046). O que caracteriza o scan é a **diversidade de
portas de destino**, não o número de alertas (que vem inflado pelas retransmissões).

**Triagem:**
- Origem `10.0.30.100` é a rede ATT — no modelo do lab, "externa"/não confiável.
- Nenhuma porta respondeu → **sem impacto**: reconhecimento sem sucesso.
- Ação num SOC real: registrar, correlacionar com outros eventos da mesma origem
  (o scan costuma preceder exploração) e avaliar bloqueio da origem.

## 4. Lacunas de detecção (o que **não** foi detectado)

1. **O scan em si.** Foram **1000 portas** sondadas (mais retransmissões), mas só
   **6 portas** geraram alerta (3306, 1433, 5800, 5811, 5432, 1521). As assinaturas
   ET SCAN que dispararam são **por porta** (serviços sensíveis), não um detector de
   varredura por volume. Um scan que evite essas portas — por exemplo `-p 1-1000`,
   que não inclui nenhuma delas — provavelmente passaria **sem nenhum alerta**
   (a validar como variação deste cenário).
   → **Ação (Fase 3/4):** regra de correlação no Wazuh: *N alertas/conexões da mesma
   origem para M portas distintas em T segundos* → "Port scan detectado".
2. **Configuração quase cegou o sensor.** Com o Home Net padrão, a ATT era tratada
   como `HOME_NET`, então as regras `$EXTERNAL_NET → $HOME_NET` **não disparavam**.
   Corrigido com a pass list `lab_home` (LAN + DMZ). Lição: um IDS "rodando" não é
   um IDS "detectando" — sempre validar com tráfego conhecido.
3. **Hardware offloading** ligado faz o Suricata ver checksums inválidos/pacotes
   remontados pela NIC; foi desligado antes do teste (pré-requisito, não medido).

## 5. Lições aprendidas

- **Validar o sensor com um ataque conhecido** antes de confiar no silêncio dele.
- **`HOME_NET` define o modelo de ameaça.** Errar isso inverte a direção das regras.
- **Captura antes do firewall** é útil: tentativas bloqueadas também viram telemetria.
- **IDS por assinatura tem limites** para comportamento volumétrico — complementar
  com correlação no SIEM.

## 6. Repetição contra o DVWA (2026-11-23)

Mesmo comando, alvo real e regras da seção 2.6 aplicadas (ATT → `DVWA` liberado):

```bash
sudo nmap -sS -Pn 10.0.20.10 -oN ~/cenario01-dvwa.txt
```

| Campo | Valor |
|---|---|
| **Quando** | 2026-11-23 11:13 local (14:13 UTC) |
| **Estado do lab** | pfSense snapshot `syslog-ng-filterlog`; Wazuh 4.14.9; DVWA com agente `dvwa` (001) Active |
| **Relógios** | DVWA × Kali: ~2 s (header `Date` × `date -u`); Wazuh × pfSense: ~1 s (ver abaixo) |

**Saída do nmap:** `22/tcp open ssh`, `80/tcp open http`, **998 closed (reset)**, em
**4,71 s**.

### 6.1 Detecção no Wazuh — 10 alertas 86601, nenhum 87702

| GID:SID | Mensagem | Porta | `em3` (ATT) | `em2` (DMZ) |
|---|---|---|---|---|
| 1:2010937 | ET SCAN Suspicious inbound to mySQL port 3306 | 3306 | 1 | 1 |
| 1:2010935 | ET SCAN Suspicious inbound to MSSQL port 1433 | 1433 | 1 | 1 |
| 1:2010939 | ET SCAN Suspicious inbound to PostgreSQL port 5432 | 5432 | 1 | 1 |
| 1:2010936 | ET SCAN Suspicious inbound to Oracle SQL port 1521 | 1521 | 1 | 1 |
| 1:2002910 | ET SCAN Potential VNC Scan 5800-5820 | 5802 | 1 | 1 |

- Todos `10.0.30.100:45363 → 10.0.20.10`, regra **86601 nível 3**, `location: 10.0.10.1`;
  eventos do pfSense entre **11:13:49.63 e 11:13:49.76** (-03:00) — ~130 ms.
- **87702: nenhuma.** O tráfego ATT → DVWA casa com uma regra *pass* (sem log) — não há
  bloqueio a contar.
- **Agente do DVWA: nenhum alerta.** Esperado para um SYN scan: nas portas fechadas o
  kernel responde RST e nas abertas o handshake não se completa, então nem o `sshd` nem
  o Apache registram nada — não há log de host para o agente ler.
- **Relógio:** o Wazuh registrou o primeiro alerta às 14:13:48.54 UTC, ~1,1 s **antes** do
  timestamp do próprio evento no pfSense (14:13:49.63 UTC). O host — e com ele o Wazuh —
  voltou a atrasar ~1 s desde o acerto manual de 21/11 (sincronização automática do host
  pendente, [Fase 0, seção 0.4](../00-setup-host.md#04-relógio-do-lab-achado-de-2026-11-21)).

### 6.2 Comparação com o scan contra o pfSense

| | Contra o pfSense (`10.0.20.1`, 2026-11-04) | Contra o DVWA (`10.0.20.10`, 2026-11-23) |
|---|---|---|
| Firewall | sem regras de pass na ATT → tudo descartado | regra ATT → `DVWA` *pass* |
| Resultado do nmap | 1000 `filtered` | 2 `open` (22, 80), 998 `closed` (RST) |
| Duração | ~2 min 18 s | **4,71 s** |
| Interfaces do Suricata | só **ATT** (`em3`) | **ATT e DMZ** (`em3` + `em2`) |
| Alertas | 10 = 5 SIDs × **2 retransmissões** | 10 = 5 SIDs × **2 interfaces** |
| Portas VNC | 5800 e 5811 | 5802 |
| Origem | portas 43307/43309 (retransmissões) | uma porta só, 45363 |
| No SIEM | 10 × 86601 | 10 × 86601, nenhuma 87702, nada do agente |

**Leitura:**
- **Mesmos 10 alertas, por motivos diferentes.** Contra o pfSense, cada porta sensível
  gerou 2 alertas porque o nmap **retransmitiu** o SYN sem resposta. Contra o DVWA as
  portas responderam (SYN/ACK ou RST), não houve retransmissão — mas o pacote cruzou o
  pfSense e o Suricata o viu **duas vezes**, na entrada (ATT) e na saída (DMZ). A
  contagem de alertas não mede o scan; quem deduplica é o `flow` (mesma origem, destino
  e portas) ou a assinatura + destino, ignorando a interface.
- **Mais rápido = mais difícil de ver por janela de tempo.** Com respostas, o nmap não
  espera timeouts: 1000 portas em 4,7 s, e os 10 alertas em ~130 ms. Uma regra de
  correlação precisa disparar bem dentro dessa janela.
- **O scan bem-sucedido é o mais perigoso e o menos visível.** Agora o atacante sabe
  que 22 e 80 estão abertas, mas nada no SIEM diz isso: as 6 portas alertadas estavam
  fechadas, as portas abertas não geraram alerta, e o host não registrou nada.
- **As lacunas da seção 4 continuam:** só portas "sensíveis" alertam; um scan com
  `-p 1-1000` evitaria todas as 5 assinaturas.

**Triagem (como analista):** mesma origem ATT, mesmo destino, 5 serviços em < 1 s →
varredura (T1046) contra um ativo **real** da DMZ que expõe SSH e HTTP. Diferente do
teste de 04/11, aqui há **superfície confirmada**: o próximo passo esperado do
atacante é força bruta no SSH ou ataque web (cenários 02 e 03) — priorizar a correlação
com eventos posteriores da mesma origem.

### 6.3 Depois das regras locais (100200 / 100201)

Mesmo comando, repetido em 2026-11-23 às 16:33 local (19:33 UTC), com as regras da
[Fase 3, seção 3.7](../02-wazuh.md) ativas. O nmap deu o mesmo resultado: 22 e 80
`open`, 998 `closed`, em 4,67 s.

| Regra | Nível | Alertas | O que é |
|---|---|---|---|
| **100200** | 3 | 9 | cada alerta `ET SCAN *` (antes 86601); mesma descrição `Suricata: Alert - <assinatura>`, grupo extra `scan` |
| **100201** | 10 | **1** | `Suricata: port scan de 10.0.30.100 contra 10.0.20.10`, MITRE **T1046**; disparou no 4º alerta 100200 |

- **9 e não 10 alertas 100200:** a regra 100201 entrou no lugar do 4º alerta. Quando a
  correlação dispara, o Wazuh emite o 100201 em vez do 100200 daquele evento.
- **Um único 100201:** são 3+ assinaturas ET SCAN distintas, mesma origem e destino, em
  10 s. O `ignore="60"` segura as repetições do mesmo scan. A interface não entra na
  conta: o par em3/em2 do mesmo pacote conta como um SID só.
- A lacuna da seção 4 continua: um scan que evite as portas das assinaturas
  (`-p 1-1000`) não gera nenhum 100200, e portanto nenhum 100201.

## 7. Próximos passos

- ~~Repetir contra o **DVWA (`10.0.20.10`)**~~ — feito (seção 6).
- ~~Deduplicar alertas do Suricata por SID + destino na regra de correlação~~ — feito
  (regra 100201, seção 6.3).
- Variações: `-sT`, `-sV`, `-T1` (lento), `-p-` — quais o Suricata pega? O `-T1` espaça
  as sondas em ~15 s, mais que a janela de 10 s da 100201.
- ~~Enviar o `eve.json` ao Wazuh~~ — feito (seção 2.1).
- ~~Regra de correlação de port scan em `detections/wazuh/`~~ — feito (100200/100201).
  Falta o equivalente Sigma em `detections/sigma/`.
- Correlação por volume (muitas portas distintas, sem depender de assinatura) para
  fechar a lacuna da seção 4.

## Reproduzir

1. Snapshot `suricata-ids` do pfSense (estado deste teste).
2. Kali na `lab-att` (DHCP) → `sudo nmap -sS -Pn 10.0.20.1`.
3. *Services → Suricata → Alerts* → interface ATT.
4. Wazuh (`https://127.0.0.1:8443`) → *Threat Hunting* → `rule.groups: suricata`
   (pfSense no snapshot `syslog-ng-ok`).
5. Repetição (seção 6): pfSense no snapshot `syslog-ng-filterlog`, `vagrant up dvwa
   --no-provision` (o timeout de SSH do Vagrant é esperado — a NAT do DVWA fica cortada)
   → `sudo nmap -sS -Pn 10.0.20.10`. Com as regras locais, o esperado é
   `rule.id: 100201` = 1 e alguns `100200` (seção 6.3).
