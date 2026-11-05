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

## 6. Próximos passos

- Repetir contra o **DVWA (`10.0.20.10`)** depois de subir o Ubuntu e aplicar as
  regras da seção 2.6 (tráfego passando de fato pela DMZ → alertas nas duas interfaces).
- Variações: `-sT`, `-sV`, `-T1` (lento), `-p-` — quais o Suricata pega?
- ~~Enviar o `eve.json` ao Wazuh~~ — feito (seção 2.1).
- Escrever a regra de correlação de port scan em `detections/wazuh/` (vários alertas
  86601 da mesma origem em pouco tempo → nível alto) + equivalente Sigma em
  `detections/sigma/`.

## Reproduzir

1. Snapshot `suricata-ids` do pfSense (estado deste teste).
2. Kali na `lab-att` (DHCP) → `sudo nmap -sS -Pn 10.0.20.1`.
3. *Services → Suricata → Alerts* → interface ATT.
4. Wazuh (`https://127.0.0.1:8443`) → *Threat Hunting* → `rule.groups: suricata`
   (pfSense no snapshot `syslog-ng-ok`).
