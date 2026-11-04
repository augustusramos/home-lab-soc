# Cenário 01 — Reconhecimento com nmap (SYN scan)

| Campo | Valor |
|---|---|
| **Data** | 2026-11-04 |
| **MITRE ATT&CK** | [TA0007 Discovery](https://attack.mitre.org/tactics/TA0007/) · [T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046/) |
| **Atacante** | Kali — `10.0.30.100` (rede ATT, `lab-att`, DHCP) |
| **Alvo** | `10.0.20.1` — interface DMZ do próprio pfSense |
| **Sensor** | Suricata (pacote do pfSense CE 2.9.0), modo **IDS**, interface **ATT** |
| **Rulesets** | ET Open + Snort GPLv2 Community |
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

Alertas observados (*Services → Suricata → Alerts*, interface ATT):

| Porta | Serviço | Família da assinatura |
|---|---|---|
| 1521/tcp | Oracle | ET SCAN — inbound suspeito para porta de banco |
| 5432/tcp | PostgreSQL | ET SCAN — inbound suspeito para porta de banco |
| 1433/tcp | MSSQL | ET SCAN — inbound suspeito para porta de banco |
| 3306/tcp | MySQL | ET SCAN — inbound suspeito para porta de banco |
| 5800/tcp | VNC (HTTP) | ET SCAN — scan de VNC |

> **A completar a partir do print:** SID e mensagem exata de cada assinatura, e
> contagem de alertas. Print: [`evidencias/01-nmap-suricata-alerts.png`](evidencias/01-nmap-suricata-alerts.png).

Interface **DMZ**: não houve tráfego para ela analisar — os pacotes foram descartados
no ingresso da ATT e eram destinados ao próprio firewall.

## 3. Análise (como analista de SOC)

**O que um alerta desses diz:** um host da rede ATT tocou portas de bancos de dados e
VNC num ativo da DMZ, em sequência e em poucos segundos. Isoladamente, um SYN para a
3306 é pouco; **vários serviços sensíveis, mesma origem, mesma janela** é padrão de
varredura (T1046).

**Triagem:**
- Origem `10.0.30.100` é a rede ATT — no modelo do lab, "externa"/não confiável.
- Nenhuma porta respondeu → **sem impacto**: reconhecimento sem sucesso.
- Ação num SOC real: registrar, correlacionar com outros eventos da mesma origem
  (o scan costuma preceder exploração) e avaliar bloqueio da origem.

## 4. Lacunas de detecção (o que **não** foi detectado)

1. **O scan em si.** Foram ~1000 SYNs para portas diferentes, mas só ~5 portas
   "interessantes" geraram alerta. As assinaturas ET SCAN usadas são **por porta**
   (serviços sensíveis), não um detector de varredura por volume. Um scan que evite
   essas portas (ex.: `-p 1-1000` sem bancos/VNC) passaria sem alerta.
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
- Enviar o `eve.json` ao Wazuh (Fase 3) e escrever a regra de correlação de port scan
  em `detections/wazuh/` + equivalente Sigma em `detections/sigma/`.

## Reproduzir

1. Snapshot `suricata-ids` do pfSense (estado deste teste).
2. Kali na `lab-att` (DHCP) → `sudo nmap -sS -Pn 10.0.20.1`.
3. *Services → Suricata → Alerts* → interface ATT.
