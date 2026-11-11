# Home Lab SOC

Laboratório de SOC (Security Operations Center) reproduzível, montado num notebook
com VirtualBox. Simula um ambiente corporativo segmentado onde eu **ataco a partir
do Kali**, as **defesas detectam** (Suricata IDS + Wazuh SIEM/XDR) e eu **investigo
os alertas** como um analista de SOC faria.

> ⚠️ **Ambiente 100% isolado.** Todos os alvos são intencionalmente vulneráveis e
> vivem em redes internas do VirtualBox, sem acesso a nenhum sistema real. Nada aqui
> deve ser executado fora deste laboratório.

---

## Problema

Quero desenvolver habilidades de **detection engineering** e **investigação de
incidentes** de ponta a ponta: gerar telemetria real de ataque, ver o que os
sensores capturam (e o que *não* capturam), escrever regras de detecção
customizadas e documentar o processo como faria num SOC de verdade.

## Arquitetura

```mermaid
flowchart TB
    NAT["NAT (somente updates)"]
    subgraph PF["pfSense — firewall + Suricata (IDS)"]
        direction LR
        WAN["WAN"]:::iface
        LANif["LAN 10.0.10.1"]:::iface
        DMZif["DMZ 10.0.20.1"]:::iface
        ATTif["ATT 10.0.30.1"]:::iface
    end
    NAT --- WAN

    subgraph LAN["LAN — 10.0.10.0/24"]
        WAZUH["Wazuh SIEM/XDR\n10.0.10.10"]:::blue
        WIN["Windows alvo\nSysmon + agente\n10.0.10.20"]:::target
    end

    subgraph DMZ["DMZ — 10.0.20.0/24"]
        DVWA["Ubuntu + DVWA\n10.0.20.10"]:::target
    end

    subgraph ATT["Attacker — 10.0.30.0/24"]
        KALI["Kali\n10.0.30.10"]:::red
    end

    LANif --- LAN
    DMZif --- DMZ
    ATTif --- ATT

    KALI -. "ataques cruzam o IDS" .-> PF
    WIN -- "logs/agente" --> WAZUH
    DVWA -- "logs/agente" --> WAZUH
    PF -- "alertas Suricata" --> WAZUH

    classDef red fill:#ffd9d9,stroke:#c0392b;
    classDef blue fill:#d9e8ff,stroke:#2c6fbf;
    classDef target fill:#fff3cd,stroke:#b8860b;
    classDef iface fill:#eee,stroke:#888;
```

| Host | Papel | Rede | IP |
|---|---|---|---|
| pfSense | Firewall/roteador + Suricata (IDS) | LAN/DMZ/ATT | `.1` de cada |
| Wazuh | SIEM / XDR central | LAN | 10.0.10.10 |
| Windows Server | Alvo (Sysmon + agente Wazuh) | LAN | 10.0.10.20 |
| Ubuntu + DVWA | Alvo web vulnerável | DMZ | 10.0.20.10 |
| Kali | Atacante | ATT | 10.0.30.10 |

## Como reproduzir

1. **Host:** desativar Hyper-V/VBS — ver [`docs/00-setup-host.md`](docs/00-setup-host.md)
2. **pfSense:** [`docs/01-pfsense-manual.md`](docs/01-pfsense-manual.md)
3. **Wazuh:** `vagrant up wazuh` — ver [`docs/02-wazuh.md`](docs/02-wazuh.md)
4. **Alvos:** `vagrant up dvwa` + `.\scripts\lab-nat.ps1 -Vm dvwa -State off` — ver
   [`docs/03-alvos.md`](docs/03-alvos.md) e `vagrant up windows` (em duas fases — ver doc)
5. **Validação:** agentes aparecendo no dashboard do Wazuh
6. **Cenários:** executar os ataques em [`docs/cenarios/`](docs/cenarios/)

## Cenários de ataque → detecção

| # | Cenário | MITRE ATT&CK | Doc |
|---|---|---|---|
| 1 | Reconhecimento (nmap) | TA0007 / T1046 | [01](docs/cenarios/01-nmap-recon.md) |
| 2 | Brute force SSH | T1110 | [02](docs/cenarios/02-ssh-bruteforce.md) |
| 3 | SQL injection (DVWA) | T1190 | [03](docs/cenarios/03-sqli-dvwa.md) |
| 4 | Atomic Red Team (Windows) | vários | [04](docs/cenarios/04-atomic-red-team.md) |
| 5 | Persistência simples | T1053 / T1547 | [05](docs/cenarios/05-persistencia.md) |

## Resultados

_A preencher conforme os cenários forem executados (prints de alertas, regras escritas)._

## Aprendizados

_A preencher._

## Estrutura do repositório

```
provision/   scripts/Ansible de instalação (Wazuh, agentes, Sysmon, DVWA)
detections/  regras customizadas (Wazuh) + Sigma equivalentes
docs/        setup manual + relatórios por cenário
scripts/     helpers (PowerShell no host, bash nos guests)
```
