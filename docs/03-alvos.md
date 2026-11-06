# Fase 4 — Alvos (Ubuntu + DVWA na DMZ, Windows Server na LAN)

Os alvos são criados pelo [`Vagrantfile`](../Vagrantfile) e mandam telemetria ao Wazuh
por agente. Pré-requisitos: pfSense com as regras da
[seção 2.6](01-pfsense-manual.md) e Wazuh no ar ([Fase 3](02-wazuh.md)).

| VM | Rede / IP | RAM | Agente Wazuh |
|---|---|---|---|
| `dvwa` — Ubuntu 24.04 + DVWA 2.5 | DMZ `10.0.20.10` | 2 GB | 4.14.9-1, **cruza o pfSense** (regra DMZ #1) |
| `windows` — Windows Server 2022 | LAN `10.0.10.20` | 4 GB | _(etapa 3)_ |

> ⚠️ **Alvos vulneráveis de propósito.** Só funcionam isolados: a NIC NAT do Vagrant
> (internet direta, fora do pfSense) é usada **só no provisionamento** e depois
> desconectada com [`scripts/lab-nat.ps1`](../scripts/lab-nat.ps1).

## 4.0 Orçamento de RAM

Host: 31,7 GB, ~12 GB usados fora das VMs. **Tudo ligado não cabe** (20 GB de VMs).
Liga-se por perfil:

| Perfil | VMs | RAM das VMs | Folga aprox. |
|---|---|---|---|
| Web (cenários 02–03) | pfSense + Wazuh + Kali + DVWA | 16 GB | ~3,7 GB |
| Windows (cenários 04–05) | pfSense + Wazuh + Windows (+ DVWA) | 14–16 GB | 3,7–5,7 GB |
| Kali → Windows | pfSense + Wazuh + Kali + Windows | 18 GB | ~1,7 GB (Kali em 3 GB → ~2,7) |

## 4.1 Ubuntu + DVWA

**Versões fixadas:** box `bento/ubuntu-24.04` **202510.26.0** (a mesma do Wazuh), DVWA
release **2.5** (commit `a96943dc1f52f390ee5df72144660636c4b7dd06`), agente Wazuh
**4.14.9-1** (= manager; `apt-mark hold` para nunca ficar mais novo que ele).

```powershell
vagrant up dvwa                              # ~5-10 min
.\scripts\lab-nat.ps1 -Vm dvwa -State off    # isola: corta a NIC NAT
```

Provisionamento:
1. [`provision/common/lab-routes.sh`](../provision/common/lab-routes.sh) — rotas para LAN
   e ATT via `10.0.20.1` (pfSense). Falha se as rotas não aparecerem.
2. [`provision/ubuntu-dvwa/install.sh`](../provision/ubuntu-dvwa/install.sh):
   - Apache 2.4.58, PHP 8.3, MariaDB 10.11.
   - DVWA no commit fixado (falha se o `HEAD` for outro).
   - Banco `dvwa` com usuário próprio e **senha aleatória gerada na VM**
     (`/root/.dvwa-db-password`, modo 600) — nunca no repositório.
   - `config.inc.php` a partir do `.dist` do commit (servidor, banco, usuário, senha,
     nível **`low`**), com substituição **literal** — a primeira versão usava regex e
     quebrava no escape de `$_DVWA[`; foi pego testando contra o arquivo real do commit.
   - `allow_url_include = On` (módulo File Inclusion).
   - Tabelas criadas pelo `setup.php` (com token CSRF) e **login `admin/password`
     testado** — falha se não logar.
   - Agente Wazuh (repositório oficial, chave GPG), coletando `access.log` e
     `error.log` do Apache (`log_format apache`) além do padrão (journald/syslog).
     Espera o agente **conectar** ao manager; falha se não conectar em 60 s.

Acesso (de dentro do lab, ex.: Kali): `http://10.0.20.10/dvwa/` — `admin` / `password`
(credencial padrão do DVWA, parte do alvo).

### 4.1.1 Isolamento da NAT — `scripts/lab-nat.ps1`

```powershell
.\scripts\lab-nat.ps1 -Vm dvwa -State status   # mostra o cabo da NIC1 (NAT)
.\scripts\lab-nat.ps1 -Vm dvwa -State off      # corta (VM ligada: na hora; desligada: na config)
.\scripts\lab-nat.ps1 -Vm dvwa -State on       # religa — necessário para vagrant ssh/provision/up
```
- A mudança fica gravada na configuração da VM (vale para os próximos boots).
- Recusa cortar a NAT do **Wazuh** sem `-Force` (o dashboard passa por ela).
- **Com o cabo desligado, use o VirtualBox, não o Vagrant**, para ligar/desligar:
  ```powershell
  & $vbox startvm dvwa --type headless
  & $vbox controlvm dvwa acpipowerbutton      # desliga sozinho em ~11 s
  ```
  (`vagrant up/halt/ssh` esperam SSH pela NAT e travam até o timeout.)
- Para rodar comandos no DVWA isolado: `VBoxManage guestcontrol` (Guest Additions, sem
  rede). Copie um script e execute — passar comandos com aspas pela linha de comando
  quebra no PowerShell 5.1:
  ```powershell
  & $vbox guestcontrol dvwa copyto --username vagrant --password vagrant .\teste.sh /tmp/teste.sh
  & $vbox guestcontrol dvwa run --username vagrant --password vagrant --exe /bin/bash --wait-stdout --wait-stderr -- /tmp/teste.sh
  ```
  (No VirtualBox 7.2 o `--exe` já é o argv[0]: não repita `bash` depois do `--`.)

### 4.1.2 Validação (resultado real)

| Verificação | Resultado |
|---|---|
| Provisionamento | rotas, DVWA `a96943d`, tabelas, login, agente instalado e **conectado** ✅ |
| Agente no manager | `ID 001, dvwa, Active` ✅ |
| DVWA → Wazuh `1514` / `1515` | abre / abre ✅ (regra DMZ #1) |
| DVWA → Wazuh `55000` | **timeout** ✅ (API não liberada) |
| DVWA → Wazuh `443` | timeout ✅ (DMZ → LAN bloqueado) |
| DVWA → Kali `10.0.30.100:22` | timeout ✅ (DMZ → ATT bloqueado) |
| Log do Apache → Wazuh | URL com `' OR '1'='1 ... UNION SELECT` → regra **31103 "SQL injection attempt"** (nível 7), `location: /var/log/apache2/access.log` ✅ |
| Logs do sistema | sshd, PAM, sudo via journald ✅ |
| **Depois de cortar a NAT** | link `eth0` `carrier=0`; internet (`1.1.1.1:443`), gateway NAT e DNS **falham**; Wazuh `1514` **abre**; agente segue `Active` (keepalive após o corte) ✅ |
| Desligamento por ACPI | **11 s**, sozinho ✅ (ver nota abaixo) |

Snapshot: **`dvwa-isolado`** (VM desligada, NAT desconectada).

**Observações**
- **SCA:** na primeira varredura o agente gera ~120 alertas do *CIS Ubuntu 24.04*
  (nota 49%). Esperado num alvo vulnerável; é ruído para os cenários (filtrar
  `rule.groups: sca` na triagem).
- **Usuário `vagrant` com senha `vagrant`:** padrão das boxes bento; o `guestcontrol`
  acima usa ela. Para o **cenário 02 (brute force SSH)** isso é uma credencial fraca
  real alcançável da Kali (ATT → DVWA liberado) — decidir no cenário se ela é o alvo
  ou se é trocada/bloqueada antes.
- **ACPI:** esta VM (mesma box, **2 vCPUs**) desliga normalmente, ao contrário da do
  Wazuh (4 vCPUs, ver [Fase 3, 3.4](02-wazuh.md)). Pista para aquela investigação.

## 4.2 Windows Server 2022

_(etapa 3 — a fazer)_

## ✅ Checklist da Fase 4

- [x] Etapa 0: disco do Wazuh expandido (31 → 61 GB) — [Fase 3](02-wazuh.md)
- [x] Etapa 1: regras de firewall da seção 2.6 + snapshot `fw-fase4`
- [x] Etapa 2: `dvwa` provisionado, agente ativo, logs do Apache no Wazuh, NAT cortada, snapshot `dvwa-isolado`
- [ ] `filterlog` do pfSense → Wazuh (Remote Logging, UDP/514) — regra 87701
- [ ] Testes de firewall a partir da Kali (ATT → DVWA, ATT → Wazuh, ATT → internet)
- [ ] Etapa 3: `windows` (Sysmon + agente)
- [ ] Snapshots de todas as VMs desligadas
- [ ] Repetir o cenário 01 contra o DVWA
