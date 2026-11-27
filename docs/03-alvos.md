# Fase 4 — Alvos (Ubuntu + DVWA na DMZ, Windows Server na LAN)

Os alvos são criados pelo [`Vagrantfile`](../Vagrantfile) e mandam telemetria ao Wazuh
por agente. Pré-requisitos: pfSense com as regras da
[seção 2.6](01-pfsense-manual.md) e Wazuh no ar ([Fase 3](02-wazuh.md)).

| VM | Rede / IP | RAM | Agente Wazuh |
|---|---|---|---|
| `dvwa` — Ubuntu 24.04 + DVWA 2.5 | DMZ `10.0.20.10` | 2 GB | 4.14.9-1, **cruza o pfSense** (regra DMZ #1) |
| `windows` — Windows Server 2022 | LAN `10.0.10.20` | 4 GB | 4.14.9-1, mesma LAN do manager + **Sysmon** |

> ⚠️ **Alvos vulneráveis de propósito.** Só funcionam isolados: a NIC NAT do Vagrant
> (internet direta, fora do pfSense) é usada **só no provisionamento** e depois
> desconectada com [`scripts/lab-nat.ps1`](../scripts/lab-nat.ps1).

## Isolamento: sem pasta compartilhada com o host

**Achado (2026-11-11):** o padrão do Vagrant monta a pasta do projeto dentro de cada VM
(`/vagrant` / `C:agrant`) em **leitura e escrita**, e o VirtualBox grava isso como
compartilhamento **permanente** da VM (`SharedFolder…MachineMapping`). Ele existia até
com o DVWA ligado pelo VirtualBox e com a NAT cortada. Um invasor com root no DVWA
poderia `mount -t vboxsf vagrant /mnt` e:
- **ler** o `.env` (segredos do lab);
- **alterar** o `Vagrantfile` — que é código Ruby executado **no host** a cada `vagrant` →
  fuga da VM para o host.

**Correção:** `config.vm.synced_folder ".", "/vagrant", disabled: true` para todas as VMs
(nenhum provisionador Linux usava `/vagrant`; o Windows recebe `provision/windows` pelo
provisionador `file`). No DVWA o compartilhamento foi removido na hora
(`VBoxManage sharedfolder remove dvwa --name vagrant`, VM desligada). No Wazuh (infra
confiável, ATT → Wazuh bloqueado) sai no próximo `vagrant up`, que limpa os
compartilhamentos antes de aplicar a config.

Como conferir:
```powershell
& $vbox showvminfo <vm> --machinereadable | Select-String '^SharedFolder'   # não deve listar nada
```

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
3. [`provision/ubuntu-dvwa/harden.sh`](../provision/ubuntu-dvwa/harden.sh) — troca a senha
   padrão do usuário `vagrant` por uma **aleatória forte** (40 caracteres), gerada uma vez
   e guardada **só na VM** (`/root/.vagrant-user-password`, modo 600). O Vagrant entra por
   chave SSH, então nada no fluxo dele depende dessa senha. Rodar isolado:
   `vagrant provision dvwa --provision-with harden` (com a NAT ligada).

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
- **Para rodar comandos no DVWA:** religue a NAT e use `vagrant ssh` (chave), depois
  corte de novo. O `guestcontrol` abaixo **só funcionava enquanto a senha do `vagrant` era
  a padrão** — depois do `harden.sh` ela não é conhecida fora da VM (de propósito).
- Histórico: `VBoxManage guestcontrol` (Guest Additions, sem rede) foi usado para validar
  o isolamento. Copie um script e execute — passar comandos com aspas pela linha de comando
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

Snapshots: **`dvwa-isolado`** (VM desligada, NAT desconectada) → **`dvwa-senha-forte`** (atual).

**Observações**
- **SCA:** na primeira varredura o agente gera ~120 alertas do *CIS Ubuntu 24.04*
  (nota 49%). Esperado num alvo vulnerável; é ruído para os cenários (filtrar
  `rule.groups: sca` na triagem).
- **Usuário `vagrant` × cenário 02 (decisão):** as boxes bento vêm com `vagrant`/`vagrant`
  e a Kali alcança o SSH do DVWA (regra ATT #1) — um atalho acidental para o brute force.
  **Decidido:** a senha do `vagrant` foi trocada por uma aleatória forte (`harden.sh`); no
  **cenário 02** foi criado o **usuário dedicado `suporte`** (uid 1001) com senha fraca
  **de propósito** (`suporte123`), via `provision/ubuntu-dvwa/cenario02-user.sh` (2026-11-27,
  [cenário 02](cenarios/02-ssh-bruteforce.md)). Validado: a senha antiga é recusada
  (`The specified user was not able to logon on guest`) e o SSH por chave do Vagrant segue
  funcionando. Snapshot: `dvwa-senha-forte`.
- **Desligamento (intermitente):** o primeiro ACPI desligou em 11 s; nas duas vezes
  seguintes a VM **não desligou** — nem pelo botão ACPI nem por `systemctl poweroff`. Nos
  dois casos o journal do boot anterior mostra o shutdown completo em ~2 s (última linha:
  `lvm2-monitor` parado), o `VBoxService` encerra (`main Ended.`), sem erro de filesystem
  no boot seguinte. Mesmo sintoma do Wazuh ([Fase 3, 3.4](02-wazuh.md)) — então **não** é
  o número de vCPUs nem o botão ACPI: trava na **etapa final do kernel** (power-off depois
  de tudo desmontado), de forma intermitente. Próximo passo de investigação: capturar o
  console serial da VM num arquivo para ver a última mensagem do kernel.
  **Procedimento enquanto isso:** ACPI → esperar `main Ended.` no `VBox.log` → só então
  `controlvm <vm> poweroff`.

## 4.2 Windows Server 2022

**Versões fixadas e verificadas**

| Item | Versão | Verificação |
|---|---|---|
| Box `gusztavvargadr/windows-server-2022-standard` | **2607.0.0** (build 20348.5386, jul/2026; Guest Additions 7.2.14) | baixada pela URL **versionada** (`box_url`) com `box_download_checksum` SHA256 `3fa63a1d…14636d9` — o Vagrant confere |
| Sysmon (Sysinternals) | **15.22** | SHA256 fixado + assinatura **Microsoft** válida. A URL não é versionada: se mudar, o hash não confere e o provisionamento **para** |
| Config **sysmon-modular** (Olaf Hartong) | release `configs-a45dedb13a43`, `sysmonconfig-15.21.xml` (324 regras, ATT&CK) | SHA256 igual ao `SHA256SUMS` publicado. Escolhida no lugar do SwiftOnSecurity/sysmon-config (sem commits desde 2021) |
| Agente Wazuh (MSI) | **4.14.9-1** (= manager) | SHA256 fixado + assinatura **"Wazuh, Inc"** válida |

**Riscos aceitos da box (comunidade)** — código de build em
[github.com/gusztavvargadr/packer](https://github.com/gusztavvargadr/packer) (Unlicense):
- **Origem da ISO base não verificável** (URL/checksum não aparecem nos 129 arquivos de build).
- **"Windows Defender disabled"** = uma exclusão de `C:\` inteiro (receita Chef
  `windows_defender_exclusion`) — revertida no provisionamento (abaixo).
- **UAC desligado** e **Windows Update desligado** (fica no patch de jul/2026) — aceitável
  num alvo isolado; o UAC será reavaliado no cenário 04.

### 4.2.1 Senha do `vagrant` (decisão A) e ordem do provisionamento

A regra ATT → WIN libera qualquer porta: com `vagrant/vagrant`, a Kali teria SMB/RDP/WinRM
de graça. O Vagrant fala com o Windows por **WinRM com senha**, então a troca tem duas fases:

- Senha forte aleatória (32 caracteres, 4 classes) gerada **direto no `.env`** do host
  (`WIN_VAGRANT_PASSWORD`, nunca exibida). O `Vagrantfile` só a usa quando
  `WIN_VAGRANT_PASSWORD_ROTATED=1`.
- **A senha muda ANTES de qualquer telemetria.** Sysmon (evento 1), 4688 com linha de
  comando e ScriptBlock logging registrariam o texto passado ao provisionador; trocada
  antes, ela nunca passa por uma máquina instrumentada. Os scripts de telemetria
  **recusam rodar** sem a marca deixada pelo `harden` (`Assert-Hardened`). O `harden`
  apaga os temporários do Vagrant em `C:\tmp` (podem conter a atribuição da variável).

```powershell
# 1) senha padrão; nenhum Sysmon/agente/log extra ainda
vagrant up windows --provision-with files,lab-network,harden
#    -> termina com WinRMAuthorizationError: ESPERADO (o Vagrant tenta mais uma conexão
#       com a senha antiga, que já mudou). Conferir as linhas [harden] da saída.
# 2) .env: WIN_VAGRANT_PASSWORD_ROTATED=1
# 3) telemetria, já com a senha nova
vagrant provision windows --provision-with files,sysmon,logging,wazuh-agent
# 4) isolar
.\scripts\lab-nat.ps1 -Vm windows -State off
```

Scripts em [`provision/windows/`](../provision/windows/) (UTF-8 com BOM e CRLF, para o
PowerShell 5.1), enviados pelo provisionador `file` (não há pasta compartilhada):
- `common.ps1` — `Get-VerifiedFile` (SHA256 + assinatura opcional; apaga e para se não
  conferir) e `Assert-Hardened`.
- `lab-network.ps1` — rotas para DMZ/ATT via `10.0.10.1`, conferidas no `PersistentStore`.
  (A 1ª versão usava `New-NetRoute -PolicyStore PersistentStore`, que dá erro 87 — o
  padrão já grava a rota ativa **e** persistente.)
- `harden.ps1` — troca a senha (via variável de ambiente, nunca impressa), marca, limpa `C:\tmp`.
- `sysmon.ps1` — Sysmon + sysmon-modular; falha se o serviço não ficar `Running`.
- `logging.ps1` — ScriptBlock + Module logging, 4688 com linha de comando e, com
  `-RestoreDefender`, **remove a exclusão de `C:\`** e liga a proteção em tempo real.
- `wazuh-agent.ps1` — MSI verificado, coleta de `Sysmon/Operational` e
  `PowerShell/Operational`, espera o agente **conectar**.

**Acesso com a NAT cortada:** `VBoxManage guestcontrol` com a senha passada por
**arquivo temporário** (`--passwordfile`, apagado logo depois) — nunca na linha de comando.
Desligar: `shutdown /s` por dentro (no Server, o botão ACPI pode ser ignorado na tela de
logon).

### 4.2.2 Validação (resultado real)

| Verificação | Resultado |
|---|---|
| Box | importada; **checksum SHA256 conferido pelo Vagrant** ✅ |
| Fase 1 (com a senha nova) | WinRM entra; senha antiga recusada (`WinRMAuthorizationError`); `C:\tmp` limpo; **sem** Sysmon/agente/ScriptBlock nesta fase ✅ |
| Rotas | `10.0.20.0/24` e `10.0.30.0/24` via `10.0.10.1`, persistentes ✅ |
| Fase 2 | Sysmon 15.22 `Running`; ScriptBlock/Module + 4688 ligados; **Defender: RealTime=True, exclusões: nenhuma**; agente **conectado** ✅ |
| Agente no manager | `ID 002, windows, Active` ✅ |
| Teste de telemetria (`powershell -EncodedCommand`, comando inofensivo) | local: Sysmon 1 ✅, 4688 ✅, 4104 ✅ → Wazuh: **regra 92057 (nível 12)** "Powershell.exe spawned a powershell process which executed a base64 encoded command" (Sysmon) + **67027** (4688) ✅ |
| **Depois de cortar a NAT** | NIC NAT `Disconnected`; internet, gateway NAT e DNS **falham**; Wazuh `1514` **abre**; DVWA **bloqueado** (LAN → any); agente `connected` ✅ |
| Desligamento | `shutdown /s` → **20 s**, limpo ✅ |

Snapshot: **`windows-isolado`** (VM desligada, NAT desconectada, sem pasta compartilhada).

**Ruído de linha de base (a tratar):** os alertas **92205 (nível 9)** e **92213 (nível 15)**
"Executable file dropped in folder commonly used by malware" disparam com os arquivos
**`__PSScriptPolicyTest_*.ps1`**, criados pelo **próprio PowerShell a cada execução**
(teste de política/AppLocker). O 92205 se repete a cada ~15 s via PowerShell de 32 bits
(provavelmente o próprio agente Wazuh, que é 32 bits). Falso positivo de nível alto e
recorrente → candidato à primeira **regra de exceção** em `detections/wazuh/`. Também
aparecem 92652/92110 (logon NTLM e WinRM vindos de `10.0.2.2`): é o Vagrant administrando
a VM.

## ✅ Checklist da Fase 4

- [x] Etapa 0: disco do Wazuh expandido (31 → 61 GB) — [Fase 3](02-wazuh.md)
- [x] Etapa 1: regras de firewall da seção 2.6 + snapshot `fw-fase4`
- [x] Etapa 2: `dvwa` provisionado, agente ativo, logs do Apache no Wazuh, NAT cortada, snapshot `dvwa-isolado`
- [x] Senha do `vagrant` no DVWA trocada por aleatória forte (decisão do cenário 02) + snapshot `dvwa-senha-forte`
- [x] `filterlog` do pfSense → Wazuh — via **syslog-ng/TCP** (o Remote Logging UDP chega sem hostname); 87701 é `no_log`, validado pela **87702** ([Fase 2, 2.7.7](01-pfsense-manual.md))
- [x] Testes de firewall a partir da Kali (ATT → DVWA, ATT → Wazuh, ATT → internet) — 01-pfsense-manual.md seção 2.6.3, 2026-11-21
- [x] Etapa 3: `windows` — senha trocada antes da telemetria, Sysmon + agente, NAT cortada, snapshot `windows-isolado`
- [x] Regra de exceção para o falso positivo `__PSScriptPolicyTest_*` (92205/92213) — regra 100100, [Fase 3, 3.7](02-wazuh.md)
- [ ] Investigar o desligamento intermitente das VMs Ubuntu (console serial)
- [ ] Snapshots de todas as VMs desligadas
- [x] Repetir o cenário 01 contra o DVWA (2026-11-23, [seção 6](cenarios/01-nmap-recon.md#6-repetição-contra-o-dvwa-2026-11-23))
