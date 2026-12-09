# Fase 3 — Wazuh SIEM/XDR (Vagrant, all-in-one)

O Wazuh é o SIEM/XDR central do lab: recebe eventos dos agentes (Windows, Ubuntu+DVWA)
e os alertas do Suricata, correlaciona e mostra no dashboard.

Deploy **all-in-one** (indexer + manager + dashboard numa VM), automatizado com
Vagrant: [`Vagrantfile`](../Vagrantfile) + [`provision/wazuh/install.sh`](../provision/wazuh/install.sh).

| Item | Valor |
|---|---|
| Versão | **Wazuh 4.14.9** (estável; a 5.0 ainda estava em RC) |
| Box | `bento/ubuntu-24.04` |
| Recursos | **6 GB RAM / 4 vCPU** · heap do indexer **2 GB** (`-Xms2g -Xmx2g`) |
| Rede | NIC1 NAT (Vagrant) · NIC2 `lab-lan` **10.0.10.10** |
| Dashboard | **https://127.0.0.1:8443** (port forward só no loopback do host) |

---

## 3.1 Pré-requisitos

- **Vagrant ≥ 2.4.9** (primeira versão com suporte ao VirtualBox 7.2):
  ```powershell
  winget install --id Hashicorp.Vagrant -e
  vagrant --version
  ```
  > Terminais abertos **antes** da instalação não enxergam o `vagrant` no PATH —
  > abra um novo.
- **pfSense ligado** (é o gateway da LAN para DMZ/ATT).
- RAM: com pfSense (4 GB) + Wazuh (6 GB) + host (~11 GB), deixe a **Kali desligada**
  durante a instalação.

### Por que 6 GB e não os 8 GB oficiais?
A [doc oficial](https://documentation.wazuh.com/current/quickstart.html) pede 4 vCPU /
8 GB para até 25 agentes. Este lab terá ~3 agentes, e o orçamento de RAM do notebook
(32 GB) precisa caber pfSense + Wazuh + Windows + DVWA + Kali. Com 6 GB e heap do
indexer em 2 GB (Xms = Xmx, como recomenda a doc de tuning), a VM fica com ~2,4 GB
disponíveis após a instalação. Se o indexer ficar instável, o primeiro ajuste é voltar
para 8 GB / heap 4 GB (só editar `vb.memory` e `INDEXER_HEAP` no Vagrantfile).

## 3.2 Subir a VM

```powershell
vagrant validate
vagrant up wazuh        # ~15-25 min (download da box + instalação)
```

O provisionamento ([`install.sh`](../provision/wazuh/install.sh)) é idempotente
(`vagrant provision wazuh` pode ser repetido) e faz:

1. **Rotas do lab via pfSense** — `10.0.20.0/24` e `10.0.30.0/24` via `10.0.10.1`
   (netplan `60-lab-routes.yaml`). A rota padrão fica na NAT do Vagrant **só para
   baixar pacotes**; sem essas rotas, as respostas do Wazuh para DMZ/ATT sairiam pela
   NAT e não cruzariam o firewall/IDS.
2. **Disco inteiro** — a box bento cria o LV raiz com só metade do VG (31 de 62 GB) e o
   feed de vulnerabilidades ocupa ~15 GB em `/var/ossec`. O provisionamento roda
   `lvextend -r -l +100%FREE` na raiz (online, ext4) se houver espaço livre no VG.
   Neste lab: **31 GB (79%) → 61 GB (39%)**, snapshot `pre-lvextend` antes.
3. **Instalação all-in-one** — `wazuh-install.sh -a` da versão fixada (`4.14`).
4. **Heap do indexer** — ajusta `/etc/wazuh-indexer/jvm.options` e reinicia o
   indexer. Upgrades do Wazuh podem sobrescrever esse arquivo; rodar
   `vagrant provision wazuh` reaplica.

> **Segurança:** o resumo do `wazuh-install.sh` imprime a senha do `admin` em texto
> claro. O provisionamento redige essa linha da saída — a senha fica só dentro da VM,
> em `/root/wazuh-install-files.tar`. (Na primeira execução deste lab isso ainda não
> existia e a senha apareceu no log; o log foi redigido.)

### Senha do admin → `.env`

```powershell
vagrant ssh wazuh -c "sudo tar -O -xf /root/wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt"
```
Copie a senha do usuário `admin` para `WAZUH_ADMIN_PASSWORD` no seu `.env` (local,
nunca commitado). Considere trocá-la depois pela ferramenta oficial
`wazuh-passwords-tool.sh`.

## 3.3 Validação (resultado real deste lab)

| Verificação | Resultado |
|---|---|
| `wazuh-control info` | `v4.14.9`, tipo `server` ✅ |
| Serviços | `wazuh-indexer`, `wazuh-manager`, `wazuh-dashboard`, `filebeat` → **active** ✅ |
| Heap efetivo do indexer | `-Xms2g -Xmx2g` ✅ |
| Memória da VM | 5,8 GiB total, ~2,4 GiB disponível ✅ |
| Rotas | `10.0.20.0/24` e `10.0.30.0/24` via `10.0.10.1 dev eth1` ✅ |
| Ping no pfSense (`10.0.10.1`) | 0% de perda ✅ |
| Portas em escuta | `443` (dashboard), `1514` (eventos), `1515` (enrollment), `55000` (API); `9200` (indexer) **só em 127.0.0.1** ✅ |
| Saúde do cluster do indexer | `green`, 1 nó, 100% shards ativos ✅ |
| Dashboard pelo host | `https://127.0.0.1:8443/app/login` → **HTTP 200** ✅ |

Comandos usados (dentro da VM, `vagrant ssh wazuh`):
```bash
sudo /var/ossec/bin/wazuh-control info
systemctl is-active wazuh-indexer wazuh-manager wazuh-dashboard filebeat
ps -o args= -u wazuh-indexer | grep -oE '\-Xm[sx][0-9]+[gm]' | sort -u
ip route
sudo ss -tlnp | grep -E ':(443|1514|1515|55000|9200) '
```

### Dica: rodar scripts na VM a partir do Windows
`vagrant ssh -c` não repassa stdin no Windows e o PowerShell 5.1 quebra argumentos
multilinha. O que funcionou:
```powershell
vagrant ssh-config wazuh > wazuh.ssh_config
Get-Content script.sh -Raw | & C:\Windows\System32\OpenSSH\ssh.exe -F wazuh.ssh_config wazuh "tr -d '\r' | bash -s"
```
(Salve o script **sem BOM**, ou a primeira linha falha com `command not found`.)

## 3.4 Snapshots da VM do Wazuh — **com a VM desligada, nunca `--live`**

```powershell
vagrant halt wazuh                     # graceful_halt_timeout = 300 no Vagrantfile
& $vbox snapshot wazuh take "<nome>" --description "..."
& $vbox snapshot wazuh list            # sempre conferir
vagrant up wazuh --no-provision
```

| Snapshot | Estado |
|---|---|
| `wazuh-4.14.9-limpo` | 4.14.9 all-in-one, senha do admin trocada, 0 agentes, **antes da integração Suricata**. Tirado desligado (2026-11-05 17:13). |
| `pre-lvextend` | + syslog do pfSense (UDP/TCP 514) e `eve.json` chegando; disco ainda 31 GB. Desligado (2026-11-05 19:53). |

**Regra:** VMs com muita escrita em memória (SIEM, bancos, indexers) → snapshot
**offline**. `--live` só para VMs leves/ociosas (no pfSense funcionou sem problema).

### Incidente: snapshot `--live` travado (2026-11-05)

Relato completo, no formato de um post-mortem.

**Linha do tempo (horário local)**

| Hora | Evento |
|---|---|
| 09:28 | `snapshot wazuh take ... --live` iniciado com a VM rodando. VBox.log: `RUNNING → RUNNING_LS`. |
| 09:28–10:05 | Progresso parado em "90%". O `.sav` cresce ~3 MB/s e passa de **9 GB numa VM de 6 GB**. |
| 10:05 | `controlvm wazuh pause` → `SUSPENDED_EXT_LS` / `OnlineSnapshotting`. A partir daqui: `.sav` parado em 9,23 GB, zero I/O, **uma thread a 100%**, nenhuma linha nova no VBox.log. |
| 10:29 | Backup de `wazuh.vbox` e `wazuh.vbox-prev`. A GUI do VirtualBox não oferece cancelamento (snapshot iniciado pelo VBoxManage). |
| 10:31 | `controlvm wazuh poweroff` **também trava** — nem chega ao VBox.log. `showvminfo wazuh` passa a travar (VBoxSVC bloqueado esperando a VM). |
| 17:01 | PID da VM reconfirmado: `VBox.log` da pasta da wazuh (`Process ID: 11248` + UUID da VM), `VBoxSVC.log` (`Launched VM: pid 9900 ... name: wazuh`, cadeia 9900→29080→11248) e hora de início. A linha de comando não é legível sem admin (hardening do VirtualBox). |
| 17:02 | `Stop-Process -Id 11248 -Force`. Os 3 `VBoxManage` pendurados retornam com erro; VM marcada **`aborted`**; snapshot desfeito e o `.sav` de 9,2 GB apagado pelo próprio VirtualBox. |
| 17:03 | Resíduo: o diferencial vazio `{ece24def…}.vmdk` (8 MB) ficou registrado como filho do disco base e "in use by wazuh" na memória do VBoxSVC — mas **não anexado** no `.vbox`. `closemedium` recusado (`VBOX_E_OBJECT_IN_USE`). |
| 17:04 | `vagrant up --no-provision`: VM sobe no disco base. Indexer **green**, dashboard 200, filebeat OK — mas **`wazuh-manager` falhou por timeout** do systemd. |
| 17:11 | `systemctl restart wazuh-manager` → todos os daemons ok. |
| 17:12 | `vagrant halt` → **forçou o desligamento** (Vagrant espera só 60 s). Snapshot offline tirado; boot seguinte 100% ok (manager sem timeout, cluster green, dashboard 200). |

**Causa raiz**
1. Snapshot *live* copia a RAM em passadas enquanto a VM roda, recopiando páginas
   alteradas; só pausa a VM no fim. O Wazuh (indexer Java + manager + dashboard)
   altera memória mais rápido que a cópia (~3 MB/s) → **não converge**.
2. Pausar a VM levou o VirtualBox à etapa final, mas ele entrou num estado travado
   (thread em loop, sem I/O). Não foi possível determinar o motivo de fora;
   tratado como bug/deadlock do VirtualBox 7.2.20 nesse caminho.

**Problemas secundários revelados**
- **Timeout de start do `wazuh-manager`:** num boot a frio após desligamento abrupto,
  `wazuh-control start` (que sobe os daemons um a um e limpa PIDs velhos) disputou CPU
  com o indexer e o dashboard (load 4,6) e o systemd matou o start no meio, deixando o
  manager **pela metade** (`logcollector`, `modulesd`, `monitord` fora). Corrigido no
  provisionamento: drop-in `TimeoutStartSec=300`.
- **`vagrant halt` forçando o desligamento:** o indexer leva mais de 60 s para parar.
  Corrigido no Vagrantfile: `graceful_halt_timeout = 300`.

> As duas correções estão no repositório e entram na VM no próximo
> `vagrant provision wazuh` / `vagrant halt`.

**O que funcionou bem**
- Diagnosticar **sem interromper**: VBox.log, tamanho real do `.sav` (o Explorer mostra
  o tamanho desatualizado de arquivos abertos), CPU/I/O do processo da VM.
- Backup do `.vbox` antes de qualquer ação destrutiva; ações em ordem crescente de
  invasividade (pausa → poweroff → kill), cada uma com verificação antes.
- Confirmar o **PID certo** antes do kill por fontes independentes.
- O Wazuh aguentou o desligamento abrupto: nenhum erro de filesystem nem de banco.

**Achado posterior: a VM não desliga sozinha (power-off ACPI)**
Mesmo com `graceful_halt_timeout = 300`, o `vagrant halt` continuou forçando. O journal
do boot anterior e o `VBox.log` mostram que **o shutdown do Ubuntu termina em ~10 s**
(serviços parados, sistemas de arquivos desmontados, `VBoxService ... Ended.`), mas o
convidado **nunca pede o power-off ao VirtualBox**: nenhum evento ACPI no log, 3 das 4
vCPUs a 100% e o timer atrasando até o Vagrant forçar. ACPI está ligado; diferenças em
relação ao pfSense (que desliga normal): 4 vCPUs, chipset ich9, paravirtualização KVM.
Causa ainda não confirmada (precisa do console do kernel no final do shutdown).
**Atualização (Fase 4):** a VM do DVWA (mesma box, 2 vCPUs) mostrou o mesmo sintoma de
forma intermitente, também com `systemctl poweroff` — então não é o número de vCPUs
([Fase 4, 4.1.2](03-alvos.md)).
**Impacto:** baixo — quando o Vagrant força, os sistemas de arquivos já foram
desmontados; o boot seguinte não mostra erro de filesystem e o indexer volta `green`.
Só custa tempo (espera o timeout). Investigação pendente.

**Pendência**
- Diferencial órfão `{ece24def…}` (8 MB, vazio): remover com
  `VBoxManage closemedium disk {ece24def-acb7-4f7b-8852-b0cc1d34a036} --delete`
  quando o VBoxSVC reiniciar (todas as VMs e a GUI fechadas).

### Como diagnosticar um snapshot que não termina
```powershell
& $vbox showvminfo wazuh --machinereadable | Select-String '^VMState='   # livesnapshotting?
Get-Content "$env:USERPROFILE\VirtualBox VMs\wazuh\Logs\VBox.log" -Tail 20   # RUNNING_LS?
# tamanho REAL do .sav (Get-ChildItem/Explorer ficam desatualizados com o arquivo aberto):
$fs = [IO.File]::Open($sav, 'Open', 'Read', 'ReadWrite,Delete'); $fs.Length; $fs.Close()
# qual processo é a VM: VBox.log ("Process ID:") e VBoxSVC.log ("Launched VM: ... name:")
```
Se o `.sav` passar do tamanho da RAM da VM, a cópia não está convergindo.

---

## 3.5 Integração Suricata → Wazuh

```
Suricata (pfSense) → eve.json (arquivo) → pacote syslog-ng → TCP/514 → wazuh-remoted
                                                    (1 linha JSON por mensagem, sem cabeçalho)
→ decoder json (nativo) → regras 866xx (86601 = alerta do Suricata) → indexer → dashboard
```

Configuração do pfSense: [Fase 2, seção 2.7.6](01-pfsense-manual.md).
Lado do Wazuh: passo 4 do [`install.sh`](../provision/wazuh/install.sh), aplicado com
`vagrant provision wazuh` — um bloco `<remote>` syslog por protocolo, só em
`10.0.10.10` e só da origem `10.0.10.1` (pfSense):

| Porta | Uso |
|---|---|
| **TCP/514** | `eve.json` do Suricata via syslog-ng (mensagens grandes, sem corte) |
| UDP/514 | syslog nativo do pfSense (logs do firewall, mensagens curtas) — reservado |

Depois do restart, o provisionamento confere que as duas portas abriram; se não,
restaura o backup do `ossec.conf`.

### Por que não o syslog nativo do pfSense — teste no `wazuh-logtest`

Alerta EVE real do cenário 01 (SID 2010937, 718 bytes), em quatro formatos:

| Formato recebido | Decoder | Regra |
|---|---|---|
| **JSON puro, inteiro** | `json` (nativo) | **86601** "Suricata: Alert - ET SCAN Suspicious inbound to mySQL port 3306" (nível 3) ✅ |
| JSON puro cortado em 480 bytes | `json`, sem campos (JSON inválido) | 1002 "Unknown problem…" ❌ |
| Com cabeçalho syslog, inteiro | nenhum | 1002 ❌ |
| Com cabeçalho syslog, cortado em 480 bytes | nenhum | 1002 ❌ |

- O syslogd do FreeBSD **corta em 480 bytes** as mensagens encaminhadas por UDP/IPv4
  (RFC 5426) — relatado com tcpdump no fórum da Netgate; não reproduzido aqui.
- Mesmo inteira, a mensagem do syslog nativo vem com cabeçalho, que o decoder JSON
  nativo não aceita.
- Daí o desenho: arquivo → syslog-ng → TCP → `template("$MSG\n")`.

Alternativa descartada: agente Wazuh no pfSense (exige o repositório do FreeBSD no
firewall; sem suporte; relatos de quebra do `pkg` e nos upgrades).

Como repetir o teste (na VM do Wazuh):
```bash
echo '<linha JSON do eve.json>' | sudo /var/ossec/bin/wazuh-logtest
```

### Validação (resultado real)

| Verificação | Resultado |
|---|---|
| Escuta | `udp` e `tcp` `10.0.10.10:514` → `wazuh-remoted` ✅ |
| Conexão do pfSense | `10.0.10.1 → 10.0.10.10:514` **ESTABLISHED**; volta sozinha após reboot do pfSense ✅ |
| Alertas no Wazuh | **10× regra 86601**, `location: 10.0.10.1` — os 10 alertas do [cenário 01](cenarios/01-nmap-recon.md) (5 SIDs, eventos de 2026-11-04 16:43:56 a 16:46:14) ✅ |
| Erros do `wazuh-remoted` | nenhum ✅ |

Filtro no dashboard (*Threat Hunting*): `rule.groups: suricata` ou `rule.id: 86601`.

> O syslog-ng lê o `eve.json` **desde o início** na primeira vez — por isso os alertas de
> 04/11 chegaram sem repetir o ataque. Eventos que não são alerta (dns, http, tls…) caem
> na regra 86600 (nível 0): não viram alerta no dashboard.

---

## 3.6 Incidente: dashboard com "3002 - Request failed with status code 429" (2026-11-18)

Relato no formato de post-mortem. **Nenhuma configuração de limite foi alterada**
(`max_request_per_minute` segue no padrão, 300).

**Sintoma:** o dashboard mostrava `[API connection] 3002 - Request failed with status code
429` e não se recuperava depois de alguns minutos.

**Linha do tempo (UTC)**

| Quando | Evento |
|---|---|
| 2026-11-12 ~14:36 | A VM do Wazuh é **desligada de forma abrupta**, com tudo ligado — o notebook provavelmente dormiu, ficou sem bateria ou foi desligado (o operador estava fora). O journal desse boot termina **sem sequência de desligamento**, e o `ossec.log` ganhou **1.339 bytes nulos** (marca típica de corte de energia). Os arquivos `/var/ossec/var/run/*.pid` sobreviveram (ficam em disco). |
| 2026-11-18 12:08 | Boot. O PID **1426** — o mesmo do `wazuh-db-1426.pid` velho — é reaproveitado pelo **`wazuh-authd`**. |
| 12:09:26 | O `wazuh-control start` vê o `.pid` apontando para um processo **vivo e do Wazuh** e registra **`wazuh-db already running...`** — e **nunca inicia o `wazuh-db`**. O `wazuh-control status` passa a mostrar "running" (ele também se guia pelos `.pid`). |
| 12:09+ | `remoted`, `analysisd` e `modulesd` reclamam `Unable to connect to socket 'queue/db/wdb'`; a matriz MITRE não carrega. Na API, **288 erros 500** (`Error 2005 - Could not connect to wdb socket`), principalmente em `GET /agents`. |
| 12:11–12:17 | O dashboard (usuário `wazuh-wui`, `127.0.0.1`) **repete as chamadas em rajada** (`/manager/info`, `/security/user/authenticate`, `/agents`): até **407 req/min**. Acima de **300/min** a API responde **429**. |
| 12:28 | Correção: `systemctl stop wazuh-manager` → nenhum processo restante → `start`. O próprio *stop* já limpou o `.pid` (com o `authd` parado, o PID 1426 deixou de ser "do Wazuh"). `Started wazuh-db...`. |

**Causa raiz:** `.pid` velho + **reuso do PID por outro daemon do Wazuh** depois de um
desligamento abrupto. O 429 é **sintoma** (o dashboard repetindo chamadas que davam 500),
não a causa — aumentar o limite só esconderia o problema.

**Como foi diagnosticado (sem mudar nada):**
```bash
sudo tail /var/ossec/logs/api.log                       # 429 e 500 "Error 2005 ... wdb socket"
sudo grep -n max_request_per_minute /var/ossec/api/configuration/api.yaml   # comentado = padrão 300
ps -C wazuh-db                                         # NENHUM processo (o status dizia "running")
ls -la /var/ossec/queue/db/wdb                         # socket de 12/11, sem ninguém escutando
ls /var/ossec/var/run/ | grep wazuh-db                 # wazuh-db-1426.pid e wazuh-db-1444.pid
ps -p 1426                                             # 1426 = wazuh-authd (PID reaproveitado)
journalctl -u wazuh-manager -b | grep wazuh-db          # "wazuh-db already running..."
```
O `global.db` foi conferido numa cópia somente leitura (`PRAGMA integrity_check` → `ok`):
não houve corrupção de banco.

**Validação depois da correção**

| Verificação | Resultado |
|---|---|
| `wazuh-db` | processo real (PID 8386, 12:29:04) ✅ |
| Socket `wdb` | recriado em 2026-11-18 12:29, com o `wazuh-db` escutando ✅ |
| API desde o restart | só respostas 200; **0** `Error 2005`; 0 erros de socket no `ossec.log` ✅ |
| Volume do dashboard | de 300–500 req/min para ~5 req/min; **sem 429** ✅ |
| `GET /agents` (a chamada que falhava) | **200**: `000 wazuh active`, `001 dvwa`, `002 windows` (4.14.9; `disconnected` porque as VMs estavam desligadas) ✅ |

**Prevenção (no provisionamento, passo 3c do [`install.sh`](../provision/wazuh/install.sh)):**
drop-in `20-home-lab-stale-pids.conf` com
`ExecStartPre=/usr/local/sbin/wazuh-clean-stale-pids`. Antes de cada start, se **nenhum**
daemon do Wazuh estiver rodando, os `.pid` só podem ser velhos e são apagados. A lógica
fica num script próprio porque o systemd expande `$` nas linhas de comando da unidade.

Testado de verdade:
- **Simulação do incidente:** manager parado + dois `.pid` falsos (um apontando para um
  PID **vivo**) → no start, `home-lab: 2 arquivo(s) .pid velho(s) removido(s)` →
  `Started wazuh-db`, processo real, socket novo ✅
- **`restart` normal:** o hook viu processos do Wazuh ainda terminando e **não apagou
  nada** (`.pid mantidos`); o restart funcionou ✅

**Lições**
- Um "running" no `wazuh-control status` **não prova** que o daemon existe — conferir com
  `ps`/socket.
- Erro de *rate limit* costuma ser efeito de retentativas; procurar o erro **anterior** (aqui,
  o 500) antes de mexer no limite.
- A VM do Wazuh é a que mais sofre com desligamento abrupto: manter o notebook na tomada
  e **desligar as VMs** (ou salvar o estado) antes de sair.

### 3.6.1 Segunda falha, causada pelo teste: "No API available to connect" / token 500

Depois da correção, o dashboard passou a mostrar `[API connection] No API available to
connect` e `Error getting the authorization token - status code 500`, mesmo em aba nova.
**A causa foi o próprio teste de prevenção** (o `systemctl restart` das 12:36), que foi
validado só pelo critério do hook de `.pid` — **sem conferir a API depois**.

| Quando (UTC) | Evento |
|---|---|
| 12:35:24 | O start do teste sobe a API: processo mestre `wazuh_apid.py` **PID 12022**. |
| 12:36:01 | `systemctl restart wazuh-manager`. A unidade do pacote usa **`KillMode=process`**: o `wazuh-control stop` mata os workers da API, mas o **mestre sobrevive** — journal: `Unit process 12022 (python3) remains running after unit stopped`. |
| 12:36:28 | O start novo tenta subir outra API: `[Errno 98] ... ('0.0.0.0', 55000): address already in use`. |
| 12:39+ | Quem atende na 55000 é o **órfão 12022**, sem workers: toda chamada → `Error 900 - One of the API child processes terminated abruptly. The API process pool is not usable anymore` (47×). `POST /security/user/authenticate` → **500** → "No API available". |

Os daemons do manager e o `wazuh-db` estavam **saudáveis** (processo real, socket novo); o
problema era só a API órfã.

**Correção:** `systemctl stop wazuh-manager` → o 12022 continuava vivo → `kill -TERM 12022`
(saiu sem precisar de SIGKILL) → nenhum processo do Wazuh restante e porta 55000 livre →
`systemctl start wazuh-manager`.

**Prevenção (passo 3d do [`install.sh`](../provision/wazuh/install.sh)):** drop-in
`30-home-lab-killmode.conf` com **`KillMode=control-group`** — depois do `ExecStop`, o
systemd encerra **tudo** que restar na unidade (SIGTERM; SIGKILL se estourar o
`TimeoutStopSec` de 45 s). Sobrescreve a escolha do pacote (`KillMode=process`).

Drop-ins da unidade agora:
```
10-home-lab-timeout.conf     TimeoutStartSec=300
20-home-lab-stale-pids.conf  ExecStartPre=/usr/local/sbin/wazuh-clean-stale-pids
30-home-lab-killmode.conf    KillMode=control-group
```

**Validação — critério completo depois de CADA operação** (script com `authenticate`,
`GET /agents`, órfãos = processos do Wazuh mais antigos que o start atual, e `wazuh-db`
pelo `ps` + socket):

| Operação | `authenticate` | `GET /agents` | Órfãos | `wazuh-db` |
|---|---|---|---|---|
| Correção (stop → kill do órfão → start) | 200 ✅ | 200 ✅ | 0 ✅ | real, socket novo ✅ |
| `restart` 1 (com `control-group`) | 200 ✅ | 200 ✅ | 0 ✅ | real, socket novo ✅ |
| `restart` 2 (com `control-group`) | 200 ✅ | 200 ✅ | 0 ✅ | real, socket novo ✅ |

Nos dois restarts: nenhum `remains running after unit stopped`, nenhum `address already in
use` (a única ocorrência do dia é a das 12:36:28); cada stop levou ~30 s (o
`wazuh-control` espera a API encerrar), dentro dos 45 s.

**Lições (complemento)**
- Testar uma correção é testar o **serviço**, não só o mecanismo: depois de qualquer
  start/restart do manager, validar a **API** (`authenticate` → 200), não só os daemons.
- `KillMode=process` + um processo lento para sair = órfão segurando a porta. Num
  serviço com vários processos, preferir `control-group`.

## 3.7 Regras locais (`detections/wazuh/home-lab-soc_rules.xml`) — 2026-11-23

Arquivo versionado, instalado em `/var/ossec/etc/rules/home-lab-soc_rules.xml` (dono
`wazuh:wazuh`, `660`) pelo provisionamento, desde 2026-11-26 (seção 3.7.3). O
`rule_dir etc/rules` é carregado **depois** do ruleset padrão, o que permite o
`overwrite`. IDs locais: 100100–100399 (100100–100115 host Windows, 100200/100201 rede,
100300/100301 web), além do overwrite da 87701.

| Regra | O quê | Nível |
|---|---|---|
| **100100** | Exceção ao falso positivo `__PSScriptPolicyTest_<8>.<3>.ps1/.psm1` (filha de 92205/92213): só com `powershell.exe` legítimo (System32/SysWOW64) **e** em `C:\Windows\SystemTemp\` ou `C:\Users\<u>\AppData\Local\Temp\` **e** no formato aleatório do nome | 0 |
| **100101** | Atualização do Defender (filha da 92217): `MpCmdRun.exe` do `Platform\<versão>\`, como SYSTEM, gravando `C:\Windows\SystemTemp\<GUID>MpCommU\mpam-<8 hex>.exe` ou `UpdatePlatform.exe` — seção 3.7.4 | 3 |
| **100102** | `MpCmdRun.exe` gravando executável em qualquer outro lugar de `C:\Windows` (filha da 92217), MITRE T1105 | **12** |
| **100103** | `MpCmdRun.exe` gravando executável **fora** de `C:\Windows` (irmã da 92217), MITRE T1105 | **12** |
| **100110** | Par pai→filho `mshta.exe` → `powershell\|pwsh\|cmd` (Sysmon EID 1), MITRE T1218.005 — [cenário 04](cenarios/04-atomic-red-team.md) | **12** |
| **100111** | Linha de comando com `comsvcs` **e** `MiniDump` (Security 4688), dump de LSASS, MITRE T1003.001 — [cenário 04](cenarios/04-atomic-red-team.md) | **12** |
| **100112** | Escrita em chave `...\CurrentVersion\Run`/`RunOnce` (filha da 92300, qualquer hive), MITRE T1547.001 — seção 3.7.5 | **12** |
| **100113** | Run/RunOnce com `Details` em `\AppData\`, `\Temp\` ou `\Downloads\` (**irmã** da 100112, `if_sid 92300`), MITRE T1547.001 — seção 3.7.5 | **14** |
| **100114** | `schtasks.exe` com `/create` (Sysmon EID 1), MITRE T1053.005 — seção 3.7.5 | **12** |
| **100115** | `schtasks` + `/create` na linha de comando (filha da 67027, Security 4688), MITRE T1053.005 — seção 3.7.5 | **12** |
| **87701** (overwrite) | Bloqueio individual do pfSense visível: mesmo `if_sid`/`action`/grupos/compliance do original, **sem `no_log`**, nível 5 → **3**, descrição com origem/destino | 3 |
| **100200** | Alertas `ET SCAN *` do Suricata (filha da 86601, mesma descrição) | 3 |
| **100201** | Port scan: 3+ SIDs ET SCAN distintos, mesma origem e destino, em 10 s (`frequency="4"`, `ignore="60"`), MITRE T1046 | **10** |

**Decisões de desenho:**
- **87701 por overwrite, não por regra filha:** a 87702 usa `if_matched_sid 87701`; uma
  filha viraria o match final e a 87702 pararia de contar. O wrapper precisa ter o
  **mesmo nome** do arquivo original (`<group name="pfsense,">`): o alerta herda os grupos
  do wrapper — com `local,pfsense,` a 87701 saiu com o grupo extra `local` (corrigido e
  revalidado).
- **`frequency="4"` na 100201:** o `different_field` compara cada evento guardado só com o
  **atual**, não entre si. Com `"3"`, A(em3), A(em2), B já disparava (2 SIDs). Como no
  pfSense cada SID chega no máximo 2× (ATT + DMZ, ou SYN + retransmissão), `"4"` garante
  3+ SIDs distintos. Custo: 3 SIDs vistos 1× cada não disparam (não ocorre no lab).
- **Efeito no dashboard:** os alertas ET SCAN passam a ter `rule.id: 100200`, não 86601
  (consultas por `rule.groups: suricata` continuam pegando tudo).

### 3.7.1 Testes

**`/logtest` (socket `/var/ossec/queue/sockets/logtest`, antes do restart).** Uma sessão
nova do logtest relê as regras do disco — dá para testar o arquivo **antes** do restart (o
`analysisd` em produção só o carrega no restart). Também `wazuh-analysisd -t` → exit 0.

| Teste | Resultado |
|---|---|
| Linha real do `filterlog` 18× na mesma sessão | 1–17 → **87701 nível 3**; 18 → **87702** (contagem intacta) ✅ |
| 10 alertas reais do cenário 01 (DVWA) | 100200 × 3, **100201 no 4º** ✅ |
| Mesmo SID 6×; 3 SIDs para 3 destinos; A,A,B; A,A,B,B | sem 100201 ✅ |
| A,A,B,C | 100201 ✅ |
| Alerta `ET POLICY` | continua 86601 ✅ |

**Limitações do logtest encontradas:**
- **Não decodifica eventos do Windows:** o `windows_eventchannel` é um decoder interno
  aplicado só a mensagens vindas do agente; com qualquer `log_format` (inclusive o XML
  original no campo `Event`) sai `decoder: json`, sem regra. A 100100 foi validada
  testando os dois regex contra os **18/18** eventos reais de 2026-11-11 (todos casam) e 8
  negativos (outro processo chamado `powershell.exe`, `powershell_ise.exe`, nome fora do
  formato, `.exe`, Downloads, subpasta do Temp, `.ps1.exe`, `update.exe` — todos alertam),
  e depois ao vivo.
- **Não aplica `ignore`** (a 100201 disparou 2× no mesmo scan) nem prova o `timeframe`.
- **Ignora `no_log`** (já sabido) — a remoção dele só se prova ao vivo.

**Ao vivo (restart às 19:16 e 19:26 UTC; validação de API OK nos dois).**

| Teste | Resultado |
|---|---|
| Kali `nc -znv -w3 10.0.10.10 1514` (16:33 local) | **3× 87701 nível 3** `pfSense: bloqueio 10.0.30.100 -> 10.0.10.10:1514 (tcp)`, grupos `pfsense,firewall_block` (iguais ao original) ✅ |
| Kali `sudo nmap -sS -Pn 10.0.20.10` (16:33) | **9× 100200** + **exatamente 1× 100201 nível 10** (no 4º alerta) — o `ignore="60"` funciona ao vivo ✅ |
| Boot do Windows + 3 PowerShell via `guestcontrol` | o Sysmon registrou **30** eventos 11 de `__PSScriptPolicyTest_*` (SystemTemp e AppData\Temp, `.ps1` e `.psm1`) → **0 alertas** ✅ |
| PowerShell cria `%TEMP%\update.exe` | **92213 nível 15** continua disparando ✅ |

### 3.7.2 Ruído da 87701 com o lab parado

Medição de 60 min (2026-11-23, 19:57–20:57 UTC) com pfSense, Wazuh e Windows ligados, Kali e DVWA desligados e nenhum teste rodando:

| Regra | Alertas em 60 min |
|---|---|
| 87701 (bloqueio individual, nível 3) | **0** |
| 87702 (muitos bloqueios da mesma origem) | 0 |
| 100201 (port scan) | 0 |

Para confirmar que o zero não é falha de coleta: as duas conexões TCP do syslog-ng (pfSense → 10.0.10.10:514) estavam estabelecidas, e o manager processou 98 alertas do Windows na mesma janela. O último 87701 antes da medição foi às 19:52 UTC, dos testes.

**Leitura:** com o lab parado, o overwrite não gera ruído. Os bloqueios com log acontecem nas regras da ATT e da DMZ, e essas redes só têm tráfego com a Kali ou o DVWA ligados. A LAN libera o tráfego, e o DNS da ATT foi bloqueado sem log (seção 2.6.2 da Fase 2). Esta medição **não** cobre o DVWA e a Kali ligados e ociosos, que é o próximo ponto a medir se o painel ficar poluído.

### 3.7.3 Deploy pelo provisionamento (2026-11-26)

Dois provisionadores no `Vagrantfile`, depois do `install.sh`:

```bash
vagrant provision wazuh --provision-with detections-files,detections
```

- **`detections-files`** (tipo `file`) copia `detections/wazuh/` para
  `/tmp/home-lab-detections-<timestamp>`. A pasta compartilhada está desligada, e o nome
  muda a cada execução porque, se o destino existisse, o Vagrant aninharia a pasta dentro
  dele.
- **`detections`** roda `provision/wazuh/detections.sh`:
  - converte CRLF → LF e compara cada `*.xml` com o instalado. **Nada mudou → não
    reinicia**;
  - mudou → backup em `/var/ossec/backup/home-lab-soc/rules-<ts>/` (fora de `etc/rules`,
    onde todo `.xml` é carregado), instala, roda `wazuh-analysisd -t` e reinicia. Depois
    confere analysisd, wazuh-db, porta 55000 e erros no `ossec.log`;
  - mantém um manifesto (`/var/ossec/etc/.home-lab-soc-rules.manifest`): um `.xml` que sai
    do repo é removido no deploy seguinte. O `local_rules.xml` do pacote nunca é tocado;
  - stage sem nenhum `.xml` → aborta, para uma cópia falha não apagar as regras.

**Achado: o exit code do `-t` não basta.** Testado com uma cópia do `ossec.conf` apontando
para uma pasta candidata: `if_sid` inexistente (7617/7619, a regra é **ignorada**), ID
duplicado (7612) e valor de atributo inválido (7600) saem com **exit 0** e só um WARNING.
Só XML quebrado dá exit 1. Como o lab limpo não gera nenhum WARNING no `-t`, o script
reprova o deploy em qualquer WARNING/ERROR/CRITICAL: restaura o backup e não reinicia.

| Execução | Resultado |
|---|---|
| 1ª e 2ª (arquivo já igual ao instalado à mão em 23/11) | "já atualizadas", sem restart; a 2ª gravou o manifesto (a 1ª saía antes — corrigido) |
| 3ª (100101–100103 novas, 12:44 UTC) | backup, `-t` sem WARNING, restart; validação: wazuh-db real, 0 órfãos, authenticate 200, `/agents` 200 ✅ |

### 3.7.4 Atualização do Defender e a 92217 (2026-11-26)

**Achado (alertas de 23/11):** 6× 92217 "Executable dropped in Windows root folder" (nível
6, T1570), todas do `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MpCmdRun.exe`
como SYSTEM, gravando `C:\Windows\SystemTemp\<GUID>MpCommU\mpam-<8 hex>.exe` e
`UpdatePlatform.exe`, em três ciclos (boot, +10 min, +20 min). Nos 4688 (67027) do mesmo
minuto, o `MsMpEng.exe` inicia `MpCmdRun.exe SignaturesUpdateService -ScheduleJob
-HttpDownload -RestrictPrivileges`: é a atualização de assinaturas. A 92217 se chama "root
folder", mas a regex pega executável em **qualquer** subpasta de `C:\Windows`.

**Por que não nível 0:** o `MpCmdRun.exe` é um LOLBin (`-DownloadFile -url … -path …`,
T1105). A exceção (100101, nível 3) amarra imagem, usuário, pasta com GUID e os dois nomes.
O resto vira 100102/100103 (nível 12); mesmo caminho com outro usuário ou com um
`MpCmdRun.exe` copiado continua na 92217 (6). Fora de `C:\Windows`, antes não havia alerta
nenhum.

**Achado: ordem das irmãs.** O Wazuh testa primeiro as irmãs de **nível maior** (no mesmo
nível, a ordem de carga). Prova nos dados de 23/11: o `__PSScriptPolicyTest_` em
`AppData\Local\Temp` caiu na 92213 (15), e não na 92200 (6), que vem antes no arquivo. Por
isso a 100103 (12) é testada antes da 92217 (6) e exclui `C:\Windows\` com um lookahead;
sem isso, pegaria a própria atualização do Defender com nível 12.

**Testes antes do deploy:**
- `wazuh-analysisd -t` com a candidata no lugar do `etc/rules`: exit 0, **0 WARNINGs**
  (o `negate="yes"` é aceito). Controle com `if_sid 99999999` → 2 WARNINGs, prova de que a
  candidata foi carregada.
- Simulação da escolha de regra (lê o XML candidato e o `0830-sysmon_id_11.xml`, irmãs por
  nível): **23/23**. Os 6 eventos reais → 100101; outro usuário, `MpCmdRun.exe` copiado,
  svchost com o nome esperado → 92217; 7 destinos em `C:\Windows` (Temp, `evil.exe` na
  MpCommU, `mpam-zzzzzzzz`, subpasta, sem GUID, `System32\evil.dll`, raiz do
  `SystemTemp`) → 100102; ProgramData, Downloads, `D:\` → 100103; AppData\Temp → 92213
  (15); Users\Public → 92207 (12); `.log` → nada; regressão da 100100 → ok. Com a ordem
  "só de carga", a regressão dava 92201: foi a simulação que revelou a ordem por nível.

**Teste ao vivo (2026-11-26, servidor HTTP temporário só em `10.0.10.10:8000`, texto puro).**
A senha aleatória do `.env` não permite login no console da VM; o teste foi feito via
`guestcontrol`, copiando um `.ps1` para a VM e rodando com `-File` (a linha de comando que
o host vê leva só o caminho, não a string `MpCmdRun -DownloadFile` — uma primeira tentativa
com `-EncodedCommand` foi bloqueada pelo **Defender do host**, `Trojan:Win32/MpUtilAbuse.A`).

- **Abuso (100102/100103):** `MpCmdRun -DownloadFile` para `C:\Windows\Temp\t.exe` e
  `C:\ProgramData\t.exe`.
  1. Com o real-time **ligado**, o **Defender da VM** detectou `MpUtilAbuse.A` e matou o
     MpCmdRun com "Access is denied" antes de gravar: nenhum `t.exe`, **nenhum evento 11**,
     só os 4688 (67027) do processo bloqueado.
  2. Com o real-time **desligado** (`Set-MpPreference -DisableRealtimeMonitoring $true`, só
     na VM, religado logo depois e confirmado `RealTime=True`), o MpCmdRun finalmente
     executou e retornou **`0x80070667` "Invalid command line argument"**: **esta versão da
     plataforma (`4.18.26100.4`) não tem a opção `-DownloadFile`**. A Microsoft a removeu
     dos builds recentes, justamente por ser LOLBin (T1105).
  - **Achado:** nesta VM a 100102/100103 **não têm como ser disparadas por um MpCmdRun real**
    — a flag não existe mais, e a string na linha de comando é, por si só, a assinatura
    `MpUtilAbuse.A` (detectada no host e na VM mesmo sem executar). As regras seguem válidas
    para um `MpCmdRun.exe` de build antigo (com `-DownloadFile`), ou para outro binário
    renomeado para esse nome. Validação efetiva, então: carga no `analysisd -t` sem WARNING,
    simulação 23/23 contra o ruleset real, e **0 falsos positivos ao vivo**.
- **Caso positivo (100101):** o drop `MpCmdRun → C:\Windows\SystemTemp\<GUID>MpCommU\mpam-*.exe`
  só acontece quando **(a)** o MpCmdRun roda como **SYSTEM** (aí `%TEMP%` = `C:\Windows\SystemTemp`)
  **e (b)** há um pacote de assinatura para baixar. Tentativas de 2026-11-26:
  1. `Update-MpSignature` (NAT on): atualizou via `MpSigStub.exe`/Windows Update
     (`AM_Delta.exe`, 1× 92217 nível 6, correto), **não** pelo caminho do MpCmdRun. Nada.
  2. `MpCmdRun SignaturesUpdateService -ScheduleJob -HttpDownload` como **usuário vagrant**
     (NAT on): extraiu `mpam-*.exe`/`UpdatePlatform.exe`, mas em
     `C:\Users\vagrant\AppData\Local\Temp\<GUID>MpCommU\` → **2× 92213 nível 15**, não a
     100101. Artefato do método (rodar como usuário, não SYSTEM); não ocorre na operação
     normal, em que o job é do SYSTEM.
  3. **Dois reboots da VM** (`shutdown /r`; o botão ACPI é ignorado nesta box — ação do botão
     configurada como "não fazer nada"). No 2º boot (14:09 UTC, NAT on) o job do boot rodou
     como SYSTEM **com internet**, mas as assinaturas já estavam na última versão (atualizadas
     3× hoje) → **nada a baixar → nenhuma extração → nenhuma 100101** em ~9 min.
  - **Conclusão:** os **6 eventos reais de 23/11** (assinaturas 14 dias atrasadas, job do
    SYSTEM no boot com download) são o positivo verdadeiro da 100101 — a simulação os
    reclassifica 100101 contra o ruleset real. Um positivo **fresco sob demanda** exigiria
    forçar assinatura velha (`MpCmdRun -RemoveDefinitions -All`, que remove as assinaturas de
    AV por um tempo) + job do SYSTEM com NAT on — mudança de postura de segurança **não feita
    sem aprovação**. Validação aceita: 23/23 na simulação (inclui os 6 reais), `analysisd -t`
    sem WARNING, 0 falsos positivos.

Servidor parado, arquivos apagados, porta 8000 fechada, `C:\lab` removido da VM, real-time
religado, NAT desligada. Sobrou o `mpam-*.exe` da tentativa 2 em `AppData\Local\Temp` (já
alertado como 92213; inócuo, limpo no próximo boot).

### 3.7.5 Persistência: 100112–100115 e a precedência de irmãs (2026-12-09)

Regras do [cenário 05](cenarios/05-persistencia.md) (detalhes, eventos reais e validação ao vivo
estão lá).

- **Run key (T1547.001):** o ruleset de estoque já detectava (`92300 → 92302`), mas em **nível 6**.
  A **100112** (`if_sid 92300`, nível 12) herda o casamento de `targetObject` da 92300, que começa em
  `SOFTWARE\...` e por isso vale para qualquer hive (`HKU\<SID>`, `HKU\.DEFAULT`, `HKLM`,
  `WOW6432Node`). A **100113** (nível 14) acrescenta o discriminador no `Details`:
  `(?i)\\\\(AppData|Temp|Downloads)\\\\`, ou seja, executável de persistência em pasta gravável
  pelo usuário.
- **Scheduled Task (T1053.005):** a nativa **60228** (nível 4) depende do EventID **4698**, que não
  era gerado (auditoria *Other Object Access Events* desligada). A auditoria foi ligada em
  `provision/windows/logging.ps1`, e a 60228 voltou a disparar. Em paralelo, a **100114** (Sysmon EID 1:
  `image` `\schtasks.exe` + `/create`) e a **100115** (4688: `schtasks` **e** `/create` por lookahead)
  dão a detecção comportamental, independente da auditoria. `/query`, `/delete` e `/change` não casam.

**Achado: precedência de irmãs (o caso da 100113).** É a mesma regra da seção 3.7.4: o Wazuh testa
primeiro a irmã de **nível maior**. A novidade é o **empate**: no mesmo nível vence a **carregada
antes**, e o ruleset padrão carrega antes do `rule_dir etc/rules`. Sob a 92300 há duas nativas de
nível 12, a **92301** (`Details` `.lnk/.vbs/.vba`) e a **92303** (`Details` com VNC). Na primeira
versão a 100113 era **filha** da 100112:

| `Details` | 100113 filha da 100112 | 100113 irmã (`if_sid 92300`) |
|---|---|---|
| `...\AppData\Roaming\evil.vbs` | **92301 / 12**: a 100112 perde o empate e a filha nunca é testada | **100113 / 14** |
| `C:\Windows\Temp\tvnserver.exe` | **92303 / 12** | **100113 / 14** |

Com nível 14 sob a 92300, a 100113 é avaliada antes de todas as irmãs de nível 12. **Regra prática:**
uma regra local mais grave não pode ficar pendurada numa regra local que **empata** com uma nativa.
Ela deve ser irmã das nativas e ter nível maior.

**Testes:**
- **Logtest:** não exercita o decoder `windows_eventchannel`, nem com `-l EventChannel`. Foi usado
  um shim temporário (instalado e removido sem restart):
  - entrada = `data.win` dos alertas reais (a saída do decoder nativo);
  - âncoras = cópias das nativas, incluindo as irmãs concorrentes 92301/92302/92303 e 92032. Da cópia
    da 60000 é preciso tirar o `<category>ossec</category>`, porque o decoder `json` não põe essa
    categoria;
  - regras 1001xx extraídas do arquivo de produção;
  - resultado: 18/18, e foi esse teste que revelou o furo do empate.
- **`wazuh-analysisd -t`** com o candidato: exit 0, 0 WARNING (controle com âncora inexistente → 4
  WARNING).
- **Ao vivo (2026-12-09):** Run key → **100112/12**; Run key com AppData/Temp → **100113/14**;
  `schtasks /create` → **100114/12** + **100115/12** + **60228/4**; cleanups sem 1001xx.

**FP nativo observado (roadmap):** a **92041** (nível 10, "Value added to registry key has
Base64-like pattern") dispara em **todo** `reg add ... /d`. Na regex, o bloco base64 é
`(?:[A-Za-z\d+\/]{4})*` (pode ser vazio) seguido de um final opcional, e nada é ancorado. Candidata a
exceção local que exija base64 de verdade.

---

## ✅ Checklist da Fase 3

- [x] Vagrant 2.4.9 instalado
- [x] `vagrant up wazuh` concluído (Wazuh 4.14.9 all-in-one)
- [x] Heap do indexer em 2 GB, cluster `green`
- [x] Rotas DMZ/ATT via pfSense
- [x] Dashboard acessível em `https://127.0.0.1:8443`
- [x] Senha do admin trocada (pelo usuário); `filebeat test output` OK
- [x] Snapshot `wazuh-4.14.9-limpo` (VM desligada) — ver incidente na 3.4
- [x] `TimeoutStartSec=300` + syslog do pfSense (UDP e TCP/514) aplicados (`vagrant provision wazuh`)
- [x] Suricata (pfSense) → Wazuh: alertas do `eve.json` no dashboard (regra 86601) — seção 3.5
- [x] Agentes `dvwa` e `windows` registrados (Fase 4)
- [x] Prevenção contra `.pid` velhos após desligamento abrupto (incidente 3.6)
- [x] `KillMode=control-group`: `restart` sem API órfã (incidente 3.6.1)
- [x] Regras locais: exceção `__PSScriptPolicyTest_*`, 87701 visível (nível 3), correlação de port scan (seção 3.7)
- [x] Deploy de `detections/wazuh/*.xml` pelo provisionamento, com `-t` estrito (seção 3.7.3)
- [x] Exceção da 92217 para a atualização do Defender, nível 3 + MpCmdRun fora do esperado nível 12 (seção 3.7.4)
- [x] Teste ao vivo das 100102/100103: 0 falsos positivos; positivo real impossível nesta VM (`-DownloadFile` removido da plataforma `4.18.26100.4`) — seção 3.7.4
- [~] Positivo ao vivo da 100101: não reproduzido (assinaturas já atuais → job do boot não extrai mpam); validado pelos 6 eventos reais de 23/11 na simulação. Positivo fresco exigiria remover definições — seção 3.7.4

Próximo: **integração Suricata → Wazuh**, depois **Fase 4** (alvos + regras de firewall
da seção 2.6).
