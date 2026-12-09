# Fase 2 — pfSense (firewall/roteador + Suricata IDS)

O pfSense é o coração da segmentação do lab: ele roteia LAN ↔ DMZ ↔ Attacker e
roda o **Suricata (IDS)** para inspecionar o tráfego que cruza entre segmentos.

> **Por que manual?** O pfSense é baseado em FreeBSD e a configuração inicial é feita
> pelo console (menu interativo) e pela interface web. Não há um fluxo Vagrant/Ansible
> confiável para ele, então esta parte é um passo a passo. O **esqueleto da VM**, sim,
> dá para criar com `VBoxManage` (seção 2.2).

Comandos do host: **PowerShell no Windows 11**. Nas seções dentro do pfSense, é o
console/shell do próprio pfSense.

---

## 2.1 Baixar o pfSense CE

1. Baixe o instalador **pfSense CE** (Community Edition): https://www.pfsense.org/download/
   - Arquitetura: **AMD64**, Installer: **ISO (DVD)**.
   - Baixe também o `.sha256` publicado ao lado do arquivo.
2. Verifique o hash **antes** de descompactar:
   ```powershell
   Get-FileHash .\pfSense-CE-2.7.2-RELEASE-amd64.iso.gz -Algorithm SHA256
   Get-Content  .\pfSense-CE-2.7.2-RELEASE-amd64.iso.gz.sha256   # devem ser iguais
   ```
3. Descompacte o `.gz` numa pasta **dedicada e fora do OneDrive** (evita sincronizar
   ~830 MB). Neste lab: `%USERPROFILE%\lab-isos\pfsense\pfSense-CE-2.7.2-RELEASE-amd64.iso`.

> Baixe só do site oficial. O arquivo é tratado como dado não confiável até a
> instalação — não execute nada de dentro dele no host.
>
> Versão usada na instalação: **pfSense CE 2.7.2**, atualizada depois para a última
> estável — neste lab, 2.9.0-RELEASE (seção 2.5.2).

---

## 2.2 Criar a VM (VBoxManage — PowerShell)

Define o `VBoxManage` e cria a VM com **4 placas de rede** no mapeamento do lab.
Ajuste `$iso` para o caminho do seu download.

```powershell
$vbox = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
$vm   = "pfSense"
$iso  = "$env:USERPROFILE\lab-isos\pfsense\pfSense-CE-2.7.2-RELEASE-amd64.iso"   # <-- ajuste
$disk = "$env:USERPROFILE\VirtualBox VMs\$vm\$vm.vdi"

# Criar e registrar a VM
& $vbox createvm --name $vm --ostype "FreeBSD_64" --register
& $vbox modifyvm $vm --memory 2048 --cpus 1 --rtcuseutc on

# Disco 10 GB (dinamico)
& $vbox createmedium disk --filename $disk --size 10240 --format VDI
& $vbox storagectl $vm --name "SATA" --add sata --controller IntelAhci
& $vbox storageattach $vm --storagectl "SATA" --port 0 --device 0 --type hdd --medium $disk

# DVD com a ISO
& $vbox storagectl $vm --name "IDE" --add ide
& $vbox storageattach $vm --storagectl "IDE" --port 0 --device 0 --type dvddrive --medium $iso

# --- 4 interfaces de rede ---
# NIC1 = WAN  (NAT, so para updates durante a montagem)
& $vbox modifyvm $vm --nic1 nat
# NIC2 = LAN  (intnet lab-lan)
& $vbox modifyvm $vm --nic2 intnet --intnet2 "lab-lan"
# NIC3 = DMZ  (intnet lab-dmz)
& $vbox modifyvm $vm --nic3 intnet --intnet3 "lab-dmz"
# NIC4 = ATT  (intnet lab-att)
& $vbox modifyvm $vm --nic4 intnet --intnet4 "lab-att"

# Ordem de boot (DVD primeiro) e iniciar
& $vbox modifyvm $vm --boot1 dvd --boot2 disk
& $vbox startvm $vm --type gui
```

> A ordem das NICs aqui define o nome que o FreeBSD dá a cada interface no console:
> normalmente `em0`=WAN, `em1`=LAN, `em2`=DMZ, `em3`=ATT. Confirme pelos endereços MAC
> se tiver dúvida.

---

## 2.3 Instalar o pfSense

Na janela da VM:

1. Aceite os termos, escolha **Install**.
2. Particionamento: **Auto (UFS)** — escolhido neste lab. O padrão do instalador é
   ZFS, mas UFS consome menos RAM e é suficiente para um disco virtual de 10 GB
   (a proteção contra corrupção do ZFS importa menos aqui: temos snapshots do VirtualBox).
3. Disco: selecione o VDI de 10 GB.
4. Ao terminar, escolha **Reboot**. Quando reiniciar, **remova a ISO**:
   ```powershell
   & "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" storageattach pfSense `
     --storagectl "IDE" --port 0 --device 0 --type dvddrive --medium none
   ```

---

## 2.4 Atribuir interfaces (console do pfSense)

No menu do console, opção **1) Assign Interfaces**:

- Pergunta sobre VLANs → **n**
- WAN interface → `em0`
- LAN interface → `em1`
- Optional 1 (OPT1 = DMZ) → `em2`
- Optional 2 (OPT2 = ATT) → `em3`
- Confirmar (**y**)

### Definir os IPs — opção **2) Set interface(s) IP address**

| Interface | IPv4 | Máscara (/) | DHCP upstream | DHCP server no pfSense |
|---|---|---|---|---|
| WAN (em0) | via DHCP (`10.0.2.15`) | — | **sim** (pega IP da NAT do VBox) | não |
| LAN (em1) | `10.0.10.1` | `24` | não | não |
| OPT1/DMZ (em2) | `10.0.20.1` | `24` | não | não |
| OPT2/ATT (em3) | `10.0.30.1` | `24` | não | **sim — `10.0.30.100`–`.200`** |

Para cada interface interna, ao configurar o IP o pfSense pergunta se quer habilitar
**DHCP server**. Decisão deste lab:
- **LAN e DMZ sem DHCP** — os alvos e o Wazuh têm IP fixo (Vagrant/estático), o que
  deixa o ambiente previsível e os logs fáceis de correlacionar.
- **ATT com DHCP `10.0.30.100`–`.200`** — conveniência para ligar VMs atacantes
  extras sem configurar IP na mão. O Kali principal continua fixo em `10.0.30.10`,
  fora do range, então não há conflito.

Quando perguntar "revert to HTTP for webConfigurator" → **n** (mantém HTTPS).

Validação: no shell do pfSense (opção **8**), `ping -c 3 8.8.8.8` deve responder pela WAN.

---

## 2.4.1 Snapshot da instalação limpa

Antes de mexer em qualquer coisa pela GUI, tire um snapshot para poder voltar:

```powershell
& "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" snapshot pfSense take "2.7.2-limpo" --live
```

---

## 2.5 Acessar o webConfigurator

As interfaces internas (`intnet`) não são alcançáveis pelo host. Em vez de colocar o
host numa rede do lab, usamos um **port forward do VirtualBox na NIC NAT (WAN)**, preso
ao loopback do host:

```
navegador do host → 127.0.0.1:8444 → (NAT do VBox) → WAN 10.0.2.15:443 → webConfigurator
```

Só o próprio host alcança essa porta (nada na rede Wi-Fi/física), e o host continua
fora da LAN/DMZ/ATT.

### 2.5.1 Configurar o acesso

**1. Port forward (host, PowerShell)** — com a VM ligada use `controlvm`; desligada,
`modifyvm $vm --natpf1 "..."`:
```powershell
& "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" controlvm pfSense natpf1 "webgui,tcp,127.0.0.1,8444,,443"
```

**2. Liberar a GUI na WAN (console do pfSense, opção 8 → shell).** Por padrão a WAN
bloqueia tudo que entra **e** bloqueia origens RFC1918 ("Block private networks").
Pelo port forward, as conexões chegam com origem `10.0.2.2` (o gateway da NAT do VBox),
que é privada — então as duas coisas precisam ser tratadas:
```sh
# regra permanente: só o host (via NAT do VBox) alcança a GUI na WAN
easyrule pass wan tcp 10.0.2.2 10.0.2.15 443
# desliga o pf TEMPORARIAMENTE, até a próxima recarga de regras (o wizard recarrega)
pfctl -d
```

**3. Setup Wizard** em `https://127.0.0.1:8444` (aceite o certificado autoassinado):
- Login inicial: **admin / pfsense** → o assistente força a troca de senha.
  Guarde a nova senha no seu `.env` (local, não commitado — ver `.env.example`).
- Hostname `pfsense`, domínio `lab.local`, DNS pode deixar o padrão.
- Na WAN, **desmarque** "Block RFC1918 Private Networks" e "Block bogon networks"
  (a WAN está atrás da NAT do VirtualBox, não na internet real).
- Ao concluir, o wizard recarrega as regras e reativa o pf. O acesso continua
  funcionando por causa da regra do `easyrule`.

**4. Conferir o hostname** em *System → General Setup*: deve ficar **`pfsense`** +
domínio **`lab.local`** (FQDN `pfsense.lab.local`). Neste lab o valor do wizard não
ficou como esperado e foi corrigido aqui — vale conferir sempre.

**5. Validar:** `Status → Filter Reload` não deve cortar o acesso, e em
*Firewall → Rules → WAN* deve aparecer a regra `pass TCP 10.0.2.2 → 10.0.2.15:443`.

> ✅ Validado neste lab: com `easyrule` + `pfctl -d`, o wizard concluiu e o acesso
> sobreviveu ao reload das regras.

> **Por que não "allow all" na WAN?** Funcionaria (só portas encaminhadas chegam à
> WAN), mas regra específica é o hábito certo — e documenta exatamente o que está exposto.

### 2.5.2 Atualizar para a última versão estável do CE

Fazer **antes** de instalar pacotes (Suricata): pacotes são compilados por versão.

1. Snapshot já existe (`2.7.2-limpo`, seção 2.4.1).
2. *System → Update* → **Branch: Latest stable** → *Confirm*. (Alternativa: console,
   opção **13) Update from console**.)
3. A VM reinicia (às vezes 2×). Confirme a nova versão no *Dashboard*.
4. **Repita** até o *System → Update* mostrar "latest version": o upgrade é em
   **degraus** — a versão seguinte só aparece depois de instalar a intermediária.

Caminho real neste lab: **2.7.2 → 2.8.1 → 2.9.0-RELEASE** (a 2.9.0 só foi oferecida
depois de estar na 2.8.1). Ao final, as 4 interfaces voltaram sem mudança de nome.

### 2.5.3 Snapshots

Tire um snapshot **antes e depois de cada degrau** do upgrade. Prefira o
`VBoxManage` e **confira com `snapshot list`** — neste lab, snapshots feitos pela GUI
não foram gravados e só se percebeu depois:

```powershell
$vbox = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
& $vbox snapshot pfSense take "ce-<versao>" --live --description "..."
& $vbox snapshot pfSense list     # confirme que apareceu
```

| Snapshot | Estado |
|---|---|
| `2.7.2-limpo` | 2.7.2 recém-instalado, IPs pelo console, antes da GUI |
| `ce-2.9.0` | 2.9.0-RELEASE, wizard concluído, hostname corrigido, **antes do Suricata** |
| `suricata-ids` | Suricata IDS em DMZ e ATT, Home Net `lab_home`, teste nmap OK |
| `pre-syslog-ng` | igual ao anterior + RAM 4 GB; **VM desligada** — antes do pacote syslog-ng |
| `syslog-ng-ok` | syslog-ng enviando o `eve.json` ao Wazuh (TCP/514), validado; **VM desligada** |
| `fw-fase4` | regras de firewall da seção 2.6 aplicadas e validadas; **VM desligada** |
| `syslog-ng-filterlog` | + `filterlog` ao Wazuh (seção 2.7.7), Remote Logging UDP desligado, regra ATT DNS sem log (2.6.2); `eve.json` revalidado; **VM desligada** (estado atual, 2026-11-21) |

Kali: `kali-original` — estado anterior ao lab (16 GB RAM, NIC NAT), antes de ir para a `lab-att`.

> Não há snapshot intermediário da 2.8.1. Se o 2.9.0 der problema, a volta é para o
> `2.7.2-limpo` (e repetir wizard + upgrade).

---

## 2.6 Regras de firewall (Firewall → Rules)

Estado final validado neste lab (Fase 4). Snapshot: `fw-fase4`; com a regra ATT 4 (DNS sem
log): `syslog-ng-filterlog`.

**Lógica:** os ataques da Kali **cruzam o pfSense** (e o Suricata), os agentes chegam ao
Wazuh, e nada mais sai de cada segmento. Regras avaliadas **de cima para baixo**, na
interface de **entrada**; a primeira que casar vence. Respostas de conexões permitidas
voltam sozinhas (firewall com estado).

### 2.6.1 Aliases (*Firewall → Aliases*)

| Aba | Name | Type | Valor |
|---|---|---|---|
| IP | `WAZUH` | Host(s) | `10.0.10.10` |
| IP | `DVWA` | Host(s) | `10.0.20.10` |
| IP | `WIN` | Host(s) | `10.0.10.20` |
| Ports | `WAZUH_AGENT` | Port(s) | `1514`, `1515` |
| IP | `LAB_HOME` | Network(s) | LAN + DMZ (usado pelo Suricata, seção 2.7.2) |

### 2.6.2 Regras por interface

Todas IPv4. **Log** ligado só nos *block*: tentativas viram telemetria; nos *pass* o
Suricata já registra o tráfego (e um scan geraria milhares de linhas).

**ATT** (origem: Kali)

| # | Ação | Protocolo | Origem → Destino | Porta | Log | Por quê |
|---|---|---|---|---|---|---|
| 1 | pass | any | ATT net → `DVWA` | any | — | ataques web/SSH (cenários 01–03) |
| 2 | pass | any | ATT net → `WIN` | any | — | ataques ao Windows |
| 3 | **block** | any | ATT net → `WAZUH` | any | ✅ | o atacante não derruba nem polui o SIEM |
| 4 | **block** | TCP/UDP | ATT net → This Firewall | `53` | **—** | DNS da Kali (recebe o pfSense como DNS pelo DHCP): bloqueado **sem log** — ver nota abaixo |
| 5 | **block** | any | ATT net → This Firewall | any | ✅ | sem administração do pfSense (DHCP segue liberado pelas regras automáticas) |
| 6 | **block** | any | ATT net → any | any | ✅ | sem internet |

> **Por que a regra 4 (2026-11-21):** com só o block geral para o firewall, a Kali repetia
> consultas DNS a `10.0.30.1:53` a cada ~5 s; cada uma virava uma linha de `filterlog` e,
> no Wazuh, uma **87702 nível 10** ("Multiple pfSense firewall blocks…") **a cada boot** da
> Kali (11:49:39 e 11:54:13 UTC) — alerta sem ataque. A regra 4 mantém o bloqueio e só
> tira o log. Validado: captura da TCP/514 no Wazuh durante um reboot completo da Kali
> (11:56–12:00 UTC) → **0** linhas `10.0.30.100 → 10.0.30.1:53`, nenhuma 87702 nova. Um
> scan nas outras portas do firewall continua logado pela regra 5.

**DMZ** (origem: DVWA)

| # | Ação | Protocolo | Origem → Destino | Porta | Log | Por quê |
|---|---|---|---|---|---|---|
| 1 | pass | TCP | `DVWA` → `WAZUH` | `WAZUH_AGENT` | — | agente → manager (eventos 1514, enrollment 1515). A 55000 (API) **não**: agente não usa |
| 2 | **block** | any | DMZ net → LAN net | any | ✅ | DVWA comprometido não pivota para a LAN |
| 3 | **block** | any | DMZ net → ATT net | any | ✅ | **conexões novas** DVWA → Kali (reverse shell) bloqueadas; respostas aos ataques passam pelo estado. Se o cenário 03 precisar, regra temporária documentada |
| 4 | **block** | any | DMZ net → any | any | ✅ | sem saída |

**LAN** (origem: Wazuh, Windows)

| # | Ação | Origem → Destino | Log | Por quê |
|---|---|---|---|---|
| — | (fixa) Anti-Lockout | LAN → LAN address (GUI) | — | padrão do pfSense |
| — | **desativadas** (não apagadas) | "Default allow LAN to any" IPv4 e IPv6 | — | a LAN saía para tudo, inclusive internet pelo pfSense |
| 1 | **block** | LAN net → any | ✅ | Wazuh e Windows saem pela NAT do Vagrant; o Windows fala com o Wazuh na mesma LAN, sem passar pelo pfSense |

**WAN:** só a regra do `easyrule` (`10.0.2.2 → 10.0.2.15:443`, GUI pelo host — seção 2.5).

> O que **não** depende destas regras: o syslog do pfSense → Wazuh (originado pelo
> próprio firewall) e o tráfego Windows ↔ Wazuh (mesmo segmento L2).

### 2.6.3 Validação (resultado real)

Conferido com `pfctl -sr` (ordem das regras) e por testes a partir do Wazuh (LAN):

| Teste | Esperado | Resultado |
|---|---|---|
| Wazuh → `10.0.20.1:443` (DMZ do pfSense) | bloqueado (LAN → any) | timeout ✅ |
| Wazuh → `10.0.30.1:443` (ATT do pfSense) | bloqueado | timeout ✅ |
| Wazuh → `10.0.10.1:443` (LAN do pfSense) | permitido (Anti-Lockout) | conectou ✅ — prova que o timeout acima é a regra, não a rede |
| syslog-ng pfSense → Wazuh TCP/514 | continua | ESTABLISHED ✅ |

**Testes com a Kali e o DVWA no ar (2026-11-21, 09:44 local / 12:44 UTC).** Kali com
`nc -zv -w3`; conferido no Wazuh com captura em `eth1` (pacotes vindos da Kali + linhas de
`filterlog` que o syslog-ng entrega na TCP/514):

| Teste | Esperado | Na origem | Confirmação no Wazuh |
|---|---|---|---|
| Kali → `WAZUH:1514` | bloqueado (ATT regra 3) | timed out ✅ | **0 pacotes** da Kali chegaram ao Wazuh; 3 linhas `filterlog` `em3 block tcp → 10.0.10.10:1514` (09:44:46–48: SYN + 2 retransmissões) |
| Kali → internet (`1.1.1.1:443`) | bloqueado (ATT regra 6) | timed out ✅ | 3 linhas `em3 block tcp → 1.1.1.1:443` (09:45:09–11) |
| Kali → `DVWA:80` | permitido (ATT regra 1) | open ✅ | sem linha no `filterlog` — *pass* sem log, como projetado |
| DVWA → `WAZUH:1514` | permitido (DMZ regra 1) | — | agente `dvwa` (001) **Active**, conexão `10.0.20.10 → 10.0.10.10:1514` ESTABLISHED ✅ |

As poucas linhas por teste ficam abaixo do limiar da 87702 (18 em 45 s): os bloqueios são
processados pela 87701 (`no_log`) sem virar alerta — ver seção 2.7.7.

---

## 2.7 Suricata (IDS)

Estado final validado neste lab: **Suricata em modo IDS nas interfaces DMZ e ATT**,
rulesets ET Open + Snort GPLv2 Community, alertas em EVE JSON enviados ao Wazuh
pelo pacote syslog-ng (2.7.6). Snapshots: `suricata-ids`, `syslog-ng-ok`.

### 2.7.0 Pré-requisitos

1. **RAM do pfSense em 4 GB** (2 GB fica no limite com Suricata em 2 interfaces):
   ```powershell
   # VM desligada (Diagnostics → Halt System)
   & "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" modifyvm pfSense --memory 4096
   ```
2. **Renomear as interfaces** para os alertas ficarem legíveis:
   *Interfaces → OPT1* → Description `DMZ`; *Interfaces → OPT2* → Description `ATT`.
3. **Desligar hardware offloading** — *System → Advanced → Networking*: marcar
   **Disable hardware checksum offload**, **Disable hardware TCP segmentation offload
   (TSO)** e **Disable hardware large receive offload (LRO)**, depois **reboot**.

   > Por quê: com offloading, a NIC (virtual) remonta/calcula checksums depois que o
   > Suricata já capturou o pacote. Ele vê checksums inválidos e pacotes "gigantes"
   > e passa a descartar ou analisar errado o tráfego — perda silenciosa de detecção.

### 2.7.1 Instalar e baixar regras

1. *System → Package Manager → Available Packages* → `suricata` → **Install**.
2. *Services → Suricata → Global Settings*:
   - ✅ Install **ETOpen** Emerging Threats rules
   - ✅ Install **Snort GPLv2** Community rules
   - Update Interval: `1 DAY` · ✅ Hide Deprecated Rules Categories
3. Aba *Updates* → **Update** → conferir data/MD5 dos dois rulesets.

### 2.7.2 Home Net (o passo que mais faz diferença)

Por padrão o Suricata do pfSense monta o `HOME_NET` com **todas as redes conectadas**
— inclusive a **ATT**. Resultado: o Kali (`10.0.30.x`) conta como "casa", fica fora de
`EXTERNAL_NET` (`= !HOME_NET`) e as regras no formato `$EXTERNAL_NET → $HOME_NET`
(a maioria das ET SCAN/exploit) **não disparam**. Neste lab o primeiro scan não gerou
nenhum alerta por isso.

Correção:
1. *Firewall → Aliases → Add*: alias **`LAB_HOME`** (Network) com `10.0.10.0/24`
   (LAN) e `10.0.20.0/24` (DMZ). A ATT fica **de fora**, de propósito.
2. *Services → Suricata → Pass Lists → Add*: lista **`lab_home`**, **desmarcar todas
   as opções auto-generated** (Local Networks, WAN gateway, WAN DNS, VIPs, VPNs etc.)
   e em *Assigned Aliases* usar `LAB_HOME`.
3. Em cada interface Suricata (DMZ e ATT) → *Home Net* = **`lab_home`**.

Assim `HOME_NET = LAN + DMZ` e `EXTERNAL_NET` inclui a ATT, que é o modelo de ameaça
do lab (o atacante vem "de fora").

### 2.7.3 Interfaces (aba *Interfaces → Add*, uma para DMZ e outra para ATT)

| Opção | Valor | Porquê |
|---|---|---|
| Enable | ✅ | |
| Send Alerts to System Log | ✅ | caminho alternativo de envio ao Wazuh (syslog) |
| EVE JSON Log | ✅, output **FILE** | é o que o Wazuh vai ingerir (decoder nativo) |
| **Block Offenders** | ❌ **desligado** | modo **IDS**: só detecta, não bloqueia |
| Detect-Engine Profile | Medium | |
| Pattern Matcher | Auto | |
| Home Net | `lab_home` | ver 2.7.2 |

### 2.7.4 Categorias (cada interface → *Categories*)

ET Open: `emerging-attack_response`, `emerging-exploit`, `emerging-scan`,
`emerging-shellcode`, `emerging-sql`, `emerging-web_server`,
`emerging-web_specific_apps`. GPLv2: todas.

> `emerging-policy` **não existe** no ruleset ET Open desta versão (pacote do
> pfSense 2.9.0) — não é erro de configuração.

Depois: aba *Interfaces* → ▶ em cada uma; o status deve ficar verde.

### 2.7.5 Validação

Da Kali (`lab-att`, DHCP `10.0.30.100`):
```bash
sudo nmap -sS -Pn 10.0.20.1
```
Esperado: em *Services → Suricata → Alerts* (interface **ATT**), alertas **ET SCAN**
para portas de serviços sensíveis. Detalhes e análise no
[cenário 01](cenarios/01-nmap-recon.md).

> O Suricata no pfSense captura **antes** do filtro `pf`. Por isso a ATT gera alertas
> mesmo com o tráfego sendo bloqueado pelas regras (ainda não há regras de pass na ATT
> — seção 2.6).

> **Por que IDS e não IPS agora?** Em modo IDS você vê **tudo** que seria detectado
> sem quebrar os cenários. Depois de validar as detecções, ligar o "Block Offenders"
> vira IPS — bom para um cenário extra de "defesa ativa".

### 2.7.6 Envio do `eve.json` ao Wazuh (pacote syslog-ng)

O Suricata continua gravando o EVE em **arquivo**; o pacote oficial **syslog-ng** lê o
arquivo e envia cada linha ao Wazuh por **TCP/514**, **sem cabeçalho syslog**.

> **Por que não o syslog nativo do pfSense** (EVE Output Type = SYSLOG ou Remote
> Logging)?
> 1. O syslogd do FreeBSD **corta mensagens encaminhadas por UDP/IPv4 em 480 bytes**
>    (tamanho recomendado pela RFC 5426) — o próprio pacote do Suricata avisa. Um alerta
>    EVE tem fácil 700 bytes a mais de 1 KB → JSON cortado.
> 2. A mensagem chega com cabeçalho syslog (`Nov 4 ... pfsense suricata[pid]: {...}`),
>    e o decoder JSON nativo do Wazuh só reconhece linhas que **começam com `{`**.
>
> Testado no `wazuh-logtest` com um alerta real: só **JSON puro e inteiro** dispara a
> regra 86601; truncado em 480 bytes ou com cabeçalho cai na genérica 1002
> ([detalhes na doc do Wazuh](02-wazuh.md#35-integração-suricata--wazuh)).
>
> **Por que não o agente Wazuh no pfSense?** Não existe no repositório do pfSense;
> exige habilitar o repositório do FreeBSD no firewall, o que pode quebrar o `pkg` e
> tende a quebrar nos upgrades (fizemos três). Risco inaceitável no ativo mais crítico.

**Pré-requisito no Wazuh:** escuta TCP/514 só do pfSense — já no provisionamento
(`vagrant provision wazuh`).

**Antes:** snapshot com a VM desligada (`pre-syslog-ng`).

1. *Diagnostics → Command Prompt*: `ls -la /var/log/suricata/*/eve.json` — um por
   interface (DMZ, ATT).
2. *System → Package Manager → Available Packages* → **syslog-ng** → Install.
3. *Services → Syslog-ng → General*: ✅ Enable · **Interface Selection: Loopback** (é só
   onde o syslog-ng *recebe*; não precisamos receber nada) · resto padrão → Save.
4. *Advanced* → **Add**, três objetos (cole com as chaves e o `;` final):

   | Name | Type | Object Parameters |
   |---|---|---|
   | `suricata_eve` | Source | ver abaixo |
   | `wazuh_tcp` | Destination | ver abaixo |
   | `eve_to_wazuh` | Log | `{ source(suricata_eve); destination(wazuh_tcp); };` |

   ```
   # suricata_eve (Source) — lê os eve.json das duas interfaces, linha inteira
   {
     wildcard-file(
       base-dir("/var/log/suricata")
       filename-pattern("eve.json")
       recursive(yes)
       follow-freq(1)
       flags(no-parse)
     );
   };
   ```
   ```
   # wazuh_tcp (Destination) — TCP, só o JSON (sem cabeçalho syslog)
   {
     network(
       "10.0.10.10"
       transport("tcp")
       port(514)
       template("$MSG\n")
       template-escape(no)
     );
   };
   ```
5. *General* → **Save** (gera a config e reinicia); *Status → Services*: syslog-ng
   **Running**.
6. Conferir (*Diagnostics → Command Prompt*):
   ```sh
   grep -A10 suricata_eve /usr/local/etc/syslog-ng.conf
   sockstat -4 -c | grep 10.0.10.10        # syslog-ng -> 10.0.10.10:514 ESTABLISHED
   ```

**Resultado neste lab:** na primeira leitura o syslog-ng enviou o `eve.json` desde o
início, e os **10 alertas do cenário 01** apareceram no Wazuh como regra **86601**
(`rule.groups: suricata`), `location: 10.0.10.1`. Após reboot do pfSense a conexão TCP
volta sozinha. Snapshot: `syslog-ng-ok`.

> Firewall: tráfego originado pelo próprio pfSense é liberado por padrão — nenhuma
> regra extra para chegar ao Wazuh na LAN.

### 2.7.7 Logs do firewall (`filterlog`) ao Wazuh (syslog-ng, TCP/514)

Os bloqueios das regras com **Log** (seção 2.6) também vão ao Wazuh, pelo mesmo pacote
syslog-ng: **fonte** `/var/log/filter.log` → **TCP/514** com **cabeçalho syslog com data e
hostname** — que é o que o decoder nativo `pf` e as regras 87700–87702 exigem.

> **Por que não o Remote Logging (UDP/514) do pfSense?** Testado em 2026-11-18: as linhas
> chegam **sem hostname** — `<134>Nov 18 10:06:22 filterlog[36360]: 1,92,,…`. O Wazuh lê
> `filterlog[36360]:` como hostname e o `program_name` fica vazio → **No decoder matched**.
> A regra base 87700 exige `<program_name>filterlog</program_name>`, e `program_name` vem da
> pré-decodificação do cabeçalho — **nenhum decoder local consegue preenchê-lo**, então um
> decoder customizado não resolveria sem trocar as regras. O formato RFC 5424 também não
> decodifica. Por isso: syslog-ng montando o cabeçalho.

*Services → Syslog-ng → Advanced* — três objetos **novos** (os do `eve.json` não mudam):

| Name | Type | Object Parameters |
|---|---|---|
| `pf_filterlog` | Source | ver abaixo |
| `wazuh_tcp_fw` | Destination | ver abaixo |
| `filterlog_to_wazuh` | Log | `{ source(pf_filterlog); destination(wazuh_tcp_fw); };` |

```
# pf_filterlog (Source) — SEM flags(no-parse): o syslog-ng separa HOST/PROGRAM/PID/MSG
{
  file("/var/log/filter.log"
    follow-freq(1)
    keep-hostname(yes)
  );
};
```
```
# wazuh_tcp_fw (Destination) — template próprio: data BSD + hostname + programa[pid]
{
  network("10.0.10.10"
    transport("tcp")
    port(514)
    template("${DATE} ${HOST} ${PROGRAM}[${PID}]: ${MSG}\n")
    template-escape(no)
    persist-name("wazuh_tcp_fw")
  );
};
```
- **`persist-name` é obrigatório:** já existe outro `network("10.0.10.10" tcp 514)` (o do
  `eve.json`); sem nome próprio o syslog-ng recusa a configuração. Cada fluxo abre a **sua**
  conexão TCP (duas ESTABLISHED para `10.0.10.10:514`).
- **Use `${DATE}`, não `${BSDDATE}`:** com `${BSDDATE}` a data saiu **vazia** neste pacote
  (payload começando com espaço: `" pfSense filterlog[…]"`, 172 bytes) → No decoder matched.
  `${HOST}`, `${PROGRAM}`, `${PID}` e `${MSG}` funcionam. Lição: o `wazuh-logtest` valida o
  **formato final**, não a macro — conferir a linha real na rede (tcpdump) depois de aplicar.

**Comportamento do pacote:** ao salvar a edição de um objeto, o pacote **parou o syslog-ng e
não o religou** — foi preciso iniciar em *Status → Services*. Depois de qualquer mudança no
syslog-ng, conferir que está **Running** e que há **duas** conexões para `10.0.10.10:514`
(`sockstat -4 -c | grep 10.0.10.10`).

**Os dois fluxos na mesma TCP/514 não se confundem** (testado na mesma sessão do
`wazuh-logtest`): `eve.json` chega como JSON puro (começa com `{`) → decoder `json` → 86601;
`filterlog` chega com cabeçalho e `program_name=filterlog` → decoder `pf`. Uma linha de outro
programa no mesmo formato (ex.: `dhcpd`) → No decoder matched.

#### Validação (resultado real, 2026-11-18)

| Verificação | Resultado |
|---|---|
| Linha na TCP/514 (tcpdump) | `Nov 18 16:31:53 pfSense filterlog[36360]: 1,92,,1793966940,em1,match,block,…` ✅ |
| Rajada de bloqueios (10 conexões paralelas Wazuh → `10.0.20.1:1000-1009`) | **87702 (nível 10)** "Multiple pfSense firewall blocks events from same source" — `hostname=pfSense`, `program=filterlog`, `decoder=pf`, `location=10.0.10.1`, origem `10.0.10.10`, `action=block`, MITRE T1110, agregando os 87701 anteriores ✅ |

> ⚠️ **A 87701 nunca aparece no `alerts.json` nem no dashboard — por projeto.** Ela tem
> `<options>no_log</options>` ("we don't log firewall events, because they go to their own
> log file"), e o `logs/firewall/firewall.log` do Wazuh fica **vazio** porque o decoder `pf`
> não é do tipo firewall. Bloqueios isolados são processados e descartados em silêncio; o
> que vira alerta é a **87702** (≥ 18 bloqueios da mesma origem em 45 s). O `wazuh-logtest`
> mostra "Alert to be generated" para a 87701 porque **ignora o `no_log`**. Ver bloqueios
> individuais no SIEM exigiu um **overwrite da 87701** (nível 3, sem `no_log`) — feito em 2026-11-23, [Fase 3, seção 3.7](02-wazuh.md).

**Histórico (decidido: aceitar a rajada) — ela não aconteceu.** O `filter.log` tinha **2.545
linhas** (desde 4/11 16:45, rotação por tamanho), mas a conexão do `filterlog` recebeu só
**9.196 bytes** desde ~19:28 UTC (≈ 40 linhas, as dos testes; o histórico daria ~450 KB) e
a única 87702 do dia é a do teste (19:33:25 UTC). O `file()` do syslog-ng começou a ler
**pelo fim** do arquivo — ao contrário do `wildcard-file()` do `eve.json`, que leu desde o
início.

**Intervalos com o syslog-ng parado (2026-11-18, horário local / UTC):**

| Intervalo | Causa | Efeito |
|---|---|---|
| ~10:22–10:26 / 13:22–13:26 | destino `wazuh_tcp` (do `eve.json`) **apagado por engano** na interface e recriado igual ao original | nenhum envio (`eve.json` nem `filterlog`) nesse intervalo |
| ~16:27–16:28 / 19:27–19:28 | o *save* da edição do `wazuh_tcp_fw` **parou o serviço e não o religou**; iniciado manualmente | idem |

Nos dois casos os eventos ficam nos arquivos do pfSense e o syslog-ng retoma da posição
salva — mas **não houve tráfego nas interfaces do Suricata** desde então para provar que o
`eve.json` voltou a chegar (a conexão dele segue ESTABLISHED, com 0 bytes).

**Revalidado em 2026-11-21:** `sudo nmap -sS -Pn -p 1433,3306 10.0.20.1` da Kali (08:50
local) → **6 alertas 86601** no Wazuh (11:50:39–11:50:50 UTC, `em3`, ET SCAN MSSQL 1433 e
mySQL 3306, 3 rodadas por porta) e a conexão do `eve.json` saiu de 0 para ~37 KB. Os
bloqueios do scan (regra ATT → This Firewall, já que `10.0.20.1` é do pfSense) foram ~6,
abaixo do limiar da 87702 (18 em 45 s) — esperado não haver 87702. Depois do snapshot
`syslog-ng-filterlog` (shutdown ACPI e boot), o syslog-ng **subiu sozinho** e as duas
conexões voltaram.

Com o novo caminho validado, o **Remote Logging (UDP/514)** do pfSense foi **desligado em
2026-11-18** (redundante e não decodificável). O listener UDP/514 do Wazuh continua
configurado, sem uso.

---

## ✅ Checklist da Fase 2

- [x] VM pfSense criada com 4 NICs (NAT + lab-lan + lab-dmz + lab-att)
- [x] pfSense instalado, ISO removida
- [x] Interfaces atribuídas: WAN/em0, LAN/em1, DMZ/em2, ATT/em3
- [x] IPs: LAN 10.0.10.1, DMZ 10.0.20.1, ATT 10.0.30.1 (DHCP só na ATT, .100–.200)
- [x] Snapshot `2.7.2-limpo`
- [x] webConfigurator acessível via `https://127.0.0.1:8444`, senha trocada (salva no `.env`)
- [x] Hostname `pfsense.lab.local`; Block RFC1918/bogon desmarcados na WAN
- [x] Atualizado para a última estável (2.7.2 → 2.8.1 → **2.9.0-RELEASE**) + snapshot `ce-2.9.0`
- [x] Regras de firewall da seção 2.6 aplicadas e validadas (lado LAN) + snapshot `fw-fase4`
- [x] RAM 4 GB, interfaces renomeadas (OPT1→DMZ, OPT2→ATT), hardware offloading desligado
- [x] Suricata (IDS) em DMZ e ATT: ETOpen + GPLv2, EVE JSON, Block Offenders desligado
- [x] Home Net = `lab_home` (LAN + DMZ), ATT fora do HOME_NET
- [x] Teste: `nmap -sS -Pn 10.0.20.1` da Kali gera alertas ET SCAN na ATT ([cenário 01](cenarios/01-nmap-recon.md)) + snapshot `suricata-ids`
- [x] `eve.json` → Wazuh via pacote syslog-ng (TCP/514, JSON puro): alertas do cenário 01 no Wazuh (regra 86601) + snapshot `syslog-ng-ok`
- [x] `filterlog` → Wazuh via syslog-ng (TCP/514, cabeçalho com data e hostname): 87702 validada (seção 2.7.7)
- [x] Remote Logging UDP/514 desligado no pfSense (2026-11-18)
- [x] Revalidar o `eve.json` com tráfego da Kali depois das paradas do syslog-ng (86601, 2026-11-21)
- [x] Regra ATT DNS sem log (87702 falsa no boot da Kali) + snapshot `syslog-ng-filterlog`
- [x] Regra local para ver bloqueios individuais: overwrite da 87701 nível 3 (2026-11-23, [Fase 3, 3.7](02-wazuh.md))
- [x] Testes de firewall com a Kali e o DVWA no ar (2.6.3, 2026-11-21)
- [x] Teste contra o DVWA (`10.0.20.10`) depois de subir o Ubuntu e aplicar as regras da 2.6 ([cenário 01, seção 6](cenarios/01-nmap-recon.md#6-repetição-contra-o-dvwa-2026-11-23))

Próximo: **Fase 3 — Wazuh** (Vagrant + provisionamento all-in-one).
