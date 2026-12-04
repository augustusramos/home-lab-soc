# Cenário 04 — Atomic Red Team no Windows Server (Sysmon)

| Campo | Valor |
|---|---|
| **Data** | 2026-12-01 |
| **Alvo** | Windows Server 2022 — `win-srv01`, LAN `10.0.10.20`, agente Wazuh `windows` (002) |
| **Sensor de host** | Sysmon 15.22 (config sysmon-modular) + PowerShell ScriptBlock/Operational + 4688; agente Wazuh lê `Microsoft-Windows-Sysmon/Operational` e `Microsoft-Windows-PowerShell/Operational` |
| **Sensor de rede** | Suricata (pfSense) — sem papel aqui: os ataques são locais na VM, não cruzam o pfSense |
| **Ferramenta** | Atomic Red Team (`Invoke-AtomicRedTeam` 2.3.0, atomics no commit `a0e3f9bc`), rodado por `guestcontrol` com a VM **isolada** (NAT desconectada) |
| **Postura** | Defender **ligado** (real-time on, sem exclusões) durante toda a primeira rodada |

> Diferente dos cenários 01–03, aqui o atacante **já está dentro** do host (execução pós-acesso).
> O foco é a telemetria de **endpoint** (Sysmon + PowerShell), não a rede. A Kali não participa.
> O Atomic Red Team foi instalado por cópia via `guestcontrol` (sem religar a NAT): módulo da
> PowerShell Gallery (versão fixada) + só os 3 YAMLs de técnica (commit fixado), hashes conferidos.

---

## 0. Ambiente e instalação

- **VMs:** pfSense + Wazuh + Windows ligados; Kali e DVWA fora. Snapshot de retorno
  **`windows-isolado-pre-c04`** (tirado com a VM no ar, antes de qualquer teste).
- **Saúde do Wazuh:** manager/indexer/dashboard/filebeat `active`, cluster `green`, dashboard HTTP 200,
  `wazuh-db` real. Agente 002 **Active** ~61 s após o boot.
- **Instalação do ART (isolada):** staging no host (`Invoke-AtomicRedTeam` 2.3.0, `powershell-yaml`
  0.4.12, `AtomicTestHarnesses` 1.12.0.0; YAMLs de `T1059.001`, `T1218.005`, `T1003.001` do commit
  `a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6`) → copiado para `C:\AtomicRedTeam\` na VM.
- **Lacuna de cobertura conhecida → CORRIGIDA (ver técnica 3):** na 1ª rodada o agente **não**
  coletava `Microsoft-Windows-Windows Defender/Operational`. Se o Defender bloqueava um atomic, os
  eventos 1116/1117 (detecção/bloqueio) **não chegavam ao SIEM** — só sobrava o que o Sysmon tinha
  registrado antes do bloqueio. **Fechada na 2ª rodada:** canal adicionado ao agente e reprodutível
  em `provision/windows/wazuh-agent.ps1`; o antes/depois (1116/1117 → regras 62123/62124) está na
  técnica 3.

## 1. Técnica 1 — Execução via PowerShell (T1059.001), calibração

**Objetivo:** provar o caminho ponta a ponta (ART → Sysmon → agente → Wazuh) antes das técnicas de
impacto. Teste **#15** "ATHPowerShellCommandLineParameter -EncodedCommand parameter variations"
(`AtomicTestHarnesses`), que executa um `powershell.exe -EncodedCommand <base64>` benigno
(`Write-Host <guid>`).

**Resultado:** caminho confirmado — chegaram eventos Sysmon EID 1/7/11/13 e PowerShell 4103/4104, e
um alerta de severidade alta. Mas a regra que disparou **não** foi a prevista:

| Previsto (teste manual da Fase 4) | O que disparou (ART) |
|---|---|
| **92057** nível 12 — "Powershell.exe spawned a powershell process which executed a base64 encoded command" | **92071** nível 12 — "A powershell process created by **WMI** executed a base64 encoded command" |

- A 92071 mapeia **T1047 (WMI) + T1059.001 (PowerShell)**; `parentImage = WmiPrvSE.exe`,
  `image = powershell.exe -NoProfile -E <base64>`.
- **Por quê:** o `AtomicTestHarnesses` não faz `powershell.exe` chamar `powershell.exe` direto — ele
  lança o comando codificado **via WMI** (`Win32_Process.Create`) para controlar a linha de comando.
  O par pai→filho vira `WmiPrvSE.exe → powershell.exe -enc`, que casa a **92071** (variante WMI), não
  a **92057** (variante powershell→powershell) que o teste manual acionou.
- Também na mesma rajada: **91809** nível 10 ("base64 decoding method", ×2), 91837, 91808, e os 67027
  (4688) dos processos.

**Lição (mesma família dos cenários 01–03):** a detecção não falhou — pegou em nível 12. O que mudou
foi **qual** regra pegou, por causa de *como* a ferramenta spawna o processo. Ao caçar execução
codificada, não ancorar só na 92057: a 92071 (WMI) é o mesmo comportamento por outro caminho de
processo, e some da busca se o filtro for só por 92057.

## 2. Técnica 2 — Mshta (T1218.005)

**Objetivo:** detectar *proxy execution* por um LOLBin **assinado** — `mshta.exe` (utilitário Microsoft
para HTML Applications) usado para lançar um shell. Teste ART **#10 "Mshta used to Execute
PowerShell"**: um `.hta`/VBScript chama `Wscript.Shell.Run "powershell.exe ..."`, criando o par
**`mshta.exe` → `powershell.exe`**.

**O ataque (duas formas, mesma técnica):**
- Pelo `Invoke-AtomicTest T1218.005 -TestNumbers 10`: o **AMSI bloqueou o próprio wrapper PowerShell
  do harness** (que carrega a string `mshta ... Run powershell`) ANTES de o `mshta.exe` nascer. Não
  houve `mshta → powershell`; só sobrou o bloqueio do Defender (mesmo mecanismo da técnica 3). É a
  mesma família da técnica 1: o ART envelopa o comando em `powershell & { ... }`, e isso dispara o
  AMSI pelo **texto**, não pela ação.
- Direto, fiel ao T1218.005 (como um atacante faria): `cmd → mshta.exe <hta local benigno> →
  powershell.exe` (payload `Write-Host`, sem rede, sem evasão). Aí o par pai→filho materializou e o
  Defender **não** bloqueou (payload benigno).

**Observação — LOLBin assinado alerta baixo:** `mshta.exe` é binário Microsoft **assinado e
legítimo**. A telemetria de estoque trata sua execução como baixa severidade: ao vivo, em torno do
`mshta`, o ruleset padrão só produziu **nível 3–4** — **92052** ("Windows command prompt started by
an abnormal process", nível 4) e **92032** ("Suspicious Windows cmd shell execution", nível 3). É
contexto, não alerta de ataque; quem caça só severidade alta não vê. O sinal malicioso não é o
binário (assinado), é a **relação pai→filho** `mshta.exe → powershell.exe`, que quase nunca é benigna.

**Detecção — regra local 100110 (nível 12):** eleva exatamente esse par.

| Previsto (ruleset de estoque) | O que disparou (ao vivo, regra local) |
|---|---|
| ruído baixo do LOLBin assinado: 92052 (nível 4), 92032 (nível 3) | **100110 nível 12** — `parentImage = mshta.exe`, `image = powershell.exe`, MITRE **T1218.005** |

- A 100110 ancora em `sysmon_event1` (Sysmon EID 1) e casa `parentImage` terminando em `\mshta.exe`
  **e** `image` em `powershell|pwsh|cmd` (pcre2 case-insensitive). Cobre também `mshta → cmd`.
- **Validada ao vivo (2026-12-04):** disparou **nível 12** no evento real `mshta.exe →
  powershell.exe` (Sysmon EID 1). No logtest deste build (4.14.9) a cadeia nativa de Windows não é
  exercitada — o evento é decodificado como `json`, não `windows_eventchannel`, e a regra base 60000
  (`decoded_as windows_eventchannel`) não casa — por isso a validação que vale aqui é a **ao vivo**.

**Lição:** o antivírus/ASR não é o detector aqui — o mshta assinado passa "baixo". A detecção vem da
**relação de processos** (pai LOLBin → filho interpretador), não da reputação do binário.

## 3. Técnica 3 — Dump de LSASS via comsvcs.dll (T1003.001)

**Objetivo:** roubo de credenciais por dump da memória do LSASS via LOLBin —
`rundll32.exe comsvcs.dll, MiniDump <pid do lsass> <arquivo> full`. Teste ART **#2 "Dump LSASS.exe
Memory using comsvcs.dll"**, com o **Defender ligado** (sem exclusão de `C:\`).

**O ataque:** `Invoke-AtomicTest T1003.001 -TestNumbers 2`. O **Defender bloqueou via AMSI** antes de
o `rundll32` criar processo — detecção `HackTool:PowerShell/LsassDumper.A!amsi` /
`Trojan:Win32/RundllLolBin.AF`, ação **Remove**; o arquivo `lsass-comsvcs.dmp` **não** foi criado. A
*prevenção* funcionou.

**Achado principal — o SIEM era CEGO ao bloqueio.** O agente **não** coletava o canal
`Microsoft-Windows-Windows Defender/Operational`. Então os eventos **1116 (detecção) e 1117
(ação/bloqueio) do Defender não chegavam ao SIEM**. Na 1ª rodada, caçar o bloqueio no Wazuh deu
**zero**: `alertas_canal_defender = 0`, nenhum 1116/1117, canal ausente. Só restava a telemetria
genérica de Sysmon/PowerShell (nível máximo 12 por regras genéricas de base64 / `Invoke-command`,
parte artefato do harness) e **nenhuma regra específica de credential dumping**. Um analista olhando
só o SIEM concluiria "nada aconteceu" — quando um dump de LSASS foi **tentado E bloqueado**.

**Correção — coletar o canal do Defender.** Adicionado ao agente (`ossec.conf`, bloco `localfile`
marcado `home-lab-soc: Windows Defender`, `log_format eventchannel`) e tornado reprodutível em
`provision/windows/wazuh-agent.ps1`. Leitura confirmada em `ossec.log`:
`(1951): Analyzing event log: 'Microsoft-Windows-Windows Defender/Operational'`.

**Antes × depois (mesmo ataque, mesmo bloqueio no endpoint):**

| | 1ª rodada (sem o canal) | 2ª rodada (com o canal) |
|---|---|---|
| Canal Defender no SIEM | ausente | presente, lido |
| EventID **1116** (detecção) | **0** | **1 → regra 62123, nível 12** |
| EventID **1117** (ação/Remove) | 0 | 1 → regra 62124, nível 3 |
| Bloqueio visível no SIEM? | **NÃO** | **SIM** |
| threatName no SIEM | — | `Trojan:Win32/RundllLolBin.AF` |

**Detecção comportamental — regra local 100111 (nível 12):** pega a *tentativa* pela linha de comando,
**independente do Defender**. Ancorada na **67027 (Security 4688, auditoria de criação de processo
com `commandLine`, ligada em `provision/windows/logging.ps1`)** — e não no Sysmon — porque foi o 4688
que capturou a cmdline real: como o AMSI matou o scriptblock antes de o `rundll32` executar, **não
houve Sysmon EID 1 do rundll32 nem Sysmon EID 10 de acesso ao lsass**. Exige `comsvcs` **e**
`MiniDump` juntos (assinatura do método, pcre2 case-insensitive), o que não casa um `rundll32`
benigno nem o próprio cleanup (`Remove-Item ...lsass-comsvcs.dmp`). EID 10 (GrantedAccess a
`lsass.exe`) fica como extensão para quando o ataque **não** for bloqueado e o Sysmon registrar o
acesso.

**Validação ao vivo (2026-12-04):** com regras e canal no ar, dispararam **juntos** na mesma execução:

| Regra | Nível | Evento | Significado |
|---|---|---|---|
| **100111** | 12 | 4688 | tentativa de dump do LSASS via `comsvcs!MiniDump` (T1003.001) |
| **62123** | 12 | 1116 | Defender **detectou** (o bloqueio, agora visível no SIEM) |
| 62124 | 3 | 1117 | Defender **removeu** (ação) |

**Lição:** *prevenção* (o Defender bloqueia) e *detecção/visibilidade* (o SOC vê a tentativa **e** o
bloqueio) são coisas diferentes. O bloqueio real não valia nada para o SOC enquanto o canal não era
coletado; e a regra comportamental **100111** pega a tentativa mesmo que amanhã o Defender esteja
desligado ou com exclusão. As duas camadas se complementam — a 100111 (o que o atacante *tentou*) e
a 62123/62124 (o que o endpoint *fez a respeito*).

## Lacunas e lições

**Tema recorrente (as três técnicas): o sinal chega *diferente* do esperado.**
- **T1 (PowerShell):** esperávamos a 92057 (powershell→powershell base64); disparou a **92071**
  (base64 via **WMI**), porque o `AtomicTestHarnesses` lança o comando por `Win32_Process.Create`.
  Mesmo comportamento, outra regra — some da busca se o filtro for só 92057.
- **T2 (mshta):** `mshta.exe` é LOLBin **assinado** → a telemetria de estoque alerta **baixo**
  (92052 nível 4, 92032 nível 3). O sinal não é o binário, é a **relação pai→filho**
  `mshta → powershell`.
- **T3 (LSASS/comsvcs):** o Defender **bloqueou** (prevenção), mas o SIEM era **cego ao bloqueio**
  (canal não coletado). **Prevenção ≠ visibilidade.**

**Lacuna do canal do Defender — CORRIGIDA.** O agente não coletava
`Microsoft-Windows-Windows Defender/Operational`, então 1116/1117 não chegavam ao SIEM. Fechada na
2ª rodada: canal no `ossec.conf`, reprodutível em `provision/windows/wazuh-agent.ps1`; o antes/depois
está na técnica 3 (1116/1117 → regras **62123 nível 12** / **62124 nível 3**).

**Regras locais adicionadas:**

| Regra | Nível | Técnica | O que pega |
|---|---|---|---|
| **100110** | 12 | T1218.005 | `parentImage = mshta.exe` → `image = powershell\|pwsh\|cmd` (Sysmon EID 1) |
| **100111** | 12 | T1003.001 | `commandLine` com `comsvcs` **e** `MiniDump` (Security 4688) |

Ambas validadas **ao vivo** (2026-12-04), não só no logtest: neste build (4.14.9) o logtest decodifica
o eventchannel como `json` e não exercita a cadeia nativa de Windows (`decoded_as
windows_eventchannel`), então a validação que vale é a ao vivo. A **100111 ancora na 4688** (e não no
Sysmon) porque o AMSI matou o scriptblock antes de o `rundll32` criar processo — sem Sysmon EID 1 do
rundll32 nem EID 10 de acesso ao lsass.

**Fio condutor com os cenários 01–03:** a detecção raramente "falha" de todo; o que muda é **qual**
regra pega e **em que nível** — e, quando o ataque é prevenido (ou servido, como a SQLi do cenário 03),
o registro certo pode simplesmente não estar sendo coletado. Caçar por **comportamento** (relação de
processos, linha de comando) e garantir a **coleta do canal certo** importa tanto quanto a assinatura.

## Reproduzir

**Pré-requisitos:** pfSense + Wazuh + Windows no ar; Kali/DVWA fora. Snapshot de retorno
`windows-isolado-pre-c04` (Defender on, NAT off, agente 002 Active). Acesso à VM windows por
`VBoxManage guestcontrol` (usuário `vagrant`, senha forte do `.env` do host passada por
`--passwordfile`, nunca na linha de comando). A VM fica **isolada** o tempo todo —
`.\scripts\lab-nat.ps1 -Vm windows -State status` deve mostrar `cabo off`.

**1. Instalar o ART (isolado, sem religar a NAT):** staging no host (`Invoke-AtomicRedTeam` 2.3.0,
`powershell-yaml` 0.4.12, `AtomicTestHarnesses` 1.12.0.0; YAMLs de `T1059.001`, `T1218.005`,
`T1003.001` do commit `a0e3f9bc...`, hashes conferidos) → copiar para `C:\AtomicRedTeam\` na VM por
`guestcontrol`. Os módulos ficam em `C:\AtomicRedTeam\modules`; inclua no path antes de importar:
`$env:PSModulePath = 'C:\AtomicRedTeam\modules;' + $env:PSModulePath; Import-Module Invoke-AtomicRedTeam`.

**2. Deploy das detecções e do canal do Defender:**
- Regras (manager): `vagrant provision wazuh --provision-with detections-files,detections` — roda o
  `detections.sh` (compara, `wazuh-analysisd -t`, reinicia só se mudou).
- Canal do Defender (agente): `provision/windows/wazuh-agent.ps1` adiciona o `localfile`
  `Microsoft-Windows-Windows Defender/Operational`. Num `vagrant up` limpo já nasce coletando;
  conferir em `ossec.log`: `(1951): Analyzing event log: '...Windows Defender/Operational'`.

**3. Executar cada técnica** (marque a base limpa — contagem do `alerts.json` + horário — antes;
rode `-Cleanup` depois):
- **T1** — `Invoke-AtomicTest T1059.001 -TestNumbers 15` → esperar **92071** (nível 12) + 91809/91837/67027.
- **T2** — `mshta → powershell`. O `Invoke-AtomicTest T1218.005 -TestNumbers 10` é **auto-bloqueado
  pelo AMSI** (wrapper do harness); para exercitar a 100110, rode o mshta **direto** e sem evasão:
  `cmd /c start "" mshta.exe <hta local benigno>` com payload `Write-Host`.
- **T3** — `Invoke-AtomicTest T1003.001 -TestNumbers 2` (o Defender bloqueia; o dump não é criado).

**4. Onde conferir no Wazuh:** dashboard (Threat Hunting) ou, no manager,
`sudo tail -n +<linha-da-base> /var/ossec/logs/alerts/alerts.json | jq '{id:.rule.id, lvl:.rule.level, desc:.rule.description}'`.
Esperado:
- **T2** → **100110 nível 12** (`parentImage=mshta.exe`, `image=powershell.exe`).
- **T3** → **100111 nível 12** (4688, cmdline comsvcs+MiniDump) **+ 62123 nível 12** / **62124 nível 3**
  (bloqueio do Defender, EventID 1116/1117). Se a 62123/62124 não aparecer, o canal do Defender não
  está sendo coletado (ver "Lacunas e lições").
