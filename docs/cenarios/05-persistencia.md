# Cenário 05 — Persistência no Windows Server (Run key e Scheduled Task)

| Campo | Valor |
|---|---|
| **Data** | 2026-12-04 (execução e lacunas) · 2026-12-09 (regras, logtest e validação ao vivo) |
| **Alvo** | Windows Server 2022: `win-srv01`, LAN `10.0.10.20`, agente Wazuh `windows` (002) |
| **Sensor de host** | Sysmon 15.22 (config sysmon-modular) + Security 4688 com linha de comando; o agente lê `Security`, `Microsoft-Windows-Sysmon/Operational`, `PowerShell/Operational` e `Windows Defender/Operational` |
| **Sensor de rede** | Suricata (pfSense): sem papel aqui, porque a persistência é local na VM |
| **Ferramenta** | Atomic Red Team (atomics no commit `a0e3f9bc`, o mesmo do cenário 04): **T1547.001 #1** e **T1053.005 #2**, rodados por `guestcontrol` com a VM **isolada** (NAT desconectada) |
| **Postura** | Defender **ligado** (real-time on, sem exclusões) |

> Continuação do [cenário 04](04-atomic-red-team.md): o atacante **já está dentro** do host e agora
> quer **sobreviver a um reboot/logon**. Os dois atomics são benignos (não há payload real), então o
> Defender não bloqueia nada. Isso é bom para engenharia de detecção, porque a telemetria chega
> completa e as regras podem ser construídas e validadas sobre **eventos reais**.

---

## 0. Ambiente

- **VMs:** pfSense + Wazuh + Windows ligados; Kali e DVWA desligadas. Snapshot de retorno
  **`windows-isolado-pre-c05`** (tirado com a VM no ar, depois das melhorias do cenário 04: canal do
  Defender coletado e regras 100110/100111 no manager).
- **Atomics:** os YAMLs de `T1547.001` e `T1053.005` não estavam no staging do cenário 04. Foram baixados no
  host **do mesmo commit fixado** (`a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6`), com hashes conferidos,
  e copiados para `C:\AtomicRedTeam\atomics\` por `guestcontrol`, sem religar a NAT.
- **Contexto do `guestcontrol`:** a sessão não é interativa, então o `HKCU` do atomic é gravado em
  **`HKU\.DEFAULT`**. A detecção não depende do hive (ver técnica 1).

## 1. O pipeline de detecção em quatro camadas

O cenário cabe numa leitura em camadas. Um ataque só vira alerta útil se passar pelas quatro:

| Camada | Pergunta | Onde mora | Lacuna encontrada no c05 |
|---|---|---|---|
| **1. Gerar** | o host registra o evento? | política de auditoria do Windows, config do Sysmon | **4698** ("tarefa agendada criada") **não era gerado**: subcategoria *Other Object Access Events* desligada (`No Auditing`). Idem 4657 (auditoria de registro) e o canal `TaskScheduler/Operational` (desabilitado) |
| **2. Coletar** | o agente envia o evento ao manager? | `localfile` do `ossec.conf` | `TaskScheduler/Operational` também não é coletado. Security e Sysmon são coletados, sem perda nesta camada para o que importa |
| **3. Detectar** | alguma regra casa o evento? | ruleset do Wazuh + regras locais | a regra dedicada **60228** ("A scheduled task was created", T1053) existe, mas ancora em `eventID 4698`, que nunca chega. Ela ficava **no escuro**: correta, carregada e inútil |
| **4. Priorizar** | o alerta sai num nível que o SOC olha? | `level` da regra | a Run key **é** detectada (92302), mas em **nível 6**, e a tarefa agendada fica só em telemetria genérica (**≤ 4**). Um SOC que filtra ≥ 12 não vê nenhuma das duas |

Cada correção do cenário ataca uma camada: a auditoria do 4698 resolve a **geração** (e por tabela a
**detecção** da 60228), e as regras locais resolvem a **priorização**.

## 2. Técnica 1: Registry Run Key (T1547.001)

**Objetivo:** persistência por chave **Run**: o valor gravado em
`...\Microsoft\Windows\CurrentVersion\Run` é executado em todo logon. Teste ART **#1 "Reg Key Run"**:

```
REG ADD "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /V "Atomic Red Team" /t REG_SZ /F /D "C:\Path\AtomicRedTeam.exe"
```

Cleanup: `REG DELETE ... /V "Atomic Red Team" /f`. O Defender **não** bloqueou (valor benigno).

**O que o host capturou (2026-12-04):**

| Fonte | Evento | Conteúdo |
|---|---|---|
| Sysmon | **EID 13** (RegistryEvent, SetValue) | `TargetObject = HKU\.DEFAULT\Software\Microsoft\Windows\CurrentVersion\Run\Atomic Red Team`, `Details = C:\Path\AtomicRedTeam.exe`, `Image = reg.exe` |
| Sysmon | EID 1 | `reg.exe ADD ...` (pai `cmd.exe`) |
| Security | 4688 | `reg.exe` com a linha de comando completa |
| Security | 4657 | **ausente** (auditoria de objeto de registro desligada; o Sysmon EID 13 cobre) |

**O que o SIEM fez com isso (ruleset de estoque):** a cadeia nativa `92300 → 92302` disparou:
**92302 nível 6**, "Registry entry to be executed on next logon was modified using command line
application reg.exe". O TTP **foi detectado**, mas com **teto 6**. Na mesma janela, os únicos alertas
nível 12 (92057 base64, 91822 `Invoke-Command`) eram **artefatos do harness** (o `powershell
-EncodedCommand` do `guestcontrol` e o `Invoke-Command` do ART), não da persistência. A lacuna é de
**priorização**.

**Correção: regras locais 100112 e 100113.**

- **100112 (nível 12)**: `if_sid 92300`. Herda o casamento de `targetObject` da regra nativa de base
  (Run/RunOnce, com ou sem `WOW6432Node`). Como a 92300 casa a partir de `SOFTWARE\...`, a 100112 vale
  para **qualquer hive**: `HKCU` (`HKU\<SID>`), `HKU\.DEFAULT`, `HKLM`. Eleva **toda** escrita em
  Run/RunOnce de 6 para 12.
- **100113 (nível 14)**: mesmo gatilho e o **discriminador** no `Details` (o que vai executar no logon):
  pcre2 `(?i)\\(AppData|Temp|Downloads)\\`. Um executável de persistência em pasta **gravável pelo
  usuário** é um padrão clássico de malware, e software legítimo costuma ficar em
  `Program Files`/`System32`. É o indicador de **alta confiança**. O padrão exige a barra dos dois
  lados, então `C:\Tools\TempMon.exe` **não** casa.

**Detalhe de engenharia: precedência de irmãs na 100113.** A primeira versão fazia a 100113 **filha**
da 100112. O logtest mostrou o furo. Sob a 92300 há duas irmãs nativas de **nível 12**: **92301**
(Details `.lnk/.vbs/.vba`) e **92303** (Details com VNC). O Wazuh testa primeiro a irmã de nível maior
e, **no empate, a carregada antes**, que é a nativa (o ruleset carrega antes das regras locais). Com isso:

| Details | 100113 filha da 100112 (1ª versão) | 100113 irmã, `if_sid 92300` (final) |
|---|---|---|
| `...\AppData\Roaming\evil.vbs` | **92301 / 12**: a 100112 perde o empate e a 100113 nunca roda | **100113 / 14** |
| `C:\Windows\Temp\tvnserver.exe` | **92303 / 12** | **100113 / 14** |

Na versão final a 100113 é **irmã** da 100112 (`if_sid 92300`). Com nível 14 ela é testada **antes**
de todas as irmãs de nível 12. É o mesmo princípio já registrado para a 100103 (MpCmdRun, em [02-wazuh.md](../02-wazuh.md)):
quem é mais específico e mais grave precisa ganhar a ordem de avaliação, não depender de um empate.

**Custo conhecido:** software legítimo também grava Run keys (atualizadores, agentes). A 100112 em
nível 12 aceita esse ruído de propósito, porque Run key é rara num servidor. A 100113 separa o caso
grave.

## 3. Técnica 2: Scheduled Task (T1053.005)

**Objetivo:** persistência/execução por **tarefa agendada**. Teste ART **#2 "Scheduled task Local"**:

```
SCHTASKS /Create /SC ONCE /TN spawn /TR C:\windows\system32\cmd.exe /ST 20:10
```

Cleanup: `SCHTASKS /Delete /TN spawn /F`. O Defender **não** bloqueou.

**O que o host capturou (2026-12-04):**

| Fonte | Evento | Conteúdo |
|---|---|---|
| Sysmon | **EID 1** | `schtasks.exe /Create /SC ONCE /TN spawn /TR ...cmd.exe` (pai `cmd.exe`) |
| Security | **4688** | `schtasks.exe` com a linha de comando completa |
| Sysmon | EID 7 | `schtasks.exe` carregou `taskschd.dll` |
| Security | **4698** | **AUSENTE**: *Other Object Access Events* = `No Auditing` |
| TaskScheduler/Operational | 106 | **ausente**: canal desabilitado **e** não coletado |

**O que o SIEM fez com isso:** 67027/3 (4688), **92154 nível 4** (taskschd.dll), 92032/3, 92052/4,
92004/4. Nenhum alerta **de tarefa agendada**. O Wazuh **tem** a regra certa, a **60228** (nível 4,
MITRE T1053), mas ela é `if_sid 60103` + `eventID ^4698$`, e o 4698 não existia. A 60228 estava **no
escuro**. O segundo caminho (canal TaskScheduler, EID 106) também estava morto. Sobrou só telemetria
genérica de processo, com teto 4.

**Correção em dois níveis:**

1. **Geração: ligar a auditoria do 4698.** `provision/windows/logging.ps1` passa a aplicar
   `auditpol /set /subcategory:"{0CCE9227-69AE-11D9-BED3-505054503030}" /success:enable`
   (*Other Object Access Events*, por GUID para não depender do idioma, idempotente). Com isso o
   Windows gera **4698** (e 4699–4702: tarefa apagada/habilitada/desabilitada/alterada) e a **60228
   acorda**. Ela continua em nível 4, mas agora existe e carrega o nome da tarefa (`taskName`).
2. **Detecção comportamental, independente da auditoria:**
   - **100114 (nível 12)**: `if_group sysmon_event1` + `image` terminando em `\schtasks.exe` +
     `commandLine` com `/create` (Sysmon EID 1).
   - **100115 (nível 12)**: `if_sid 67027` (Security 4688) + `commandLine` com `schtasks` **e**
     `/create` (lookaheads, case-insensitive).

   As duas exigem **criação**: `/query`, `/delete` (inclusive o cleanup do atomic) e `/change` não
   casam. Ficam em fontes independentes (Sysmon e Security), então uma sobrevive se a outra cair.
   Pegam a tarefa mesmo que alguém desligue a auditoria do 4698 de novo.

**Custo conhecido:** `schtasks /create` também é usado por instaladores e GPO. Num servidor de lab é
raro. Em produção, o próximo passo seria uma exceção por pai/conta conhecidos. A 100115 casa qualquer
processo cuja linha de comando tenha `schtasks` e `/create`, então `cmd /c schtasks /create ...` gera
**dois** alertas (o 4688 do `cmd` pai e o do `schtasks`). É ruído aceitável e ajuda a ver a cadeia.

## 4. Validação

### 4.1 Logtest (2026-12-09)

Neste build (4.14.9), o `wazuh-logtest` **não** aciona o decoder `windows_eventchannel`, nem com
`-l EventChannel` e o formato que o agente envia: o evento cai no decoder `json`. Para testar antes do
deploy foi usado um **shim** temporário, instalado e removido do manager sem restart:

- **entrada** = o objeto `data.win` dos **alertas reais de 2026-12-04**, que é a saída do decoder
  nativo, com barras já duplicadas. As variantes sintéticas são derivadas desses eventos;
- **âncoras** = **cópias** das regras nativas extraídas do ruleset do manager (60000 → 60004 → 61600 →
  61603/61615 → 92300 e irmãs 92301/92302/92303, 92032, 60103 → 67027/60228), só com id/grupo
  reescritos. É preciso remover o `<category>ossec</category>` da cópia da 60000, porque essa categoria
  é posta pelo decoder nativo e o `json` não a põe;
- **regras 1001xx** = **extraídas do arquivo de produção**, sem redigitar.

18 casos, todos conforme o esperado: os positivos da tabela abaixo, mais os negativos (chave fora de
Run → nada; `schtasks /query` e `/delete`, em EID 1 e em 4688 → só 92032/67027; o EID 1 do `cmd` pai →
nada). Sintaxe de produção: `wazuh-analysisd -t` com o arquivo candidato → exit 0, 0 WARNING (controle
com âncora inexistente → 4 WARNING, prova de que o candidato foi carregado).

### 4.2 Ao vivo (2026-12-09)

Windows restaurado do `windows-isolado-pre-c05` (NAT **off** o tempo todo), regras deployadas pelo
`detections.sh` e auditoria do 4698 aplicada ao vivo por `guestcontrol`. Cada comando do atomic foi
rodado **com o texto idêntico ao do ART** a partir de um `.cmd` no guest (sem PowerShell no meio, o que
eliminou os confundidores 92057/91822 de 2026-12-04). Houve base limpa antes de cada ataque e
cleanup depois.

| Ataque | Base (`alerts.json`) | Disparou | Evento |
|---|---|---|---|
| **T1547.001 #1** (padrão, `C:\Path\AtomicRedTeam.exe`) | L842, 19:33:41Z | **100112 / 12** | Sysmon EID 13 (`HKU\.DEFAULT\...\Run\Atomic Red Team`) |
| **T1547.001 variante** (Details `C:\Users\vagrant\AppData\...\Local\Temp\AtomicRedTeam.exe`) | L923, 19:35:28Z | **100113 / 14** (alerta único) | Sysmon EID 13 |
| **T1053.005 #2** (`SCHTASKS /Create ... /TN spawn`) | L986, 19:37:24Z | **100114 / 12** | Sysmon EID 1 |
| | | **100115 / 12** | Security 4688 |
| | | **60228 / 4** (nativa, `taskName \spawn`) | Security **4698** |
| Cleanups (`REG DELETE`, `SCHTASKS /Delete`, `/query`) | L1011 | nenhum 1001xx: só 92032/3, 67027/3 | sem FP |

No balanço da sessão inteira houve **exatamente um** alerta de cada (100112, 100113, 100114, 100115,
60228) e nenhum 1001xx fora dos ataques. No guest, `wevtutil` confirma o **4698** (criação) e o
**4699** (remoção no cleanup). O 4699 não vira alerta.

### 4.3 Antes × depois

| | Antes (2026-12-04) | Depois (2026-12-09) |
|---|---|---|
| **Run key**, Details comum | **92302 / 6** | **100112 / 12** |
| **Run key**, Details em AppData/Temp/Downloads | 92302 / 6 | **100113 / 14** |
| **Tarefa agendada**: alerta dedicado | nenhum (teto genérico 92154 / 4) | **100114 / 12** (Sysmon) + **100115 / 12** (4688) |
| **4698** no host | **não gerado** (auditoria off) | gerado |
| **60228** (nativa, T1053) | no escuro | **dispara, nível 4** |
| Visível para um SOC que filtra ≥ 12? | **não** (nenhuma das duas) | **sim** (as duas) |

## 5. Observação: FP nativo 92041 no `REG ADD`

Nas três execuções da Run key (2026-12-04 e 2026-12-09) disparou também a **92041 nível 10**, "Value
added to registry key has Base64-like pattern" (T1027/T1112), no Sysmon EID 1 do `reg.exe`. O valor
gravado era `C:\Path\AtomicRedTeam.exe`, sem nada de base64. A causa está na regex:

```
(?i)add.+\/d\s+(")?(?:[A-Za-z\d+\/]{4})*(?:[A-Za-z\d+\/]{3}=|[A-Za-z\d+\/]{2}==)?
```

O bloco "base64" é `(...){4}*` (zero ou mais) seguido de um final **opcional**, e nada é ancorado. A
parte base64 pode casar **vazia**, então a regra casa **qualquer** `reg add ... /d <valor>`. É um
**falso positivo estrutural** do ruleset de estoque, em nível 10, e polui exatamente a janela de um
ataque de persistência.

**Roadmap (não implementado):** exceção local filha da 92041, nível 0 ou 3, que exija base64 de
verdade, por exemplo um bloco contínuo `[A-Za-z0-9+/]{20,}={0,2}` no valor do `/d`. Precisa de testes
contra valores base64 reais para não cegar o T1027.

## Lacunas e lições

**Achado central: persistência benigna não é bloqueada, e por isso a telemetria vem completa, mas o
TTP gerava só alerta baixo/médio.** Diferente do cenário 04, aqui o Defender não interfere: os dois
atomics rodam até o fim e o Sysmon/Security registram tudo. O problema estava **depois** da coleta:

- **Run key (camada 4, priorizar):** detectada pela regra certa (92302), mas em **nível 6**.
  **Corrigido:** 100112 (12) e 100113 (14, pasta gravável pelo usuário).
- **Tarefa agendada (camada 1, gerar → camada 3, detectar):** o **4698 não era gerado**, então a regra
  dedicada **60228 estava no escuro**. É a lacuna mais traiçoeira: a regra existe, passa no `analysisd
  -t` e aparece no ruleset, mas nunca dispara. **Corrigido:** auditoria ligada no `logging.ps1` (a 60228
  acorda) **e** 100114/100115 comportamentais em nível 12, independentes da auditoria.
- **Lacunas abertas (registradas, não corrigidas):** 4657 (auditoria de registro) continua desligado,
  porque o Sysmon EID 13 cobre. O canal `TaskScheduler/Operational` continua desabilitado e não
  coletado, porque o 4698 + 100114/100115 cobrem. O FP nativo **92041** está no roadmap (seção 5).

**Lições de método:**
- **Regra que existe ≠ regra que dispara.** Para cada regra nativa importante, verificar se o evento
  que ela espera é **gerado** (auditoria) e **coletado** (canal). A 60228 é o exemplo de manual.
- **Ordem das irmãs decide o nível.** No Wazuh, a irmã de nível maior é testada antes e, no empate,
  ganha a carregada antes (a nativa). Uma regra local "mais grave" pendurada como filha de outra regra
  local pode nunca rodar. Só um teste com as irmãs nativas concorrentes no lugar mostrou isso.
- **Logtest fiel exige o evento fiel.** Sem o decoder nativo no logtest, a melhor aproximação foi
  alimentar o shim com a **saída real do decoder** (os alertas de 2026-12-04) e com **cópias** das
  âncoras nativas. A validação que fecha a questão continua sendo a **ao vivo**.
- **O harness contamina a janela.** Em 2026-12-04, os únicos alertas nível 12 vinham do `powershell
  -EncodedCommand`/`Invoke-Command` do harness. Rodar o comando do atomic direto (`.cmd` com o texto
  idêntico) limpou a janela. Cuidado com aspas pelo `guestcontrol`: o argumento chega embrulhado e as
  aspas internas viram `\"` literais, por isso o comando vai num `.cmd`.

**Não validado ao vivo (coberto só no logtest):** a 100115 no 4688 do `cmd` pai (`cmd /c schtasks
/create`); a 100113 contra as nativas 92301/92303 (Details `.vbs`/VNC); a Run key num `HKU\<SID>` de
sessão interativa (o `guestcontrol` grava em `HKU\.DEFAULT`).

**Fio condutor com os cenários 01–04:** a detecção raramente falha por completo. O que falha é
**qual** regra pega, **em que nível**, ou se o evento **sequer existe**. No c04, a lacuna estava na
**coleta** (canal do Defender). No c05, ela está na **geração** (auditoria do 4698) e na
**priorização** (níveis 4–6).

## Reproduzir

**Pré-requisitos:** Wazuh + Windows no ar (pfSense opcional: agente e manager estão na mesma LAN);
Kali/DVWA fora. Snapshot de retorno `windows-isolado-pre-c05` (Defender on, NAT off, agente 002
Active). Acesso à VM windows por `VBoxManage guestcontrol` (usuário `vagrant`, senha do `.env` do host
passada por `--passwordfile`, nunca na linha de comando nem em log). A VM fica **isolada** o tempo
todo, e `.\scripts\lab-nat.ps1 -Vm windows -State status` deve mostrar `cabo off`.

**1. Deploy das regras (manager):** `vagrant provision wazuh --provision-with detections-files,detections`.
O `detections.sh` compara, roda `wazuh-analysisd -t` e só reinicia se mudou. Conferir 100112–100115 em
`/var/ossec/etc/rules/home-lab-soc_rules.xml`.

**2. Auditoria do 4698 (host):** num `vagrant provision windows --provision-with files,logging` (exige
a NAT ligada só durante o provisionamento) o `logging.ps1` já aplica. Com a VM isolada, aplique ao vivo
pelo `guestcontrol`, por `cmd /c` (direto, o `auditpol` recusa o argumento com chaves):
`cmd /c auditpol /set /subcategory:{0CCE9227-69AE-11D9-BED3-505054503030} /success:enable`. Conferir com
`auditpol /get /subcategory:{0CCE9227-...}` → `Other Object Access Events  Success`.

**3. Executar** (marque a base limpa antes de cada um, com a contagem do `alerts.json` + horário UTC,
e rode o cleanup depois). Coloque cada comando num `.cmd` copiado por `guestcontrol copyto` e execute
`cmd /c C:\caminho\x.cmd`:
- **T1547.001 #1:** `REG ADD "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /V "Atomic Red Team" /t REG_SZ /F /D "C:\Path\AtomicRedTeam.exe"`
  · cleanup `REG DELETE "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /V "Atomic Red Team" /f`.
- **Variante AppData/Temp:** o mesmo `REG ADD` com `/D "%APPDATA%\..\Local\Temp\AtomicRedTeam.exe"` · mesmo cleanup.
- **T1053.005 #2:** `SCHTASKS /Create /SC ONCE /TN spawn /TR C:\windows\system32\cmd.exe /ST 20:10`
  · cleanup `SCHTASKS /Delete /TN spawn /F`.

(Alternativa: `Invoke-AtomicTest T1547.001 -TestNumbers 1` / `T1053.005 -TestNumbers 2`, com
`-Cleanup` depois. Funciona, mas o wrapper PowerShell gera alertas do harness (92057/91822) na mesma
janela.)

**4. Onde conferir no Wazuh:** dashboard (Threat Hunting) ou, no manager,
`sudo tail -n +<linha-da-base> /var/ossec/logs/alerts/alerts.json | jq '{id:.rule.id, lvl:.rule.level, desc:.rule.description}'`.
Esperado:
- **T1547.001 #1** → **100112 nível 12** (Sysmon EID 13). Também aparece a 92041/10, que é FP nativo (seção 5).
- **Variante** → **100113 nível 14**.
- **T1053.005 #2** → **100114 nível 12** (EID 1) + **100115 nível 12** (4688) + **60228 nível 4**
  (4698). Se a 60228 não aparecer, a auditoria *Other Object Access Events* está desligada (passo 2).
- Cleanups → nenhum 1001xx.
