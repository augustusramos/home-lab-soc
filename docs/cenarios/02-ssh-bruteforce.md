# Cenário 02 — Força bruta SSH (Hydra)

| Campo | Valor |
|---|---|
| **Data** | 2026-11-27 |
| **MITRE ATT&CK** | [TA0006 Credential Access](https://attack.mitre.org/tactics/TA0006/) · [T1110.001 Password Guessing](https://attack.mitre.org/techniques/T1110/001/) · [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) |
| **Atacante** | Kali — `10.0.30.100` (rede ATT, `lab-att`, DHCP) |
| **Alvo** | DVWA — `10.0.20.10:22` (DMZ), usuário `suporte` |
| **Ferramenta** | `hydra` (SSH), wordlist de 12 senhas com a correta no fim |
| **Sensor de host** | agente Wazuh `dvwa` (001) lendo `/var/log/auth.log` |
| **Sensor de rede** | Suricata (pfSense), interfaces ATT/DMZ |
| **Resultado** | ✅ Ataque teve sucesso · ✅ força bruta detectada (`suporte`→5763, `admin`→5712) · ⚠️ **login de sucesso (5715) NÃO alertado** (ver seção 4) |

> O SSH do DVWA é alcançável a partir da ATT (regra ATT #1), confirmado no
> [cenário 01](01-nmap-recon.md) (`22/tcp open`). A rota é ATT→DMZ via pfSense; a NAT do
> DVWA fica desconectada (alvo isolado).

---

## 1. Preparação — usuário com senha fraca DE PROPÓSITO

As boxes bento vêm com `vagrant`/`vagrant`; o `harden.sh` já trocou essa senha por uma
aleatória forte. Para o cenário, um **usuário dedicado** com senha fraca, criado por
provisionamento versionado e idempotente:

- Script: **`provision/ubuntu-dvwa/cenario02-user.sh`** — cria o usuário, (re)define a senha
  fraca, garante `PasswordAuthentication yes` (drop-in `sshd_config.d`), valida com `sshd -t`
  e recarrega o sshd. Só roda sob demanda (`run: "never"` no Vagrantfile):

  ```bash
  vagrant provision dvwa --provision-with cenario02-user
  ```
- Usuário: **`suporte`** (uid 1001) · Senha: **`suporte123`**
- Confirmação ao vivo: `id suporte` ok; senha valida contra o shadow (yescrypt);
  `sshd -T` → `passwordauthentication yes`; sshd ouvindo em `0.0.0.0:22`; agente `dvwa` Active.

> ⚠️ Enfraquece o SSH de propósito. Seguro só porque o DVWA é um alvo isolado e já
> intencionalmente vulnerável. **Não replicar em máquina real.**

## 2. Ataque (2026-11-27, 09:44–09:45 local = 12:44–12:45 UTC)

```bash
cat > ~/cenario02-wordlist.txt <<'EOF'
123456
password
admin
suporte
12345678
qwerty
senha
abc123
root
letmein
suporte2024
suporte123
EOF

sudo hydra -l suporte -P ~/cenario02-wordlist.txt -t 4 -f -V ssh://10.0.20.10
```

- `-l suporte` (usuário **válido**) · `-P` a lista · `-t 4` paralelo · `-f` para ao achar.
- **Resultado:** senha encontrada na última entrada — `login: suporte password: suporte123`.
- **Prova no `auth.log` do DVWA** (fonte da verdade): **12 `Failed password` + 1
  `Accepted password for suporte from 10.0.30.100`** às `12:45:03.470`, seguido de
  `session opened` e `session closed`.

## 3. Detecção no Wazuh — agente `dvwa`

Linha do tempo dos alertas (12:44:57–12:45:15 UTC):

| Hora UTC | Regra | Nível | Descrição |
|---|---|---|---|
| 12:44:57 | **5503** ×4 | 5 | PAM: User login failed |
| 12:44:59–12:45:05 | **5760** ×10 | 5 | sshd: `Failed password for suporte` |
| 12:45:01 | **5763** ×1 | **10** | **sshd: brute force (Authentication failed)** |
| 12:45:05 | **2502** ×3 | **10** | syslog: "User missed the password more than one time" |
| 12:45:05 / 12:45:15 | **5502** ×2 | 3 | PAM: session **closed** for `suporte` |

**Nuances (diferentes do previsto):**
- **Falha de usuário válido = 5760, não 5716.** A 5716 (`if_sid 5700`) encadeia na 5760
  (`if_sid 5700,5716`), que é a que aparece.
- **Disparou 5763, não 5720.** As duas são compostas de força bruta, mas a **5720** usa
  `if_matched_sid 5716` e a **5763** usa `if_matched_sid 5760`. Como o `if_matched_sid`
  conta a **última** regra da cadeia (aqui, 5760), quem acumula os 8 e dispara é a **5763**
  (mesma mecânica do overwrite 87701/87702 da [Fase 3](../02-wazuh.md)).
- **5551 (PAM múltiplo) não disparou** (só 4× 5503, abaixo do `frequency 8`); a **2502
  nível 10** marcou a força bruta pelo lado do PAM.

Buscar: `rule.id: (5760 OR 5763 OR 2502 OR 5502)` ou `rule.groups: (sshd OR authentication_failures)`, agente `dvwa`.

## 4. ⚠️ Achado: o login de sucesso (5715) NÃO foi alertado

O sshd logou o sucesso (`Accepted password` + `session opened` + `session closed`, 12:45:03–05),
mas **não há 5715 (authentication success) nem 5501 (session opened)** do `suporte` em
`alerts.json` — só o **5502 (session closed)** saiu.

Investigação (descarta as causas óbvias):
- **A regra funciona:** a linha `Accepted` real, pelo `/logtest`, casa **5715 nível 3**.
- **Não foi descarte:** `events_dropped=0` (analysisd) e `discarded_count=0` (remoted) — o
  evento chegou e foi decodificado.
- **Não é limiar nem override:** `log_alert_level=3`; nenhuma regra de nível 0 de sshd
  engolindo "Accepted"; a 5715 funcionou 19× no mesmo dia (logins `vagrant` legítimos).

Ou seja: o evento chegou e a regra casa isolada, mas **durante a rajada de força bruta o
5715/5501 do `suporte` não geraram alerta**. A causa exata em runtime (interação com estado
durante o flood) ficou **em aberto** — não afirmado sem prova.

### Lição de SOC
**Não confiar em ver o 5715 para saber que a força bruta teve êxito.** O indicador confiável
de comprometimento aqui é a sequência **5763 (força bruta) → 5502 "session closed for
suporte"** logo em seguida: uma sessão da conta atacada aparecendo logo após o brute force =
**eles entraram**. E a **fonte da verdade é o `auth.log` do host** — sempre cruzar com ele.

## 5. Detecção no Suricata (rede)

A força bruta gerou tráfego que o ET Open pegou, e apareceu já como as regras locais da
[Fase 3, seção 3.7](../02-wazuh.md):

- **100200 nível 3 ×4**, de **2 assinaturas**: `ET SCAN Potential SSH Scan` e
  `ET SCAN LibSSH Based Frequent SSH Connections`.
- **100201 não disparou** — correto: exige 3+ assinaturas ET SCAN **distintas** na janela, e
  aqui foram 2. Força bruta SSH é, por natureza, detecção de **host**; a rede corrobora.

## 6. Rodada de contraste — usuário inexistente `admin` (2026-11-27, 13:09 UTC)

Para ver o outro caminho de regra (usuário **inexistente**):

```bash
sudo hydra -l admin -P ~/cenario02-wordlist.txt -t 4 -V ssh://10.0.20.10
```

Resultado ao vivo (todas falharam, `admin` não existe):

| Regra | Nível | Alertas | Descrição |
|---|---|---|---|
| **5710** | 5 | **17** | sshd: Attempt to login using a non-existent user (`Invalid user admin from 10.0.30.100`) |
| **5712** | **10** | **1** | sshd: brute force, usuário inexistente (13:09:18) |

- **17 alertas 5710 para 12 tentativas:** com usuário inexistente o sshd loga **duas** linhas
  por tentativa (`Invalid user admin` **e** `Failed password for invalid user admin`), então
  o volume é maior que a contagem de senhas.
- **Contraste que fecha o cenário:** `suporte` (válido) → **5760 → 5763**; `admin`
  (inexistente) → **5710 → 5712**. São caminhos de regra distintos para a mesma técnica
  (T1110), e o analista usa a diferença para saber se o atacante mirou uma conta real.
- Diferente da rodada do `suporte`, **não houve** `2502`/`5503`/`5502` relevantes — o caminho
  do usuário inexistente é limpo (5710 → 5712).

## 7. Lacunas e lições

1. **5715 ausente no flood** (seção 4) — detectar o êxito exige correlação (5763 → 5502 na
   conta atacada), não o alerta de sucesso isolado.
2. **Sem bloqueio automático.** O `active-response` do Wazuh (ex.: `firewall-drop`) não está
   ligado; o ataque rodou até o fim. Possível próximo passo.
3. **Senha fraca é o furo real.** `suporte123` cai numa wordlist trivial; a defesa primária
   é senha forte + chave, não só a detecção.

## Reproduzir

1. DVWA e Kali ligados; DVWA isolado (NAT off); agente `dvwa` Active.
2. `vagrant provision dvwa --provision-with cenario02-user` (cria `suporte`/`suporte123`).
3. Na Kali: wordlist acima → `sudo hydra -l suporte -P ... -t 4 -f ssh://10.0.20.10`.
4. Wazuh → *Threat Hunting* → `rule.groups: sshd`, agente `dvwa`: 5760/5763/2502/5502.
5. Conferir no `auth.log` do DVWA o `Accepted password` (o 5715 pode não aparecer).
