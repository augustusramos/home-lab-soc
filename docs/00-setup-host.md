# Fase 0 — Preparação do host (Windows 11 + VirtualBox)

Objetivo: deixar o VirtualBox com acesso direto ao VT-x, desativando o
Hyper-V/VBS, e entender as redes internas do laboratório.

Todos os comandos do host são **PowerShell no Windows 11**.

---

## 0.1 Diagnóstico inicial (já feito)

Na sua máquina foi detectado:

- **VBS ativo e em execução** (`VirtualizationBasedSecurityStatus = 2`)
- **Integridade de Memória (HVCI) ligada** (`SecurityServicesRunning = 2`)
- **Hipervisor detectado** pelo `systeminfo`
- VirtualBox **7.2.20** instalado, 32 GB RAM, 140 GB livres no C:

Conclusão: o Hyper-V/VBS está ligado e precisa ser desativado para o VirtualBox
rodar com desempenho nativo.

### Por que isso importa
Com o VBS ligado, o **Windows roda como convidado do próprio Hyper-V** (um
hypervisor tipo 1 por baixo do SO). Ele monopoliza as extensões Intel VT-x. O
VirtualBox fica sem acesso direto e cai num modo lento. Com 5 VMs, isso inviabiliza
o lab. Desligar devolve o VT-x ao VirtualBox.

---

## 0.2 Desativar Hyper-V / VBS

> Abra o **PowerShell como Administrador** (botão direito → "Executar como
> administrador"). Os comandos abaixo exigem elevação.

```powershell
# 1. Confirmar o que está ligado
Get-WindowsOptionalFeature -Online |
  Where-Object FeatureName -match 'Hyper-V|VirtualMachinePlatform' |
  Format-Table FeatureName, State

# 2. Desligar o launch do hypervisor (resolve a maioria dos casos; reversível)
bcdedit /set hypervisorlaunchtype off

# 3. Desativar os recursos opcionais (sem reiniciar ainda)
Disable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All -NoRestart
Disable-WindowsOptionalFeature -Online -FeatureName VirtualMachinePlatform -NoRestart
```

**4. Desativar a Integridade de Memória (HVCI) pela interface:**
Segurança do Windows → *Segurança do dispositivo* → *Detalhes do isolamento do
núcleo* → desligar **Integridade da memória**.

**5. Reiniciar o notebook.**

### Validação (após reiniciar, PowerShell normal)
```powershell
bcdedit | Select-String hypervisorlaunchtype   # deve mostrar "off" ou nada
systeminfo | Select-String -Pattern "Hyper-V"  # deve pedir os REQUISITOS,
                                               # sem "Hipervisor detectado"
```
```powershell
# Confirmar que o VBS não está mais rodando (deve voltar 0)
(Get-CimInstance -ClassName Win32_DeviceGuard `
  -Namespace root\Microsoft\Windows\DeviceGuard).VirtualizationBasedSecurityStatus
```
Esperado: `0`. Se ainda for `1` ou `2`, me avise (pode haver política de grupo ou
Credential Guard persistente).

### Troubleshooting: VBS continua em `2` depois de tudo acima

Foi o que aconteceu neste notebook (Windows 11 **Home**). Na ordem em que apareceu:

1. **`Microsoft-Hyper-V-All` dá "recurso desconhecido"** — normal no Home (não existe
   Hyper-V lá). Basta o `VirtualMachinePlatform` / `HypervisorPlatform` desligados.
2. **`bcdedit` sem a linha `hypervisorlaunchtype`** — aplicar explicitamente na
   entrada atual: `bcdedit /set "{current}" hypervisorlaunchtype off`.
3. **Chave de VBS ligada por padrão do SO** (`WasEnabledBy = 1`):
   `Set-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard -Name EnableVirtualizationBasedSecurity -Value 0`
4. **Windows Hello / Enhanced Sign-in Security (ESS)** — o culpado final. Mesmo sem
   câmera IR nem leitor de digital, `DeviceGuard\Scenarios\WindowsHello\Enabled = 1`
   mantinha o KeyGuard/Secure Kernel rodando e, com ele, o hipervisor:
   ```powershell
   # PowerShell como Administrador
   Set-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\WindowsHello -Name Enabled -Value 0
   ```
   Após reiniciar, o Windows pede para **recriar o PIN** (esperado).

Diagnóstico útil (não precisa de admin):
```powershell
Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\KeyGuard\Status |
  Select-Object IsSecureKernelRunning, KeyGuardEnabled, CredGuardEnabled
Get-Service HvHost   # Running = hipervisor ainda ativo
```

### Reverter (se um dia quiser o Hyper-V/WSL2/Docker de volta)
```powershell
bcdedit /set hypervisorlaunchtype auto
Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All -NoRestart
Enable-WindowsOptionalFeature -Online -FeatureName VirtualMachinePlatform -NoRestart
Set-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard -Name EnableVirtualizationBasedSecurity -Value 1
Set-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\WindowsHello -Name Enabled -Value 1
# reativar Integridade de Memória pela mesma tela, depois reiniciar
```

---

## 0.3 Redes internas do VirtualBox

O lab usa **redes internas** (`intnet`) — totalmente isoladas do host e da internet,
só os convidados conectados a elas se enxergam. Elas **não precisam ser criadas
antecipadamente**: o VirtualBox as cria sozinho quando uma VM referencia o nome. O
Vagrantfile e o pfSense vão usar estes nomes:

| Nome (`intnet`) | Segmento | Faixa |
|---|---|---|
| `lab-lan` | LAN | 10.0.10.0/24 |
| `lab-dmz` | DMZ | 10.0.20.0/24 |
| `lab-att` | Attacker | 10.0.30.0/24 |

O pfSense terá, além destas três, uma interface **NAT** apenas para baixar
atualizações/pacotes durante a montagem — depois ela pode ser desabilitada para
isolamento total.

> Por que rede interna e não "host-only"? Host-only deixaria o host Windows na mesma
> rede dos alvos vulneráveis. Rede interna mantém tudo fora do alcance do host — mais
> seguro e mais próximo de um ambiente segmentado real.

### Validação (PowerShell normal, após VirtualBox instalado)
```powershell
& "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" --version
```
Esperado: `7.2.20r175154` (ou superior).

## 0.4 Relógio do lab (achado de 2026-11-21)

Num SIEM, a hora de cada fonte é evidência — se as fontes divergem, a correlação mente.

**Quem dita a hora de quem:**

| Máquina | Fonte de hora |
|---|---|
| Host Windows | `w32time` — **não estava sincronizando** (fonte "Local CMOS Clock") |
| pfSense | NTP pela WAN (hora real) |
| Wazuh, DVWA, Kali, Windows | Guest Additions do VirtualBox (`vboxadd-service`/VBoxService): **copiam a hora do host**. DVWA e Windows não têm internet, então não teriam NTP de qualquer forma |

**Sintoma:** uma 87702 com timestamp do Wazuh 11:54:13 UTC agregava linhas do pfSense
marcadas 11:54:42 UTC. O pfSense estava certo; o host — e com ele o Wazuh — estava **~35 s
atrasado**.

**Efeito colateral durante o diagnóstico:** `timedatectl timesync-status` no Wazuh ativou
via D-Bus o `systemd-timesyncd` (habilitado, mas parado). Ele adiantou o relógio do Wazuh
~35 s de uma vez (12:18 UTC) e, como o `vboxadd-service` declara
`Conflicts=systemd-timesyncd.service`, o systemd **parou o `vboxadd-service`**. Eventos do
Wazuh perto de 12:18 UTC têm esse salto. Lição: no Wazuh, use só `timedatectl` (sem
`timesync-status`) para consultar.

**Correção aplicada:** o host foi acertado **manualmente** (`Set-Date`, +34,4 s; `w32tm
/stripchart /computer:time.windows.com` → ~0,05 s). Depois, `systemctl start
vboxadd-service` no Wazuh (o timesyncd parou sozinho pelo conflito): Wazuh = host = hora
real.

> ⚠️ **Pendente: sincronização automática do host.** Com `w32tm /config
> /manualpeerlist:"time.windows.com,0x9" /syncfromflags:manual /update` + restart do
> serviço, o `w32tm /resync` sempre responde "não havia dados de hora disponíveis",
> embora o `stripchart` contra `time.windows.com` funcione. Até resolver, o host deriva de
> novo — conferir o `stripchart` antes de cenários com correlação de horários e acertar
> com `Set-Date` se passar de ~1 s.

---

## ✅ Checklist da Fase 0

- [x] Hyper-V/VBS desativado e `VirtualizationBasedSecurityStatus = 0` após reboot
- [x] `systeminfo` não mostra mais "Hipervisor detectado"
- [x] `VBoxManage --version` responde
- [ ] Sincronização automática do relógio do host (`w32tm /resync` falha; acerto manual em 2026-11-21 — seção 0.4)

Quando os três estiverem OK, seguimos para a **Fase 2 (pfSense)**.
