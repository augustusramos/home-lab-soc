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
2. Descompacte o `.gz` → você terá um `.iso`.
3. Guarde o caminho, ex.: `C:\Users\gutof\Downloads\pfSense.iso`.

> Baixe só do site oficial. O arquivo é tratado como dado não confiável até a
> instalação — não execute nada de dentro dele no host.

---

## 2.2 Criar a VM (VBoxManage — PowerShell)

Define o `VBoxManage` e cria a VM com **4 placas de rede** no mapeamento do lab.
Ajuste `$iso` para o caminho do seu download.

```powershell
$vbox = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
$vm   = "pfSense"
$iso  = "C:\Users\gutof\Downloads\pfSense.iso"   # <-- ajuste
$disk = "C:\Users\gutof\VirtualBox VMs\$vm\$vm.vdi"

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
2. Particionamento: **Auto (ZFS)** ou **Auto (UFS)** — para o lab, UFS é mais leve.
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
| WAN (em0) | via DHCP | — | **sim** (pega IP da NAT do VBox) | não |
| LAN (em1) | `10.0.10.1` | `24` | não | opcional (ver abaixo) |
| OPT1/DMZ (em2) | `10.0.20.1` | `24` | não | opcional |
| OPT2/ATT (em3) | `10.0.30.1` | `24` | não | opcional |

Para cada interface interna, ao configurar o IP o pfSense pergunta se quer habilitar
**DHCP server** — você pode habilitar com um range pequeno (ex. LAN `10.0.10.100`–`.150`)
para facilitar, **mas** como vamos usar IPs fixos nos alvos (via Vagrant/estático),
pode deixar sem DHCP e atribuir manualmente. Recomendo:
- **LAN/DMZ/ATT sem DHCP** (IPs fixos nos alvos) → ambiente mais previsível e realista.

Quando perguntar "revert to HTTP for webConfigurator" → **n** (mantém HTTPS).

---

## 2.5 Acessar o webConfigurator

A GUI do pfSense só é alcançável de dentro de uma rede interna. O jeito mais simples:
ligue **temporariamente** a VM do Kali (ou Ubuntu) na `lab-lan` com IP `10.0.10.50` e
acesse pelo navegador dela: `https://10.0.10.1`.

- Login inicial: **admin / pfsense** → o assistente vai forçar a troca de senha.
  Guarde a nova senha no seu `.env` (local, não commitado).
- Rode o **Setup Wizard**: hostname `pfsense`, domínio `lab.local`, DNS pode deixar
  o padrão. Desmarque "Block private networks" e "Block bogon networks" na WAN
  (estamos atrás de NAT, não é internet real).

---

## 2.6 Regras de firewall (Firewall → Rules)

A lógica: deixar os **ataques do Kali cruzarem o pfSense** (para o Suricata ver), e
deixar os **agentes mandarem logs ao Wazuh**, sem abrir a internet para os alvos.

| Interface | Ação | Origem | Destino | Porta | Porquê |
|---|---|---|---|---|---|
| **ATT** | pass | ATT net | LAN net + DMZ net | any | atacante alcança os alvos (tráfego inspecionado) |
| **ATT** | block | ATT net | WAN / "This firewall" | any | atacante não sai para internet nem administra o pfSense |
| **LAN** | pass | Win alvo | Wazuh `.10` | 1514,1515,55000 | agente Wazuh → manager |
| **DMZ** | pass | DVWA | Wazuh `.10` (LAN) | 1514,1515,55000 | agente Wazuh → manager |
| **DMZ** | block | DMZ net | LAN net (exceto Wazuh) | any | DMZ não alcança a LAN livremente (segmentação) |
| **LAN/DMZ** | pass | * | WAN | 80,443,53 | só durante a montagem (updates); depois desabilite |

> **Dica de aprendizado:** portas do Wazuh — `1514/udp(tcp)` (eventos do agente),
> `1515/tcp` (registro/enrollment do agente), `55000/tcp` (API). São essas que os
> alvos precisam alcançar no Wazuh.

Depois que tudo estiver instalado e atualizado, troque as regras de "pass para WAN"
por **block** para isolamento total — é o estado final do lab.

---

## 2.7 Instalar o Suricata (IDS)

1. **System → Package Manager → Available Packages** → procurar **suricata** → Install.
2. **Services → Suricata → Interfaces → Add**, e habilite nas interfaces onde o
   tráfego de ataque passa. Recomendado para o lab:
   - **DMZ (em2)** — vê ataques contra o DVWA
   - **ATT (em3)** — vê o que sai do Kali
   - (opcional LAN, mas gera mais ruído)
3. Em cada interface Suricata:
   - **Enable** + marque **Block Offenders = OFF** por enquanto (modo **IDS**, só
     detecta; ligar bloqueio depois que entender os alertas).
   - **Pattern match**: deixe o padrão (Aho-Corasick).
4. **Global Settings**: habilite as regras **ET Open (Emerging Threats Open)** e
   **Snort GPLv2 community**. Marque "Install ET Open".
5. **Updates → Update** para baixar os rulesets. Agende update diário.
6. **Categories**: habilite categorias relevantes — `scan`, `web_specific_apps`,
   `exploit`, `attack_response`, `policy`. (Começe amplo, refine depois.)
7. Start o Suricata em cada interface. Veja alertas em **Services → Suricata → Alerts**.

> **Por que IDS e não IPS agora?** Em modo IDS (sem block) você vê **tudo** que seria
> detectado sem quebrar os cenários. Depois de validar as detecções, ligar o
> "Block Offenders" transforma em IPS — ótimo para um cenário extra de "defesa ativa".

### Integração Suricata → Wazuh (adiantado para a Fase 3)
O Suricata grava alertas em `/var/log/suricata/.../eve.json`. Na Fase 3/4, o agente
Wazuh (ou o próprio pfSense via Syslog remoto) encaminha esse `eve.json` ao Wazuh,
que já tem decoders nativos para Suricata. Deixo o passo detalhado na doc do Wazuh.

---

## ✅ Checklist da Fase 2

- [ ] VM pfSense criada com 4 NICs (NAT + lab-lan + lab-dmz + lab-att)
- [ ] pfSense instalado, ISO removida
- [ ] Interfaces atribuídas: WAN/em0, LAN/em1, DMZ/em2, ATT/em3
- [ ] IPs: LAN 10.0.10.1, DMZ 10.0.20.1, ATT 10.0.30.1
- [ ] webConfigurator acessível, senha trocada (salva no `.env`)
- [ ] Regras de firewall aplicadas
- [ ] Suricata instalado, rulesets ET Open baixados, rodando em DMZ e ATT
- [ ] Teste: de um host na ATT, `ping 10.0.20.10` (DVWA) depois de subir o Ubuntu —
      e o scan aparece em Services → Suricata → Alerts

Próximo: **Fase 3 — Wazuh** (Vagrant + provisionamento all-in-one).
