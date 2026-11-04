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
2. **Instalação all-in-one** — `wazuh-install.sh -a` da versão fixada (`4.14`).
3. **Heap do indexer** — ajusta `/etc/wazuh-indexer/jvm.options` e reinicia o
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

---

## ✅ Checklist da Fase 3

- [x] Vagrant 2.4.9 instalado
- [x] `vagrant up wazuh` concluído (Wazuh 4.14.9 all-in-one)
- [x] Heap do indexer em 2 GB, cluster `green`
- [x] Rotas DMZ/ATT via pfSense
- [x] Dashboard acessível em `https://127.0.0.1:8443`
- [ ] Senha do admin copiada para o `.env` (e, opcionalmente, trocada)
- [ ] Snapshot da VM `wazuh` após a instalação
- [ ] Suricata (pfSense) → Wazuh: alertas do `eve.json` chegando ao dashboard
- [ ] Agentes (Windows, Ubuntu+DVWA) — Fase 4

Próximo: **integração Suricata → Wazuh**, depois **Fase 4** (alvos + regras de firewall
da seção 2.6).
