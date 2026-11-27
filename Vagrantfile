# -*- mode: ruby -*-
# Home Lab SOC — VMs automatizadas (VirtualBox).
# O pfSense é manual (docs/01-pfsense-manual.md) e precisa estar LIGADO antes.
#
# Requer: Vagrant >= 2.4.9 (suporte ao VirtualBox 7.2).
#
# Uso:
#   vagrant up wazuh
#   vagrant up dvwa            # depois: .\scripts\lab-nat.ps1 -Vm dvwa -State off
#   vagrant up windows         # depois: .\scripts\lab-nat.ps1 -Vm windows -State off
#   vagrant ssh <vm>

Vagrant.require_version ">= 2.4.9"

# --- Rede do lab (deve bater com o pfSense e o .env.example) ---
# Box Linux fixada (mesma para todas as VMs Ubuntu)
UBUNTU_BOX         = "bento/ubuntu-24.04"
UBUNTU_BOX_VERSION = "202510.26.0"

# Box Windows (comunidade: gusztavvargadr) — baixada por URL VERSIONADA para que o
# Vagrant confira o SHA256 fixado aqui (box_download_checksum só vale com box_url).
# Riscos registrados em docs/03-alvos.md (origem da ISO não verificável, Defender/UAC
# alterados na imagem, Windows Update desligado).
WIN_BOX        = "gusztavvargadr/windows-server-2022-standard-2607.0.0"
WIN_BOX_URL    = "https://vagrantcloud.com/gusztavvargadr/boxes/windows-server-2022-standard/versions/2607.0.0/providers/virtualbox/amd64/vagrant.box"
WIN_BOX_SHA256 = "3fa63a1d7dd6ff40e679ed0e968613a7da5b280ecef264e53edd3e0f514636d9"

# Artefatos baixados DENTRO do Windows — SHA256 fixados (e assinatura conferida)
SYSMON_URL        = "https://download.sysinternals.com/files/Sysmon.zip"   # URL não versionada
SYSMON_SHA256     = "00ecf1b46aec99299d3ae0bca79dc621458bd014b20b509d7c5c8e8c8611aa54"  # Sysmon 15.22
SYSMON_CFG_URL    = "https://github.com/olafhartong/sysmon-modular/releases/download/configs-a45dedb13a43/sysmonconfig-15.21.xml"
SYSMON_CFG_SHA256 = "64bec37ba849c5f2934a55d2a29e7ddfae46a30d56f7f2908d1f8a454898797e"
WAZUH_MSI_URL     = "https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.9-1.msi"
WAZUH_MSI_SHA256  = "e3f18109d36c98c2f861f210fc6661226d99251b79321c5d7ff27821b906ea49"

# Versão do agente = versão do manager (agente nunca mais novo que o manager)
WAZUH_AGENT_VERSION = "4.14.9-1"

# --- Segredos locais (.env, ignorado pelo git) ---
# Leitor mínimo de KEY=VALUE; linhas vazias e com # são ignoradas. Nada daqui é impresso.
DOTENV = {}
env_path = File.join(__dir__, ".env")
if File.exist?(env_path)
  File.readlines(env_path, chomp: true).each do |line|
    next if line.strip.empty? || line.lstrip.start_with?("#")
    key, value = line.split("=", 2)
    DOTENV[key.strip] = value.to_s.strip if key && value
  end
end

# Windows: o Vagrant fala por WinRM com a senha do usuário vagrant.
#  - Fase 1 (vagrant up): senha padrão da box ("vagrant").
#  - Fase 2: `vagrant provision windows --provision-with harden` troca pela senha forte
#    do .env (WIN_VAGRANT_PASSWORD); conferida a troca, WIN_VAGRANT_PASSWORD_ROTATED=1
#    no .env faz o Vagrant passar a usar a senha nova.
WIN_PASSWORD_ROTATED = DOTENV["WIN_VAGRANT_PASSWORD_ROTATED"] == "1"
WIN_WINRM_PASSWORD   = WIN_PASSWORD_ROTATED ? DOTENV.fetch("WIN_VAGRANT_PASSWORD") : "vagrant"

LAB = {
  lan: { intnet: "lab-lan", gw: "10.0.10.1" },
  dmz: { intnet: "lab-dmz", gw: "10.0.20.1" },
  att: { intnet: "lab-att", gw: "10.0.30.1" },
}

Vagrant.configure("2") do |config|
  config.vm.box_check_update = false
  # SEM pasta compartilhada. O padrão do Vagrant monta o repo (com o .env) em
  # leitura/escrita dentro da VM, como compartilhamento permanente do VirtualBox: um alvo
  # comprometido (root) poderia ler os segredos e alterar o Vagrantfile, que é código
  # Ruby executado no host. Os provisionadores não precisam dela: o Vagrant envia os
  # scripts por SSH/WinRM (e o Windows recebe a pasta provision/windows por "file").
  config.vm.synced_folder ".", "/vagrant", disabled: true

  # ------------------------------------------------------------------
  # Wazuh SIEM/XDR — all-in-one (indexer + manager + dashboard)
  # LAN 10.0.10.10 · dashboard no host em https://127.0.0.1:8443
  # ------------------------------------------------------------------
  config.vm.define "wazuh" do |w|
    w.vm.box         = UBUNTU_BOX
    w.vm.box_version = UBUNTU_BOX_VERSION
    w.vm.hostname    = "wazuh"
    # O indexer leva mais que os 60 s padrão para parar; sem isso o
    # `vagrant halt` força o desligamento (equivale a tirar da tomada).
    w.vm.graceful_halt_timeout = 300

    # NIC1 = NAT do Vagrant (ssh + download dos pacotes na instalação)
    # NIC2 = lab-lan, IP fixo
    w.vm.network "private_network", ip: "10.0.10.10",
      virtualbox__intnet: LAB[:lan][:intnet]

    # Dashboard acessível só pelo loopback do host (nada na rede física alcança)
    w.vm.network "forwarded_port", id: "wazuh-dashboard",
      guest: 443, host: 8443, host_ip: "127.0.0.1"

    w.vm.provider "virtualbox" do |vb|
      vb.name   = "wazuh"
      vb.memory = 6144      # abaixo dos 8 GB oficiais; ok para ~3 agentes de lab
      vb.cpus   = 4
    end

    w.vm.provision "shell", path: "provision/wazuh/install.sh",
      env: {
        "WAZUH_VERSION"   => "4.14",
        "INDEXER_HEAP"    => "2g",
        "LAB_IFACE_IP"    => "10.0.10.10",
        "LAB_GW"          => LAB[:lan][:gw],
        "LAB_ROUTES"      => "10.0.20.0/24 10.0.30.0/24",
        # pfSense (IP na LAN) envia syslog: Suricata EVE JSON + firewall
        "SYSLOG_ALLOWED"  => LAB[:lan][:gw],
      }

    # Regras locais (detections/wazuh/*.xml). A pasta compartilhada está desligada,
    # então o "file" copia para uma pasta temporária com nome único por execução
    # (se o destino já existisse, o Vagrant aninharia a pasta dentro dele).
    # O detections.sh compara, instala, roda `wazuh-analysisd -t` e só reinicia se
    # algo mudou. Só as regras:
    #   vagrant provision wazuh --provision-with detections-files,detections
    stage = "/tmp/home-lab-detections-#{Time.now.strftime('%Y%m%d%H%M%S')}"
    w.vm.provision "detections-files", type: "file",
      source: "detections/wazuh", destination: stage
    w.vm.provision "detections", type: "shell",
      path: "provision/wazuh/detections.sh", env: { "STAGE" => stage }
  end

  # ------------------------------------------------------------------
  # Ubuntu + DVWA — alvo web INTENCIONALMENTE VULNERÁVEL
  # DMZ 10.0.20.10 · sem port forward · NAT só para provisionar
  # ------------------------------------------------------------------
  config.vm.define "dvwa", autostart: false do |d|
    d.vm.box         = UBUNTU_BOX
    d.vm.box_version = UBUNTU_BOX_VERSION
    d.vm.hostname    = "dvwa"
    d.vm.graceful_halt_timeout = 120

    d.vm.network "private_network", ip: "10.0.20.10",
      virtualbox__intnet: LAB[:dmz][:intnet]

    d.vm.provider "virtualbox" do |vb|
      vb.name   = "dvwa"
      vb.memory = 2048
      vb.cpus   = 2
    end

    d.vm.provision "routes", type: "shell", path: "provision/common/lab-routes.sh",
      env: {
        "LAB_IFACE_IP" => "10.0.20.10",
        "LAB_GW"       => LAB[:dmz][:gw],
        "LAB_ROUTES"   => "10.0.10.0/24 10.0.30.0/24",
      }
    d.vm.provision "dvwa", type: "shell", path: "provision/ubuntu-dvwa/install.sh",
      env: {
        "DVWA_REF"            => "a96943dc1f52f390ee5df72144660636c4b7dd06",  # release 2.5
        "DVWA_SECURITY"       => "low",
        "WAZUH_MANAGER"       => "10.0.10.10",
        "WAZUH_AGENT_VERSION" => WAZUH_AGENT_VERSION,
        "WAZUH_AGENT_NAME"    => "dvwa",
      }
    # Troca a senha padrão do usuário vagrant (o alvo do cenário 02 é outro usuário)
    d.vm.provision "harden", type: "shell", path: "provision/ubuntu-dvwa/harden.sh"
    # Cenário 02 (força bruta SSH): usuário dedicado com senha FRACA de propósito.
    # Não roda no provisionamento padrão (run: "never"); só sob demanda:
    #   vagrant provision dvwa --provision-with cenario02-user
    d.vm.provision "cenario02-user", type: "shell", run: "never",
      path: "provision/ubuntu-dvwa/cenario02-user.sh",
      env: { "C02_USER" => "suporte", "C02_PASS" => "suporte123" }
  end

  # ------------------------------------------------------------------
  # Windows Server 2022 — alvo na LAN 10.0.10.20 (Sysmon + agente Wazuh)
  # sem port forward próprio · NAT só para provisionar
  # ------------------------------------------------------------------
  config.vm.define "windows", autostart: false do |w|
    w.vm.box                        = WIN_BOX
    w.vm.box_url                    = WIN_BOX_URL
    w.vm.box_download_checksum_type = "sha256"
    w.vm.box_download_checksum      = WIN_BOX_SHA256
    w.vm.guest        = :windows
    w.vm.communicator = "winrm"
    w.winrm.username  = "vagrant"
    w.winrm.password  = WIN_WINRM_PASSWORD   # ver "Segredos locais" no topo
    w.vm.hostname     = "win-srv01"          # NetBIOS: máx. 15 caracteres
    w.vm.boot_timeout = 900
    w.vm.graceful_halt_timeout = 300

    w.vm.network "private_network", ip: "10.0.10.20",
      virtualbox__intnet: LAB[:lan][:intnet]

    w.vm.provider "virtualbox" do |vb|
      vb.name   = "windows"
      vb.memory = 4096
      vb.cpus   = 2
      vb.gui    = false
    end

    # Ordem obrigatória (os scripts de telemetria recusam rodar antes do harden):
    #   1) vagrant up windows --provision-with files,lab-network,harden   (senha padrão)
    #      -> ESPERADO: o Vagrant termina com WinRMAuthorizationError, porque tenta mais uma
    #         conexão com a senha antiga depois que o harden a trocou (prova de que mudou).
    #         Confira as linhas [harden] da saída antes de seguir.
    #   2) WIN_VAGRANT_PASSWORD_ROTATED=1 no .env
    #   3) vagrant provision windows --provision-with files,sysmon,logging,wazuh-agent
    # Os scripts vão para a VM pelo provisionador "file" (não há pasta compartilhada).
    w.vm.provision "files", type: "file",
      source: "provision/windows", destination: "C:/HomeLabSOC/provision/windows"
    w.vm.provision "lab-network", type: "shell", path: "provision/windows/lab-network.ps1",
      args: ["-LabIp", "10.0.10.20", "-Gateway", LAB[:lan][:gw],
             "-Routes", "10.0.20.0/24,10.0.30.0/24"]
    w.vm.provision "sysmon", type: "shell", path: "provision/windows/sysmon.ps1",
      args: ["-SysmonUrl", SYSMON_URL, "-SysmonSha256", SYSMON_SHA256,
             "-ConfigUrl", SYSMON_CFG_URL, "-ConfigSha256", SYSMON_CFG_SHA256]
    # -RestoreDefender: remove a exclusão de C:\ herdada da box (decisão E: Defender ligado)
    w.vm.provision "logging", type: "shell", path: "provision/windows/logging.ps1",
      args: ["-RestoreDefender"]
    w.vm.provision "wazuh-agent", type: "shell", path: "provision/windows/wazuh-agent.ps1",
      args: ["-MsiUrl", WAZUH_MSI_URL, "-MsiSha256", WAZUH_MSI_SHA256,
             "-Manager", "10.0.10.10", "-AgentName", "windows"]
    # Troca a senha padrão do vagrant pela do .env — só quando chamado (passo 1 acima),
    # antes da telemetria. A senha vai por variável de ambiente, nunca é impressa, e o
    # script apaga os temporários do Vagrant em C:	mp.
    w.vm.provision "harden", type: "shell", run: "never",
      path: "provision/windows/harden.ps1",
      env: { "LAB_NEW_PASSWORD" => DOTENV["WIN_VAGRANT_PASSWORD"].to_s }
  end
end
