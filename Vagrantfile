# -*- mode: ruby -*-
# Home Lab SOC — VMs automatizadas (VirtualBox).
# O pfSense é manual (docs/01-pfsense-manual.md) e precisa estar LIGADO antes.
#
# Requer: Vagrant >= 2.4.9 (suporte ao VirtualBox 7.2).
#
# Uso:
#   vagrant up wazuh
#   vagrant up dvwa            # depois: .\scripts\lab-nat.ps1 -Vm dvwa -State off
#   vagrant ssh <vm>

Vagrant.require_version ">= 2.4.9"

# --- Rede do lab (deve bater com o pfSense e o .env.example) ---
# Box Linux fixada (mesma para todas as VMs Ubuntu)
UBUNTU_BOX         = "bento/ubuntu-24.04"
UBUNTU_BOX_VERSION = "202510.26.0"

# Versão do agente = versão do manager (agente nunca mais novo que o manager)
WAZUH_AGENT_VERSION = "4.14.9-1"

LAB = {
  lan: { intnet: "lab-lan", gw: "10.0.10.1" },
  dmz: { intnet: "lab-dmz", gw: "10.0.20.1" },
  att: { intnet: "lab-att", gw: "10.0.30.1" },
}

Vagrant.configure("2") do |config|
  config.vm.box_check_update = false
  # A pasta do repo é montada em /vagrant (somente scripts de provisionamento).
  config.vm.synced_folder ".", "/vagrant"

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
  end
end
