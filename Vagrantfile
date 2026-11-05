# -*- mode: ruby -*-
# Home Lab SOC — VMs automatizadas (VirtualBox).
# O pfSense é manual (docs/01-pfsense-manual.md) e precisa estar LIGADO antes.
#
# Requer: Vagrant >= 2.4.9 (suporte ao VirtualBox 7.2).
#
# Uso:
#   vagrant up wazuh
#   vagrant ssh wazuh

Vagrant.require_version ">= 2.4.9"

# --- Rede do lab (deve bater com o pfSense e o .env.example) ---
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
    w.vm.box      = "bento/ubuntu-24.04"
    w.vm.hostname = "wazuh"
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
end
