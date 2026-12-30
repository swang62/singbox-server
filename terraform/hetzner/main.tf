terraform {
  required_version = ">= 1.5.0"
  required_providers {
    hcloud = {
      source  = "hetznercloud/hcloud"
      version = "~> 1.50"
    }
  }
}

variable "location" { type = string }
variable "instance_name" { type = string }
variable "instance_type" { type = string }
variable "ssh_public_key_path" { type = string }
variable "proxy_tcp_ports" { type = list(number) }
variable "proxy_udp_ports" { type = list(number) }

resource "hcloud_ssh_key" "admin" {
  name       = "${var.instance_name}-admin"
  public_key = trimspace(file(pathexpand(var.ssh_public_key_path)))
}

resource "hcloud_firewall" "server" {
  name = "${var.instance_name}-firewall"
  dynamic "rule" {
    for_each = merge(
      { for p in concat([22, 443], var.proxy_tcp_ports) : "tcp-${p}" => { protocol = "tcp", port = p } },
      { for p in var.proxy_udp_ports : "udp-${p}" => { protocol = "udp", port = p } }
    )
    content {
      direction  = "in"
      protocol   = rule.value.protocol
      port       = tostring(rule.value.port)
      source_ips = ["0.0.0.0/0", "::/0"]
    }
  }
  rule {
    direction  = "in"
    protocol   = "icmp"
    source_ips = ["0.0.0.0/0", "::/0"]
  }
}

resource "hcloud_server" "instance" {
  name         = var.instance_name
  server_type  = var.instance_type
  location     = var.location
  image        = "debian-13"
  ssh_keys     = [hcloud_ssh_key.admin.id]
  firewall_ids = [hcloud_firewall.server.id]
  public_net {
    ipv4_enabled = true
    ipv6_enabled = true
  }
  user_data = "#cloud-config\n${yamlencode({
    packages = ["sudo"]
    users = [{
      name                = "admin"
      shell               = "/bin/bash"
      lock_passwd         = true
      sudo                = "ALL=(ALL) NOPASSWD:ALL"
      ssh_authorized_keys = [hcloud_ssh_key.admin.public_key]
    }]
    disable_root = true
    ssh_pwauth   = false
  })}"
}

output "instance_id" { value = tostring(hcloud_server.instance.id) }
output "public_ip" { value = hcloud_server.instance.ipv4_address }
output "ipv6_address" { value = hcloud_server.instance.ipv6_address }
