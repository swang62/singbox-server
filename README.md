# Sing-box server

Terraform provisions a Debian server on Hetzner Cloud. Ansible configures S-UI, Caddy, TLS and Cloudflare DNS. `clock/` contains the public homepage.

## Setup

Install Terraform, Ansible and lego v5. Have an SSH key pair ready and export `HCLOUD_TOKEN` and `CLOUDFLARE_API_TOKEN` in your shell.

```sh
ansible-galaxy collection install -r requirements.yml
cp -n settings.example.json settings.json
cp -n protocols.example.json protocols.json
```

Set both hostnames in the same Cloudflare zone, the SSH public key path, server size, region and timezone in `settings.json`. Customize ports, TLS profiles and the WebSocket path in `protocols.json`. Keep both files, `files/` and Terraform state private.

## Check and deploy

```sh
ansible-playbook ansible/setup.yml --syntax-check
```

The following command creates billable resources and updates DNS:

```sh
ansible-playbook ansible/setup.yml
```
