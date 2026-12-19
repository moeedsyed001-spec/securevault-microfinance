#!/usr/bin/env bash
# =============================================================================
# SecureVault Micro-Finance — Linux Server Default-Deny Firewall Policy
# Target Host : SecureVault App/DB Server (10.0.0.10)
# Office LAN  : 10.0.0.0/24 (10.0.0.1 Gateway, 10.0.0.11 Officer, 10.0.0.12 IT)
# Policy      : Default-deny inbound, explicit allowlist matching Access Matrix
# =============================================================================
set -euo pipefail

echo "[*] Configuring UFW default-deny policy for SecureVault Server (10.0.0.10)..."

# 1. Reset and enforce default-deny inbound / allow outbound
ufw --force reset
ufw default deny incoming
ufw default allow outgoing

# 2. Allow HTTPS (443 & 8443) strictly from the office LAN subnet
ufw allow from 10.0.0.0/24 to any port 443 proto tcp comment 'SecureVault HTTPS (office LAN)'
ufw allow from 10.0.0.0/24 to any port 8443 proto tcp comment 'SecureVault HTTPS App (office LAN)'

# 3. Allow SSH (22) ONLY from IT Operations workstation (10.0.0.12) with rate limiting
ufw limit from 10.0.0.12 to any port 22 proto tcp comment 'SSH admin from IT workstation only'

# 4. Explicitly block external access to database port 5432 (loopback only)
ufw deny in on eth0 to any port 5432 proto tcp comment 'Block external DB connections'

# 5. Explicitly block plaintext HTTP (80) to prevent downgrade / credential sniffing
ufw deny in to any port 80 proto tcp comment 'Block cleartext HTTP'

# 6. Enable logging (medium) for IDS/audit correlation and activate firewall
ufw logging medium
ufw --force enable
ufw status verbose

# -----------------------------------------------------------------------------
# Static ARP pinning for default gateway (hardening against ARP cache poisoning)
# -----------------------------------------------------------------------------
echo "[*] Pinning static ARP entry for gateway 10.0.0.1..."
# Replace MAC with actual office router MAC in deployment:
# ip neigh replace 10.0.0.1 lladdr 00:1a:2b:3c:4d:01 dev eth0 nud permanent
echo "[+] Firewall policy applied successfully."
