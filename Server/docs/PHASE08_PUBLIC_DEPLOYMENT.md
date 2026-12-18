# PhoneKey — Phase 08: Secure Public Internet Deployment Guide

**Product:** PhoneKey — Your Phone. Your Key.  
**Developer:** Nuranova Solutions  
**Relay Authority Notice:** `windowsUnlockAuthority = false` (The PhoneKey server is strictly an encrypted communication relay and device-management service, never a Windows authentication authority.)

---

## 1. Production Architecture Overview

Both the Windows desktop/service client (`PhoneKey.exe` / `PhoneKey.Service.exe`) and the Android client (`com.nuranova.phonekey`) establish **outbound encrypted connections** (`HTTPS` + `WSS` on TCP `443`) to a single publicly reachable reverse proxy terminating TLS 1.2/1.3 in front of the PhoneKey Node.js server bound strictly to loopback (`127.0.0.1:8443`).

```text
+--------------------------+                      +--------------------------+
| Windows 11 Laptop        |                      | Android Smartphone       |
| (Wi-Fi / Ethernet)       |                      | (4G/5G Mobile Data)      |
| PhoneKey.Service / App   |                      | PhoneKey Java + Keystore |
| Local ECDSA P-256 Verify |                      | BiometricPrompt Signing  |
+------------+-------------+                      +-------------+------------+
             | Outbound HTTPS/WSS (TLS 1.2/1.3)                 | Outbound HTTPS/WSS (TLS 1.2/1.3)
             +------------------------+   +---------------------+
                                      v   v
                   +------------------------------------------+
                   | Public Linux Host (TCP 443 + 80 ACME)    |
                   | Caddy or Nginx (Let's Encrypt TLS)       |
                   | Sets X-Forwarded-Proto: https            |
                   +--------------------+---------------------+
                                        | Loopback only (127.0.0.1:8443)
                                        v
                   +------------------------------------------+
                   | PhoneKey Node.js Server (systemd)        |
                   | NODE_ENV=production, TRUST_PROXY_HOPS=1  |
                   | REQUIRE_HTTPS=true, Enrollment Protected |
                   +--------------------+---------------------+
                                        | Local disk (chmod 600)
                                        v
                   +------------------------------------------+
                   | Persistent SQLite DB (WAL, sync=FULL)    |
                   | /var/lib/phonekey/phonekey.db            |
                   +------------------------------------------+
```

**Zero requirements on client networks:**
- No Bluetooth hardware required.
- No USB cable or `adb reverse` required.
- No shared Wi-Fi network required.
- No home router port forwarding or client public IP required.
- No Docker, WSL, or hardware virtualization required.

---

## 2. Hosting Options Comparison (Personal Small-Scale Deployment)

> **Important:** SQLite requires a **single application instance** attached to a **persistent filesystem**. Never deploy SQLite onto an ephemeral serverless container (such as free-tier stateless PaaS dynos whose disks reset on redeploy or idle sleep).

| Option | Estimated Cost | Persistent Disk for SQLite | Automatic TLS + WSS | Estimated Resources Needed | Suitability |
|---|---|---|---|---|---|
| **Linux VPS (Hetzner Cloud CX22 / DigitalOcean / Lightsail / Linode)** | ~\$4–\$6/month + domain (~\$10–\$15/yr) | Yes (native local SSD) | Yes (Caddy auto-Let's Encrypt or Nginx+Certbot) | 1 vCPU, 512 MB–1 GB RAM, 10–20 GB SSD | **Recommended** — predictable pricing, full `systemd` + firewall + `chmod 600` control, zero idle cold starts |
| **Oracle Cloud Always Free ARM/AMD VM** | \$0/month (requires card verification + domain) | Yes (persistent boot volume) | Yes (Caddy/Nginx + Let's Encrypt) | 1 OCPU, 1 GB RAM | **Best \$0 option** if eligible; watch Oracle idle reclamation policy |
| **Fly.io (1 shared-cpu-1x + 1 GB Persistent Volume)** | ~\$2–\$5/month (pay-as-you-go) | Yes (mounted Fly Volume; max 1 machine!) | Yes (managed TLS edge + WSS) | 256–512 MB RAM, 1 GB volume | Good managed option — enforce `min_machines_running = 1` and strictly 1 instance |
| **Render / Railway Managed Node.js + Persistent Disk** | ~\$7–\$10/month (paid tier required for persistent disk) | Paid persistent disk only (free tier is ephemeral!) | Yes (managed HTTPS/WSS) | 512 MB RAM, 1 GB disk | Viable only on paid persistent disk tier; avoid free ephemeral tier for SQLite |

### Minimum Estimated Server Resources (Personal Use: 2–20 Devices)
- **CPU:** 1 shared vCPU (< 2% steady-state utilization)
- **RAM:** 512 MB minimum (1 GB recommended for Node.js builds + OS overhead)
- **Disk:** 1 GB persistent storage minimum (SQLite DB + 30-day activity logs + daily encrypted backups typically stay under 50 MB)
- **Network:** Static IPv4/IPv6 + 1 DNS `A`/`AAAA` record (e.g., `relay.yourdomain.com`)

---

## 3. Provider-Independent Linux Deployment Procedure (No Docker)

> **Approval Checkpoint:** Do not provision hosting, register domains, or expose any local development server publicly without explicit owner authorization. Execute the steps below only on a dedicated Linux server you own.

### Step 1 — System Preparation & Least-Privilege User (Ubuntu 24.04 / Debian 12)
```bash
sudo apt update && sudo apt upgrade -y
sudo apt install -y curl ca-certificates ufw

# Install Node.js 20 LTS or 22 LTS (no Docker required)
curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash -
sudo apt install -y nodejs
node -v && npm -v

# Create dedicated non-login service user and persistent directories
sudo useradd --system --home /opt/phonekey --shell /usr/sbin/nologin phonekey
sudo mkdir -p /opt/phonekey/Server /var/lib/phonekey /var/backups/phonekey /etc/phonekey
sudo chown -R phonekey:phonekey /opt/phonekey /var/lib/phonekey /var/backups/phonekey
sudo chmod 700 /var/lib/phonekey /var/backups/phonekey /etc/phonekey
```

### Step 2 — Deploy Server Source & Build
Copy the `Server/` directory to `/opt/phonekey/Server`, then run:
```bash
cd /opt/phonekey/Server
sudo -u phonekey npm ci
sudo -u phonekey npx prisma generate
sudo -u phonekey npm run build
```

### Step 3 — Generate Secrets & Configure `/etc/phonekey/phonekey.env`
```bash
# Generate cryptographically random production secrets
node /opt/phonekey/Server/scripts/generate-secrets.mjs

# Create production env file from template and lock permissions
sudo cp /opt/phonekey/Server/.env.production.example /etc/phonekey/phonekey.env
sudo chown root:phonekey /etc/phonekey/phonekey.env
sudo chmod 640 /etc/phonekey/phonekey.env
sudo nano /etc/phonekey/phonekey.env
```
Replace `REGISTRATION_ENROLLMENT_SECRET` and `HEALTH_DIAGNOSTICS_TOKEN` with the generated secrets. Ensure `DATABASE_URL="file:/var/lib/phonekey/phonekey.db"`, `HOST=127.0.0.1`, `PORT=8443`, `TRUST_PROXY_HOPS=1`, and `NODE_ENV=production`.

Validate the configuration before starting:
```bash
sudo -u phonekey node /opt/phonekey/Server/scripts/validate-production-env.mjs /etc/phonekey/phonekey.env
```

### Step 4 — Initialize Persistent SQLite Database & Migrations
```bash
cd /opt/phonekey/Server
sudo -u phonekey bash -c 'set -a; source /etc/phonekey/phonekey.env; set +a; npx prisma migrate deploy'
sudo chmod 600 /var/lib/phonekey/phonekey.db
```

### Step 5 — Configure Reverse Proxy with Automatic HTTPS & WSS
#### Option A: Caddy (Recommended — Automatic Let's Encrypt TLS)
```bash
sudo apt install -y caddy
sudo cp /opt/phonekey/Server/deploy/caddy/Caddyfile.example /etc/caddy/Caddyfile
sudo nano /etc/caddy/Caddyfile   # Replace relay.example.com with your domain
sudo caddy validate --config /etc/caddy/Caddyfile
sudo systemctl enable --now caddy
```

#### Option B: Nginx + Certbot
```bash
sudo apt install -y nginx certbot python3-certbot-nginx
sudo cp /opt/phonekey/Server/deploy/nginx/phonekey.conf.example /etc/nginx/sites-available/phonekey.conf
sudo nano /etc/nginx/sites-available/phonekey.conf   # Replace relay.example.com
sudo ln -s /etc/nginx/sites-available/phonekey.conf /etc/nginx/sites-enabled/phonekey.conf
sudo certbot --nginx -d relay.example.com
sudo nginx -t && sudo systemctl reload nginx
```

### Step 6 — Firewall Configuration (UFW)
Expose **ONLY** SSH (22), HTTP (80, ACME redirect only), and HTTPS (443). Never expose port `8443` publicly!
```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow OpenSSH
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw enable
sudo ufw status verbose
```

### Step 7 — Start Hardened `systemd` Service
```bash
sudo cp /opt/phonekey/Server/deploy/systemd/phonekey-server.service.example /etc/systemd/system/phonekey-server.service
sudo systemctl daemon-reload
sudo systemctl enable --now phonekey-server
sudo systemctl status phonekey-server
sudo journalctl -u phonekey-server -n 50 --no-pager
```

---

## 4. Verification & Rollback Commands

### Post-Deployment Verification (from Windows PowerShell or Linux)
```powershell
# 1. Verify minimal public HTTPS health endpoint
Invoke-RestMethod "https://relay.yourdomain.com/api/v1/health" | ConvertTo-Json

# Expected minimal production payload:
# {
#   "status": "ok",
#   "service": "phonekey-server",
#   "protocolVersion": 1,
#   "database": "connected",
#   "windowsUnlockAuthority": false
# }

# 2. Verify unauthenticated /health/details is rejected (HTTP 401)
try { Invoke-WebRequest "https://relay.yourdomain.com/api/v1/health/details" } catch { $_.Exception.Response.StatusCode }

# 3. Verify authenticated diagnostics with HEALTH_DIAGNOSTICS_TOKEN
Invoke-RestMethod "https://relay.yourdomain.com/api/v1/health/details" `
  -Headers @{ "X-PhoneKey-Diagnostics-Token" = "<YOUR_DIAGNOSTICS_TOKEN>" } | ConvertTo-Json
```

### Emergency Rollback Procedure
```bash
# 1. Stop service cleanly
sudo systemctl stop phonekey-server

# 2. Restore previous release code (git checkout <previous-tag-or-commit> && npm ci && npm run build)
# 3. If database rollback is required, restore verified SQLite backup:
cd /opt/phonekey/Server
sudo -u phonekey bash -c 'set -a; source /etc/phonekey/phonekey.env; set +a; node scripts/restore-sqlite.mjs /var/backups/phonekey/phonekey-backup-<TIMESTAMP>.db'

# 4. Restart service and verify health
sudo systemctl start phonekey-server
sudo systemctl status phonekey-server
```
