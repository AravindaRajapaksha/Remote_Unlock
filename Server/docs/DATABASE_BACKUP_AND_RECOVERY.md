# PhoneKey — SQLite Persistence, Backup & Recovery Guide

**Database Engine:** SQLite via Prisma ORM (`WAL` journal mode, `busy_timeout = 5000`, `foreign_keys = ON`, `synchronous = FULL` in production).

---

## 1. Persistence & Filesystem Requirements

1. **Durable Disk Mandatory:** SQLite MUST be stored on a persistent local filesystem (e.g., `/var/lib/phonekey/phonekey.db`). In `NODE_ENV=production`, PhoneKey Server **fails closed at startup** if `DATABASE_URL` points to `:memory:`, `/tmp`, `/var/tmp`, `/dev/shm`, or OS temporary storage.
2. **Single Instance Only:** Run **exactly one** `phonekey-server` process against a given SQLite file. Do not mount SQLite across multiple horizontally scaled containers or NFS/SMB shares.
3. **Strict Linux Filesystem Permissions:**
   ```bash
   sudo chown -R phonekey:phonekey /var/lib/phonekey /var/backups/phonekey
   sudo chmod 700 /var/lib/phonekey /var/backups/phonekey
   sudo chmod 600 /var/lib/phonekey/phonekey.db*
   ```
4. **When to Upgrade to PostgreSQL (Future):** Only if scaling beyond a single personal host (e.g., multi-node HA cluster or thousands of concurrent users). Do not migrate unnecessarily for personal single-server use.

---

## 2. Applying Production Migrations Safely

Because SQLite locks schema changes while a process is actively writing (and Windows locks Prisma's native engine DLL while Node is running), always stop the server cleanly before applying migrations:

### Linux (`systemd`)
```bash
sudo systemctl stop phonekey-server
cd /opt/phonekey/Server
sudo -u phonekey bash -c 'set -a; source /etc/phonekey/phonekey.env; set +a; node scripts/backup-sqlite.mjs /var/backups/phonekey'
sudo -u phonekey bash -c 'set -a; source /etc/phonekey/phonekey.env; set +a; npx prisma migrate deploy'
sudo systemctl start phonekey-server
```

### Windows (Local Development)
```powershell
# Stop any running 'npm run dev' first, then:
cd Server
npx prisma generate
npx prisma migrate deploy
```

---

## 3. Online Consistent Backups (`VACUUM INTO`)

Never copy `phonekey.db` with plain `cp` while the server is running in WAL mode (active transactions live in `phonekey.db-wal`). Use the included online backup script, which executes SQLite's atomic `VACUUM INTO` and generates a `.sha256` checksum manifest:

```bash
cd /opt/phonekey/Server
sudo -u phonekey bash -c 'set -a; source /etc/phonekey/phonekey.env; set +a; node scripts/backup-sqlite.mjs /var/backups/phonekey'
```

### Automated Daily Backup (`cron` for `phonekey` user)
```bash
sudo crontab -u phonekey -e
```
Add:
```cron
# Daily 03:15 UTC consistent SQLite backup + prune backups older than 14 days
15 3 * * * /bin/bash -c 'set -a; source /etc/phonekey/phonekey.env; set +a; cd /opt/phonekey/Server && /usr/bin/node scripts/backup-sqlite.mjs /var/backups/phonekey && find /var/backups/phonekey -name "phonekey-backup-*.db*" -mtime +14 -delete'
```
Optionally sync `/var/backups/phonekey` to encrypted off-host backup storage (e.g., `rclone` with encryption or `restic`).

---

## 4. Database Restoration & Recovery After Server Restart

### Automatic Recovery After Unexpected Server Restart
With `journal_mode = WAL` and `synchronous = FULL`, SQLite automatically recovers committed transactions from `phonekey.db-wal` upon restart. Registered devices, device pairings (`DeviceLink`), and unexpired sessions remain intact automatically.

### Full Backup Restoration Procedure
1. **Stop the server** so no process holds the database or WAL files:
   ```bash
   sudo systemctl stop phonekey-server
   ```
2. **Run `restore-sqlite.mjs`** (verifies the `.sha256` manifest, saves a `.pre-restore-*.bak` safety copy of the current DB, removes stale `-wal`/`-shm` sidecars, and restores with `chmod 600`):
   ```bash
   cd /opt/phonekey/Server
   sudo -u phonekey bash -c 'set -a; source /etc/phonekey/phonekey.env; set +a; node scripts/restore-sqlite.mjs /var/backups/phonekey/phonekey-backup-<TIMESTAMP>.db'
   ```
3. **Ensure migrations match code version and restart:**
   ```bash
   sudo -u phonekey bash -c 'set -a; source /etc/phonekey/phonekey.env; set +a; npx prisma migrate deploy'
   sudo systemctl start phonekey-server
   ```
4. **Verify health:**
   ```bash
   curl -fsS https://relay.yourdomain.com/api/v1/health
   ```

---

## 5. Development vs. Production Database Separation

- **Do NOT copy your local development `Server/prisma/phonekey.db` to production.** Development records contain local loopback device metadata, dev session rows, and predictable local test identifiers.
- Always initialize a **fresh** production database via `npx prisma migrate deploy` and follow [DEVICE_MIGRATION.md](./DEVICE_MIGRATION.md) to cleanly register and pair your existing Windows and Android devices (preserving their hardware/OS cryptographic keys).
