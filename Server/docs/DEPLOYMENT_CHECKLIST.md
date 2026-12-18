# PhoneKey — Phase 08 Public Deployment Checklist

Use this checklist before, during, and after deploying the PhoneKey relay to a public HTTPS domain.

---

## 1. Pre-Deployment Security & Readiness Checklist

- [ ] **Explicit Approval Obtained:** Dedicated Linux VPS / persistent Node.js host and domain name approved and provisioned by the project owner.
- [ ] **No Local Server Exposure:** Local development server (`http://127.0.0.1:8443`) remains bound strictly to loopback and is NOT exposed via router port forwarding or tunnels.
- [ ] **Automated Tests Green:**
  - [ ] Server (`npm test`): all tests passing, `npm run lint` & `npm run typecheck` clean, `npm audit` shows 0 vulnerabilities.
  - [ ] Windows (`dotnet test`): all unit & TLS rejection & cancellation tests passing, Release build 0 warnings / 0 errors.
  - [ ] Android (`.\gradlew.bat testDebugUnitTest assembleRelease --no-daemon`): all unit tests passing, Release APK builds cleanly.
- [ ] **Production Secrets Generated:** Run `node Server/scripts/generate-secrets.mjs`; store `REGISTRATION_ENROLLMENT_SECRET` and `HEALTH_DIAGNOSTICS_TOKEN` only in `/etc/phonekey/phonekey.env` (`chmod 640`, never committed to Git).
- [ ] **Production Env Validated:** `node scripts/validate-production-env.mjs /etc/phonekey/phonekey.env` exits `[OK]`.
- [ ] **Persistent SQLite Path Confirmed:** `DATABASE_URL="file:/var/lib/phonekey/phonekey.db"` resides on a durable disk volume (`chmod 700` dir, `chmod 600` DB), `SQLITE_SYNCHRONOUS=FULL`.
- [ ] **Windows Safety Invariants Confirmed:**
  - [ ] `windowsUnlockAuthority = false`
  - [ ] `WindowsUnlockImplemented = false`
  - [ ] Native C++ Credential Provider prototype remains unregistered.

---

## 2. Server Deployment Checklist

- [ ] DNS `A` (and/or `AAAA`) record for `relay.yourdomain.com` resolves to the VPS public IP.
- [ ] UFW firewall permits **only** `22/tcp` (SSH), `80/tcp` (ACME/redirect), and `443/tcp` (HTTPS/WSS). Port `8443` is blocked externally and bound strictly to `127.0.0.1`.
- [ ] Reverse proxy (Caddy or Nginx) configured with TLS 1.2/1.3, valid Let's Encrypt certificate, HSTS, WebSocket `Upgrade` support for `/ws`, and `X-Forwarded-Proto: https`.
- [ ] `npx prisma migrate deploy` completed cleanly as `phonekey` user.
- [ ] `systemd` unit (`phonekey-server.service`) enabled and running (`systemctl is-active phonekey-server` -> `active`).
- [ ] Automated daily `VACUUM INTO` backup cron job configured and tested once manually.

---

## 3. Post-Deployment Verification Checklist

- [ ] `https://relay.yourdomain.com/api/v1/health` returns HTTP `200` with minimal payload (`status: "ok"`, `protocolVersion: 1`, `database: "connected"`, `windowsUnlockAuthority: false`) and `Strict-Transport-Security` header.
- [ ] `http://relay.yourdomain.com/api/v1/health` redirects to HTTPS (or is rejected with HTTP `426` if hitting Node directly).
- [ ] `https://relay.yourdomain.com/api/v1/health/details` returns HTTP `401` without credentials, and HTTP `200` with `X-PhoneKey-Diagnostics-Token`.
- [ ] Unauthenticated `POST /api/v1/devices/register` without `X-PhoneKey-Enrollment-Token` returns HTTP `403`.
- [ ] `sudo systemctl restart phonekey-server` preserves registered devices and pairings cleanly after restart.

---

## 4. Rollback Checklist

- [ ] Capture failing logs: `sudo journalctl -u phonekey-server -n 200 --no-pager > /tmp/phonekey-incident.log`
- [ ] Stop service: `sudo systemctl stop phonekey-server`
- [ ] Restore previous application revision (`git checkout <previous-commit>` + `npm ci` + `npm run build`).
- [ ] Restore last known good SQLite backup using `node scripts/restore-sqlite.mjs <backup.db>` (if schema/data changed).
- [ ] Restart service (`sudo systemctl start phonekey-server`) and re-verify `/api/v1/health`.
- [ ] If clients need to fall back to local development testing temporarily, switch Server URL back to `http://127.0.0.1:8443` (explicit confirmation dialog preserves device keys on both Windows and Android).
