---
description: PhoneKey workspace security invariants, autonomous QA discipline, and checkpoint workflow
---

# PhoneKey Workspace Rules

1. **Multi-Computer Startup & Checkpoint First:** Never assume a specific host (`RUSALA_SM02` vs. `SHEHAN`). Start every session by running `scripts/phonekey-env-check.ps1`, reading `docs/PHONEKEY_CURRENT_CHECKPOINT_REPORT.md`, and inspecting `git status --short` + branch/remote sync before pulling or editing. Preserve all valid uncommitted work; never force-push or discard local edits.
2. **Reuse Automation Scripts:** Prefer `scripts/phonekey-env-check.ps1`, `scripts/phonekey-diagnostics.ps1`, `scripts/phonekey-test.ps1`, `scripts/android-*.ps1`, `scripts/start-phonekey-wifi.ps1`, and `scripts/stop-phonekey.ps1` over ad-hoc one-liners. Keep all PowerShell scripts strictly 7-bit ASCII, compatible with Windows PowerShell 5.1 and PowerShell 7+, and free of hardcoded computer names, usernames, drive letters, paths, or IP addresses.
3. **Never Pollute Git / Keep Runtime State Local:** Save temporary screenshots, UI hierarchy dumps, and diagnostic captures under `.phonekey-tmp/` (gitignored). Never commit private keys, TLS keys, `.db`/`.sqlite`, `.dpapi`, `.pem`, `.key`, `.env`, `settings.json`, `windows-identity.json`, `trusted-devices.json`, or machine-specific authentication data. Never copy private cryptographic identities between computers.
4. **Preserve Keys & Data:** Always install Android APKs with data preservation (`adb install -r --user 0`). Never run `adb uninstall`, `pm clear`, or destructive database resets without explicit user approval.
5. **Security Fail-Closed:** Maintain `windowsUnlockAuthority=false`, keep `PhoneKey.CredentialProvider` unregistered, enforce ACL-hardened Named Pipe IPC caller authorization, never bypass biometric prompts, never silently approve pairings, and never commit/push to GitHub unless explicitly asked.
6. **Honest Reporting:** Separate confirmed runtime evidence from assumptions. Report passed, failed, blocked, and skipped tests accurately without conflating skipped or simulated tests with live physical verification.
