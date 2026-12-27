---
description: PhoneKey workspace security invariants, autonomous QA discipline, and checkpoint workflow
---

# PhoneKey Workspace Rules

1. **Checkpoint First:** Always read `docs/PHONEKEY_CURRENT_CHECKPOINT_REPORT.md` and run `git status --short` before making any changes. Preserve all valid uncommitted work.
2. **Reuse Automation Scripts:** Prefer `scripts/phonekey-diagnostics.ps1`, `scripts/phonekey-test.ps1`, `scripts/android-*.ps1`, `scripts/start-phonekey-wifi.ps1`, and `scripts/stop-phonekey.ps1` over ad-hoc one-liners. Keep all PowerShell scripts strictly 7-bit ASCII and compatible with Windows PowerShell 5.1 and PowerShell 7+.
3. **Never Pollute Git:** Save temporary screenshots, UI hierarchy dumps, and diagnostic captures under `.phonekey-tmp/` (gitignored). Never commit `.db`, `.dpapi`, `.pem`, `.key`, `.env`, or secret artifacts.
4. **Preserve Keys & Data:** Always install Android APKs with data preservation (`adb install -r --user 0`). Never run `adb uninstall`, `pm clear`, or destructive database resets without explicit user approval.
5. **Security Fail-Closed:** Maintain `windowsUnlockAuthority=false`, keep `PhoneKey.CredentialProvider` unregistered, enforce ACL-hardened Named Pipe IPC caller authorization, never bypass biometric prompts, never silently approve pairings, and never commit/push to GitHub unless explicitly asked.
6. **Honest Reporting:** Separate confirmed runtime evidence from assumptions. Report passed, failed, blocked, and skipped tests accurately without conflating skipped or simulated tests with live physical verification.
