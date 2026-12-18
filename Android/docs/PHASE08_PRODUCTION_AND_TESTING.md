# PhoneKey Android — Phase 08 Production Connectivity, Background Restrictions & Testing

**Application:** `com.nuranova.phonekey` (Native Java + XML + AndroidX BiometricPrompt + Android Keystore ECDSA P-256)

---

## 1. Production Transport Security Guarantees

- **Strict HTTPS & WSS Only in Release Builds:**
  - `Android/app/src/main/res/xml/network_security_config.xml` sets `<base-config cleartextTrafficPermitted="false">` trusting only system root CAs.
  - `ServerUrlPolicy`, `PhoneKeyApiClient`, and `PhoneKeyWebSocketClient` all independently enforce `https://` / `wss://` in release builds and enforce `ConnectionSpec.MODERN_TLS` (TLS 1.2 / 1.3).
  - Zero trust-all `X509TrustManager` or disabled `HostnameVerifier` implementations exist anywhere in the codebase.
  - Debug-only loopback cleartext (`127.0.0.1`, `localhost`, `::1` for `adb reverse`) exists strictly under `app/src/debug/` and is stripped from Release builds.
- **Session & Enrollment Credential Hygiene:**
  - Short-lived session tokens are encrypted at rest with Keystore AES-256-GCM (`EncryptedSessionStore`), bound strictly to `serverUrl` (never sent cross-server), rotated proactively before expiry, and refreshed in-band over WSS (`SESSION_REFRESH`).
  - Registration enrollment tokens (`X-PhoneKey-Enrollment-Token`) are held strictly in memory, sent only in HTTP headers, never persisted to `SharedPreferences`, and cleared immediately after registration.
- **Zero Biometric Data Exposure:**
  - Raw fingerprints and biometric templates are never accessed, stored, or transmitted. Every challenge signature requires strong foreground `BiometricPrompt` + `CryptoObject` authorization backed by Android Keystore.

---

## 2. Background Execution, Battery Optimization & Notification Delivery

PhoneKey intentionally **does NOT use external third-party push relays (such as Firebase Cloud Messaging / Google Play Services)** unless explicitly approved in a future phase, keeping the architecture 100% self-hosted and dependency-minimal.

### Android-Compliant Background Mechanism Implemented
1. **Runtime `POST_NOTIFICATIONS` Permission (Android 13+ / API 33+):**
   - `MainActivity` requests `POST_NOTIFICATIONS` at runtime when notifications are enabled so incoming background challenge notifications are never silently dropped.
2. **User-Visible Foreground Relay Service (`PhoneKeyRelayService`, `foregroundServiceType="dataSync"`):**
   - Controlled by an explicit user toggle in **Settings**: *"Keep encrypted WSS relay active in background (shows persistent notification)"*.
   - Displays a transparent, low-importance ongoing notification (`PhoneKey Relay Active (Encrypted WSS)`) with a one-tap **Disconnect** action.
   - Monitors network transitions via `ConnectivityManager.NetworkCallback` so switching between **Wi-Fi and 4G/5G Mobile Data** immediately refreshes the WSS connection instead of hanging on a stale NAT socket.
3. **Notification-to-Activity Biometric Handoff:**
   - When a fresh `AUTH_CHALLENGE` arrives while PhoneKey is backgrounded, `PhoneKeyNotificationHelper` posts a high-priority notification (**"PhoneKey Authentication Challenge — Tap to verify fingerprint for <computer>"**).
   - Tapping the notification opens `MainActivity` to the Authentication tab and presents the native `BiometricPrompt` bound to `CryptoObject`. PhoneKey **never** attempts to bypass Android background activity or biometric restrictions.

### Documented Android OS & OEM Limitations (Honest Expectations)
| Condition | Actual Android Behavior | User Action / Guidance |
|---|---|---|
| **App Force-Stopped** (via Android App Info -> Force Stop) | Android terminates all processes, services, and network callbacks until the user manually launches PhoneKey again. | Re-open PhoneKey and tap **Connect**. |
| **Phone Screen Locked** | Challenge notification appears on the lock screen (if lock-screen notifications are enabled); tapping it requires unlocking the device before `BiometricPrompt` completes signing. | Unlock screen / tap notification to authenticate. |
| **Android Doze / Aggressive OEM Battery Optimization (Samsung One UI)** | Without the Foreground Relay toggle enabled (or if Samsung "Deep Sleeping Apps" suspends PhoneKey), Android may freeze background sockets after several minutes idle. | Enable **Keep encrypted WSS relay active in background** in PhoneKey Settings, and optionally set Android Battery usage for PhoneKey to **Unrestricted** on Samsung One UI. |
| **Android 15+ `dataSync` Foreground Service Quota** | Android 15 (API 35+) enforces a 6-hour rolling 24-hour runtime budget on `dataSync` foreground services (`Service.onTimeout`). `PhoneKeyRelayService` stops cleanly without crashing if the quota is reached. | Re-open PhoneKey when needed; long-term 24/7 wake-up while completely sleeping would require an explicitly approved push wake-up service (e.g., UnifiedPush or FCM) in a future phase. |

---

## 3. Automated Build & Unit Test Commands (PowerShell)

Run from `Android/`:
```powershell
# Run all JVM unit tests (including Phase08ProductionSecurityTest)
.\gradlew.bat testDebugUnitTest --no-daemon

# Build Debug APK (for USB ADB testing) and Release APK (strict HTTPS/WSS, minified)
.\gradlew.bat assembleDebug --no-daemon
.\gradlew.bat assembleRelease --no-daemon
```
*(Note: `assembleRelease` builds an unsigned release APK until you configure your private Android release keystore in `app/build.gradle` or sign with `apksigner`.)*

---

## 4. Manual Public-Internet Test Procedure (Samsung Galaxy S21 FE)

1. Disconnect the USB cable from your Samsung Galaxy S21 FE and run `adb reverse --remove-all` on Windows.
2. Disable Wi-Fi on the S21 FE so the phone communicates purely over **Mobile Data (4G/5G)** while Windows uses **Wi-Fi / Ethernet**.
3. Open **PhoneKey -> Settings**:
   - Configure `https://relay.yourdomain.com`, matching production `Owner Key`, and production enrollment token.
   - Confirm the migration dialog and verify HTTPS health succeeds.
   - Optionally enable **Keep encrypted WSS relay active in background** and grant Notification permission if prompted.
4. Register (`BiometricPrompt` PoP), connect (`wss://relay.yourdomain.com/ws`), and complete QR pairing with Windows.
5. **Foreground Authorization Test:** Request authentication from Windows -> verify `BiometricPrompt` appears on S21 FE -> touch fingerprint -> confirm both devices show verified authorization (`Windows unlock integration is not implemented`).
6. **Background Notification Test:** Press Home on S21 FE (keep foreground relay service active) -> request authentication from Windows -> tap the Android notification -> verify `BiometricPrompt` opens and completes signing cleanly.
7. **Cancellation Test:** Trigger another request and tap **Cancel** on `BiometricPrompt` -> verify both Android and Windows show `Cancelled` (never `MalformedResponse`).
8. **Network Switching Test:** Toggle Wi-Fi ON and OFF on S21 FE while connected -> verify `NetworkCallback` automatically reconnects WSS without manual intervention.
9. **Relay Restart Test:** Restart `phonekey-server` on the Linux host -> verify Android reconnects automatically with bounded exponential backoff + jitter.
