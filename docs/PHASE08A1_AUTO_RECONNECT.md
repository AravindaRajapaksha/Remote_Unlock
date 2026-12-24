# PhoneKey — Phase 08A.1: Automatic Connection & Reconnection Architecture

**Product:** PhoneKey — Your Phone. Your Key.  
**Developer:** Nuranova Solutions  
**Scope:** Automatic Android startup connection, Wi-Fi loss/recovery, offline LAN support (without public internet), bounded exponential reconnection, expired session recovery, secure PC DHCP IP rediscovery, and Android/Samsung background execution guidance.

---

## 1. Confirmed Root Causes Fixed

1. **No automatic startup / process-recreation / foreground-resume trigger**  
   `PhoneKeyApplication.onCreate()`, `PhoneKeyConnectionManager`, and `MainActivity.onResume()` previously left the client in `DISCONNECTED` until the user manually tapped **Connect**.
2. **Broken `ConnectivityManager.registerDefaultNetworkCallback` handling on Wi-Fi toggle & offline LANs**  
   - On Wi-Fi disable, `onLost(network)` cleared `activeDefaultNetwork = null` **without closing the half-open WebSocket or transitioning out of `CONNECTED_AND_AUTHENTICATED`**.
   - On Wi-Fi re-enable, `onAvailable(network)` evaluated `prev != null && !prev.equals(network)` as **`false`** (because `prev` was `null`), so `handleNetworkTransition()` did nothing while the dead half-open socket stayed stuck in `CONNECTED_AND_AUTHENTICATED`.
   - `registerDefaultNetworkCallback` only fires for Android's validated public-internet default network (`NET_CAPABILITY_INTERNET` + `NET_CAPABILITY_VALIDATED`), causing Wi-Fi LANs without public internet access to never trigger automatic connectivity.
3. **No stale-heartbeat liveness watchdog on Android WebSocket**  
   Dead half-open sockets were not actively cancelled when `HEARTBEAT_ACK` stopped arriving.
4. **No automatic secure rediscovery on PC DHCP IP change**  
   Unreachable configured LAN IPs retried the old address indefinitely instead of discovering the pinned `serverId` and cryptographically verifying its unchanged ECDSA P-256 SPKI pin.
5. **Premature foreground service stop & conflated states**  
   `PhoneKeyRelayService` stopped itself on transient `DISCONNECTED` states instead of surviving transient Wi-Fi drops, and permanent failures (`CERTIFICATE_TRUST_FAILED`, `AUTHENTICATION_FAILED`, `MANUALLY_DISCONNECTED`) were not distinguished cleanly.
6. **Half-open socket linger on backend supersession**  
   `Server/src/websocket/wsHub.ts` previously waited for OS TCP close on superseded half-open sockets (`4409`), temporarily leaving stale entries in `activeWebSocketConnections`.

---

## 2. Centralized Android Connection State Machine

```mermaid
stateDiagram-v2
    [*] --> Disconnected
    Disconnected --> WaitingForNetwork : Auto Connect (no Wi-Fi/network)
    Disconnected --> Connecting : Auto Connect / Manual Connect
    WaitingForNetwork --> Connecting : Wi-Fi / Network Available
    Connecting --> DiscoveringServer : Local Wi-Fi PC Unreachable
    DiscoveringServer --> Connecting : Pinned SPKI Verified at New IP
    Connecting --> Authenticating : Health & Session Valid
    Connecting --> SessionExpired : Stored Session Expired
    Connecting --> CertificateTrustFailed : TLS / SPKI Pin Mismatch (Halt Retries)
    Connecting --> Reconnecting : Backend Unavailable (Backoff + Jitter)
    Authenticating --> Connected : DEVICE_AUTH_ACK (Reset Backoff)
    Authenticating --> SessionExpired : INVALID_OR_EXPIRED_SESSION
    Authenticating --> AuthenticationFailed : Permanent Auth Error (Halt Retries)
    Authenticating --> CertificateTrustFailed : WSS TLS Pin Failure (Halt Retries)
    Connected --> WaitingForNetwork : Wi-Fi / Network Lost (Immediate Abort)
    Connected --> Reconnecting : Backend Restart / Drop
    Connected --> ManuallyDisconnected : User Disconnect (Persisted)
    Reconnecting --> WaitingForNetwork : Network Lost
    Reconnecting --> Connecting : Backoff Timer Elapsed
    ManuallyDisconnected --> Connecting : Manual Connect / Re-enable Auto Connect
```

### Security Invariants Preserved

- **Mandatory TLS & SPKI Pinning:** Local Wi-Fi Mode strictly enforces HTTPS/WSS with pinned ECDSA P-256 SPKI verification; cleartext HTTP is prohibited.
- **No Silent Key/Certificate Replacement:** Spoofed discovery responses or mismatched TLS certificates immediately transition to `CertificateTrustFailed`, halt automatic retries, and never transmit credentials.
- **Offline LAN Support:** `AndroidNetworkMonitor` registers a dedicated `TRANSPORT_WIFI` `NetworkRequest` with `NET_CAPABILITY_INTERNET` and `NET_CAPABILITY_VALIDATED` removed, and binds non-loopback Local Wi-Fi sockets to `Network.getSocketFactory()`.
- **Duplicate Connection Prevention:** Monotonic `attemptGeneration` + single-flight `connectingOrOpen` guard ensure strictly one authenticated Android WebSocket per device; backend immediately detaches and schedules termination for superseded half-open sockets (`4409`).
- **Windows Safety Unchanged:** `windowsUnlockAuthority=false`, `WindowsUnlockImplemented=false`, and the native C++ Credential Provider prototype remains unregistered.

---

## 3. Data-Preserving Android Update Instructions

Update PhoneKey on your **Samsung Galaxy S21 FE** **without losing** existing Android Keystore biometric keys, device registration, pinned Local Wi-Fi certificate, or paired computer records:

1. Connect the Samsung Galaxy S21 FE via USB with USB Debugging authorized (only needed briefly to install the APK update).
2. Run **upgrade install (`-r`)** using the exact same signing key (Debug APK over existing Debug install):
   ```powershell
   adb install -r Android/app/build/outputs/apk/debug/app-debug.apk
   ```
   > **Important:** Do **NOT** uninstall the existing app before installing, and do **NOT** run `adb install` with a differently signed APK, or Android will refuse the in-place upgrade or wipe Android Keystore keys.
3. Disconnect the USB cable completely before beginning wireless tests.

---

## 4. Android & Samsung Galaxy S21 FE Background Execution Limitations

PhoneKey complies strictly with Android background execution and biometric policies (no hidden background `BiometricPrompt`, no Firebase/FCM cloud relay, no OS policy bypasses):

- **Foreground Relay Service (Opt-In):** When enabled in **Settings -> Keep encrypted WSS relay active in background**, PhoneKey runs an Android-compliant `dataSync` foreground service with a persistent user-visible notification and Disconnect action. It stays alive across transient Wi-Fi drops and backend restarts, and stops cleanly on manual disconnect, certificate trust failure, authentication failure, or device revocation.
- **Screen-Off & Doze Mode:** When the screen is off and the device enters Android Doze mode, OS network maintenance windows may delay heartbeats or pause background sockets until wake-up or maintenance windows.
- **Samsung One UI Battery Optimization & Sleeping Apps:** Samsung's Device Care may place apps into *Sleeping* or *Deep Sleeping* lists, suspending background sockets and delaying notifications. For best wireless responsiveness on Samsung Galaxy S21 FE:
  1. Open **Settings -> Apps -> PhoneKey -> Battery** and select **Unrestricted**.
  2. Open **Settings -> Battery and device care -> Battery -> Background usage limits -> Never sleeping apps** and add **PhoneKey**.
  3. Confirm **Settings -> Apps -> PhoneKey -> Notifications** is enabled.
- **Android 15+ `dataSync` Runtime Budget:** Android 15+ enforces a bounded foreground service runtime window (6 hours per 24-hour period for `dataSync`). PhoneKey handles `Service.onTimeout(...)` cleanly without crashing; opening PhoneKey automatically resumes connectivity via Auto Connect.
- **Session Expiration (>15 min offline):** While connected, PhoneKey rotates short-lived sessions silently without fingerprint prompts. If the phone remains offline longer than the 15-minute session TTL, Android transitions cleanly to `Session Expired`, posts a notification if backgrounded, and prompts for fingerprint Proof-of-Possession login when opened.
- **Force-Stop & Device Reboot:** If the user force-stops PhoneKey or reboots the phone, Android does not auto-launch the app in the background until the user opens PhoneKey once (after which Auto Connect immediately restores the encrypted relay).

Continuous background connectivity is **not guaranteed** under all Android OEM battery, Doze, force-stop, or reboot conditions.

---

## 5. Physical Samsung Galaxy S21 FE Manual Testing Checklist (USB Disconnected)

> Perform all 8 checks with the USB cable **disconnected** and both devices on the same private Wi-Fi network.

1. **Startup Auto-Connect:** Start the Windows stack via `.\scripts\start-phonekey-wifi.ps1`. Open PhoneKey on the Samsung Galaxy S21 FE without tapping **Connect**. Confirm it reaches **Connected & Authenticated** automatically and Windows shows the smartphone **Online** with `activeWebSocketConnections = 2`.
2. **Wi-Fi Toggle Recovery:** Toggle Wi-Fi **OFF** on the S21 FE -> confirm PhoneKey switches to **Waiting for Network** and Windows marks the phone **Offline**. Toggle Wi-Fi **ON** -> confirm PhoneKey automatically reconnects to **Connected & Authenticated** without tapping **Connect** and `activeWebSocketConnections` returns to `2` (no duplicate sockets).
3. **Backend Restart Recovery:** Stop the Windows stack (`.\scripts\stop-phonekey.ps1`) -> confirm PhoneKey enters **Reconnecting** with exponential backoff. Restart (`.\scripts\start-phonekey-wifi.ps1`) -> confirm PhoneKey automatically reconnects and authenticates.
4. **Auto Connect Disabled Persistence:** On the **Connections** tab (or **Settings**), toggle **Auto Connect OFF**, swipe-close PhoneKey, and reopen it -> confirm it stays **Disconnected** and does not auto-connect. Toggle **Auto Connect ON** -> confirm it immediately connects automatically.
5. **Manual Disconnect Suppression:** While connected, tap **Disconnect** -> confirm status is **Manually Disconnected**. Toggle Wi-Fi OFF/ON and reopen the app -> confirm it remains **Manually Disconnected**. Tap **Connect** -> confirm normal connectivity and auto-reconnect resume.
6. **Foreground Resume Recovery:** Leave the app backgrounded for a few minutes (or lock/unlock screen), return to PhoneKey -> confirm connection stays healthy or recovers automatically.
7. **Expired Session Recovery:** Keep Wi-Fi OFF for >16 minutes so the 15-minute backend session expires, then turn Wi-Fi ON and open PhoneKey -> confirm it prompts for fingerprint session login cleanly instead of looping infinitely.
8. **End-to-End Wireless Fingerprint Authorization & Cancellation:** After automatic reconnection (without tapping Connect), trigger **Request Fingerprint Authentication** from Windows PhoneKey -> verify real fingerprint approval succeeds (`AUTHORIZATION VERIFIED — WINDOWS UNLOCK NOT IMPLEMENTED`) and a second request cancelled on Android classifies cleanly as cancelled.
