package com.nuranova.phonekey.network;

import android.content.Context;
import android.net.nsd.NsdManager;
import android.net.nsd.NsdServiceInfo;
import android.net.wifi.WifiManager;
import android.os.Build;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.nuranova.phonekey.model.DiscoveredLocalServer;
import com.nuranova.phonekey.model.TrustedLocalServerIdentity;
import com.nuranova.phonekey.protocol.ProtocolConstants;
import com.nuranova.phonekey.protocol.ServerUrlPolicy;

import org.json.JSONException;
import org.json.JSONObject;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/**
 * Discovers PhoneKey Local Wi-Fi computers on the same private Wi-Fi network using BOTH
 * Android mDNS/DNS-SD ({@code _phonekey._tcp.}) and direct LAN UDP probe ({@code UDP 45843}).
 *
 * <p>Security invariant: Discovery advertisements are strictly unauthenticated hints.
 * Spoofed packets claiming public IPs, mismatched source IPs, cleartext endpoints, or unknown
 * server IDs are filtered or clearly marked untrusted. Credentials are NEVER transmitted until
 * full pinned TLS verification succeeds.</p>
 */
public final class LanDiscoveryManager {

    /**
     * Injectable local network discovery provider for testable PC IP rediscovery.
     */
    public interface DiscoveryProvider {
        @NonNull
        List<DiscoveredLocalServer> discover(@Nullable TrustedLocalServerIdentity pinnedServer, int timeoutMillis);
    }

    public static final String MDNS_SERVICE_TYPE = "_phonekey._tcp.";
    public static final int DEFAULT_UDP_DISCOVERY_PORT = 45843;
    public static final String MULTICAST_DISCOVERY_ADDR = "239.255.84.43";
    public static final String PROBE_TYPE = "PHONEKEY_DISCOVER_V1";
    public static final String RESPONSE_TYPE = "PHONEKEY_DISCOVER_RESPONSE_V1";

    private LanDiscoveryManager() {}

    /**
     * Strictly parses and validates an incoming LAN UDP discovery reply.
     * Rejects spoofed public IPs, mismatched sender IPs, non-TLS entries, and malformed frames.
     */
    @Nullable
    public static DiscoveredLocalServer parseDiscoveryResponse(
            @Nullable String rawJson,
            @Nullable String senderIp,
            @Nullable TrustedLocalServerIdentity pinnedServer
    ) {
        if (rawJson == null || rawJson.length() > 2048 || senderIp == null) {
            return null;
        }
        String cleanSender = senderIp.trim();
        if (!ServerUrlPolicy.isPrivateLanOrLoopbackHost(cleanSender)) {
            return null;
        }

        try {
            JSONObject obj = new JSONObject(rawJson.trim());
            if (!RESPONSE_TYPE.equals(obj.optString("type", ""))) {
                return null;
            }
            if (obj.optInt("protocolVersion", -1) != ProtocolConstants.CURRENT_PROTOCOL_VERSION) {
                return null;
            }
            if (!obj.optBoolean("tls", false)) {
                return null;
            }

            String serverId = obj.optString("serverId", "").trim();
            String computerName = obj.optString("computerName", "").trim();
            String claimedLanIp = obj.optString("lanIp", "").trim();
            int port = obj.optInt("port", -1);
            String spkiPrefix = obj.optString("spkiPinPrefix", "").trim();

            if (serverId.isEmpty() || computerName.isEmpty() || port < 1 || port > 65535) {
                return null;
            }
            if (!ServerUrlPolicy.isPrivateLanOrLoopbackHost(claimedLanIp)) {
                return null;
            }
            // Anti-spoofing: reject advertisements redirecting Android to a different IP than the LAN responder
            if (!ServerUrlPolicy.isLoopbackHost(cleanSender) && !claimedLanIp.equals(cleanSender)) {
                return null;
            }

            String effectiveIp = ServerUrlPolicy.isLoopbackHost(cleanSender) ? claimedLanIp : cleanSender;
            String httpsBaseUrl = "https://" + effectiveIp + ":" + port;

            boolean isPinnedMatch = pinnedServer != null
                    && pinnedServer.getServerId().equals(serverId)
                    && (spkiPrefix.isEmpty()
                    || pinnedServer.getSpkiPinSha256().replace(":", "").toUpperCase(java.util.Locale.US)
                    .startsWith(spkiPrefix.toUpperCase(java.util.Locale.US)));

            boolean ipChanged = isPinnedMatch
                    && !pinnedServer.getLastKnownBaseUrl().equalsIgnoreCase(httpsBaseUrl);

            return new DiscoveredLocalServer(
                    serverId,
                    computerName,
                    effectiveIp,
                    port,
                    httpsBaseUrl,
                    spkiPrefix,
                    "LAN UDP",
                    isPinnedMatch,
                    ipChanged
            );
        } catch (JSONException ignored) {
            return null;
        }
    }

    /**
     * Runs a bounded synchronous discovery sweep (invoke on a background thread only!).
     */
    @NonNull
    public static List<DiscoveredLocalServer> discoverLocalServers(
            @NonNull Context context,
            @Nullable TrustedLocalServerIdentity pinnedServer,
            int timeoutMillis
    ) {
        Map<String, DiscoveredLocalServer> foundByKey = Collections.synchronizedMap(new LinkedHashMap<>());
        int clampedTimeout = Math.max(1000, Math.min(6000, timeoutMillis));

        WifiManager.MulticastLock multicastLock = null;
        try {
            WifiManager wifi = (WifiManager) context.getApplicationContext().getSystemService(Context.WIFI_SERVICE);
            if (wifi != null) {
                multicastLock = wifi.createMulticastLock("PhoneKey-LanDiscovery");
                multicastLock.setReferenceCounted(false);
                multicastLock.acquire();
            }
        } catch (Exception ignored) {
            // Best-effort multicast lock
        }

        try {
            // 1. Direct LAN UDP probe (works even when consumer routers suppress mDNS)
            runUdpProbeSweep(foundByKey, pinnedServer, DEFAULT_UDP_DISCOVERY_PORT, clampedTimeout / 2);

            // 2. Android NsdManager mDNS/DNS-SD discovery (_phonekey._tcp.)
            runNsdDiscoverySweep(context, foundByKey, pinnedServer, clampedTimeout / 2);
        } finally {
            if (multicastLock != null && multicastLock.isHeld()) {
                try {
                    multicastLock.release();
                } catch (Exception ignored) {
                    // Ignore release race
                }
            }
        }

        return new ArrayList<>(foundByKey.values());
    }

    private static void runUdpProbeSweep(
            @NonNull Map<String, DiscoveredLocalServer> sink,
            @Nullable TrustedLocalServerIdentity pinnedServer,
            int udpPort,
            int timeoutMs
    ) {
        byte[] probeBytes = ("{\"type\":\"" + PROBE_TYPE + "\"}").getBytes(StandardCharsets.UTF_8);
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.setBroadcast(true);
            socket.setSoTimeout(350);

            List<InetAddress> targets = collectBroadcastTargets();
            for (InetAddress target : targets) {
                try {
                    socket.send(new DatagramPacket(probeBytes, probeBytes.length, target, udpPort));
                } catch (Exception ignored) {
                    // Best-effort send across candidate subnet broadcast targets
                }
            }

            long deadline = System.currentTimeMillis() + Math.max(500, timeoutMs);
            byte[] buf = new byte[2048];
            while (System.currentTimeMillis() < deadline) {
                DatagramPacket packet = new DatagramPacket(buf, buf.length);
                try {
                    socket.receive(packet);
                    String body = new String(packet.getData(), packet.getOffset(), packet.getLength(), StandardCharsets.UTF_8);
                    String senderIp = packet.getAddress() != null ? packet.getAddress().getHostAddress() : null;
                    DiscoveredLocalServer parsed = parseDiscoveryResponse(body, senderIp, pinnedServer);
                    if (parsed != null) {
                        sink.put(parsed.getServerId() + "@" + parsed.getLanIp(), parsed);
                    }
                } catch (SocketTimeoutException ignored) {
                    // Continue until deadline
                }
            }
        } catch (Exception ignored) {
            // Network interface unavailable — manual IP fallback remains available
        }
    }

    private static void runNsdDiscoverySweep(
            @NonNull Context context,
            @NonNull Map<String, DiscoveredLocalServer> sink,
            @Nullable TrustedLocalServerIdentity pinnedServer,
            int timeoutMs
    ) {
        NsdManager nsdManager = (NsdManager) context.getApplicationContext().getSystemService(Context.NSD_SERVICE);
        if (nsdManager == null) {
            return;
        }

        CountDownLatch stoppedLatch = new CountDownLatch(1);
        NsdManager.DiscoveryListener listener = new NsdManager.DiscoveryListener() {
            @Override public void onDiscoveryStarted(String serviceType) {}
            @Override public void onStartDiscoveryFailed(String serviceType, int errorCode) { stoppedLatch.countDown(); }
            @Override public void onStopDiscoveryFailed(String serviceType, int errorCode) { stoppedLatch.countDown(); }
            @Override public void onDiscoveryStopped(String serviceType) { stoppedLatch.countDown(); }
            @Override public void onServiceLost(NsdServiceInfo serviceInfo) {}

            @Override
            public void onServiceFound(NsdServiceInfo serviceInfo) {
                if (serviceInfo.getServiceType() == null
                        || !serviceInfo.getServiceType().contains("_phonekey")) {
                    return;
                }
                try {
                    nsdManager.resolveService(serviceInfo, new NsdManager.ResolveListener() {
                        @Override public void onResolveFailed(NsdServiceInfo si, int errorCode) {}

                        @Override
                        public void onServiceResolved(NsdServiceInfo resolved) {
                            InetAddress host = resolved.getHost();
                            if (host == null) return;
                            String ip = host.getHostAddress();
                            int port = resolved.getPort();
                            if (ip == null || !ServerUrlPolicy.isPrivateLanOrLoopbackHost(ip) || port <= 0) {
                                return;
                            }

                            Map<String, byte[]> attrs = resolved.getAttributes();
                            String sid = readTxtAttr(attrs, "sid");
                            String name = readTxtAttr(attrs, "name");
                            String pin = readTxtAttr(attrs, "pin");
                            String tls = readTxtAttr(attrs, "tls");
                            if (sid.isEmpty() || !"1".equals(tls)) {
                                return;
                            }
                            if (name.isEmpty()) {
                                name = resolved.getServiceName() != null ? resolved.getServiceName() : sid;
                            }

                            String httpsUrl = "https://" + ip + ":" + port;
                            boolean isPinned = pinnedServer != null
                                    && pinnedServer.getServerId().equals(sid)
                                    && (pin.isEmpty()
                                    || pinnedServer.getSpkiPinSha256().replace(":", "").toUpperCase(java.util.Locale.US)
                                    .startsWith(pin.toUpperCase(java.util.Locale.US)));
                            boolean ipChanged = isPinned
                                    && !pinnedServer.getLastKnownBaseUrl().equalsIgnoreCase(httpsUrl);

                            DiscoveredLocalServer found = new DiscoveredLocalServer(
                                    sid, name, ip, port, httpsUrl, pin, "mDNS", isPinned, ipChanged
                            );
                            sink.putIfAbsent(sid + "@" + ip, found);
                        }
                    });
                } catch (Exception ignored) {
                    // Best-effort resolve
                }
            }
        };

        try {
            nsdManager.discoverServices(MDNS_SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, listener);
            Thread.sleep(Math.max(400, timeoutMs));
        } catch (Exception ignored) {
            // Ignore NSD errors cleanly
        } finally {
            try {
                nsdManager.stopServiceDiscovery(listener);
                stoppedLatch.await(500, TimeUnit.MILLISECONDS);
            } catch (Exception ignored) {
                // Ignore cleanup races
            }
        }
    }

    @NonNull
    private static String readTxtAttr(@Nullable Map<String, byte[]> attrs, @NonNull String key) {
        if (attrs == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.LOLLIPOP) {
            return "";
        }
        byte[] val = attrs.get(key);
        return val != null ? new String(val, StandardCharsets.UTF_8).trim() : "";
    }

    @NonNull
    private static List<InetAddress> collectBroadcastTargets() {
        List<InetAddress> targets = new ArrayList<>();
        try {
            targets.add(InetAddress.getByName("255.255.255.255"));
            targets.add(InetAddress.getByName(MULTICAST_DISCOVERY_ADDR));
            Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
            while (ifaces != null && ifaces.hasMoreElements()) {
                NetworkInterface nif = ifaces.nextElement();
                if (!nif.isUp() || nif.isLoopback()) continue;
                for (InterfaceAddress ia : nif.getInterfaceAddresses()) {
                    if (ia.getAddress() instanceof Inet4Address
                            && ia.getBroadcast() != null
                            && ServerUrlPolicy.isPrivateRfc1918Ipv4(ia.getAddress().getHostAddress())) {
                        if (!targets.contains(ia.getBroadcast())) {
                            targets.add(ia.getBroadcast());
                        }
                    }
                }
            }
        } catch (Exception ignored) {
            // Keep default targets
        }
        return targets;
    }
}
