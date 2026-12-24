import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import type { PrismaClient } from '@prisma/client';
import cors from 'cors';
import express, { type Express } from 'express';
import helmet from 'helmet';
import type { Logger } from 'pino';
import { AuthRelayService } from './authentication/authRelayService.js';
import { configureSqlitePragmas, createPrismaClient } from './config/database.js';
import { loadConfig, type AppConfig } from './config/env.js';
import { createApiControllers } from './controllers/apiControllers.js';
import { DeviceService } from './devices/deviceService.js';
import { createRequireDeviceAuth } from './middleware/authMiddleware.js';
import { createErrorHandler } from './middleware/errorHandler.js';
import {
  createApiRateLimiter,
  createAuthenticatedDeviceRateLimiter,
  createAuthRateLimiter,
  createRegistrationRateLimiter,
} from './middleware/rateLimiters.js';
import {
  createDiagnosticsAuthMiddleware,
  createLanOnlyIpMiddleware,
  createRequireHttpsMiddleware,
} from './middleware/securityMiddleware.js';
import { PROTOCOL_CONSTANTS } from './models/protocol.js';
import { LanDiscoveryResponder } from './network/lanDiscoveryResponder.js';
import {
  detectPrivateLanInterfaces,
  selectPrimaryLanInterface,
  type LocalWifiRuntimeInfo,
} from './network/lanNetworkInfo.js';
import { PairingService } from './pairing/pairingService.js';
import { createApiRouter } from './routes/apiRoutes.js';
import { ensureLocalTlsCertificate, type LocalTlsMaterial } from './security/localTlsCert.js';
import { ActivityService } from './services/activityService.js';
import { CleanupService } from './services/cleanupService.js';
import { EnrollmentTokenService } from './services/enrollmentTokenService.js';
import { SessionService } from './services/sessionService.js';
import { createLogger } from './utils/logger.js';
import { PhoneKeyWebSocketHub } from './websocket/wsHub.js';

export interface PhoneKeyServerInstance {
  app: Express;
  httpServer: http.Server;
  isDirectTls: boolean;
  prisma: PrismaClient;
  wsHub: PhoneKeyWebSocketHub;
  cleanupService: CleanupService;
  config: AppConfig;
  logger: Logger;
  getLocalWifiInfo: () => LocalWifiRuntimeInfo | null;
  start: () => Promise<{ host: string; port: number }>;
  stop: () => Promise<void>;
}

export function createPhoneKeyServer(options?: {
  configOverrides?: Partial<Record<string, string | number | boolean>>;
  allowTestEphemeralDb?: boolean;
  prisma?: PrismaClient;
  logger?: Logger;
}): PhoneKeyServerInstance {
  const config = loadConfig(options?.configOverrides, {
    allowTestEphemeralDb: options?.allowTestEphemeralDb,
  });
  const logger = options?.logger ?? createLogger(config.LOG_LEVEL);
  const prisma = options?.prisma ?? createPrismaClient(config.DATABASE_URL);
  const ownsPrisma = !options?.prisma;
  const startedAtMs = Date.now();

  const activityService = new ActivityService(prisma, logger);
  const sessionService = new SessionService(prisma, config, activityService);
  const enrollmentTokenService = new EnrollmentTokenService(prisma, config, activityService);
  const deviceService = new DeviceService(
    prisma,
    config,
    sessionService,
    activityService,
    enrollmentTokenService,
  );
  const pairingService = new PairingService(prisma, config, activityService);
  const authRelayService = new AuthRelayService(prisma, config, activityService);

  const app = express();
  app.disable('x-powered-by');
  if (config.TRUST_PROXY_HOPS > 0) {
    app.set('trust proxy', config.TRUST_PROXY_HOPS);
  }

  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: { defaultSrc: ["'none'"] },
      },
      crossOriginResourcePolicy: { policy: 'same-origin' },
      referrerPolicy: { policy: 'no-referrer' },
      frameguard: { action: 'deny' },
      hsts:
        config.REQUIRE_HTTPS
          ? { maxAge: 31536000, includeSubDomains: true, preload: false }
          : false,
    }),
  );

  // In Local Wi-Fi Mode, strictly block non-LAN / public IP traffic fail-closed
  app.use(createLanOnlyIpMiddleware(config));

  // Reject secrets in URL query parameters and enforce HTTPS in production & Local Wi-Fi Mode
  app.use(createRequireHttpsMiddleware(config));

  const allowedOrigins = config.CORS_ALLOWED_ORIGINS.split(',')
    .map((o) => o.trim())
    .filter(Boolean);

  app.use(
    cors({
      origin: (origin, callback) => {
        if (!origin) {
          // Native Android / Windows / CLI clients send no Origin header
          callback(null, true);
          return;
        }
        callback(null, allowedOrigins.includes(origin));
      },
      methods: ['GET', 'POST', 'PATCH'],
      allowedHeaders: [
        'Content-Type',
        'Authorization',
        'X-PhoneKey-Enrollment-Token',
        'X-PhoneKey-Diagnostics-Token',
      ],
      maxAge: 600,
    }),
  );

  app.use(express.json({ limit: '16kb', strict: true }));
  app.use(createApiRateLimiter(config));

  const detectedLanInterfaces =
    config.DEPLOYMENT_MODE === 'local_wifi' ? detectPrivateLanInterfaces() : [];
  const primaryLanInterface =
    config.DEPLOYMENT_MODE === 'local_wifi'
      ? selectPrimaryLanInterface(config.LOCAL_BIND_ADDRESS || config.HOST, detectedLanInterfaces)
      : null;

  let localTlsMaterial: LocalTlsMaterial | null = null;
  let localWifiRuntimeInfo: LocalWifiRuntimeInfo | null = null;
  let lanDiscoveryResponder: LanDiscoveryResponder | null = null;
  let localPidFilePath: string | null = null;

  const hasExplicitTlsFiles = Boolean(config.TLS_CERT_PATH && config.TLS_KEY_PATH);
  if (config.DEPLOYMENT_MODE === 'local_wifi' && !hasExplicitTlsFiles) {
    const sanIps = detectedLanInterfaces.map((i) => i.ipv4);
    if (
      config.LOCAL_BIND_ADDRESS &&
      config.LOCAL_BIND_ADDRESS !== '0.0.0.0' &&
      config.LOCAL_BIND_ADDRESS !== '::'
    ) {
      sanIps.push(config.LOCAL_BIND_ADDRESS);
    }
    localTlsMaterial = ensureLocalTlsCertificate({
      tlsDir: config.LOCAL_TLS_DIR,
      lanIpv4Addresses: sanIps,
    });
  }

  const isDirectTls = hasExplicitTlsFiles || localTlsMaterial !== null;
  const httpServer: http.Server = isDirectTls
    ? https.createServer(
        {
          cert: hasExplicitTlsFiles
            ? fs.readFileSync(config.TLS_CERT_PATH)
            : localTlsMaterial!.certPem,
          key: hasExplicitTlsFiles
            ? fs.readFileSync(config.TLS_KEY_PATH)
            : localTlsMaterial!.keyPem,
          minVersion: 'TLSv1.2',
        },
        app,
      )
    : http.createServer(app);

  const wsHub = new PhoneKeyWebSocketHub(
    httpServer,
    prisma,
    config,
    sessionService,
    authRelayService,
    activityService,
    logger,
  );

  // Wire live WebSocket hooks cleanly without circular DI
  deviceService.setOnDeviceRevokedHandler((deviceId, reason, peers) =>
    wsHub.disconnectRevokedDevice(deviceId, reason, peers),
  );
  pairingService.setNotifyDeviceHandler((deviceId, event) =>
    wsHub.sendPairingNotification(deviceId, event),
  );

  const cleanupService = new CleanupService(
    prisma,
    config,
    authRelayService,
    logger,
    (expired) => wsHub.notifyExpiredAuthSessions(expired),
    enrollmentTokenService,
  );

  const controllers = createApiControllers({
    config,
    prisma,
    deviceService,
    sessionService,
    pairingService,
    authRelayService,
    activityService,
    enrollmentTokenService,
    isDeviceOnline: (deviceId) => wsHub.isDeviceOnline(deviceId),
    getWindowsSessionState: (deviceId) => wsHub.getWindowsSessionState(deviceId),
    getWsConnectionCount: () => wsHub.getConnectionCount(),
    getLocalWifiInfo: () => localWifiRuntimeInfo,
    startedAtMs,
  });

  const requireDeviceAuth = createRequireDeviceAuth(sessionService);
  const authRateLimiter = createAuthRateLimiter(config);
  const registrationRateLimiter = createRegistrationRateLimiter(config);
  const deviceRateLimiter = createAuthenticatedDeviceRateLimiter(config);
  const diagnosticsAuth = createDiagnosticsAuthMiddleware(config, sessionService);

  // Root health probe for reverse-proxy / systemd / load-balancer healthchecks
  app.get('/health', controllers.health);

  // Versioned REST API
  app.use(
    '/api/v1',
    createApiRouter({
      controllers,
      requireDeviceAuth,
      authRateLimiter,
      registrationRateLimiter,
      deviceRateLimiter,
      diagnosticsAuth,
    }),
  );

  // 404 fallback
  app.use((_req, res) => {
    res.status(404).json({
      error: {
        code: 'NOT_FOUND',
        message: 'Requested endpoint does not exist.',
      },
    });
  });

  app.use(createErrorHandler(logger));

  const start = async (): Promise<{ host: string; port: number }> => {
    await prisma.$connect();
    if (config.DATABASE_URL.startsWith('file:')) {
      await configureSqlitePragmas(prisma, config.SQLITE_SYNCHRONOUS);
    }
    cleanupService.start();

    await new Promise<void>((resolve, reject) => {
      httpServer.once('error', reject);
      httpServer.listen(config.PORT, config.HOST, () => {
        httpServer.off('error', reject);
        resolve();
      });
    });

    const address = httpServer.address();
    const boundPort = typeof address === 'object' && address ? address.port : config.PORT;

    if (config.DEPLOYMENT_MODE === 'local_wifi' && localTlsMaterial) {
      const displayLanIp = primaryLanInterface?.ipv4 ?? '127.0.0.1';
      const adapterName = primaryLanInterface?.adapterName ?? 'Loopback Only';
      const httpsBaseUrl = `https://${displayLanIp}:${boundPort}`;
      const wssUrl = `wss://${displayLanIp}:${boundPort}/ws`;

      let discoveryUdpPort: number | null = null;
      if (config.ENABLE_LAN_DISCOVERY) {
        lanDiscoveryResponder = new LanDiscoveryResponder(
          {
            serverId: localTlsMaterial.serverId,
            computerName: localTlsMaterial.hostName,
            lanIp: displayLanIp,
            port: boundPort,
            spkiPinSha256: localTlsMaterial.spkiPinSha256,
          },
          {
            udpPort: config.LOCAL_DISCOVERY_PORT,
            enableMdns: config.LOCAL_MDNS_ENABLED,
            logger,
          },
        );
        await lanDiscoveryResponder.start();
        discoveryUdpPort = lanDiscoveryResponder.getBoundUdpPort();
      }

      localWifiRuntimeInfo = {
        deploymentMode: 'local_wifi',
        serverId: localTlsMaterial.serverId,
        computerName: localTlsMaterial.hostName,
        adapterName,
        lanIp: displayLanIp,
        availableLanInterfaces: detectedLanInterfaces,
        bindAddress: config.HOST,
        port: boundPort,
        httpsBaseUrl,
        wssUrl,
        certFingerprintSha256: localTlsMaterial.certFingerprintSha256,
        spkiPinSha256: localTlsMaterial.spkiPinSha256,
        certNotBeforeUtc: localTlsMaterial.notBeforeUtc,
        certNotAfterUtc: localTlsMaterial.notAfterUtc,
        sanIps: localTlsMaterial.sanIps,
        lanOnlyRestricted: config.LOCAL_WIFI_RESTRICT_TO_PRIVATE_LAN,
        discoveryEnabled: config.ENABLE_LAN_DISCOVERY,
        discoveryUdpPort,
        mdnsEnabled: config.LOCAL_MDNS_ENABLED,
        pid: process.pid,
        startedAtUtc: new Date().toISOString(),
        qrPayload: {
          type: 'PHONEKEY_LOCAL_WIFI_V1',
          protocolVersion: PROTOCOL_CONSTANTS.CURRENT_PROTOCOL_VERSION,
          serverId: localTlsMaterial.serverId,
          computerName: localTlsMaterial.hostName,
          lanIp: displayLanIp,
          port: boundPort,
          httpsBaseUrl,
          certFingerprintSha256: localTlsMaterial.certFingerprintSha256,
          spkiPinSha256: localTlsMaterial.spkiPinSha256,
          certNotAfterUtc: localTlsMaterial.notAfterUtc,
        },
        windowsUnlockAuthority: false,
      };

      const tlsDir = path.resolve(config.LOCAL_TLS_DIR);
      const infoPath = path.join(tlsDir, 'local-server-info.json');
      localPidFilePath = path.join(tlsDir, 'local-server.pid');
      try {
        fs.writeFileSync(infoPath, JSON.stringify(localWifiRuntimeInfo, null, 2), 'utf8');
        fs.writeFileSync(localPidFilePath, String(process.pid), 'utf8');
      } catch (err) {
        logger.warn({ err, infoPath }, 'Could not persist local-server-info.json');
      }

      logger.info(
        {
          deploymentMode: config.DEPLOYMENT_MODE,
          httpsBaseUrl,
          wssUrl,
          adapterName,
          bindAddress: config.HOST,
          port: boundPort,
          serverId: localTlsMaterial.serverId,
          certFingerprintSha256: localTlsMaterial.certFingerprintSha256,
          spkiPinSha256: localTlsMaterial.spkiPinSha256,
          certRegenerated: localTlsMaterial.regeneratedCert,
          lanOnlyRestricted: config.LOCAL_WIFI_RESTRICT_TO_PRIVATE_LAN,
          discoveryUdpPort,
        },
        'PhoneKey Local Wi-Fi HTTPS/WSS Server started (LAN-only, pinned TLS, not a Windows auth authority)',
      );
    } else {
      logger.info(
        {
          deploymentMode: config.DEPLOYMENT_MODE,
          host: config.HOST,
          port: boundPort,
          env: config.NODE_ENV,
          httpsRequired: config.REQUIRE_HTTPS,
          directTls: isDirectTls,
          trustProxyHops: config.TRUST_PROXY_HOPS,
          enrollmentProtected: Boolean(config.REGISTRATION_ENROLLMENT_SECRET),
        },
        'PhoneKey Internet Backend Server started (Relay & Device Management only — not a Windows auth authority)',
      );
    }
    return { host: config.HOST, port: boundPort };
  };

  const stop = async (): Promise<void> => {
    cleanupService.stop();
    if (lanDiscoveryResponder) {
      await lanDiscoveryResponder.stop();
      lanDiscoveryResponder = null;
    }
    if (localPidFilePath) {
      try {
        if (fs.existsSync(localPidFilePath)) {
          const storedPid = fs.readFileSync(localPidFilePath, 'utf8').trim();
          if (storedPid === String(process.pid)) {
            fs.unlinkSync(localPidFilePath);
          }
        }
      } catch {
        // Ignore PID cleanup race
      }
      localPidFilePath = null;
    }
    await wsHub.shutdown();
    await new Promise<void>((resolve) => {
      if (!httpServer.listening) {
        resolve();
        return;
      }
      httpServer.close(() => resolve());
    });
    if (ownsPrisma) {
      await prisma.$disconnect();
    }
    logger.info('PhoneKey Internet Backend Server stopped cleanly');
  };

  return {
    app,
    httpServer,
    isDirectTls,
    prisma,
    wsHub,
    cleanupService,
    config,
    logger,
    getLocalWifiInfo: () => localWifiRuntimeInfo,
    start,
    stop,
  };
}
