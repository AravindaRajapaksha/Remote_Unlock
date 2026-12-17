import http from 'node:http';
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
import { createApiRateLimiter, createAuthRateLimiter } from './middleware/rateLimiters.js';
import { PairingService } from './pairing/pairingService.js';
import { createApiRouter } from './routes/apiRoutes.js';
import { ActivityService } from './services/activityService.js';
import { CleanupService } from './services/cleanupService.js';
import { SessionService } from './services/sessionService.js';
import { createLogger } from './utils/logger.js';
import { PhoneKeyWebSocketHub } from './websocket/wsHub.js';

export interface PhoneKeyServerInstance {
  app: Express;
  httpServer: http.Server;
  prisma: PrismaClient;
  wsHub: PhoneKeyWebSocketHub;
  cleanupService: CleanupService;
  config: AppConfig;
  logger: Logger;
  start: () => Promise<{ host: string; port: number }>;
  stop: () => Promise<void>;
}

export function createPhoneKeyServer(options?: {
  configOverrides?: Partial<Record<string, string | number>>;
  prisma?: PrismaClient;
  logger?: Logger;
}): PhoneKeyServerInstance {
  const config = loadConfig(options?.configOverrides);
  const logger = options?.logger ?? createLogger(config.LOG_LEVEL);
  const prisma = options?.prisma ?? createPrismaClient(config.DATABASE_URL);
  const ownsPrisma = !options?.prisma;

  const activityService = new ActivityService(prisma, logger);
  const sessionService = new SessionService(prisma, config, activityService);
  const deviceService = new DeviceService(prisma, config, sessionService, activityService);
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
    }),
  );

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
      allowedHeaders: ['Content-Type', 'Authorization'],
      maxAge: 600,
    }),
  );

  app.use(express.json({ limit: '16kb', strict: true }));
  app.use(createApiRateLimiter(config));

  const httpServer = http.createServer(app);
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
  );

  const controllers = createApiControllers({
    prisma,
    deviceService,
    sessionService,
    pairingService,
    authRelayService,
    activityService,
    isDeviceOnline: (deviceId) => wsHub.isDeviceOnline(deviceId),
    getWsConnectionCount: () => wsHub.getConnectionCount(),
  });

  const requireDeviceAuth = createRequireDeviceAuth(sessionService);
  const authRateLimiter = createAuthRateLimiter(config);

  // Root health probe for Docker/reverse-proxy healthchecks
  app.get('/health', controllers.health);

  // Versioned REST API
  app.use(
    '/api/v1',
    createApiRouter({
      controllers,
      requireDeviceAuth,
      authRateLimiter,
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
      await configureSqlitePragmas(prisma);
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
    logger.info(
      { host: config.HOST, port: boundPort, env: config.NODE_ENV },
      'PhoneKey Internet Backend Server started (Relay & Device Management only — not a Windows auth authority)',
    );
    return { host: config.HOST, port: boundPort };
  };

  const stop = async (): Promise<void> => {
    cleanupService.stop();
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
    prisma,
    wsHub,
    cleanupService,
    config,
    logger,
    start,
    stop,
  };
}
