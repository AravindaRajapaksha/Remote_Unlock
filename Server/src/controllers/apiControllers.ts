import type { PrismaClient } from '@prisma/client';
import type { Request, Response } from 'express';
import type { AuthRelayService } from '../authentication/authRelayService.js';
import type { AppConfig } from '../config/env.js';
import type { DeviceService } from '../devices/deviceService.js';
import { PROTOCOL_CONSTANTS, type WindowsSessionStateWire } from '../models/protocol.js';
import type { LocalWifiRuntimeInfo } from '../network/lanNetworkInfo.js';
import type { PairingService } from '../pairing/pairingService.js';
import type { ActivityService } from '../services/activityService.js';
import type { EnrollmentTokenService } from '../services/enrollmentTokenService.js';
import type { SessionService } from '../services/sessionService.js';
import { badRequest, unauthorized } from '../utils/errors.js';
import {
  claimPairingSessionSchema,
  confirmPairingSessionSchema,
  createEnrollmentTokenSchema,
  createPairingSessionSchema,
  registerDeviceSchema,
  revokeDeviceSchema,
  sessionChallengeSchema,
  sessionVerifySchema,
  updateDeviceSchema,
} from '../validation/schemas.js';

export interface ApiControllerDeps {
  config: AppConfig;
  prisma: PrismaClient;
  deviceService: DeviceService;
  sessionService: SessionService;
  pairingService: PairingService;
  authRelayService: AuthRelayService;
  activityService: ActivityService;
  enrollmentTokenService: EnrollmentTokenService;
  isDeviceOnline: (deviceId: string) => boolean;
  getWindowsSessionState?: (deviceId: string) => {
    sessionState: WindowsSessionStateWire;
    updatedAtUtc: string | null;
  };
  getWsConnectionCount: () => number;
  getLocalWifiInfo: () => LocalWifiRuntimeInfo | null;
  startedAtMs: number;
}

function getParam(req: Request, name: string): string {
  const val = req.params[name];
  if (typeof val !== 'string' || !val.trim()) {
    throw badRequest('INVALID_PATH_PARAM', `Missing or invalid path parameter '${name}'.`);
  }
  return val.trim();
}

export function createApiControllers(deps: ApiControllerDeps) {
  return {
    health: async (_req: Request, res: Response): Promise<void> => {
      try {
        await deps.prisma.$queryRaw`SELECT 1`;
        if (deps.config.EXPOSE_DETAILED_HEALTH && deps.config.DEPLOYMENT_MODE !== 'public_internet') {
          const localWifi = deps.getLocalWifiInfo();
          res.status(200).json({
            status: 'ok',
            service: 'phonekey-server',
            version: '1.0.0',
            deploymentMode: deps.config.DEPLOYMENT_MODE,
            protocolVersion: PROTOCOL_CONSTANTS.CURRENT_PROTOCOL_VERSION,
            database: 'connected',
            databaseProvider: 'sqlite',
            activeWebSocketConnections: deps.getWsConnectionCount(),
            ...(localWifi
              ? {
                  localServerId: localWifi.serverId,
                  localLanIp: localWifi.lanIp,
                  localAdapterName: localWifi.adapterName,
                  localCertFingerprintSha256: localWifi.certFingerprintSha256,
                  localSpkiPinSha256: localWifi.spkiPinSha256,
                }
              : {}),
            windowsUnlockAuthority: false,
            timestampUtc: new Date().toISOString(),
          });
          return;
        }

        // Minimal public operational payload in production (no internal counters, DB engine, or version disclosure)
        res.status(200).json({
          status: 'ok',
          service: 'phonekey-server',
          protocolVersion: PROTOCOL_CONSTANTS.CURRENT_PROTOCOL_VERSION,
          database: 'connected',
          windowsUnlockAuthority: false,
        });
      } catch {
        res.status(503).json({
          status: 'degraded',
          service: 'phonekey-server',
          database: 'unreachable',
          windowsUnlockAuthority: false,
        });
      }
    },

    healthDetails: async (_req: Request, res: Response): Promise<void> => {
      try {
        await deps.prisma.$queryRaw`SELECT 1`;
        const localWifi = deps.getLocalWifiInfo();
        res.status(200).json({
          status: 'ok',
          service: 'phonekey-server',
          version: '1.0.0',
          environment: deps.config.NODE_ENV,
          deploymentMode: deps.config.DEPLOYMENT_MODE,
          protocolVersion: PROTOCOL_CONSTANTS.CURRENT_PROTOCOL_VERSION,
          database: 'connected',
          databaseProvider: 'sqlite',
          sqliteSynchronous: deps.config.SQLITE_SYNCHRONOUS,
          activeWebSocketConnections: deps.getWsConnectionCount(),
          maxWebSocketConnections: deps.config.MAX_WS_CONNECTIONS,
          httpsRequired: deps.config.REQUIRE_HTTPS,
          enrollmentProtectionEnabled: Boolean(deps.config.REGISTRATION_ENROLLMENT_SECRET),
          ...(localWifi ? { localWifi } : {}),
          uptimeSeconds: Math.floor((Date.now() - deps.startedAtMs) / 1000),
          windowsUnlockAuthority: false,
          timestampUtc: new Date().toISOString(),
        });
      } catch {
        res.status(503).json({
          status: 'degraded',
          service: 'phonekey-server',
          database: 'unreachable',
          windowsUnlockAuthority: false,
          timestampUtc: new Date().toISOString(),
        });
      }
    },

    localWifiInfo: async (_req: Request, res: Response): Promise<void> => {
      const info = deps.getLocalWifiInfo();
      if (!info) {
        res.status(404).json({
          error: {
            code: 'LOCAL_WIFI_MODE_INACTIVE',
            message: 'This PhoneKey server is not currently running in Local Wi-Fi Mode.',
          },
        });
        return;
      }
      res.status(200).json({
        ...info,
        activeWebSocketConnections: deps.getWsConnectionCount(),
      });
    },

    registerDevice: async (req: Request, res: Response): Promise<void> => {
      const body = registerDeviceSchema.parse(req.body);
      const enrollmentTokenHeader = req.header('x-phonekey-enrollment-token');
      const result = await deps.deviceService.registerDevice(body, enrollmentTokenHeader);
      res.status(201).json(result);
    },

    createEnrollmentToken: async (req: Request, res: Response): Promise<void> => {
      if (!req.authContext) throw unauthorized('UNAUTHENTICATED', 'Authentication required.');
      const body = createEnrollmentTokenSchema.parse(req.body ?? {});
      const issued = await deps.enrollmentTokenService.createOwnerEnrollmentToken(
        req.authContext,
        body,
      );
      res.status(201).json(issued);
    },

    issueSessionChallenge: async (req: Request, res: Response): Promise<void> => {
      const body = sessionChallengeSchema.parse(req.body);
      const challenge = await deps.sessionService.issueLoginChallenge(body.deviceId);
      res.status(200).json(challenge);
    },

    verifySessionLogin: async (req: Request, res: Response): Promise<void> => {
      const body = sessionVerifySchema.parse(req.body);
      const session = await deps.sessionService.verifyLoginAndIssueSession(body);
      res.status(200).json(session);
    },

    rotateSession: async (req: Request, res: Response): Promise<void> => {
      if (!req.authContext) throw unauthorized('UNAUTHENTICATED', 'Authentication required.');
      const rotated = await deps.sessionService.rotateSession(req.authContext);
      res.status(200).json(rotated);
    },

    revokeCurrentSession: async (req: Request, res: Response): Promise<void> => {
      if (!req.authContext) throw unauthorized('UNAUTHENTICATED', 'Authentication required.');
      await deps.sessionService.revokeSession(req.authContext.sessionId);
      res.status(200).json({ revoked: true });
    },

    listDevices: async (req: Request, res: Response): Promise<void> => {
      if (!req.authContext) throw unauthorized('UNAUTHENTICATED', 'Authentication required.');
      const devices = await deps.deviceService.listDevices(
        req.authContext,
        deps.isDeviceOnline,
        deps.getWindowsSessionState,
      );
      res.status(200).json({ devices });
    },

    updateDevice: async (req: Request, res: Response): Promise<void> => {
      if (!req.authContext) throw unauthorized('UNAUTHENTICATED', 'Authentication required.');
      const targetDeviceId = getParam(req, 'deviceId');
      const body = updateDeviceSchema.parse(req.body);
      const updated = await deps.deviceService.updateDevice(req.authContext, targetDeviceId, body);
      res.status(200).json({ device: updated });
    },

    revokeDevice: async (req: Request, res: Response): Promise<void> => {
      if (!req.authContext) throw unauthorized('UNAUTHENTICATED', 'Authentication required.');
      const targetDeviceId = getParam(req, 'deviceId');
      const body = revokeDeviceSchema.parse(req.body ?? {});
      const revoked = await deps.deviceService.revokeDevice(
        req.authContext,
        targetDeviceId,
        body.reason,
      );
      res.status(200).json(revoked);
    },

    createPairingSession: async (req: Request, res: Response): Promise<void> => {
      if (!req.authContext) throw unauthorized('UNAUTHENTICATED', 'Authentication required.');
      const body = createPairingSessionSchema.parse(req.body ?? {});
      const session = await deps.pairingService.createPairingSession(
        req.authContext,
        body.expiresInSeconds,
      );
      res.status(201).json(session);
    },

    claimPairingSession: async (req: Request, res: Response): Promise<void> => {
      if (!req.authContext) throw unauthorized('UNAUTHENTICATED', 'Authentication required.');
      const pairingId = getParam(req, 'pairingId');
      const body = claimPairingSessionSchema.parse(req.body);
      const result = await deps.pairingService.claimPairingSession(
        req.authContext,
        pairingId,
        body.pairingSecret,
        body.proofOfPossessionSignatureBase64,
      );
      res.status(200).json(result);
    },

    confirmPairingSession: async (req: Request, res: Response): Promise<void> => {
      if (!req.authContext) throw unauthorized('UNAUTHENTICATED', 'Authentication required.');
      const pairingId = getParam(req, 'pairingId');
      const body = confirmPairingSessionSchema.parse(req.body);
      const result = await deps.pairingService.confirmPairingSession(
        req.authContext,
        pairingId,
        body.androidDeviceId,
        body.androidPublicKeyFingerprint,
        body.approvalSignatureBase64,
      );
      res.status(200).json(result);
    },

    cancelPairingSession: async (req: Request, res: Response): Promise<void> => {
      if (!req.authContext) throw unauthorized('UNAUTHENTICATED', 'Authentication required.');
      const pairingId = getParam(req, 'pairingId');
      const result = await deps.pairingService.cancelPairingSession(req.authContext, pairingId);
      res.status(200).json(result);
    },

    getAuthSessionStatus: async (req: Request, res: Response): Promise<void> => {
      if (!req.authContext) throw unauthorized('UNAUTHENTICATED', 'Authentication required.');
      const authSessionId = getParam(req, 'authSessionId');
      const status = await deps.authRelayService.getAuthSessionStatus(
        req.authContext,
        authSessionId,
      );
      res.status(200).json(status);
    },

    listActivity: async (req: Request, res: Response): Promise<void> => {
      if (!req.authContext) throw unauthorized('UNAUTHENTICATED', 'Authentication required.');
      const limit = Number(req.query.limit ?? 50);
      const events = await deps.activityService.listForOwner(
        req.authContext.owner.id,
        Number.isFinite(limit) ? limit : 50,
      );
      res.status(200).json({ events });
    },
  };
}
