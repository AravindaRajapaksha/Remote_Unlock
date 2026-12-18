import type { PrismaClient } from '@prisma/client';
import type { AppConfig } from '../config/env.js';
import type { AuthenticatedDeviceContext } from '../middleware/authMiddleware.js';
import { PROTOCOL_CONSTANTS } from '../models/protocol.js';
import { encodeProofOfPossessionPayload } from '../security/challengeCodec.js';
import {
  generateOpaqueToken,
  generatePrefixedId,
  generateSecureRandomBase64,
  sha256Hex,
  verifyEcdsaP256DerSignature,
} from '../security/crypto.js';
import { forbidden, notFound, unauthorized } from '../utils/errors.js';
import type { ActivityService } from './activityService.js';

export interface IssuedSession {
  sessionId: string;
  sessionToken: string;
  expiresAtUtc: string;
}

export class SessionService {
  constructor(
    private readonly prisma: PrismaClient,
    private readonly config: AppConfig,
    private readonly activity: ActivityService,
  ) {}

  async issueLoginChallenge(deviceId: string): Promise<{
    nonceId: string;
    nonceBase64: string;
    expiresAtUtc: string;
  }> {
    const device = await this.prisma.device.findUnique({ where: { deviceId } });
    if (!device) {
      throw notFound('DEVICE_NOT_FOUND', 'Device is not registered.');
    }
    if (device.revokedAt) {
      throw forbidden('DEVICE_REVOKED', 'Device has been revoked.');
    }
    if (!device.isEnabled) {
      throw forbidden('DEVICE_DISABLED', 'Device is currently disabled.');
    }

    const nonceId = generatePrefixedId('lgn');
    const nonceBase64 = generateSecureRandomBase64(32);
    const expiresAt = new Date(Date.now() + this.config.LOGIN_CHALLENGE_TTL_SECONDS * 1000);

    await this.prisma.sessionAuthChallenge.create({
      data: {
        nonceId,
        deviceId: device.id,
        nonceBase64,
        expiresAt,
      },
    });

    return {
      nonceId,
      nonceBase64,
      expiresAtUtc: expiresAt.toISOString(),
    };
  }

  async verifyLoginAndIssueSession(params: {
    deviceId: string;
    nonceId: string;
    signatureBase64: string;
  }): Promise<IssuedSession> {
    const device = await this.prisma.device.findUnique({
      where: { deviceId: params.deviceId },
    });
    if (!device) {
      throw unauthorized('INVALID_CREDENTIALS', 'Device authentication failed.');
    }
    if (device.revokedAt) {
      throw forbidden('DEVICE_REVOKED', 'Device has been revoked.');
    }
    if (!device.isEnabled) {
      throw forbidden('DEVICE_DISABLED', 'Device is disabled.');
    }

    const now = new Date();
    const challenge = await this.prisma.$transaction(async (tx) => {
      const existing = await tx.sessionAuthChallenge.findUnique({
        where: { nonceId: params.nonceId },
      });
      if (!existing || existing.deviceId !== device.id) {
        return null;
      }

      const consumed = await tx.sessionAuthChallenge.updateMany({
        where: {
          id: existing.id,
          consumedAt: null,
          expiresAt: { gt: now },
        },
        data: { consumedAt: now },
      });

      return consumed.count === 1 ? existing : null;
    });

    if (!challenge) {
      await this.activity.record({
        ownerId: device.ownerId,
        deviceId: device.deviceId,
        category: 'SECURITY',
        outcome: 'FAILURE',
        eventName: 'Session Login Challenge Invalid',
        description: 'Login challenge was missing, expired, or already consumed.',
      });
      throw unauthorized(
        'LOGIN_CHALLENGE_INVALID',
        'Login challenge is invalid, expired, or already used.',
      );
    }

    const canonicalPayload = encodeProofOfPossessionPayload(
      PROTOCOL_CONSTANTS.POP_SESSION_LOGIN_DOMAIN,
      [device.deviceId, challenge.nonceId, challenge.nonceBase64],
    );

    const valid = verifyEcdsaP256DerSignature(
      device.publicKeySpkiBase64,
      canonicalPayload,
      params.signatureBase64,
    );

    if (!valid) {
      await this.activity.record({
        ownerId: device.ownerId,
        deviceId: device.deviceId,
        category: 'SECURITY',
        outcome: 'FAILURE',
        eventName: 'Device Login Signature Rejected',
        description: `Invalid ECDSA P-256 Proof-of-Possession signature during session login for ${device.deviceId}.`,
      });
      throw unauthorized('INVALID_POP_SIGNATURE', 'Cryptographic device identity verification failed.');
    }

    const issued = await this.createSessionForDevice(device.id);
    await this.activity.record({
      ownerId: device.ownerId,
      deviceId: device.deviceId,
      category: 'AUTH',
      outcome: 'SUCCESS',
      eventName: 'Device Session Authenticated',
      description: `Issued short-lived session for ${device.displayName} (${device.deviceType}).`,
    });

    return issued;
  }

  async createSessionForDevice(
    deviceDbId: string,
    refreshFamilyId?: string,
  ): Promise<IssuedSession> {
    const rawToken = generateOpaqueToken('pks', 32);
    const tokenHash = sha256Hex(rawToken);
    const expiresAt = new Date(Date.now() + this.config.DEVICE_SESSION_TTL_SECONDS * 1000);
    const familyId = refreshFamilyId ?? generatePrefixedId('fam', 12);

    const session = await this.prisma.deviceSession.create({
      data: {
        deviceId: deviceDbId,
        tokenHash,
        refreshFamilyId: familyId,
        expiresAt,
      },
    });

    return {
      sessionId: session.id,
      sessionToken: rawToken,
      expiresAtUtc: expiresAt.toISOString(),
    };
  }

  async authenticateToken(rawToken: string): Promise<AuthenticatedDeviceContext> {
    const tokenHash = sha256Hex(rawToken);
    const session = await this.prisma.deviceSession.findUnique({
      where: { tokenHash },
      include: {
        device: {
          include: { owner: true },
        },
      },
    });

    const now = new Date();
    if (!session || session.revokedAt || session.expiresAt <= now) {
      throw unauthorized('INVALID_OR_EXPIRED_SESSION', 'Session token is invalid, revoked, or expired.');
    }

    if (session.device.revokedAt) {
      throw forbidden('DEVICE_REVOKED', 'Device has been revoked.');
    }

    if (!session.device.isEnabled) {
      throw forbidden('DEVICE_DISABLED', 'Device is currently disabled.');
    }

    // Best-effort touch lastUsedAt & lastSeenAt
    await this.prisma.$transaction([
      this.prisma.deviceSession.update({
        where: { id: session.id },
        data: { lastUsedAt: now },
      }),
      this.prisma.device.update({
        where: { id: session.device.id },
        data: { lastSeenAt: now },
      }),
    ]);

    return {
      sessionId: session.id,
      expiresAt: session.expiresAt,
      device: session.device,
      owner: session.device.owner,
    };
  }

  async rotateSession(context: AuthenticatedDeviceContext): Promise<IssuedSession> {
    const now = new Date();
    const rawToken = generateOpaqueToken('pks', 32);
    const tokenHash = sha256Hex(rawToken);
    const expiresAt = new Date(Date.now() + this.config.DEVICE_SESSION_TTL_SECONDS * 1000);

    const newSession = await this.prisma.$transaction(async (tx) => {
      const current = await tx.deviceSession.findUnique({ where: { id: context.sessionId } });
      if (!current || current.revokedAt || current.expiresAt <= now) {
        throw unauthorized('SESSION_ALREADY_ROTATED', 'Current session can no longer be rotated.');
      }

      const revoked = await tx.deviceSession.updateMany({
        where: { id: current.id, revokedAt: null },
        data: { revokedAt: now },
      });
      if (revoked.count !== 1) {
        throw unauthorized('SESSION_ALREADY_ROTATED', 'Session was already rotated or revoked.');
      }

      return tx.deviceSession.create({
        data: {
          deviceId: context.device.id,
          tokenHash,
          refreshFamilyId: current.refreshFamilyId,
          expiresAt,
        },
      });
    });

    return {
      sessionId: newSession.id,
      sessionToken: rawToken,
      expiresAtUtc: expiresAt.toISOString(),
    };
  }

  async revokeSession(sessionId: string): Promise<void> {
    await this.prisma.deviceSession.updateMany({
      where: { id: sessionId, revokedAt: null },
      data: { revokedAt: new Date() },
    });
  }
}
