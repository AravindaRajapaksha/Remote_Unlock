import type { DeviceType, Prisma, PrismaClient } from '@prisma/client';
import type { AppConfig } from '../config/env.js';
import type { AuthenticatedDeviceContext } from '../middleware/authMiddleware.js';
import {
  generateOpaqueToken,
  generatePrefixedId,
  sha256Hex,
  timingSafeEqualHex,
} from '../security/crypto.js';
import { badRequest, forbidden } from '../utils/errors.js';
import type { ActivityService } from './activityService.js';

export interface IssuedEnrollmentToken {
  tokenId: string;
  enrollmentToken: string;
  ownerKey: string;
  allowedDeviceType: DeviceType | null;
  expiresAtUtc: string;
}

/**
 * Manages production device enrollment authorization and registration nonce replay protection.
 *
 * Security model:
 * - Predictable `ownerKey` strings NEVER act as authentication secrets.
 * - In production (`REGISTRATION_ENROLLMENT_SECRET` mandatory), every new device registration
 *   MUST present either:
 *   1. A short-lived, single-use owner-scoped enrollment token (`pke_...`) minted by an
 *      already-authenticated device via `POST /api/v1/owners/enrollment-tokens`, OR
 *   2. The server's high-entropy bootstrap secret (`REGISTRATION_ENROLLMENT_SECRET`) via
 *      the `X-PhoneKey-Enrollment-Token` header (verified in constant time).
 * - Uses Prisma ORM on the `OwnerEnrollmentToken` model so timestamps stay consistently
 *   formatted and single-use consumption runs atomically inside the registration transaction.
 */
export class EnrollmentTokenService {
  private static readonly MAX_NONCE_ENTRIES = 10_000;
  private readonly seenRegistrationNonces = new Map<string, number>();

  constructor(
    private readonly prisma: PrismaClient,
    private readonly config: AppConfig,
    private readonly activity: ActivityService,
  ) {}

  /**
   * Read-only replay check: throws 400 REPLAYED_REGISTRATION_NONCE if this nonce was already
   * recorded by a previously authorized registration attempt, without inserting new entries
   * (prevents unauthenticated cache flooding before authorization succeeds).
   */
  assertNotReplayedRegistrationNonce(nonceBase64: string): void {
    const nowMs = Date.now();
    const nonceHash = sha256Hex(nonceBase64.trim());
    const expMs = this.seenRegistrationNonces.get(nonceHash);
    if (expMs !== undefined && expMs > nowMs) {
      throw badRequest(
        'REPLAYED_REGISTRATION_NONCE',
        'Registration nonce has already been used. Generate a fresh cryptographic nonce.',
      );
    }
  }

  /**
   * Records a freshly authorized registration nonce with bounded FIFO eviction of oldest entries.
   */
  assertFreshRegistrationNonce(nonceBase64: string): void {
    const nowMs = Date.now();
    const ttlMs = Math.max(this.config.POP_TIMESTAMP_SKEW_SECONDS * 2 * 1000, 60_000);

    // Opportunistically evict expired nonces first
    for (const [hash, expMs] of this.seenRegistrationNonces) {
      if (expMs <= nowMs) {
        this.seenRegistrationNonces.delete(hash);
      }
    }

    const nonceHash = sha256Hex(nonceBase64.trim());
    if (this.seenRegistrationNonces.has(nonceHash)) {
      throw badRequest(
        'REPLAYED_REGISTRATION_NONCE',
        'Registration nonce has already been used. Generate a fresh cryptographic nonce.',
      );
    }

    // Evict only the oldest entries if still at capacity (never wipe recent nonces)
    while (this.seenRegistrationNonces.size >= EnrollmentTokenService.MAX_NONCE_ENTRIES) {
      const oldestKey = this.seenRegistrationNonces.keys().next().value;
      if (oldestKey === undefined) break;
      this.seenRegistrationNonces.delete(oldestKey);
    }

    this.seenRegistrationNonces.set(nonceHash, nowMs + ttlMs);
  }

  /**
   * Allows an already-authenticated device to mint a single-use, short-lived enrollment token
   * (`pke_...`) bound to its own owner account so a second device (e.g. Android phone) can
   * securely register into the same owner without sharing the server master bootstrap secret.
   */
  async createOwnerEnrollmentToken(
    context: AuthenticatedDeviceContext,
    options: { allowedDeviceType?: DeviceType; expiresInSeconds?: number } = {},
  ): Promise<IssuedEnrollmentToken> {
    const ttlSec = Math.min(
      Math.max(options.expiresInSeconds ?? this.config.ENROLLMENT_TOKEN_TTL_SECONDS, 60),
      900,
    );
    const tokenId = generatePrefixedId('enr', 10);
    const rawToken = generateOpaqueToken('pke', 32);
    const tokenHash = sha256Hex(rawToken);
    const now = new Date();
    const expiresAt = new Date(now.getTime() + ttlSec * 1000);
    const allowedType = options.allowedDeviceType ?? null;

    await this.prisma.ownerEnrollmentToken.create({
      data: {
        tokenId,
        ownerId: context.owner.id,
        tokenHash,
        allowedDeviceType: allowedType,
        createdByDeviceId: context.device.deviceId,
        expiresAt,
        createdAt: now,
      },
    });

    await this.activity.record({
      ownerId: context.owner.id,
      deviceId: context.device.deviceId,
      category: 'SECURITY',
      outcome: 'INFO',
      eventName: 'Owner Enrollment Token Issued',
      description: `Issued single-use enrollment token ${tokenId} (expires in ${ttlSec}s${allowedType ? `, type=${allowedType}` : ''}).`,
    });

    return {
      tokenId,
      enrollmentToken: rawToken,
      ownerKey: context.owner.ownerKey,
      allowedDeviceType: allowedType,
      expiresAtUtc: expiresAt.toISOString(),
    };
  }

  /**
   * Validates device registration authorization BEFORE recording nonces or creating Owner/Device rows.
   * For single-use `pke_` tokens, returns `tokenRowId` so the caller can atomically consume it
   * inside the same database transaction as device creation (never burning tokens on failed writes).
   */
  async authorizeRegistration(params: {
    ownerKey: string;
    deviceId: string;
    deviceType: DeviceType;
    enrollmentTokenHeader?: string;
    existingOwnerId: string | null;
    consumeOwnerTokenImmediately?: boolean;
  }): Promise<{ mode: 'open_dev' | 'bootstrap_secret' | 'owner_token'; tokenRowId?: string }> {
    const provided = params.enrollmentTokenHeader?.trim() ?? '';

    // 1. Single-use Owner Enrollment Token (`pke_...`) — binds strictly to issuing owner
    if (provided.startsWith('pke_')) {
      const tokenHash = sha256Hex(provided);
      const row = await this.prisma.ownerEnrollmentToken.findUnique({
        where: { tokenHash },
        include: { owner: { select: { ownerKey: true } } },
      });

      if (!row) {
        await this.recordEnrollmentFailure(
          params.deviceId,
          'Rejected unknown owner enrollment token during device registration.',
        );
        throw forbidden('INVALID_ENROLLMENT_TOKEN', 'Enrollment token is invalid.');
      }

      if (row.consumedAt !== null) {
        await this.recordEnrollmentFailure(
          params.deviceId,
          `Rejected already-consumed enrollment token ${row.tokenId}.`,
        );
        throw forbidden(
          'ENROLLMENT_TOKEN_CONSUMED',
          'Enrollment token has already been used (single-use).',
        );
      }

      if (row.expiresAt.getTime() <= Date.now()) {
        await this.recordEnrollmentFailure(
          params.deviceId,
          `Rejected expired enrollment token ${row.tokenId}.`,
        );
        throw forbidden('ENROLLMENT_TOKEN_EXPIRED', 'Enrollment token has expired.');
      }

      if (row.owner.ownerKey !== params.ownerKey) {
        await this.recordEnrollmentFailure(
          params.deviceId,
          `Rejected cross-owner registration attempt using enrollment token ${row.tokenId}.`,
        );
        throw forbidden(
          'OWNERSHIP_MISMATCH',
          'Enrollment token is bound to a different owner account.',
        );
      }

      if (row.allowedDeviceType && row.allowedDeviceType !== params.deviceType) {
        await this.recordEnrollmentFailure(
          params.deviceId,
          `Rejected enrollment token ${row.tokenId} due to deviceType mismatch (${params.deviceType} != ${row.allowedDeviceType}).`,
        );
        throw forbidden(
          'ENROLLMENT_DEVICE_TYPE_MISMATCH',
          `Enrollment token only authorizes ${row.allowedDeviceType} devices.`,
        );
      }

      if (params.consumeOwnerTokenImmediately) {
        await this.consumeOwnerTokenInTx(this.prisma, row.id, params.deviceId);
      }

      return { mode: 'owner_token', tokenRowId: row.id };
    }

    // 2. Configured server bootstrap enrollment secret (MANDATORY in production)
    const configuredSecret = this.config.REGISTRATION_ENROLLMENT_SECRET;
    if (configuredSecret) {
      if (!provided) {
        await this.recordEnrollmentFailure(
          params.deviceId,
          'Rejected unauthenticated device registration (missing X-PhoneKey-Enrollment-Token header).',
        );
        throw forbidden(
          'ENROLLMENT_AUTHORIZATION_REQUIRED',
          'Device registration requires a valid X-PhoneKey-Enrollment-Token header.',
        );
      }

      const providedHash = sha256Hex(provided);
      const expectedHash = sha256Hex(configuredSecret);
      if (!timingSafeEqualHex(providedHash, expectedHash)) {
        await this.recordEnrollmentFailure(
          params.deviceId,
          'Rejected device registration with invalid enrollment secret.',
        );
        throw forbidden(
          'INVALID_ENROLLMENT_TOKEN',
          'Provided enrollment authorization token is invalid.',
        );
      }

      if (params.existingOwnerId && !this.config.ALLOW_BOOTSTRAP_SECRET_FOR_EXISTING_OWNER) {
        await this.recordEnrollmentFailure(
          params.deviceId,
          `Rejected bootstrap-secret enrollment into existing owner '${params.ownerKey}' (owner-issued pke_ token required).`,
        );
        throw forbidden(
          'OWNER_ENROLLMENT_TOKEN_REQUIRED',
          'Additional devices for an existing owner must use a single-use owner enrollment token issued by an existing device.',
        );
      }

      return { mode: 'bootstrap_secret' };
    }

    // 3. Development/Test/Local-WiFi open enrollment (never reachable in production because env.ts requires secret)
    if (this.config.NODE_ENV === 'production') {
      throw forbidden(
        'ENROLLMENT_AUTHORIZATION_REQUIRED',
        'Open device registration is strictly prohibited in production.',
      );
    }

    return { mode: 'open_dev' };
  }

  /**
   * Atomically consumes a validated single-use owner enrollment token inside the caller's
   * Prisma transaction (or client) so failed device creation never burns the token.
   */
  async consumeOwnerTokenInTx(
    tx: Prisma.TransactionClient | PrismaClient,
    tokenRowId: string,
    deviceId: string,
  ): Promise<void> {
    const now = new Date();
    const res = await tx.ownerEnrollmentToken.updateMany({
      where: {
        id: tokenRowId,
        consumedAt: null,
        expiresAt: { gt: now },
      },
      data: {
        consumedAt: now,
        consumedByDeviceId: deviceId,
      },
    });

    if (res.count !== 1) {
      throw forbidden(
        'ENROLLMENT_TOKEN_CONSUMED',
        'Enrollment token was concurrently consumed or expired.',
      );
    }
  }

  async pruneExpiredTokens(): Promise<void> {
    try {
      const cutoff = new Date(Date.now() - 24 * 60 * 60 * 1000);
      await this.prisma.ownerEnrollmentToken.deleteMany({
        where: {
          OR: [
            { expiresAt: { lt: cutoff } },
            { consumedAt: { lt: cutoff } },
          ],
        },
      });
    } catch {
      // Safe no-op if legacy dev DB has not yet applied additive OwnerEnrollmentToken migration
    }
  }

  private async recordEnrollmentFailure(deviceId: string, description: string): Promise<void> {
    await this.activity.record({
      deviceId,
      category: 'SECURITY',
      outcome: 'FAILURE',
      eventName: 'Unauthorized Registration Blocked',
      description,
    });
  }
}
