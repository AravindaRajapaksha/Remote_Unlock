import type { PrismaClient } from '@prisma/client';
import type { Logger } from 'pino';
import type { AuthRelayService } from '../authentication/authRelayService.js';
import type { AppConfig } from '../config/env.js';
import type { EnrollmentTokenService } from './enrollmentTokenService.js';

export class CleanupService {
  private timer: NodeJS.Timeout | null = null;

  constructor(
    private readonly prisma: PrismaClient,
    private readonly config: AppConfig,
    private readonly authRelayService: AuthRelayService,
    private readonly logger: Logger,
    private readonly onAuthSessionsExpired?: (
      expired: Array<{ authSessionId: string; windowsDeviceId: string; androidDeviceId: string }>,
    ) => void,
    private readonly enrollmentTokens?: EnrollmentTokenService,
  ) {}

  start(): void {
    if (this.timer) return;
    this.timer = setInterval(() => {
      void this.runCycle();
    }, this.config.CLEANUP_INTERVAL_MS);
    this.timer.unref();
  }

  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  async runCycle(): Promise<void> {
    try {
      const now = new Date();
      const expiredAuth = await this.authRelayService.expireStaleAuthSessions();
      if (expiredAuth.length > 0) {
        this.onAuthSessionsExpired?.(expiredAuth);
      }

      // Expire stale pairing sessions
      await this.prisma.pairingSession.updateMany({
        where: { status: { in: ['PENDING', 'APPROVED'] }, expiresAt: { lte: now } },
        data: { status: 'EXPIRED' },
      });

      // Prune old ephemeral login challenges (> 15 minutes old)
      const challengeCutoff = new Date(now.getTime() - 15 * 60 * 1000);
      await this.prisma.sessionAuthChallenge.deleteMany({
        where: { expiresAt: { lt: challengeCutoff } },
      });

      // Prune expired/revoked device sessions (> 24 hours old)
      const sessionCutoff = new Date(now.getTime() - 24 * 60 * 60 * 1000);
      await this.prisma.deviceSession.deleteMany({
        where: {
          OR: [{ expiresAt: { lt: sessionCutoff } }, { revokedAt: { lt: sessionCutoff } }],
        },
      });

      // Prune completed/expired auth sessions older than 24h (do not permanently retain auth messages)
      await this.prisma.authSession.deleteMany({
        where: {
          status: { in: ['VERIFIED', 'REJECTED', 'CANCELLED', 'EXPIRED'] },
          updatedAt: { lt: sessionCutoff },
        },
      });

      // Enforce bounded activity log retention
      const activityCutoff = new Date(
        now.getTime() - this.config.ACTIVITY_RETENTION_DAYS * 24 * 60 * 60 * 1000,
      );
      await this.prisma.securityEvent.deleteMany({
        where: { createdAt: { lt: activityCutoff } },
      });

      await this.enrollmentTokens?.pruneExpiredTokens();
    } catch (err) {
      this.logger.warn({ err }, 'Background cleanup cycle encountered an error');
    }
  }
}
