import type {
  PrismaClient,
  SecurityEvent,
  SecurityEventCategory,
  SecurityEventOutcome,
} from '@prisma/client';
import type { Logger } from 'pino';

export class ActivityService {
  constructor(
    private readonly prisma: PrismaClient,
    private readonly logger: Logger,
  ) {}

  async record(params: {
    ownerId?: string;
    deviceId?: string;
    category: SecurityEventCategory;
    outcome: SecurityEventOutcome;
    eventName: string;
    description: string;
    metadata?: Record<string, unknown>;
  }): Promise<void> {
    try {
      await this.prisma.securityEvent.create({
        data: {
          ownerId: params.ownerId,
          deviceId: params.deviceId,
          category: params.category,
          outcome: params.outcome,
          eventName: params.eventName.slice(0, 128),
          description: params.description.slice(0, 512),
          metadataJson: params.metadata ? JSON.stringify(params.metadata).slice(0, 2000) : null,
        },
      });
    } catch (err) {
      this.logger.warn({ err, eventName: params.eventName }, 'Failed to persist security event');
    }
  }

  async listForOwner(ownerId: string, limit = 100): Promise<SecurityEvent[]> {
    const safeLimit = Math.min(Math.max(limit, 1), 200);
    return this.prisma.securityEvent.findMany({
      where: { ownerId },
      orderBy: { createdAt: 'desc' },
      take: safeLimit,
    });
  }
}
