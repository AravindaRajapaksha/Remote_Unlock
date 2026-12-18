import type http from 'node:http';
import type { PrismaClient } from '@prisma/client';
import type { Logger } from 'pino';
import { WebSocket, WebSocketServer } from 'ws';
import type { AuthRelayService } from '../authentication/authRelayService.js';
import type { AppConfig } from '../config/env.js';
import type { AuthenticatedDeviceContext } from '../middleware/authMiddleware.js';
import { PROTOCOL_CONSTANTS, type WsEnvelope, type WsMessageType } from '../models/protocol.js';
import type { PairingNotificationEvent } from '../pairing/pairingService.js';
import { generatePrefixedId } from '../security/crypto.js';
import type { ActivityService } from '../services/activityService.js';
import type { SessionService } from '../services/sessionService.js';
import { AppError } from '../utils/errors.js';
import { wsIncomingMessageSchema, type WsIncomingMessage } from '../validation/schemas.js';

interface ManagedClient {
  socket: WebSocket;
  authContext: AuthenticatedDeviceContext | null;
  connectedAtMs: number;
  lastActivityMs: number;
  authTimeout: NodeJS.Timeout | null;
}

export class PhoneKeyWebSocketHub {
  private readonly wss: WebSocketServer;
  private readonly clients = new Set<ManagedClient>();
  private readonly authenticatedByDeviceId = new Map<string, ManagedClient>();
  private heartbeatTimer: NodeJS.Timeout | null = null;
  private shuttingDown = false;

  constructor(
    httpServer: http.Server,
    private readonly prisma: PrismaClient,
    private readonly config: AppConfig,
    private readonly sessionService: SessionService,
    private readonly authRelayService: AuthRelayService,
    private readonly activity: ActivityService,
    private readonly logger: Logger,
  ) {
    this.wss = new WebSocketServer({
      server: httpServer,
      path: '/ws',
      maxPayload: config.MAX_WS_MESSAGE_BYTES,
    });

    this.wss.on('connection', (socket, req) => this.handleConnection(socket, req));
    this.startHeartbeatLoop();
  }

  isDeviceOnline(deviceId: string): boolean {
    const client = this.authenticatedByDeviceId.get(deviceId);
    return client !== undefined && client.socket.readyState === WebSocket.OPEN;
  }

  getConnectionCount(): number {
    return this.clients.size;
  }

  disconnectRevokedDevice(
    deviceId: string,
    reason: string,
    affectedPeerDeviceIds: string[] = [],
  ): void {
    const client = this.authenticatedByDeviceId.get(deviceId);
    const deviceMeta = client?.authContext?.device;

    for (const peerId of affectedPeerDeviceIds) {
      this.sendToDevice(peerId, 'DEVICE_STATUS', generatePrefixedId('sts', 8), {
        deviceId,
        deviceType: deviceMeta?.deviceType,
        displayName: deviceMeta?.displayName,
        online: false,
        revoked: true,
        lastSeenAtUtc: new Date().toISOString(),
      });
    }

    if (!client) return;

    this.sendEnvelope(client.socket, 'ERROR', generatePrefixedId('rev', 8), {
      code: 'DEVICE_REVOKED',
      message: `Connection terminated: ${reason}`,
    });
    client.socket.close(4403, 'Device revoked');
  }

  sendPairingNotification(deviceId: string, event: PairingNotificationEvent): void {
    const client = this.authenticatedByDeviceId.get(deviceId);
    if (!client || client.socket.readyState !== WebSocket.OPEN) return;

    this.sendEnvelope(client.socket, 'PAIRING_NOTIFICATION', generatePrefixedId('pair', 8), event);

    // Immediately inform the newly paired device if its peer is already online over WebSocket,
    // so both clients see accurate real-time online status without reconnecting.
    if (event.event === 'PAIRING_CONFIRMED' && event.androidDeviceId) {
      const peerDeviceId =
        deviceId === event.windowsDeviceId ? event.androidDeviceId : event.windowsDeviceId;
      const peerClient = this.authenticatedByDeviceId.get(peerDeviceId);
      if (peerClient && peerClient.authContext && peerClient.socket.readyState === WebSocket.OPEN) {
        this.sendEnvelope(client.socket, 'DEVICE_STATUS', generatePrefixedId('sts', 8), {
          deviceId: peerClient.authContext.device.deviceId,
          deviceType: peerClient.authContext.device.deviceType,
          displayName: peerClient.authContext.device.displayName,
          online: true,
          lastSeenAtUtc: new Date().toISOString(),
        });
      }
    }
  }

  notifyExpiredAuthSessions(
    expired: Array<{ authSessionId: string; windowsDeviceId: string; androidDeviceId: string }>,
  ): void {
    for (const item of expired) {
      const correlationId = generatePrefixedId('exp', 8);
      const payload = {
        authSessionId: item.authSessionId,
        message: 'Authentication session expired before completion.',
      };
      this.sendToDevice(item.windowsDeviceId, 'AUTH_EXPIRED', correlationId, payload);
      this.sendToDevice(item.androidDeviceId, 'AUTH_EXPIRED', correlationId, payload);
    }
  }

  async shutdown(): Promise<void> {
    this.shuttingDown = true;
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }

    for (const client of this.clients) {
      if (client.authTimeout) clearTimeout(client.authTimeout);
      try {
        client.socket.close(1001, 'Server shutting down');
      } catch {
        // Ignore close races during shutdown
      }
    }

    await new Promise<void>((resolve) => {
      this.wss.close(() => resolve());
    });
  }

  private handleConnection(socket: WebSocket, req: http.IncomingMessage): void {
    // Reject session credentials placed in WebSocket URL query string
    const rawUrl = req.url ?? '';
    if (/[?&](token|sessionToken|access_token)=/i.test(rawUrl)) {
      this.sendEnvelope(socket, 'ERROR', generatePrefixedId('err', 8), {
        code: 'CREDENTIAL_IN_URL_PROHIBITED',
        message: 'Never pass session credentials in WebSocket URLs. Authenticate using DEVICE_AUTH.',
      });
      socket.close(4400, 'Credentials in URL prohibited');
      return;
    }

    if (this.clients.size >= this.config.MAX_WS_CONNECTIONS) {
      this.sendEnvelope(socket, 'ERROR', generatePrefixedId('err', 8), {
        code: 'CONNECTION_LIMIT_REACHED',
        message: 'Server maximum WebSocket connection limit reached.',
      });
      socket.close(4429, 'Connection limit reached');
      return;
    }

    const now = Date.now();
    const managed: ManagedClient = {
      socket,
      authContext: null,
      connectedAtMs: now,
      lastActivityMs: now,
      authTimeout: null,
    };
    this.clients.add(managed);

    // Require in-band DEVICE_AUTH within WS_AUTH_TIMEOUT_MS
    managed.authTimeout = setTimeout(() => {
      if (!managed.authContext && socket.readyState === WebSocket.OPEN) {
        this.sendEnvelope(socket, 'ERROR', generatePrefixedId('err', 8), {
          code: 'AUTH_TIMEOUT',
          message: 'WebSocket authentication timeout. Send DEVICE_AUTH promptly after connecting.',
        });
        socket.close(4401, 'Authentication timeout');
      }
    }, this.config.WS_AUTH_TIMEOUT_MS);
    managed.authTimeout.unref();

    // Send DEVICE_CONNECT welcome envelope
    this.sendEnvelope(socket, 'DEVICE_CONNECT', generatePrefixedId('con', 8), {
      serverVersion: '1.0.0',
      protocolVersion: PROTOCOL_CONSTANTS.CURRENT_PROTOCOL_VERSION,
      authTimeoutMs: this.config.WS_AUTH_TIMEOUT_MS,
      heartbeatIntervalMs: this.config.WS_HEARTBEAT_INTERVAL_MS,
      message: 'Connected to PhoneKey Relay Server. Authenticate with DEVICE_AUTH.',
    });

    socket.on('pong', () => {
      managed.lastActivityMs = Date.now();
    });

    socket.on('message', (rawData, isBinary) => {
      void this.handleMessage(managed, rawData, isBinary);
    });

    socket.on('close', () => {
      void this.handleDisconnect(managed);
    });

    socket.on('error', (err) => {
      this.logger.debug({ err }, 'WebSocket client error');
    });
  }

  private async handleMessage(
    client: ManagedClient,
    rawData: WebSocket.RawData,
    isBinary: boolean,
  ): Promise<void> {
    client.lastActivityMs = Date.now();

    if (isBinary) {
      this.sendEnvelope(client.socket, 'ERROR', generatePrefixedId('err', 8), {
        code: 'UNSUPPORTED_FRAME_TYPE',
        message: 'Binary WebSocket frames are not supported. Send UTF-8 JSON envelopes.',
      });
      return;
    }

    const rawText = rawData.toString('utf8');
    if (Buffer.byteLength(rawText, 'utf8') > this.config.MAX_WS_MESSAGE_BYTES) {
      this.sendEnvelope(client.socket, 'ERROR', generatePrefixedId('err', 8), {
        code: 'MESSAGE_TOO_LARGE',
        message: `WebSocket message exceeded maximum size of ${this.config.MAX_WS_MESSAGE_BYTES} bytes.`,
      });
      return;
    }

    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(rawText);
    } catch {
      this.sendEnvelope(client.socket, 'ERROR', generatePrefixedId('err', 8), {
        code: 'MALFORMED_JSON',
        message: 'WebSocket message must be valid JSON.',
      });
      return;
    }

    const validated = wsIncomingMessageSchema.safeParse(parsedJson);
    if (!validated.success) {
      const correlationId =
        typeof parsedJson === 'object' &&
        parsedJson !== null &&
        'correlationId' in parsedJson &&
        typeof (parsedJson as { correlationId?: unknown }).correlationId === 'string'
          ? (parsedJson as { correlationId: string }).correlationId
          : generatePrefixedId('err', 8);

      this.sendEnvelope(client.socket, 'ERROR', correlationId, {
        code: 'INVALID_WS_MESSAGE',
        message: 'WebSocket message failed protocol schema validation.',
        issues: validated.error.issues.map((i) => ({ path: i.path.join('.'), message: i.message })),
      });
      return;
    }

    const msg = validated.data;

    try {
      if (msg.type === 'DEVICE_AUTH') {
        await this.handleDeviceAuth(client, msg);
        return;
      }

      if (!client.authContext) {
        this.sendEnvelope(client.socket, 'ERROR', msg.correlationId, {
          code: 'UNAUTHENTICATED',
          message: 'Authenticate with DEVICE_AUTH before sending protocol messages.',
        });
        return;
      }

      switch (msg.type) {
        case 'HEARTBEAT':
          await this.prisma.device.update({
            where: { id: client.authContext.device.id },
            data: { lastSeenAt: new Date() },
          });
          this.sendEnvelope(client.socket, 'HEARTBEAT_ACK', msg.correlationId, {
            serverTimeUtc: new Date().toISOString(),
          });
          break;

        case 'AUTH_SESSION_REQUEST':
          await this.handleAuthSessionRequest(client.authContext, msg);
          break;

        case 'AUTH_CHALLENGE':
          await this.handleAuthChallenge(client.authContext, msg);
          break;

        case 'AUTH_RESPONSE':
          await this.handleAuthResponse(client.authContext, msg);
          break;

        case 'AUTH_VERIFICATION_RESULT':
          await this.handleAuthVerificationResult(client.authContext, msg);
          break;

        case 'AUTH_CANCEL':
          await this.handleAuthCancel(client.authContext, msg);
          break;
      }
    } catch (err) {
      const maybeAuthSessionId =
        typeof msg.payload === 'object' &&
        msg.payload !== null &&
        'authSessionId' in msg.payload &&
        typeof (msg.payload as { authSessionId?: unknown }).authSessionId === 'string'
          ? (msg.payload as { authSessionId: string }).authSessionId
          : undefined;
      if (err instanceof AppError) {
        this.sendEnvelope(client.socket, 'ERROR', msg.correlationId, {
          code: err.code,
          message: err.message,
          ...(maybeAuthSessionId ? { authSessionId: maybeAuthSessionId } : {}),
        });
      } else {
        this.logger.error({ err, type: msg.type }, 'Unexpected WebSocket handler error');
        this.sendEnvelope(client.socket, 'ERROR', msg.correlationId, {
          code: 'INTERNAL_ERROR',
          message: 'An internal error occurred while processing the message.',
          ...(maybeAuthSessionId ? { authSessionId: maybeAuthSessionId } : {}),
        });
      }
    }
  }

  private async handleDeviceAuth(
    client: ManagedClient,
    msg: Extract<WsIncomingMessage, { type: 'DEVICE_AUTH' }>,
  ): Promise<void> {
    if (client.authContext) {
      this.sendEnvelope(client.socket, 'ERROR', msg.correlationId, {
        code: 'ALREADY_AUTHENTICATED',
        message: 'This WebSocket connection is already authenticated.',
      });
      return;
    }

    const authContext = await this.sessionService.authenticateToken(msg.payload.sessionToken);
    if (client.authTimeout) {
      clearTimeout(client.authTimeout);
      client.authTimeout = null;
    }

    // Supersede any stale previous connection for the same device cleanly
    const previous = this.authenticatedByDeviceId.get(authContext.device.deviceId);
    if (previous && previous !== client) {
      previous.authContext = null;
      previous.socket.close(4409, 'Superseded by newer authenticated session');
    }

    client.authContext = authContext;
    this.authenticatedByDeviceId.set(authContext.device.deviceId, client);

    const pairedPeers = await this.getActivePairedPeerDeviceIds(authContext.device.id);
    const onlinePeers = pairedPeers.filter((id) => this.isDeviceOnline(id));

    this.sendEnvelope(client.socket, 'DEVICE_AUTH_ACK', msg.correlationId, {
      deviceId: authContext.device.deviceId,
      deviceType: authContext.device.deviceType,
      displayName: authContext.device.displayName,
      pairedDeviceIds: pairedPeers,
      onlinePairedDeviceIds: onlinePeers,
    });

    await this.activity.record({
      ownerId: authContext.owner.id,
      deviceId: authContext.device.deviceId,
      category: 'WEBSOCKET',
      outcome: 'SUCCESS',
      eventName: 'WebSocket Authenticated',
      description: `${authContext.device.deviceType} device '${authContext.device.displayName}' connected over authenticated WebSocket.`,
    });

    // Notify ONLY actively paired peers (strict cross-device isolation)
    for (const peerId of pairedPeers) {
      this.sendToDevice(peerId, 'DEVICE_STATUS', generatePrefixedId('sts', 8), {
        deviceId: authContext.device.deviceId,
        deviceType: authContext.device.deviceType,
        displayName: authContext.device.displayName,
        online: true,
        lastSeenAtUtc: new Date().toISOString(),
      });
    }
  }

  private async handleAuthSessionRequest(
    ctx: AuthenticatedDeviceContext,
    msg: Extract<WsIncomingMessage, { type: 'AUTH_SESSION_REQUEST' }>,
  ): Promise<void> {
    const created = await this.authRelayService.createAuthSessionRequest(
      ctx,
      msg.payload.targetWindowsDeviceId,
      msg.payload.purpose,
    );

    if (!this.isDeviceOnline(created.windowsDeviceId)) {
      await this.authRelayService.cancelAuthSession(
        ctx,
        created.authSessionId,
        'Target Windows computer is currently offline.',
      );
      this.sendToDevice(ctx.device.deviceId, 'ERROR', msg.correlationId, {
        code: 'TARGET_DEVICE_OFFLINE',
        message: 'Target Windows computer is currently offline.',
        authSessionId: created.authSessionId,
      });
      return;
    }

    // Forward to paired Windows device ONLY
    this.sendToDevice(created.windowsDeviceId, 'AUTH_SESSION_REQUEST', msg.correlationId, {
      authSessionId: created.authSessionId,
      androidDeviceId: created.androidDeviceId,
      androidDisplayName: created.androidDisplayName,
      purpose: created.purpose,
      expiresAtUtc: created.expiresAtUtc,
      isSimulated: msg.payload.isSimulated ?? false,
    });
  }

  private async handleAuthChallenge(
    ctx: AuthenticatedDeviceContext,
    msg: Extract<WsIncomingMessage, { type: 'AUTH_CHALLENGE' }>,
  ): Promise<void> {
    const forwarded = await this.authRelayService.attachAndForwardChallenge(
      ctx,
      msg.payload.authSessionId,
      msg.payload.challenge,
    );

    if (!this.isDeviceOnline(forwarded.androidDeviceId)) {
      try {
        await this.authRelayService.cancelAuthSession(
          ctx,
          msg.payload.authSessionId,
          'Paired Android smartphone is currently offline.',
        );
      } catch {
        // Best-effort cleanup if already cancelled/expired
      }
      this.sendToDevice(ctx.device.deviceId, 'ERROR', msg.correlationId, {
        code: 'ANDROID_DEVICE_OFFLINE',
        message: 'Paired Android smartphone is offline and could not receive the challenge.',
        authSessionId: msg.payload.authSessionId,
      });
      return;
    }

    this.sendToDevice(forwarded.androidDeviceId, 'AUTH_CHALLENGE', msg.correlationId, {
      authSessionId: msg.payload.authSessionId,
      challenge: msg.payload.challenge,
    });
  }

  private async handleAuthResponse(
    ctx: AuthenticatedDeviceContext,
    msg: Extract<WsIncomingMessage, { type: 'AUTH_RESPONSE' }>,
  ): Promise<void> {
    const forwarded = await this.authRelayService.recordAndForwardResponse(
      ctx,
      msg.payload.authSessionId,
      msg.payload.response,
    );

    if (!this.isDeviceOnline(forwarded.windowsDeviceId)) {
      this.sendToDevice(ctx.device.deviceId, 'ERROR', msg.correlationId, {
        code: 'WINDOWS_DEVICE_OFFLINE',
        message: 'Paired Windows computer is offline and could not receive the signed response.',
        authSessionId: msg.payload.authSessionId,
      });
      return;
    }

    this.sendToDevice(forwarded.windowsDeviceId, 'AUTH_RESPONSE', msg.correlationId, {
      authSessionId: msg.payload.authSessionId,
      response: msg.payload.response,
    });
  }

  private async handleAuthVerificationResult(
    ctx: AuthenticatedDeviceContext,
    msg: Extract<WsIncomingMessage, { type: 'AUTH_VERIFICATION_RESULT' }>,
  ): Promise<void> {
    const result = await this.authRelayService.recordVerificationResult(
      ctx,
      msg.payload.authSessionId,
      msg.payload.verified,
      msg.payload.status,
      msg.payload.message,
    );

    this.sendToDevice(result.androidDeviceId, 'AUTH_VERIFICATION_RESULT', msg.correlationId, {
      authSessionId: msg.payload.authSessionId,
      verified: msg.payload.verified,
      status: msg.payload.status,
      message: msg.payload.message,
    });
  }

  private async handleAuthCancel(
    ctx: AuthenticatedDeviceContext,
    msg: Extract<WsIncomingMessage, { type: 'AUTH_CANCEL' }>,
  ): Promise<void> {
    const { peerDeviceId } = await this.authRelayService.cancelAuthSession(
      ctx,
      msg.payload.authSessionId,
      msg.payload.reason,
    );

    this.sendToDevice(peerDeviceId, 'AUTH_CANCEL', msg.correlationId, {
      authSessionId: msg.payload.authSessionId,
      cancelledByDeviceId: ctx.device.deviceId,
      reason: msg.payload.reason ?? 'Cancelled by peer device',
    });
  }

  private async handleDisconnect(client: ManagedClient): Promise<void> {
    if (client.authTimeout) {
      clearTimeout(client.authTimeout);
      client.authTimeout = null;
    }
    this.clients.delete(client);

    const ctx = client.authContext;
    if (!ctx) return;

    const currentMapped = this.authenticatedByDeviceId.get(ctx.device.deviceId);
    if (currentMapped === client) {
      this.authenticatedByDeviceId.delete(ctx.device.deviceId);
      if (this.shuttingDown) return;
      try {
        const now = new Date();
        await this.prisma.device.update({
          where: { id: ctx.device.id },
          data: { lastSeenAt: now },
        });
        const peers = await this.getActivePairedPeerDeviceIds(ctx.device.id);
        for (const peerId of peers) {
          this.sendToDevice(peerId, 'DEVICE_STATUS', generatePrefixedId('sts', 8), {
            deviceId: ctx.device.deviceId,
            deviceType: ctx.device.deviceType,
            displayName: ctx.device.displayName,
            online: false,
            lastSeenAtUtc: now.toISOString(),
          });
        }
      } catch (err) {
        this.logger.debug({ err }, 'Disconnect peer status update skipped');
      }
    }
  }

  private async getActivePairedPeerDeviceIds(deviceDbId: string): Promise<string[]> {
    const links = await this.prisma.deviceLink.findMany({
      where: {
        isActive: true,
        revokedAt: null,
        OR: [{ windowsDeviceId: deviceDbId }, { androidDeviceId: deviceDbId }],
      },
      include: {
        windowsDevice: { select: { id: true, deviceId: true, isEnabled: true, revokedAt: true } },
        androidDevice: { select: { id: true, deviceId: true, isEnabled: true, revokedAt: true } },
      },
    });

    const peers: string[] = [];
    for (const l of links) {
      const peer = l.windowsDevice.id === deviceDbId ? l.androidDevice : l.windowsDevice;
      if (peer.isEnabled && !peer.revokedAt) {
        peers.push(peer.deviceId);
      }
    }
    return peers;
  }

  private sendToDevice(
    deviceId: string,
    type: WsMessageType,
    correlationId: string,
    payload: unknown,
  ): boolean {
    const target = this.authenticatedByDeviceId.get(deviceId);
    if (!target || target.socket.readyState !== WebSocket.OPEN) {
      return false;
    }
    this.sendEnvelope(target.socket, type, correlationId, payload);
    return true;
  }

  private sendEnvelope(
    socket: WebSocket,
    type: WsMessageType,
    correlationId: string,
    payload: unknown,
  ): void {
    if (socket.readyState !== WebSocket.OPEN) return;
    const envelope: WsEnvelope = {
      protocolVersion: PROTOCOL_CONSTANTS.CURRENT_PROTOCOL_VERSION,
      correlationId,
      type,
      timestampUtc: new Date().toISOString(),
      payload,
    };
    socket.send(JSON.stringify(envelope));
  }

  private startHeartbeatLoop(): void {
    this.heartbeatTimer = setInterval(() => {
      const now = Date.now();
      for (const client of this.clients) {
        if (now - client.lastActivityMs > this.config.WS_STALE_TIMEOUT_MS) {
          client.socket.terminate();
          continue;
        }
        if (client.socket.readyState === WebSocket.OPEN) {
          try {
            client.socket.ping();
          } catch {
            client.socket.terminate();
          }
        }
      }
    }, this.config.WS_HEARTBEAT_INTERVAL_MS);
    this.heartbeatTimer.unref();
  }
}
