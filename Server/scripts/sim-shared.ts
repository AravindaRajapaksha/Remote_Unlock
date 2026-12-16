import type crypto from 'node:crypto';
import WebSocket from 'ws';
import {
  PROTOCOL_CONSTANTS,
  type AuthChallengeWire,
  type DeviceTypeWire,
  type WsEnvelope,
  type WsMessageType,
} from '../src/models/protocol.js';
import { encodeProofOfPossessionPayload } from '../src/security/challengeCodec.js';
import {
  generateEphemeralP256KeyPair,
  generatePrefixedId,
  generateSecureRandomBase64,
  signEcdsaP256Der,
} from '../src/security/crypto.js';

export const SIMULATION_BANNER =
  'DEVELOPMENT SIMULATION — NOT REAL BIOMETRIC AUTHENTICATION OR WINDOWS UNLOCK';

export class SimulatedPhoneKeyClient {
  public readonly deviceId: string;
  public readonly displayName: string;
  public readonly deviceType: DeviceTypeWire;
  public readonly ownerKey: string;
  public readonly publicKeySpkiBase64: string;
  public readonly publicKeyFingerprint: string;
  public readonly privateKey: crypto.KeyObject;

  public sessionToken: string | null = null;
  private socket: WebSocket | null = null;
  private readonly messageQueue: WsEnvelope[] = [];
  private readonly waiters: Array<{
    predicate: (msg: WsEnvelope) => boolean;
    resolve: (msg: WsEnvelope) => void;
    reject: (err: Error) => void;
    timer: NodeJS.Timeout;
  }> = [];

  constructor(
    private readonly baseHttpUrl: string,
    params: {
      ownerKey: string;
      deviceId: string;
      displayName: string;
      deviceType: DeviceTypeWire;
    },
  ) {
    this.ownerKey = params.ownerKey;
    this.deviceId = params.deviceId;
    this.displayName = params.displayName;
    this.deviceType = params.deviceType;

    const kp = generateEphemeralP256KeyPair();
    this.publicKeySpkiBase64 = kp.publicKeySpkiBase64;
    this.publicKeyFingerprint = kp.publicKeyFingerprint;
    this.privateKey = kp.privateKey;
  }

  async apiRequest<T>(
    method: 'GET' | 'POST' | 'PATCH',
    path: string,
    body?: unknown,
    authenticated = true,
  ): Promise<{ status: number; data: T }> {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (authenticated && this.sessionToken) {
      headers.Authorization = `Bearer ${this.sessionToken}`;
    }

    const res = await fetch(`${this.baseHttpUrl}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });

    const data = (await res.json()) as T;
    return { status: res.status, data };
  }

  async register(): Promise<{ status: number; data: Record<string, unknown> }> {
    const timestampUtc = new Date().toISOString();
    const nonceBase64 = generateSecureRandomBase64(32);

    const popPayload = encodeProofOfPossessionPayload(PROTOCOL_CONSTANTS.POP_REGISTER_DOMAIN, [
      this.ownerKey,
      this.deviceId,
      this.deviceType,
      this.publicKeyFingerprint,
      timestampUtc,
      nonceBase64,
    ]);

    const proofOfPossessionSignatureBase64 = signEcdsaP256Der(this.privateKey, popPayload);

    const res = await this.apiRequest<{ session?: { sessionToken: string } }>(
      'POST',
      '/api/v1/devices/register',
      {
        ownerKey: this.ownerKey,
        ownerDisplayName: `Owner (${this.ownerKey})`,
        deviceId: this.deviceId,
        displayName: this.displayName,
        deviceType: this.deviceType,
        publicKeySpkiBase64: this.publicKeySpkiBase64,
        timestampUtc,
        nonceBase64,
        proofOfPossessionSignatureBase64,
      },
      false,
    );

    if (res.status === 201 && res.data.session?.sessionToken) {
      this.sessionToken = res.data.session.sessionToken;
    }

    return { status: res.status, data: res.data as Record<string, unknown> };
  }

  async loginWithProofOfPossession(): Promise<string> {
    const chRes = await this.apiRequest<{ nonceId: string; nonceBase64: string }>(
      'POST',
      '/api/v1/auth/session/challenge',
      { deviceId: this.deviceId },
      false,
    );
    if (chRes.status !== 200) {
      throw new Error(`Login challenge failed with status ${chRes.status}`);
    }

    const payload = encodeProofOfPossessionPayload(PROTOCOL_CONSTANTS.POP_SESSION_LOGIN_DOMAIN, [
      this.deviceId,
      chRes.data.nonceId,
      chRes.data.nonceBase64,
    ]);
    const signatureBase64 = signEcdsaP256Der(this.privateKey, payload);

    const verifyRes = await this.apiRequest<{ sessionToken: string }>(
      'POST',
      '/api/v1/auth/session/verify',
      {
        deviceId: this.deviceId,
        nonceId: chRes.data.nonceId,
        signatureBase64,
      },
      false,
    );

    if (verifyRes.status !== 200) {
      throw new Error(`Login verify failed with status ${verifyRes.status}`);
    }

    this.sessionToken = verifyRes.data.sessionToken;
    return this.sessionToken;
  }

  async connectWebSocket(): Promise<WsEnvelope> {
    if (!this.sessionToken) {
      throw new Error('Cannot connect WebSocket without an authenticated sessionToken.');
    }

    const wsUrl = this.baseHttpUrl.replace(/^http/, 'ws') + '/ws';
    await new Promise<void>((resolve, reject) => {
      const ws = new WebSocket(wsUrl);
      this.socket = ws;
      ws.once('open', () => resolve());
      ws.once('error', reject);
      ws.on('message', (raw) => {
        const env = JSON.parse(raw.toString('utf8')) as WsEnvelope;
        this.dispatchIncoming(env);
      });
    });

    // Wait for welcome banner, then send in-band DEVICE_AUTH (never in URL)
    await this.waitForMessage((m) => m.type === 'DEVICE_CONNECT', 5000);
    this.sendWs('DEVICE_AUTH', { sessionToken: this.sessionToken });
    return this.waitForMessage((m) => m.type === 'DEVICE_AUTH_ACK' || m.type === 'ERROR', 5000);
  }

  async reconnectWithBackoff(maxAttempts = 3): Promise<WsEnvelope> {
    this.disconnectWebSocket();
    let lastError: unknown;
    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      const delayMs = Math.min(200 * 2 ** attempt, 2000);
      await new Promise((r) => setTimeout(r, delayMs));
      try {
        return await this.connectWebSocket();
      } catch (err) {
        lastError = err;
      }
    }
    throw lastError instanceof Error ? lastError : new Error('Reconnect failed');
  }

  sendWs(type: WsMessageType, payload: unknown, correlationId?: string): string {
    if (!this.socket || this.socket.readyState !== WebSocket.OPEN) {
      throw new Error('WebSocket is not open.');
    }
    const corr = correlationId ?? generatePrefixedId('corr', 8);
    const envelope: WsEnvelope = {
      protocolVersion: PROTOCOL_CONSTANTS.CURRENT_PROTOCOL_VERSION,
      correlationId: corr,
      type,
      timestampUtc: new Date().toISOString(),
      payload,
    };
    this.socket.send(JSON.stringify(envelope));
    return corr;
  }

  waitForMessage(
    predicate: (msg: WsEnvelope) => boolean,
    timeoutMs = 5000,
  ): Promise<WsEnvelope> {
    const idx = this.messageQueue.findIndex(predicate);
    if (idx >= 0) {
      const [found] = this.messageQueue.splice(idx, 1);
      return Promise.resolve(found!);
    }

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const wIdx = this.waiters.findIndex((w) => w.timer === timer);
        if (wIdx >= 0) this.waiters.splice(wIdx, 1);
        reject(new Error(`Timed out after ${timeoutMs}ms waiting for matching WebSocket message.`));
      }, timeoutMs);

      this.waiters.push({ predicate, resolve, reject, timer });
    });
  }

  disconnectWebSocket(): void {
    if (this.socket) {
      try {
        this.socket.close();
      } catch {
        // Ignore close errors
      }
      this.socket = null;
    }
  }

  buildChallenge(
    androidDeviceId: string,
    purpose: AuthChallengeWire['purpose'],
    lifetimeSeconds = 60,
  ): AuthChallengeWire {
    const issuedAt = new Date();
    const expiresAt = new Date(issuedAt.getTime() + lifetimeSeconds * 1000);
    return {
      protocolVersion: PROTOCOL_CONSTANTS.CURRENT_PROTOCOL_VERSION,
      challengeId: generatePrefixedId('chk', 16),
      nonceBase64: generateSecureRandomBase64(32),
      laptopDeviceId: this.deviceId,
      smartphoneDeviceId: androidDeviceId,
      purpose,
      issuedAtUtc: issuedAt.toISOString(),
      expiresAtUtc: expiresAt.toISOString(),
    };
  }

  private dispatchIncoming(env: WsEnvelope): void {
    for (let i = 0; i < this.waiters.length; i++) {
      const waiter = this.waiters[i]!;
      if (waiter.predicate(env)) {
        clearTimeout(waiter.timer);
        this.waiters.splice(i, 1);
        waiter.resolve(env);
        return;
      }
    }
    this.messageQueue.push(env);
  }
}
