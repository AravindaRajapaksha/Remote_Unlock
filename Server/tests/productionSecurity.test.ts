import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import WebSocket from 'ws';
import { createPhoneKeyServer } from '../src/app.js';
import { loadConfig } from '../src/config/env.js';
import { PROTOCOL_CONSTANTS } from '../src/models/protocol.js';
import { encodeProofOfPossessionPayload } from '../src/security/challengeCodec.js';
import {
  generateEphemeralP256KeyPair,
  generateSecureRandomBase64,
  signEcdsaP256Der,
} from '../src/security/crypto.js';
import { createTestHarness, type TestHarness } from './helpers/testServer.js';

const PROD_SECRET = 'pks_prod_bootstrap_secret_9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d';
const DIAG_SECRET = 'pkd_diagnostics_token_1a2b3c4d5e6f7a8b9c0d1e2f';

function buildRegisterBody(
  ownerKey: string,
  deviceId: string,
  deviceType: 'WINDOWS' | 'ANDROID',
  kp = generateEphemeralP256KeyPair(),
) {
  const timestampUtc = new Date().toISOString();
  const nonceBase64 = generateSecureRandomBase64(32);
  const pop = encodeProofOfPossessionPayload(PROTOCOL_CONSTANTS.POP_REGISTER_DOMAIN, [
    ownerKey,
    deviceId,
    deviceType,
    kp.publicKeyFingerprint,
    timestampUtc,
    nonceBase64,
  ]);
  return {
    kp,
    body: {
      ownerKey,
      ownerDisplayName: 'Prod Owner',
      deviceId,
      displayName: deviceType === 'WINDOWS' ? 'Lenovo V14' : 'Galaxy S21 FE',
      deviceType,
      publicKeySpkiBase64: kp.publicKeySpkiBase64,
      timestampUtc,
      nonceBase64,
      proofOfPossessionSignatureBase64: signEcdsaP256Der(kp.privateKey, pop),
    },
  };
}

function waitForWsMessage(ws: WebSocket): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('WS receive timeout')), 5000);
    ws.once('message', (data) => {
      clearTimeout(timer);
      resolve(JSON.parse(data.toString('utf8')) as Record<string, unknown>);
    });
    ws.once('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

describe('Phase 08 Production Configuration & Security Hardening', () => {
  const harnesses: TestHarness[] = [];

  afterEach(async () => {
    while (harnesses.length > 0) {
      const h = harnesses.pop();
      if (h) await h.teardown();
    }
  });

  it('fails closed at startup when production configuration is insecure or missing required secrets', () => {
    // Missing enrollment secret
    expect(() =>
      loadConfig({
        NODE_ENV: 'production',
        TRUST_PROXY_HOPS: 1,
        DATABASE_URL: 'file:/var/lib/phonekey/phonekey.db',
      }),
    ).toThrow(/REGISTRATION_ENROLLMENT_SECRET/);

    // Weak / placeholder enrollment secret
    expect(() =>
      loadConfig({
        NODE_ENV: 'production',
        TRUST_PROXY_HOPS: 1,
        REGISTRATION_ENROLLMENT_SECRET: 'changeme-replace-me-example-secret-value-1234',
        DATABASE_URL: 'file:/var/lib/phonekey/phonekey.db',
      }),
    ).toThrow(/too weak or contains a placeholder/);

    // Missing reverse proxy AND missing direct TLS
    expect(() =>
      loadConfig({
        NODE_ENV: 'production',
        TRUST_PROXY_HOPS: 0,
        REGISTRATION_ENROLLMENT_SECRET: PROD_SECRET,
        DATABASE_URL: 'file:/var/lib/phonekey/phonekey.db',
      }),
    ).toThrow(/TRUST_PROXY_HOPS/);

    // REQUIRE_HTTPS=false prohibited in production
    expect(() =>
      loadConfig({
        NODE_ENV: 'production',
        TRUST_PROXY_HOPS: 1,
        REQUIRE_HTTPS: false,
        REGISTRATION_ENROLLMENT_SECRET: PROD_SECRET,
        DATABASE_URL: 'file:/var/lib/phonekey/phonekey.db',
      }),
    ).toThrow(/REQUIRE_HTTPS/);

    // Ephemeral /tmp or :memory: SQLite rejected in production
    expect(() =>
      loadConfig({
        NODE_ENV: 'production',
        TRUST_PROXY_HOPS: 1,
        REGISTRATION_ENROLLMENT_SECRET: PROD_SECRET,
        DATABASE_URL: 'file::memory:',
      }),
    ).toThrow(/ephemeral or in-memory SQLite/);

    // Detailed public health rejected in production
    expect(() =>
      loadConfig({
        NODE_ENV: 'production',
        TRUST_PROXY_HOPS: 1,
        EXPOSE_DETAILED_HEALTH: true,
        REGISTRATION_ENROLLMENT_SECRET: PROD_SECRET,
        DATABASE_URL: 'file:/var/lib/phonekey/phonekey.db',
      }),
    ).toThrow(/EXPOSE_DETAILED_HEALTH/);
  });

  it('enforces HTTPS/WSS in production mode behind a trusted reverse proxy and minimizes public health', async () => {
    const h = await createTestHarness({
      NODE_ENV: 'production',
      TRUST_PROXY_HOPS: 1,
      REGISTRATION_ENROLLMENT_SECRET: PROD_SECRET,
      HEALTH_DIAGNOSTICS_TOKEN: DIAG_SECRET,
    });
    harnesses.push(h);

    // 1. Plain HTTP request without trusted X-Forwarded-Proto: https MUST be rejected (426)
    const plainRes = await fetch(`${h.baseUrl}/api/v1/health`);
    expect(plainRes.status).toBe(426);
    const plainErr = (await plainRes.json()) as { error: { code: string } };
    expect(plainErr.error.code).toBe('HTTPS_REQUIRED');

    // 2. Request via trusted TLS reverse proxy succeeds with minimal operational payload only
    const httpsRes = await fetch(`${h.baseUrl}/api/v1/health`, {
      headers: { 'X-Forwarded-Proto': 'https' },
    });
    expect(httpsRes.status).toBe(200);
    expect(httpsRes.headers.get('strict-transport-security')).toContain('max-age=31536000');
    const healthBody = (await httpsRes.json()) as Record<string, unknown>;
    expect(healthBody).toEqual({
      status: 'ok',
      service: 'phonekey-server',
      protocolVersion: 1,
      database: 'connected',
      windowsUnlockAuthority: false,
    });
    expect(healthBody).not.toHaveProperty('activeWebSocketConnections');
    expect(healthBody).not.toHaveProperty('databaseProvider');
    expect(healthBody).not.toHaveProperty('version');

    // 3. Detailed health requires auth in production
    const unauthDiag = await fetch(`${h.baseUrl}/api/v1/health/details`, {
      headers: { 'X-Forwarded-Proto': 'https' },
    });
    expect(unauthDiag.status).toBe(401);

    const authDiag = await fetch(`${h.baseUrl}/api/v1/health/details`, {
      headers: {
        'X-Forwarded-Proto': 'https',
        'X-PhoneKey-Diagnostics-Token': DIAG_SECRET,
      },
    });
    expect(authDiag.status).toBe(200);
    const diagBody = (await authDiag.json()) as Record<string, unknown>;
    expect(diagBody.databaseProvider).toBe('sqlite');
    expect(diagBody.httpsRequired).toBe(true);
    expect(diagBody.enrollmentProtectionEnabled).toBe(true);
    expect(diagBody.windowsUnlockAuthority).toBe(false);

    // 4. Plain WS upgrade without trusted X-Forwarded-Proto: https is closed with 4403
    const insecureWs = new WebSocket(h.wsUrl);
    const closedCode = await new Promise<number>((resolve) => {
      insecureWs.on('close', (code) => resolve(code));
    });
    expect(closedCode).toBe(4403);

    // 5. Credential placed in URL query string is rejected globally
    const queryLeakRes = await fetch(`${h.baseUrl}/api/v1/health?enrollmentToken=leak`, {
      headers: { 'X-Forwarded-Proto': 'https' },
    });
    expect(queryLeakRes.status).toBe(401);
  });

  it('blocks unauthorized registration, owner impersonation, and supports single-use owner enrollment tokens', async () => {
    const h = await createTestHarness({
      NODE_ENV: 'production',
      TRUST_PROXY_HOPS: 1,
      REGISTRATION_ENROLLMENT_SECRET: PROD_SECRET,
      ALLOW_BOOTSTRAP_SECRET_FOR_EXISTING_OWNER: false,
    });
    harnesses.push(h);

    const tlsHeaders = {
      'Content-Type': 'application/json',
      'X-Forwarded-Proto': 'https',
    };

    // 1. Unauthenticated registration without enrollment header -> 403
    const win1 = buildRegisterBody('owner_alpha', 'win_prod_01', 'WINDOWS');
    const unauthReg = await fetch(`${h.baseUrl}/api/v1/devices/register`, {
      method: 'POST',
      headers: tlsHeaders,
      body: JSON.stringify(win1.body),
    });
    expect(unauthReg.status).toBe(403);

    // 2. Wrong enrollment secret -> 403
    const wrongSecretReg = await fetch(`${h.baseUrl}/api/v1/devices/register`, {
      method: 'POST',
      headers: {
        ...tlsHeaders,
        'X-PhoneKey-Enrollment-Token': 'wrong_enrollment_secret_value_000000000000000',
      },
      body: JSON.stringify(buildRegisterBody('owner_alpha', 'win_prod_01', 'WINDOWS').body),
    });
    expect(wrongSecretReg.status).toBe(403);

    // 3. Valid bootstrap secret registers initial Windows device
    const regOk = await fetch(`${h.baseUrl}/api/v1/devices/register`, {
      method: 'POST',
      headers: {
        ...tlsHeaders,
        'X-PhoneKey-Enrollment-Token': PROD_SECRET,
      },
      body: JSON.stringify(buildRegisterBody('owner_alpha', 'win_prod_01', 'WINDOWS').body),
    });
    expect(regOk.status).toBe(201);
    const winRegJson = (await regOk.json()) as { session: { sessionToken: string } };

    // 4. Replaying the exact same registration nonce is rejected
    const replayBody = buildRegisterBody('owner_beta', 'win_replay_01', 'WINDOWS').body;
    const firstValid = await fetch(`${h.baseUrl}/api/v1/devices/register`, {
      method: 'POST',
      headers: { ...tlsHeaders, 'X-PhoneKey-Enrollment-Token': PROD_SECRET },
      body: JSON.stringify(replayBody),
    });
    expect(firstValid.status).toBe(201);
    const secondReplay = await fetch(`${h.baseUrl}/api/v1/devices/register`, {
      method: 'POST',
      headers: { ...tlsHeaders, 'X-PhoneKey-Enrollment-Token': PROD_SECRET },
      body: JSON.stringify(replayBody),
    });
    expect(secondReplay.status).toBe(400);

    // 5. With ALLOW_BOOTSTRAP_SECRET_FOR_EXISTING_OWNER=false, existing owner rejects bootstrap secret
    const hijackAttempt = await fetch(`${h.baseUrl}/api/v1/devices/register`, {
      method: 'POST',
      headers: { ...tlsHeaders, 'X-PhoneKey-Enrollment-Token': PROD_SECRET },
      body: JSON.stringify(buildRegisterBody('owner_alpha', 'and_hijack_01', 'ANDROID').body),
    });
    expect(hijackAttempt.status).toBe(403);

    // 6. Authenticated Windows device mints a single-use ANDROID enrollment token bound to owner_alpha
    const tokenRes = await fetch(`${h.baseUrl}/api/v1/owners/enrollment-tokens`, {
      method: 'POST',
      headers: {
        ...tlsHeaders,
        Authorization: `Bearer ${winRegJson.session.sessionToken}`,
      },
      body: JSON.stringify({ allowedDeviceType: 'ANDROID', expiresInSeconds: 180 }),
    });
    expect(tokenRes.status).toBe(201);
    const issuedToken = (await tokenRes.json()) as {
      enrollmentToken: string;
      ownerKey: string;
    };
    expect(issuedToken.enrollmentToken.startsWith('pke_')).toBe(true);
    expect(issuedToken.ownerKey).toBe('owner_alpha');

    // 7. Cross-owner misuse of owner_alpha's token is blocked (403)
    const crossOwnerRes = await fetch(`${h.baseUrl}/api/v1/devices/register`, {
      method: 'POST',
      headers: { ...tlsHeaders, 'X-PhoneKey-Enrollment-Token': issuedToken.enrollmentToken },
      body: JSON.stringify(buildRegisterBody('owner_beta', 'and_wrong_owner', 'ANDROID').body),
    });
    expect(crossOwnerRes.status).toBe(403);

    // 8. Wrong deviceType misuse (WINDOWS instead of ANDROID) is blocked (403)
    const wrongTypeRes = await fetch(`${h.baseUrl}/api/v1/devices/register`, {
      method: 'POST',
      headers: { ...tlsHeaders, 'X-PhoneKey-Enrollment-Token': issuedToken.enrollmentToken },
      body: JSON.stringify(buildRegisterBody('owner_alpha', 'win_wrong_type', 'WINDOWS').body),
    });
    expect(wrongTypeRes.status).toBe(403);

    // 9. Legitimate Android device registers using the single-use token (201)
    const androidReg = await fetch(`${h.baseUrl}/api/v1/devices/register`, {
      method: 'POST',
      headers: { ...tlsHeaders, 'X-PhoneKey-Enrollment-Token': issuedToken.enrollmentToken },
      body: JSON.stringify(buildRegisterBody('owner_alpha', 'and_prod_01', 'ANDROID').body),
    });
    expect(androidReg.status).toBe(201);

    // 10. Reusing the single-use token is rejected (403)
    const reuseRes = await fetch(`${h.baseUrl}/api/v1/devices/register`, {
      method: 'POST',
      headers: { ...tlsHeaders, 'X-PhoneKey-Enrollment-Token': issuedToken.enrollmentToken },
      body: JSON.stringify(buildRegisterBody('owner_alpha', 'and_prod_02', 'ANDROID').body),
    });
    expect(reuseRes.status).toBe(403);
  });

  it('supports in-band WS SESSION_REFRESH, enforces per-IP WS connection limits, and rejects simulation in production', async () => {
    const h = await createTestHarness({
      NODE_ENV: 'production',
      TRUST_PROXY_HOPS: 1,
      REGISTRATION_ENROLLMENT_SECRET: PROD_SECRET,
      MAX_WS_CONNECTIONS_PER_IP: 2,
    });
    harnesses.push(h);

    const tlsHeaders = {
      'Content-Type': 'application/json',
      'X-Forwarded-Proto': 'https',
    };

    const winReg = await fetch(`${h.baseUrl}/api/v1/devices/register`, {
      method: 'POST',
      headers: { ...tlsHeaders, 'X-PhoneKey-Enrollment-Token': PROD_SECRET },
      body: JSON.stringify(buildRegisterBody('owner_ws', 'win_ws_01', 'WINDOWS').body),
    });
    const winJson = (await winReg.json()) as { session: { sessionToken: string } };

    // Connect 1st WS behind trusted proxy
    const ws1 = new WebSocket(h.wsUrl, { headers: { 'X-Forwarded-Proto': 'https' } });
    const welcome1 = await waitForWsMessage(ws1);
    expect(welcome1.type).toBe('DEVICE_CONNECT');

    ws1.send(
      JSON.stringify({
        protocolVersion: 1,
        correlationId: 'auth_001',
        type: 'DEVICE_AUTH',
        payload: { sessionToken: winJson.session.sessionToken },
      }),
    );
    const ack1 = await waitForWsMessage(ws1);
    expect(ack1.type).toBe('DEVICE_AUTH_ACK');

    // Rotate session via REST and perform zero-drop WS SESSION_REFRESH
    const rotRes = await fetch(`${h.baseUrl}/api/v1/auth/session/rotate`, {
      method: 'POST',
      headers: {
        ...tlsHeaders,
        Authorization: `Bearer ${winJson.session.sessionToken}`,
      },
    });
    expect(rotRes.status).toBe(200);
    const rotated = (await rotRes.json()) as { sessionToken: string };

    ws1.send(
      JSON.stringify({
        protocolVersion: 1,
        correlationId: 'ref_001',
        type: 'SESSION_REFRESH',
        payload: { sessionToken: rotated.sessionToken },
      }),
    );
    const refreshAck = await waitForWsMessage(ws1);
    expect(refreshAck.type).toBe('SESSION_REFRESH_ACK');

    // Verify DEVELOPMENT_SIMULATION challenge is rejected in production
    ws1.send(
      JSON.stringify({
        protocolVersion: 1,
        correlationId: 'sim_001',
        type: 'AUTH_CHALLENGE',
        payload: {
          authSessionId: 'auth_sim_blocked',
          challenge: {
            protocolVersion: 1,
            challengeId: 'ch_sim_blocked_01',
            nonceBase64: generateSecureRandomBase64(32),
            laptopDeviceId: 'win_ws_01',
            smartphoneDeviceId: 'and_none',
            purpose: 'DEVELOPMENT_SIMULATION',
            issuedAtUtc: new Date().toISOString(),
            expiresAtUtc: new Date(Date.now() + 60_000).toISOString(),
          },
        },
      }),
    );
    const simErr = await waitForWsMessage(ws1);
    expect(simErr.type).toBe('ERROR');
    expect((simErr.payload as { code: string }).code).toBe('SIMULATOR_PROHIBITED_IN_PRODUCTION');

    // Open 2nd socket (reaches MAX_WS_CONNECTIONS_PER_IP=2) and verify 3rd is rejected with 4429
    const ws2 = new WebSocket(h.wsUrl, { headers: { 'X-Forwarded-Proto': 'https' } });
    await waitForWsMessage(ws2);

    const ws3 = new WebSocket(h.wsUrl, { headers: { 'X-Forwarded-Proto': 'https' } });
    const ws3CloseCode = await new Promise<number>((resolve) => {
      ws3.on('close', (code) => resolve(code));
    });
    expect(ws3CloseCode).toBe(4429);

    ws1.close();
    ws2.close();
  });

  it('persists registered devices and sessions safely across SQLite server restarts', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'phonekey-restart-test-'));
    const dbPath = path.join(tempDir, `persist-${crypto.randomBytes(4).toString('hex')}.db`);

    try {
      // Instance 1: register device
      const h1 = await createTestHarness({}, { existingDbPath: dbPath, skipMigrations: false });
      const reg = buildRegisterBody('owner_persist', 'win_persist_01', 'WINDOWS');
      const regRes = await fetch(`${h1.baseUrl}/api/v1/devices/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(reg.body),
      });
      expect(regRes.status).toBe(201);
      const regJson = (await regRes.json()) as { session: { sessionToken: string } };
      await h1.server.stop();

      // Instance 2: restart against the exact same SQLite database file (no re-migration)
      const h2 = await createTestHarness({}, { existingDbPath: dbPath, skipMigrations: true });
      try {
        const listRes = await fetch(`${h2.baseUrl}/api/v1/devices`, {
          headers: { Authorization: `Bearer ${regJson.session.sessionToken}` },
        });
        expect(listRes.status).toBe(200);
        const listJson = (await listRes.json()) as { devices: Array<{ deviceId: string }> };
        expect(listJson.devices.map((d) => d.deviceId)).toContain('win_persist_01');
      } finally {
        await h2.server.stop();
      }
    } finally {
      try {
        fs.rmSync(tempDir, { recursive: true, force: true });
      } catch {
        // Ignore transient Windows file-handle release race on temp SQLite cleanup
      }
    }
  });

  it('fails closed cleanly if TLS_CERT_PATH is set without TLS_KEY_PATH', () => {
    expect(() =>
      createPhoneKeyServer({
        allowTestEphemeralDb: true,
        configOverrides: {
          NODE_ENV: 'development',
          TLS_CERT_PATH: 'nonexistent-cert.pem',
        },
      }),
    ).toThrow(/TLS_CERT_PATH and TLS_KEY_PATH/);
  });
});
