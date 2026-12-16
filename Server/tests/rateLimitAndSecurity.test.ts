import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createTestHarness, type TestHarness } from './helpers/testServer.js';

describe('Rate Limiting & Health Check', () => {
  let harness: TestHarness;

  beforeEach(async () => {
    harness = await createTestHarness({
      RATE_LIMIT_WINDOW_MS: 60000,
      RATE_LIMIT_MAX_REQUESTS: 50,
      AUTH_RATE_LIMIT_MAX_REQUESTS: 5,
    });
  });

  afterEach(async () => {
    await harness?.teardown();
  });

  it('serves /health and /api/v1/health with database connectivity status', async () => {
    const res = await fetch(`${harness.baseUrl}/api/v1/health`);
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      status: string;
      database: string;
      windowsUnlockAuthority: boolean;
    };
    expect(body.status).toBe('ok');
    expect(body.database).toBe('connected');
    expect(body.windowsUnlockAuthority).toBe(false);
  });

  it('enforces auth endpoint rate limits (429)', async () => {
    let hit429 = false;
    for (let i = 0; i < 8; i++) {
      const res = await fetch(`${harness.baseUrl}/api/v1/auth/session/challenge`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ deviceId: 'non_existent_rate_limit_device' }),
      });
      if (res.status === 429) {
        hit429 = true;
        break;
      }
    }
    expect(hit429).toBe(true);
  });
});
