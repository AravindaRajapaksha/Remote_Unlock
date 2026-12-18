import pino, { type Logger } from 'pino';

export function createLogger(level = 'info'): Logger {
  return pino({
    level,
    base: { service: 'phonekey-server' },
    redact: {
      paths: [
        'req.headers.authorization',
        'req.headers["x-phonekey-enrollment-token"]',
        'req.headers["x-phonekey-diagnostics-token"]',
        'authorization',
        'sessionToken',
        '*.sessionToken',
        'pairingSecret',
        '*.pairingSecret',
        'enrollmentToken',
        '*.enrollmentToken',
        'token',
        '*.token',
        'secret',
        '*.secret',
        'privateKey',
        '*.privateKey',
        'password',
        '*.password',
      ],
      censor: '[REDACTED]',
    },
    timestamp: pino.stdTimeFunctions.isoTime,
  });
}
