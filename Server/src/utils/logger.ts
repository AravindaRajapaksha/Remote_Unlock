import pino, { type Logger } from 'pino';

export function createLogger(level = 'info'): Logger {
  return pino({
    level,
    base: { service: 'phonekey-server' },
    redact: {
      paths: [
        'req.headers.authorization',
        'authorization',
        'sessionToken',
        '*.sessionToken',
        'pairingSecret',
        '*.pairingSecret',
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
