import { createPhoneKeyServer } from './app.js';

const instance = createPhoneKeyServer();

let shuttingDown = false;
async function handleShutdown(signal: string): Promise<void> {
  if (shuttingDown) return;
  shuttingDown = true;
  instance.logger.info({ signal }, 'Received shutdown signal; closing gracefully...');
  try {
    await instance.stop();
    process.exit(0);
  } catch (err) {
    instance.logger.error({ err }, 'Error during graceful shutdown');
    process.exit(1);
  }
}

process.on('SIGINT', () => void handleShutdown('SIGINT'));
process.on('SIGTERM', () => void handleShutdown('SIGTERM'));

instance.start().catch((err: unknown) => {
  instance.logger.fatal({ err }, 'Failed to start PhoneKey server');
  process.exit(1);
});
