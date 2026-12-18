import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

process.env.DEPLOYMENT_MODE = 'local_wifi';
process.env.REQUIRE_HTTPS = 'true';
process.env.ALLOW_INSECURE_LOOPBACK_HTTP = 'false';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const distEntry = path.resolve(scriptDir, '..', 'dist', 'server.js');

if (!fs.existsSync(distEntry)) {
  console.error('Compiled server not found at dist/server.js. Run `npm run build` first.');
  process.exit(1);
}

await import(pathToFileURL(distEntry).href);
