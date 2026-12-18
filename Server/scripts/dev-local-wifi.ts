process.env.DEPLOYMENT_MODE = 'local_wifi';
process.env.REQUIRE_HTTPS = 'true';
process.env.ALLOW_INSECURE_LOOPBACK_HTTP = 'false';

await import('../src/server.js');
