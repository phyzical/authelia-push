import express, { type Request, type Response, type NextFunction } from 'express';
import { readFileSync, existsSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { isTrusted } from './duo/trust.js';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Store } from './duo/store.js';
import { duoRouter } from './duo/api.js';
import { portalRouter } from './portal/portal.js';
import { initPush } from './push/push.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = join(__dirname, '..');

function loadConfig() {
  let fileCfg: Record<string, string> = {};
  const cfgPath = process.env.CONFIG_FILE ?? join(root, 'config.json');
  if (existsSync(cfgPath)) {
    fileCfg = JSON.parse(readFileSync(cfgPath, 'utf8'));
  }

  const env = (name: string, fallback: string): string => process.env[name] ?? fileCfg[name] ?? fallback;
  const envNum = (name: string, fallback: number): number => Number(process.env[name] ?? fileCfg[name] ?? fallback);

  return {
    port: envNum('PORT', 8200),
    // Hostname Authelia will be told to call. Must match the Host header
    // Authelia sends, because it is part of the signed canonical string.
    duoHostname: env('DUO_HOSTNAME', 'duo-shim.local'),
    integrationKey: env('DUO_INTEGRATION_KEY', ''),
    secretKey: env('DUO_SECRET_KEY', ''),
    enrollToken: env('ENROLL_TOKEN', ''),
    vapidPublicKey: env('VAPID_PUBLIC_KEY', ''),
    vapidPrivateKey: env('VAPID_PRIVATE_KEY', ''),
    vapidSubject: env('VAPID_SUBJECT', 'mailto:admin@example.com'),
    dataFile: env('DATA_FILE', join(root, 'data', 'store.json')),
    tlsCert: env('TLS_CERT', ''),
    tlsKey: env('TLS_KEY', ''),
  };
}

const cfg = loadConfig();

if (!cfg.integrationKey || !cfg.secretKey) {
  console.error('DUO_INTEGRATION_KEY and DUO_SECRET_KEY are required (env or config.json).');
  process.exit(1);
}
if (!cfg.vapidPublicKey || !cfg.vapidPrivateKey) {
  console.error('VAPID_PUBLIC_KEY and VAPID_PRIVATE_KEY are required. Run `npm run genkeys` to generate them.');
  process.exit(1);
}
if (!cfg.enrollToken) {
  cfg.enrollToken = randomBytes(24).toString('base64url');
  console.log(`ENROLL_TOKEN was not set; generated a one-time token for this run:\n\n  ${cfg.enrollToken}\n`);
}

initPush({
  vapidPublicKey: cfg.vapidPublicKey,
  vapidPrivateKey: cfg.vapidPrivateKey,
  subject: cfg.vapidSubject,
});

const store = new Store(cfg.dataFile);
const app = express();

app.use(express.json({ limit: '64kb' }));

// Duo-compatible API (signed). Mounted at the root so Authelia's hostname
// config maps directly onto this server.
app.use(duoRouter({
  integrationKey: cfg.integrationKey,
  secretKey: cfg.secretKey,
  hostname: cfg.duoHostname,
  store,
}));

// Enrollment / approval portal + static assets.
app.use(express.static(join(root, 'public')));
app.use(portalRouter({
  store,
  enrollToken: cfg.enrollToken,
  vapidPublicKey: cfg.vapidPublicKey,
}));

// Defense in depth: the Duo API (/auth/v2/*, /tokens/v2/*) is only ever
// called by Authelia over the internal network. If this instance is also
// exposed publicly (e.g. behind a reverse proxy for the portal), block those
// paths unless the request comes from a trusted internal address.
//
// Set DUO_API_TRUSTED_PROXIES to a comma-separated list of CIDRs or IPs that
// are allowed to reach the Duo API (e.g. the Docker bridge subnet or the
// reverse proxy's internal address). Empty = allow all (single-instance or
// fully-internal deployment).
const trustedProxies = (process.env.DUO_API_TRUSTED_PROXIES ?? '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

if (trustedProxies.length > 0) {
  const duoApiPrefixes = ['/auth/v2/', '/tokens/v2/'];
  app.use((req: Request, res: Response, next: NextFunction) => {
    if (!duoApiPrefixes.some((p) => req.path.startsWith(p))) {
      next();
      return;
    }
    // When behind a trusted reverse proxy, the original client is the first
    // X-Forwarded-For entry; the proxy itself is the socket peer. When
    // Authelia connects directly, the socket peer is the only source.
    const fwd = req.header('x-forwarded-for');
    const candidates = [
      req.socket.remoteAddress ?? '',
      ...(fwd ? fwd.split(',').map((s) => s.trim()) : []),
    ];
    if (!candidates.some((c) => isTrusted(c, trustedProxies))) {
      res.status(403).json({ stat: 'FAIL', code: 40300, message: 'Duo API is internal-only', response: {} });
      return;
    }
    next();
  });
  console.log(`Duo API restricted to trusted proxies: ${trustedProxies.join(', ')}`);
}

const server = cfg.tlsCert && cfg.tlsKey
  ? await import('node:https').then(({ default: https }) =>
      https.createServer(
        { cert: readFileSync(cfg.tlsCert), key: readFileSync(cfg.tlsKey) },
        app,
      ))
  : app;

server.listen(cfg.port, () => {
  console.log(`duo-shim listening on port ${cfg.port} (duo hostname: ${cfg.duoHostname})`);
});