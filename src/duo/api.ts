import { Router, text, type Request, type Response } from 'express';
import {
  parseAuthHeader,
  parseBasicAuth,
  signDuoRequest,
  signRequest,
  safeCompareSig,
  dateWithinWindow,
} from './signing.js';
import {
  noteNonce,
  createTransaction,
  getTransaction,
  TX_TTL_MS,
} from './transactions.js';
import type { Store } from './store.js';
import { isDeviceExpired } from './store.js';
import { sendApprovalPush } from '../push/push.js';

const TX_POLL_MS = 500;

async function waitForDecision(txid: string, pollMs: number): Promise<'allowed' | 'denied' | 'timeout'> {
  const deadline = Date.now() + TX_TTL_MS;
  while (Date.now() < deadline) {
    const tx = getTransaction(txid);
    if (!tx) return 'timeout'; // expired or resolved-and-removed
    if (tx.status === 'allowed') return 'allowed';
    if (tx.status === 'denied') return 'denied';
    await new Promise((r) => setTimeout(r, pollMs));
  }
  return 'timeout';
}

export interface DuoRouterOptions {
  integrationKey: string;
  secretKey: string;
  hostname: string; // the hostname Authelia is configured to call (must match signed host)
  store: Store;
  // Devices older than this many days are treated as expired (0 disables).
  deviceMaxAgeDays: number;
}

/**
 * Express router implementing the subset of the Duo Admin API that Authelia
 * uses: /auth/v2/ping, /auth/v2/check, /auth/v2/preauth, /auth/v2/auth,
 * /auth/v2/log, plus /tokens/v2/mobile_device for self-enrollment.
 */
export function duoRouter(opts: DuoRouterOptions): Router {
  const router = Router();
  router.use(text({ type: 'application/x-www-form-urlencoded', limit: '64kb' }));
  // Preserve form bytes and repeated keys without re-reading portal JSON
  // requests, whose streams have already been consumed by express.json().
  router.use((req: Request, res: Response, next) => {
    if (typeof req.body !== 'string') {
      next();
      return;
    }
    const raw = req.body;
    (req as Request & { rawBody?: string }).rawBody = raw;
    const multi = new URLSearchParams(raw);
    const body: Record<string, string | string[]> = {};
    for (const key of new Set(multi.keys())) {
      const values = multi.getAll(key);
      body[key] = values.length > 1 ? values : (values[0] ?? '');
    }
    req.body = body;
    next();
  });

  // ---- Duo API auth middleware (signed requests only) -------------------
  function authenticate(req: Request, res: Response, next: () => void): void {
    const authorization = req.header('authorization');
    const basic = parseBasicAuth(authorization);
    const hdr = basic ? null : parseAuthHeader(authorization);
    if (!basic && !hdr) {
      res.status(401).json({ stat: 'FAIL', code: 40101, message: 'Missing or invalid authorization header', response: {} });
      return;
    }
    if ((basic?.ikey ?? hdr?.ikey) !== opts.integrationKey) {
      res.status(401).json({ stat: 'FAIL', code: 40102, message: 'Invalid integration key', response: {} });
      return;
    }
    const date = basic ? req.header('date') : hdr?.date;
    if (!date || !dateWithinWindow(date)) {
      res.status(401).json({ stat: 'FAIL', code: 40103, message: 'Request timestamp outside allowed window', response: {} });
      return;
    }
    // Rebuild the canonical string from what the client sent. Duo signs the
    // union of query string and form body parameters.
    const path = req.path;
    const params = new URLSearchParams();
    for (const [k, v] of new URLSearchParams(req.originalUrl.split('?')[1] ?? '')) params.append(k, v);
    if (req.body && typeof req.body === 'object') {
      for (const [k, v] of Object.entries(req.body)) {
        if (typeof v === 'string') params.append(k, v);
        else if (Array.isArray(v)) {
          for (const value of v) {
            if (typeof value === 'string') params.append(k, value);
          }
        }
      }
    }
    const valid = basic
      ? safeCompareSig(
          Buffer.from(signDuoRequest(opts.secretKey, req.method, opts.hostname, path, date, params), 'hex').toString('base64'),
          Buffer.from(basic.signature, 'hex').toString('base64'),
        )
      : hdr !== null && safeCompareSig(
          signRequest(opts.secretKey, req.method, hdr.host, path, hdr.nonce, params), hdr.signature,
        );
    if (!valid) {
      res.status(401).json({ stat: 'FAIL', code: 40105, message: 'Invalid signature', response: {} });
      return;
    }
    if (hdr && !noteNonce(hdr.nonce)) {
      res.status(401).json({ stat: 'FAIL', code: 40104, message: 'Nonce already used (replay?)', response: {} });
      return;
    }
    next();
  }

  // ---- Unsigned endpoints ------------------------------------------------
  // Duo's /auth/v2/ping is called unauthenticated as a connectivity check.
  router.get('/auth/v2/ping', (_req: Request, res: Response) => {
    res.json({ stat: 'OK', message: 'Ping', response: { time: Math.floor(Date.now() / 1000) } });
  });

  // Portal + static asset paths are not part of the Duo API and must not be
  // subjected to Duo request signing.
  const isPortalPath = (p: string): boolean =>
    p === '' || p === '/' || p.startsWith('/api/') || p.startsWith('/enroll') || p === '/portal.js' || p === '/sw.js';

  router.use((req: Request, res: Response, next) => {
    if (isPortalPath(req.path)) {
      next('router'); // skip to the next middleware (portal router / static)
      return;
    }
    authenticate(req, res, next);
  });

  router.get('/auth/v2/check', (_req: Request, res: Response) => {
    res.json({ stat: 'OK', message: 'Checked', response: {} });
  });

  // ---- Preauth: list enrolled devices for a user -------------------------
  router.post('/auth/v2/preauth', (req: Request, res: Response) => {
    const username = String(req.body?.username ?? '');
    if (!username) {
      res.json({
        stat: 'FAIL', code: 40001, message: 'Missing username', message_detail: 'username required', response: {},
      });
      return;
    }
    // Expired devices are hidden from the picker and force re-enrollment.
    const devices = opts.deviceMaxAgeDays > 0
      ? opts.store.listDevices(username).filter((d) => !isDeviceExpired(d, opts.deviceMaxAgeDays))
      : opts.store.listDevices(username);
    if (devices.length === 0) {
      // result must be 'enroll' (not 'auth' with an empty device list): Authelia
      // only forwards enroll_portal_url to the login portal on the 'enroll'
      // path; on the 'auth' path it drops the URL (HandleNoDevicesAvailable).
      res.json({
        stat: 'OK',
        message: 'No enrolled devices',
        response: {
          result: 'enroll',
          status_msg: 'No enrolled devices; enroll one in the authelia-push portal.',
          devices: [],
          enroll_portal_url: `${portalBase(req)}/enroll?username=${encodeURIComponent(username)}`,
          expiration: Math.floor(Date.now() / 1000) + 300,
        },
      });
      return;
    }
    res.json({
      stat: 'OK',
      message: 'Preauth accepted',
      response: {
        result: 'auth',
        status_msg: 'User has enrolled device(s).',
        devices: devices.map((d) => ({
          device: d.device,
          display_name: d.name,
          capabilities: ['push'],
        })),
        enroll_portal_url: `${portalBase(req)}/enroll?username=${encodeURIComponent(username)}`,
        expiration: Math.floor(Date.now() / 1000) + 300,
      },
    });
  });

  // ---- Auth: send the push, or report the outcome of a pending push -------
  //
  // Authelia calls /auth/v2/auth exactly once per login attempt and treats
  // anything other than result=allow as a failure (it does not poll). So the
  // shim blocks this request until the user approves or denies on their
  // device, or the ~2 minute window expires.
  router.post('/auth/v2/auth', async (req: Request, res: Response) => {
    const username = String(req.body?.username ?? '');
    const device = String(req.body?.device ?? '');
    const ipaddr = String(req.body?.ipaddr ?? '');

    if (!username || !device) {
      res.json({ stat: 'FAIL', code: 40001, message: 'Missing parameters', response: {} });
      return;
    }

    const rec = opts.store.findDevice(device);
    if (!rec || rec.username !== username) {
      res.json({
        stat: 'FAIL', code: 40004, message: 'Unknown device',
        message_detail: 'Device is not enrolled for this user', response: {},
      });
      return;
    }
    if (opts.deviceMaxAgeDays > 0 && isDeviceExpired(rec, opts.deviceMaxAgeDays)) {
      res.json({
        stat: 'FAIL', code: 40004, message: 'Device expired',
        message_detail: 'This device has expired; re-enroll it in the authelia-push portal.', response: {},
      });
      return;
    }

    // A passcode field means the user typed an OTP instead of tapping push.
    // The shim does not generate OTPs, so any passcode is rejected.
    if (req.body?.passcode) {
      res.json({
        stat: 'FAIL', code: 40002, message: 'User locked or in kiosk mode',
        message_detail: 'Passcodes are not supported by this shim; approve the push instead.', response: {},
      });
      return;
    }

    const sub = opts.store.getSubscription(device);
    if (!sub) {
      res.json({ stat: 'FAIL', code: 40004, message: 'Device has no push subscription', response: {} });
      return;
    }

    const tx = createTransaction(username, device, rec.name, ipaddr);
    opts.store.touchDevice(device);
    console.info('Duo push started', { txid: tx.txid, device });
    res.on('finish', () => {
      console.info('Duo auth response sent', { txid: tx.txid, device, status: tx.status });
    });
    res.on('close', () => {
      if (!res.writableFinished) {
        console.warn('Duo auth connection closed before response', { txid: tx.txid, device, status: tx.status });
      }
    });

    try {
      const delivered = await sendApprovalPush(sub, { txid: tx.txid, username, ipaddr, deviceName: rec.name });
      if (!delivered) {
        console.warn('Duo push subscription expired', { txid: tx.txid, device });
        res.json({
          stat: 'FAIL', code: 40004,
          message: 'Push subscription expired',
          message_detail: 'Re-enroll the device in the authelia-push portal.', response: {},
        });
        return;
      }
      console.info('Duo push accepted by push service', { txid: tx.txid, device });
    } catch (err) {
      console.error('push delivery failed', { txid: tx.txid, device }, err);
      res.json({ stat: 'FAIL', code: 50000, message: 'Push delivery error', response: {} });
      return;
    }

    // Block until the user decides or the transaction expires.
    const outcome = await waitForDecision(tx.txid, TX_POLL_MS);
    console.info('Duo push completed', { txid: tx.txid, device, outcome });

    if (outcome === 'allowed') {
      res.json({
        stat: 'OK',
        message: 'User approved',
        response: { result: 'allow', status: 'allow', status_msg: 'User approved access.', trusted_device_token: '' },
      });
      return;
    }
    if (outcome === 'denied') {
      res.json({
        stat: 'OK',
        message: 'User denied',
        response: { result: 'deny', status: 'deny', status_msg: 'User denied access.', trusted_device_token: '' },
      });
      return;
    }
    res.json({
      stat: 'FAIL', code: 40007,
      message: 'Push timed out',
      message_detail: 'The user did not respond to the push notification in time.', response: {},
    });
  });

  // ---- Log: accept client telemetry silently ------------------------------
  router.post('/auth/v2/log', (_req: Request, res: Response) => {
    res.json({ stat: 'OK', message: 'Log accepted', response: {} });
  });

  // ---- Self-enrollment (used when enable_self_enrollment is on) -----------
  router.post('/tokens/v2/mobile_device', (req: Request, res: Response) => {
    const username = String(req.body?.username ?? '');
    const name = String(req.body?.name ?? 'Web Push Device');
    if (!username) {
      res.json({ stat: 'FAIL', code: 40001, message: 'Missing username', response: {} });
      return;
    }
    // Real enrollment happens through the portal (which captures the push
    // subscription); this endpoint just points the client there.
    res.json({
      stat: 'OK',
      message: 'Enroll in the portal',
      response: { enroll_portal_url: `${portalBase(req)}/enroll?username=${encodeURIComponent(username)}` },
    });
  });

  return router;
}

function portalBase(req: Request): string {
  // The portal is served by the same process; derive base from the request.
  const proto = req.header('x-forwarded-proto') ?? req.protocol;
  const host = req.header('x-forwarded-host') ?? req.get('host');
  return `${proto}://${host}`;
}

