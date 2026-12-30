import { Router, type Request, type Response } from 'express';
import { randomBytes } from 'node:crypto';
import type { Store } from '../duo/store.js';
import {
  listPendingTransactions,
  resolveTransaction,
  issueEnrollmentCode,
  peekEnrollmentCode,
  consumeEnrollmentCode,
} from '../duo/transactions.js';

/**
 * Enrollment + approval portal.
 *
 * Security model: the portal is exposed on the network and identifies users
 * by Authelia username. That is only acceptable because enrollment is
 * protected by a shared ENROLL_TOKEN (see config). For a hardened setup put
 * the portal behind your own IdP or a VPN, or require a TOTP check.
 */
export interface PortalOptions {
  store: Store;
  enrollToken: string;
  vapidPublicKey: string;
}

const APPROVE_WINDOW_MS = 2 * 60 * 1000;

export function portalRouter(opts: PortalOptions): Router {
  const router = Router();

  router.get('/api/config', (_req: Request, res: Response) => {
    res.json({ vapidPublicKey: opts.vapidPublicKey });
  });

  router.get('/', (_req: Request, res: Response) => {
    res.type('html').send(page('duo-shim', `
      <h1>duo-shim</h1>
      <p>Self-hosted push notifications for Authelia (Duo-compatible API).</p>
      <ul>
        <li><a href="/enroll">Enroll a device</a> (requires an enrollment code)</li>
      </ul>
      <div class="card">
        <h2 style="font-size:1rem;margin-top:0">Pending approvals</h2>
        <div id="pending" class="muted">Loading…</div>
      </div>
    `));
  });

  router.get('/enroll', (req: Request, res: Response) => {
    const username = String(req.query.username ?? '');
    res.type('html').send(page('Enroll device', enrollForm(username)));
  });

  // Issue a short-lived enrollment code for a username. This endpoint is
  // itself protected by the shared ENROLL_TOKEN, so only an operator (or an
  // authenticated flow) can mint codes. The code is returned once and must be
  // presented at /api/enroll to prove control of the username.
  router.post('/api/enroll-code', (req: Request, res: Response) => {
    const { username, token } = req.body ?? {};
    if (!username) {
      res.status(400).json({ error: 'username is required' });
      return;
    }
    if (opts.enrollToken && token !== opts.enrollToken) {
      res.status(403).json({ error: 'invalid enrollment token' });
      return;
    }
    const code = randomBytes(9).toString('base64url'); // ~12 chars of entropy
    issueEnrollmentCode(String(username), code);
    res.json({ username, code, expiresInSeconds: 600 });
  });

  // Called by the enroll page's service worker registration flow.
  // Requires a valid enrollment code (proves control of the username) and
  // returns a per-device secret used for all later operations.
  router.post('/api/enroll', async (req: Request, res: Response) => {
    const { username, name, code, subscription } = req.body ?? {};
    if (!username || !subscription?.endpoint || !subscription?.keys) {
      res.status(400).json({ error: 'username and a valid push subscription are required' });
      return;
    }
    if (!code) {
      res.status(400).json({ error: 'enrollment code is required' });
      return;
    }
    // The code must have been issued for this exact username and not be
    // expired or already used. Peek first so a username mismatch does not
    // burn the code (the user can retry with the correct username).
    const peek = peekEnrollmentCode(String(code));
    if (peek === null) {
      res.status(403).json({ error: 'invalid, expired, or already-used enrollment code' });
      return;
    }
    if (peek !== String(username)) {
      res.status(403).json({ error: 'enrollment code does not match username' });
      return;
    }
    consumeEnrollmentCode(String(code));
    const { record, secret } = opts.store.addDevice(
      String(username),
      String(name || 'Web Push Device'),
      'webpush',
      subscription,
    );
    // The secret is returned once; the server only keeps its hash.
    res.json({ device: record.device, name: record.name, secret });
  });

  // List a user's devices. Authenticated with any valid device secret for
  // that user (the shared enrollment token is no longer accepted here).
  // `device` is optional: when omitted, any of the user's enrolled devices
  // may authenticate, which lets a freshly-opened browser manage the whole
  // account once the user pastes one device secret.
  router.get('/api/devices', (req: Request, res: Response) => {
    const username = String(req.query.username ?? '');
    const deviceId = String(req.query.device ?? '');
    const secret = String(req.query.secret ?? '');
    if (!username || !secret) {
      res.status(400).json({ error: 'username and secret are required' });
      return;
    }
    if (deviceId) {
      const rec = opts.store.findDevice(deviceId);
      if (!rec || rec.username !== username) {
        res.status(404).json({ error: 'unknown device' });
        return;
      }
      if (!opts.store.verifyDeviceSecret(deviceId, secret)) {
        res.status(403).json({ error: 'invalid device secret' });
        return;
      }
    } else {
      const candidates = opts.store.listDevices(username);
      if (!candidates.some((d) => opts.store.verifyDeviceSecret(d.device, secret))) {
        res.status(403).json({ error: 'invalid device secret' });
        return;
      }
    }
    res.json({
      devices: opts.store.listDevices(username).map((d) => ({
        device: d.device,
        name: d.name,
        platform: d.platform,
        createdAt: d.createdAt,
        lastUsedAt: d.lastUsedAt,
      })),
    });
  });

  // Rename a device (shown in Authelia's 2FA device picker). Authenticated
  // with the target device's own secret.
  router.post('/api/devices/:device/name', (req: Request, res: Response) => {
    const { name, secret } = req.body ?? {};
    const deviceId = req.params.device;
    if (!secret) {
      res.status(400).json({ error: 'secret is required' });
      return;
    }
    if (!opts.store.verifyDeviceSecret(deviceId, String(secret))) {
      res.status(403).json({ error: 'invalid device secret' });
      return;
    }
    const trimmed = typeof name === 'string' ? name.trim() : '';
    if (!trimmed) {
      res.status(400).json({ error: 'name is required' });
      return;
    }
    const ok = opts.store.renameDevice(deviceId, trimmed.slice(0, 64));
    if (!ok) {
      res.status(404).json({ error: 'unknown device' });
      return;
    }
    res.json({ device: deviceId, name: trimmed.slice(0, 64) });
  });

  // An enrolled device may revoke devices belonging to the same username.
  router.post('/api/devices/:device/delete', (req: Request, res: Response) => {
    const { device, secret } = req.body ?? {};
    const deviceId = req.params.device;
    if (!secret) {
      res.status(400).json({ error: 'secret is required' });
      return;
    }
    // Older clients only provide a secret when revoking themselves.
    const requesterId = typeof device === 'string' ? device : deviceId;
    if (!opts.store.verifyDeviceSecret(requesterId, String(secret))) {
      res.status(403).json({ error: 'invalid device secret' });
      return;
    }
    const requester = opts.store.findDevice(requesterId);
    const target = opts.store.findDevice(deviceId);
    if (!target) {
      res.status(404).json({ error: 'unknown device' });
      return;
    }
    if (!requester || requester.username !== target.username) {
      res.status(403).json({ error: 'device belongs to another user' });
      return;
    }
    const ok = opts.store.removeDevice(deviceId);
    res.json({ deleted: ok });
  });

  // ---- Approval API used by the service worker / open portal tab ----------
  //
  // Decisions are authenticated with the *target device's own secret* (the
  // one issued at enrollment), not the shared enrollment token. The device
  // must also own the transaction being decided, and the transaction must be
  // younger than APPROVE_WINDOW_MS. Another device's secret cannot approve it.
  router.post('/api/decide', (req: Request, res: Response) => {
    const { txid, approve, device, secret } = req.body ?? {};
    const reject = (status: number, error: string): void => {
      console.warn('Push decision rejected', {
        txid: typeof txid === 'string' ? txid : undefined,
        device: typeof device === 'string' ? device : undefined,
        status,
        error,
      });
      res.status(status).json({ error });
    };
    if (!txid || typeof approve !== 'boolean') {
      reject(400, 'txid and approve are required');
      return;
    }
    if (!device || !secret) {
      reject(400, 'device and secret are required');
      return;
    }
    const tx = listPendingTransactions().find((t) => t.txid === txid);
    if (!tx) {
      reject(404, 'unknown or expired transaction');
      return;
    }
    // Only the device the push was sent to may decide it.
    if (tx.device !== device) {
      reject(403, 'device mismatch');
      return;
    }
    if (!opts.store.verifyDeviceSecret(device, String(secret))) {
      reject(403, 'invalid device secret');
      return;
    }
    if (Date.now() - tx.createdAt > APPROVE_WINDOW_MS) {
      reject(410, 'transaction expired');
      return;
    }
    const resolved = resolveTransaction(txid, approve);
    console.info('Push decision processed', { txid, device, resolved: !!resolved, status: resolved?.status });
    res.json({ resolved: !!resolved, status: resolved?.status });
  });

  return router;
}

function page(title: string, body: string): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${title} · duo-shim</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 480px; margin: 2rem auto; padding: 0 1rem; }
    h1 { font-size: 1.4rem; }
    input, button { font-size: 1rem; padding: .5rem; margin: .25rem 0; width: 100%; box-sizing: border-box; }
    .rename-input { width: auto; }
    button { background: #2563eb; color: #fff; border: 0; border-radius: 6px; cursor: pointer; }
    .deny { background: #dc2626; }
    .card { border: 1px solid #ddd; border-radius: 8px; padding: 1rem; margin: .5rem 0; }
    .muted { color: #666; font-size: .85rem; }
  </style>
</head>
<body>${body}
<script src="/portal.js"></script>
</body>
</html>`;
}

function enrollForm(username: string): string {
  return `
  <h1>Enroll push device</h1>
  <div class="card">
    <label>Username (must match your Authelia username)
      <input id="username" value="${escapeHtml(username)}" autocomplete="username">
    </label>
    <label>Device name
      <input id="name" placeholder="e.g. My Phone" value="Web Push Device">
    </label>
    <label>Enrollment code
      <input id="code" placeholder="paste the code you were given">
      <span class="muted">Ask an administrator (or your Authelia flow) for a short-lived code.</span>
    </label>
    <button id="enroll">Enable push notifications</button>
    <p class="muted" id="status"></p>
  </div>
  <div class="card">
    <h2 style="font-size:1rem;margin-top:0">Generate my own code</h2>
    <p class="muted">If you already hold the enrollment token, mint a code for the username above
      and fill it in automatically. The token is sent only to this server and is never stored.</p>
    <label>Enrollment token
      <input id="enroll-token" type="password" autocomplete="off"
        placeholder="the shared token from your server configuration">
    </label>
    <button id="generate-code">Generate code</button>
    <p class="muted" id="code-status"></p>
  </div>
  <div class="card">
    <h2 style="font-size:1rem;margin-top:0">My devices</h2>
    <p class="muted">Manage every device on this account: enter your username and a device secret
      (this device's is used automatically; on a new browser, paste the secret shown when you
      enrolled any device), then Load.</p>
    <label>Device secret
      <input id="secret" type="password" autocomplete="off"
        placeholder="only needed on a browser that is not enrolled yet">
    </label>
    <button id="load-devices">Load my devices</button>
    <p id="device-status" role="alert"></p>
    <div id="devices" class="muted">Load after enrolling.</div>
  </div>`;
}

function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);
}